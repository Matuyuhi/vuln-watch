//! CVEProject/cvelistV5 — the official CVE List, updated every few minutes.
//!
//! Each run reads `cves/delta.json` (changes from the latest sync). When a sync may have
//! been missed — the previous run is too old, or the commit history shows more than one
//! sync since our cursor — `cves/deltaLog.json` (~30 days of deltas) is read instead.
//! New CVE ids are queued in the `pending` table before the cursor advances, so a backlog
//! larger than `cvelist_max_records` or a failed record download is retried, not dropped.
//! Records that had no CVSS score are read again when they are updated (`rechecks`).

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use serde_json::Value;

use super::{Ctx, Fetched};
use crate::db::{PendingRow, Queue};
use crate::http::{BodyLimit, StatusError, Validators};
use crate::model::Item;
use crate::text::{collapse_ws, truncate};

mod rechecks;
mod ssvc;

pub use rechecks::recheck_queue;

const BASE: &str = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves";
/// GitHub contents API: not behind the raw CDN cache (~5 min), so changes are seen sooner.
const API_BASE: &str = "https://api.github.com/repos/CVEProject/cvelistV5/contents/cves";
const KEY_CURSOR: &str = "cvelist:last_fetch_time";
const KEY_LAST_OK: &str = "cvelist:last_ok_at";
const COMMITS_URL: &str = "https://api.github.com/repos/CVEProject/cvelistV5/commits";
/// delta.json is regenerated roughly every 7 minutes; older gaps need deltaLog.json.
const MAX_GAP_MINUTES: i64 = 10;
/// A record that keeps failing to download is given up after this many runs...
const MAX_RECORD_ATTEMPTS: i64 = 10;
/// ...and only once it has been queued this long, so a short outage only delays it.
const MAX_RECORD_AGE_HOURS: i64 = 48;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Delta {
    pub fetch_time: String,
    // Required (present even when empty): a format change must fail, not read as "no CVEs".
    pub new: Vec<DeltaEntry>,
    #[serde(default)]
    pub updated: Vec<UpdatedEntry>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct DeltaEntry {
    pub cve_id: String,
    #[serde(default)]
    pub github_link: Option<String>,
}

/// Only the id: deltaLog.json lists about 65,000 updates.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdatedEntry {
    pub cve_id: String,
}

fn parse_time(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|d| d.with_timezone(&Utc))
}

/// Parse either delta.json (object) or deltaLog.json (array of objects).
/// Deserializes straight into `Delta` (no `serde_json::Value`): deltaLog.json is ~30 MB and
/// mostly `updated` entries, of which only the id is kept.
pub fn parse_deltas(body: &str) -> Result<Vec<Delta>> {
    match body.trim_start().as_bytes().first() {
        Some(b'[') => serde_json::from_str(body).context("parsing deltaLog.json"),
        Some(b'{') => Ok(vec![
            serde_json::from_str(body).context("parsing delta.json")?
        ]),
        _ => bail!("unexpected delta JSON shape"),
    }
}

/// `CVE-YYYY-NNNN…` with ASCII digits only (at least four in the number part).
/// Delta entries are upstream data: an id of any other shape must not reach the `pending`
/// table or be used in a URL path.
fn is_valid_cve_id(id: &str) -> bool {
    let Some(rest) = id.strip_prefix("CVE-") else {
        return false;
    };
    let Some((year, num)) = rest.split_once('-') else {
        return false;
    };
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    year.len() == 4 && digits(year) && num.len() >= 4 && digits(num)
}

/// New CVE entries strictly after `cursor`, oldest first, plus the newest fetchTime seen.
/// Entries with a malformed `cveId` are skipped with a warning; they do not hold back the
/// cursor, so the valid entries of the same delta are still processed.
pub fn select_new(
    deltas: Vec<Delta>,
    cursor: Option<DateTime<Utc>>,
) -> (Vec<DeltaEntry>, Option<String>) {
    let mut deltas: Vec<(DateTime<Utc>, Delta)> = deltas
        .into_iter()
        .filter_map(|d| parse_time(&d.fetch_time).map(|t| (t, d)))
        .filter(|(t, _)| cursor.is_none_or(|c| *t > c))
        .collect();
    deltas.sort_by_key(|(t, _)| *t);
    let newest = deltas.last().map(|(_, d)| d.fetch_time.clone());
    let mut out: Vec<DeltaEntry> = Vec::new();
    for (_, d) in deltas {
        for e in d.new {
            if !is_valid_cve_id(&e.cve_id) {
                tracing::warn!(
                    "cvelist: skipping delta entry with invalid cveId {:?}",
                    truncate(&e.cve_id, 40)
                );
                continue;
            }
            if !out.iter().any(|x| x.cve_id == e.cve_id) {
                out.push(e);
            }
        }
    }
    (out, newest)
}

/// URL and headers for one of the delta files. With a GitHub token (and no custom base URL)
/// the contents API is used, which avoids the raw.githubusercontent.com CDN delay.
fn delta_request<'a>(
    base_override: Option<&str>,
    token: Option<&str>,
    file: &str,
) -> (String, Vec<(&'a str, String)>) {
    match (base_override, token) {
        (None, Some(token)) => (
            format!("{API_BASE}/{file}"),
            vec![
                ("Accept", "application/vnd.github.raw+json".to_string()),
                ("X-GitHub-Api-Version", "2022-11-28".to_string()),
                ("Authorization", format!("Bearer {token}")),
            ],
        ),
        _ => (
            format!(
                "{}/{file}",
                base_override.unwrap_or(BASE).trim_end_matches('/')
            ),
            Vec::new(),
        ),
    }
}

/// Read one of the delta files. Returns None on 304 Not Modified.
fn read_deltas(
    ctx: &Ctx,
    base_override: Option<&str>,
    file: &str,
    commit: &mut Vec<(String, String)>,
) -> Result<Option<Vec<Delta>>> {
    let (url, headers) = delta_request(base_override, ctx.github_token.as_deref(), file);
    let validators = Validators::load(ctx.db, &url)?;
    let resp = ctx
        .http
        .get(&url, &headers, Some(&validators), BodyLimit::CVE_DELTAS)?;
    if resp.not_modified() {
        return Ok(None);
    }
    let deltas = parse_deltas(&resp.body)?;
    // Only remember the validators of a body we could use; otherwise a 304 would hide it.
    commit.extend(Validators::commit_pairs(&url, &resp));
    Ok(Some(deltas))
}

/// Read deltaLog.json. On failure (too large, timeout, bad JSON) returns None so the caller
/// falls back to delta.json and the source keeps moving instead of retrying the catch-up
/// every run; CVEs only listed in the missed syncs may then be skipped.
fn read_log(
    name: &str,
    ctx: &Ctx,
    base_override: Option<&str>,
    commit: &mut Vec<(String, String)>,
) -> Option<Option<Vec<Delta>>> {
    match read_deltas(ctx, base_override, "deltaLog.json", commit) {
        Ok(deltas) => Some(deltas),
        Err(e) => {
            tracing::warn!(
                "{name}: reading deltaLog.json failed ({e:#}); falling back to delta.json, \
                 CVEs from missed syncs may be skipped"
            );
            None
        }
    }
}

/// Number of cvelistV5 commits since `since` (capped at 5).
fn commits_since(ctx: &Ctx, token: &str, since: DateTime<Utc>) -> Result<usize> {
    let url = format!(
        "{COMMITS_URL}?since={}&per_page=5",
        since.format("%Y-%m-%dT%H:%M:%SZ")
    );
    let headers = [
        ("Accept", "application/vnd.github+json".to_string()),
        ("X-GitHub-Api-Version", "2022-11-28".to_string()),
        ("Authorization", format!("Bearer {token}")),
    ];
    let resp = ctx.http.get(&url, &headers, None, BodyLimit::DOCUMENT)?;
    let commits: Vec<Value> = serde_json::from_str(&resp.body).context("parsing commits")?;
    Ok(commits.len())
}

pub fn fetch(name: &str, base_override: Option<&str>, ctx: &Ctx) -> Result<Fetched> {
    let base = base_override.unwrap_or(BASE).trim_end_matches('/');
    let now = Utc::now();
    let cursor = ctx.db.get_kv(KEY_CURSOR)?.as_deref().and_then(parse_time);
    let last_ok = ctx.db.get_kv(KEY_LAST_OK)?.as_deref().and_then(parse_time);
    let mut commit = vec![(KEY_LAST_OK.to_string(), now.to_rfc3339())];

    let stale =
        cursor.is_some() && last_ok.is_none_or(|t| now - t > Duration::minutes(MAX_GAP_MINUTES));
    let deltas = if stale {
        tracing::info!("{name}: previous run is old, catching up via deltaLog.json");
        match read_log(name, ctx, base_override, &mut commit) {
            Some(deltas) => deltas,
            None => read_deltas(ctx, base_override, "delta.json", &mut commit)?,
        }
    } else {
        let latest = read_deltas(ctx, base_override, "delta.json", &mut commit)?;
        // delta.json only holds the latest sync. If more than one sync happened since our
        // cursor (commit of the delta we processed + the current one = 2), one was missed.
        let has_new = latest.as_ref().is_some_and(|ds| {
            ds.iter()
                .filter_map(|d| parse_time(&d.fetch_time))
                .any(|t| cursor.is_none_or(|c| t > c))
        });
        match (has_new, cursor, ctx.github_token.as_deref(), base_override) {
            (true, Some(c), Some(token), None) => match commits_since(ctx, token, c) {
                Ok(n) if n >= 3 => {
                    tracing::info!("{name}: {n} syncs since last delta, reading deltaLog.json");
                    read_log(name, ctx, base_override, &mut commit).unwrap_or(latest)
                }
                Ok(_) => latest,
                Err(e) => {
                    tracing::warn!("{name}: commit check failed ({e:#}), reading deltaLog.json");
                    read_log(name, ctx, base_override, &mut commit).unwrap_or(latest)
                }
            },
            _ => latest,
        }
    };

    let deltas = deltas.unwrap_or_default();
    // Like the new ids below, queued before the cursor moves.
    rechecks::queue_updated(name, base, &deltas, cursor, ctx.db)?;
    let (entries, newest) = select_new(deltas, cursor);
    if let Some(n) = newest {
        commit.push((KEY_CURSOR.to_string(), n));
    }
    if ctx.bootstrap {
        return Ok(Fetched {
            items: Vec::new(),
            commit,
            ..Fetched::default()
        });
    }

    // Queue new ids durably before the cursor moves, then work through the backlog.
    for e in &entries {
        // The link is fetched without credentials; still, only follow http(s) links.
        let link = e
            .github_link
            .clone()
            .filter(|l| l.starts_with("https://") || l.starts_with("http://"))
            .unwrap_or_else(|| record_url(base, &e.cve_id));
        ctx.db.add_pending(name, &e.cve_id, &link)?;
    }
    ctx.db.prune_pending_seen(name)?;

    let mut max = ctx.cfg.runtime.cvelist_max_records;
    if let Some(limit) = ctx.limit {
        max = max.min(limit);
    }
    let backlog = ctx.db.pending_count(name)?;
    if backlog as usize > max {
        tracing::info!("{name}: {backlog} CVE records queued, processing {max} this run");
    }

    let mut items = Vec::new();
    let (mut tried, mut failed) = (0, 0);
    for row in ctx.db.pending(name, max)? {
        tried += 1;
        match download(ctx, &row) {
            Ok(record) => match parse_record(name, &record) {
                Some(item) => items.push(item),
                // Rejected record: nothing to report.
                None => ctx.db.mark_seen(name, &row.id)?,
            },
            Err(e) => {
                tracing::warn!("{name}: fetching {} failed: {e:#}", row.id);
                let not_found = e
                    .downcast_ref::<StatusError>()
                    .is_some_and(|s| s.status == 404);
                if !not_found {
                    failed += 1;
                }
                if worn_out(&row, now) {
                    tracing::warn!("{name}: giving up on {}, listing it in the digest", row.id);
                    give_up(name, &row.id, ctx)?;
                } else {
                    ctx.db.bump_pending_attempt(name, &row.id)?;
                }
            }
        }
    }
    // Every download failed (and not because a record is missing): the record host is
    // broken, so report the source as failing. The ids stay in `pending` and the delta
    // cursor is saved here, since `fetch` returning Err skips the usual commit.
    if tried > 0 && failed == tried {
        for (k, v) in &commit {
            ctx.db.set_kv(k, v)?;
        }
        bail!("all {tried} CVE record downloads failed");
    }
    // Only with the room that new CVEs leave.
    let read_again = rechecks::fetch(name, max - tried, ctx)?;
    let rechecked = read_again.iter().map(|i| i.id.clone()).collect();
    items.extend(read_again);
    Ok(Fetched {
        items,
        rechecked,
        commit,
        ..Fetched::default()
    })
}

fn download(ctx: &Ctx, row: &PendingRow) -> Result<Value> {
    let resp = ctx.http.get(&row.data, &[], None, BodyLimit::DOCUMENT)?;
    serde_json::from_str(&resp.body).context("parsing CVE record")
}

/// Whether to give up on a record whose download has just failed again.
fn worn_out(row: &PendingRow, now: DateTime<Utc>) -> bool {
    let old =
        parse_time(&row.queued_at).is_none_or(|t| now - t >= Duration::hours(MAX_RECORD_AGE_HOURS));
    row.attempts + 1 >= MAX_RECORD_ATTEMPTS && old
}

/// Stop retrying a record and put a placeholder for it into the digest, so the CVE is
/// never dropped without a message. Marked seen so it is not queued again.
fn give_up(name: &str, cve: &str, ctx: &Ctx) -> Result<()> {
    let mut item = Item::new(name, cve);
    item.cve = Some(cve.to_string());
    item.title =
        "CVE レコードを取得できませんでした。内容は cve.org で確認してください".to_string();
    item.url = format!("https://www.cve.org/CVERecord?id={cve}");
    let reason = format!("レコード取得に失敗（{MAX_RECORD_AGE_HOURS}時間）");
    if ctx.cfg.rules.digest {
        // Own key, not the CVE id: this placeholder must not stand in for (or suppress) the
        // real record arriving from another source.
        ctx.db
            .enqueue(Queue::Digest, &format!("{name}:{cve}"), &item, &reason)?;
    } else {
        tracing::warn!("{name}: gave up on {cve} ({reason}); the digest is disabled");
    }
    ctx.db.mark_seen(name, cve)?;
    ctx.db.remove_pending(name, cve)
}

/// URL of one CVE record, under the configured `url` of a cvelist source or the default.
pub fn lookup_url(base_override: Option<&str>, cve: &str) -> String {
    record_url(base_override.unwrap_or(BASE).trim_end_matches('/'), cve)
}

/// Fallback URL: cves/<year>/<bucket>xxx/CVE-<year>-<num>.json
/// Never panics: an id whose year or number is not all ASCII digits gives `{base}/{cve}.json`.
fn record_url(base: &str, cve: &str) -> String {
    let parts: Vec<&str> = cve.split('-').collect();
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if parts.len() == 3 && digits(parts[1]) && digits(parts[2]) {
        let num = parts[2];
        // ASCII digits only, so every byte index is a char boundary.
        let bucket = match num.get(..num.len().saturating_sub(3)) {
            Some(head) if !head.is_empty() => format!("{head}xxx"),
            _ => "0xxx".to_string(),
        };
        format!("{base}/{}/{bucket}/{cve}.json", parts[1])
    } else {
        format!("{base}/{cve}.json")
    }
}

fn str_at<'a>(v: &'a Value, path: &[&str]) -> Option<&'a str> {
    let mut cur = v;
    for p in path {
        cur = cur.get(*p)?;
    }
    cur.as_str()
}

/// Collect CVSS scores from a `metrics` array (CNA or ADP container).
fn scan_metrics(metrics: Option<&Value>, best: &mut Option<(f32, Option<String>)>, kev: &mut bool) {
    let Some(arr) = metrics.and_then(Value::as_array) else {
        return;
    };
    for m in arr {
        for key in ["cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"] {
            if let Some(c) = m.get(key) {
                if let Some(score) = c.get("baseScore").and_then(Value::as_f64) {
                    let score = score as f32;
                    let sev = c
                        .get("baseSeverity")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    if best.as_ref().is_none_or(|(b, _)| score > *b) {
                        *best = Some((score, sev));
                    }
                }
            }
        }
        if let Some(other) = m.get("other") {
            if other
                .get("type")
                .and_then(Value::as_str)
                .is_some_and(|t| t.eq_ignore_ascii_case("kev"))
            {
                *kev = true;
            }
        }
    }
}

fn affected_field<'a>(a: &'a Value, key: &str) -> Option<&'a str> {
    a.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("n/a"))
}

/// Convert a CVE JSON 5.x record into an Item. Returns None for rejected records.
pub fn parse_record(source: &str, v: &Value) -> Option<Item> {
    let id = str_at(v, &["cveMetadata", "cveId"])?.to_string();
    if str_at(v, &["cveMetadata", "state"]).is_some_and(|s| s.eq_ignore_ascii_case("REJECTED")) {
        return None;
    }
    let cna = v.get("containers").and_then(|c| c.get("cna"));

    let description = cna
        .and_then(|c| c.get("descriptions"))
        .and_then(Value::as_array)
        .and_then(|ds| {
            ds.iter()
                .find(|d| {
                    d.get("lang")
                        .and_then(Value::as_str)
                        .is_some_and(|l| l.to_ascii_lowercase().starts_with("en"))
                })
                .or_else(|| ds.first())
        })
        .and_then(|d| d.get("value"))
        .and_then(Value::as_str)
        .map(collapse_ws)
        .unwrap_or_default();

    let mut item = Item::new(source, id.clone());
    item.cve = Some(id.clone());
    item.title = cna
        .and_then(|c| c.get("title"))
        .and_then(Value::as_str)
        .map(collapse_ws)
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| truncate(&description, 120));
    item.summary = truncate(&description, 800);
    item.url = format!("https://www.cve.org/CVERecord?id={id}");
    item.published = str_at(v, &["cveMetadata", "datePublished"]).map(str::to_string);

    if let Some(affected) = cna
        .and_then(|c| c.get("affected"))
        .and_then(Value::as_array)
    {
        for a in affected {
            let label = match (affected_field(a, "vendor"), affected_field(a, "product")) {
                (Some(v), Some(p)) => format!("{v} {p}"),
                (Some(v), None) => v.to_string(),
                (None, Some(p)) => p.to_string(),
                (None, None) => continue,
            };
            if !item.products.contains(&label) {
                item.products.push(label);
            }
            if let Some(pkg) = affected_field(a, "packageName") {
                if !item.packages.iter().any(|p| p == pkg) {
                    item.packages.push(pkg.to_string());
                }
            }
        }
    }

    let mut best: Option<(f32, Option<String>)> = None;
    let mut kev = false;
    scan_metrics(cna.and_then(|c| c.get("metrics")), &mut best, &mut kev);
    if let Some(adps) = v
        .get("containers")
        .and_then(|c| c.get("adp"))
        .and_then(Value::as_array)
    {
        for adp in adps {
            scan_metrics(adp.get("metrics"), &mut best, &mut kev);
            item.exploit_known |= ssvc::exploit_known(adp.get("metrics"));
        }
    }
    if let Some((score, sev)) = best {
        item.cvss = Some(score);
        item.severity = sev;
    }
    item.kev = kev;
    Some(item)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Db;

    mod body_limits;

    #[test]
    fn parses_delta_and_log() {
        let delta = r#"{
          "fetchTime": "2026-10-24T06:00:00.000Z",
          "numberOfChanges": 2,
          "new": [{"cveId": "CVE-2026-1001", "cveOrgLink": "x", "githubLink": "https://example/1.json", "dateUpdated": "2026-10-24T05:59:00.000Z"}],
          "updated": [{"cveId": "CVE-2025-9", "cveOrgLink": "x", "githubLink": "x", "dateUpdated": "x"}],
          "error": []
        }"#;
        let d = parse_deltas(delta).unwrap();
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].new[0].cve_id, "CVE-2026-1001");

        let log = r#"[
          {"fetchTime": "2026-10-24T06:00:00.000Z", "numberOfChanges": 1, "new": [{"cveId": "CVE-2026-1003"}], "updated": [], "error": []},
          {"fetchTime": "2026-10-24T05:50:00.000Z", "numberOfChanges": 2, "new": [{"cveId": "CVE-2026-1002"}, {"cveId": "CVE-2026-1003"}], "updated": [], "error": []},
          {"fetchTime": "2026-10-24T05:40:00.000Z", "numberOfChanges": 1, "new": [{"cveId": "CVE-2026-1001"}], "updated": [], "error": []}
        ]"#;
        let deltas = parse_deltas(log).unwrap();
        let cursor = parse_time("2026-10-24T05:40:00.000Z");
        let (entries, newest) = select_new(deltas, cursor);
        let ids: Vec<_> = entries.iter().map(|e| e.cve_id.as_str()).collect();
        assert_eq!(ids, vec!["CVE-2026-1002", "CVE-2026-1003"]);
        assert_eq!(newest.as_deref(), Some("2026-10-24T06:00:00.000Z"));

        let (entries, newest) = select_new(
            parse_deltas(log).unwrap(),
            parse_time("2026-10-24T06:00:00Z"),
        );
        assert!(entries.is_empty());
        assert!(newest.is_none());
    }

    #[test]
    fn rejects_other_delta_shapes() {
        for body in ["", "  ", "42", "\"x\"", "null", "true"] {
            assert!(parse_deltas(body).is_err(), "accepted {body:?}");
        }
        assert!(parse_deltas("[{\"fetchTime\": 1}]").is_err());
        // `new` is always present (also when empty); a missing field means the format changed.
        assert!(parse_deltas(r#"{"fetchTime": "2026-10-24T06:00:00.000Z"}"#).is_err());
        assert!(parse_deltas(r#"{"fetchTime": "2026-10-24T06:00:00.000Z", "new": []}"#).is_ok());
        assert_eq!(parse_deltas(" \n[]").unwrap().len(), 0);
    }

    /// Serve `routes` (path suffix, status, body) over plain HTTP on localhost.
    fn serve(routes: Vec<(&'static str, u16, String)>) -> String {
        use std::io::{BufRead, BufReader, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut request_line = String::new();
                reader.read_line(&mut request_line).unwrap();
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap() > 2 {
                    line.clear();
                }
                let path = request_line.split(' ').nth(1).unwrap_or("");
                let (status, body) = routes
                    .iter()
                    .find(|(suffix, _, _)| path.ends_with(suffix))
                    .map(|(_, s, b)| (*s, b.as_str()))
                    .unwrap_or((404, "not found"));
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} X\r\nETag: \"e\"\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        format!("http://{addr}/cves")
    }

    #[test]
    fn falls_back_to_delta_json_when_delta_log_fails() {
        let delta = r#"{"fetchTime": "2026-10-24T06:00:00.000Z",
            "new": [{"cveId": "CVE-2026-1007"}], "updated": [], "error": []}"#;
        let record = r#"{"cveMetadata": {"cveId": "CVE-2026-1007", "state": "PUBLISHED"},
            "containers": {"cna": {"title": "t", "descriptions": []}}}"#;
        let base = serve(vec![
            ("/deltaLog.json", 200, "[{\"fetchTime\": ".to_string()),
            ("/delta.json", 200, delta.to_string()),
            ("/CVE-2026-1007.json", 200, record.to_string()),
        ]);
        let db = Db::open_in_memory().unwrap();
        db.set_kv(KEY_CURSOR, "2026-10-01T00:00:00.000Z").unwrap();
        let cfg = crate::config::Config::parse("").unwrap();
        let http = crate::http::Http::new(5).unwrap();
        let ctx = Ctx {
            http: &http,
            db: &db,
            cfg: &cfg,
            github_token: None,
            bootstrap: false,
            limit: None,
            release: None,
        };

        let fetched = fetch("cvelist", Some(&base), &ctx).unwrap();
        let ids: Vec<_> = fetched.items.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(ids, vec!["CVE-2026-1007"]);
        let commit: std::collections::HashMap<_, _> = fetched.commit.into_iter().collect();
        assert!(commit.contains_key(KEY_LAST_OK));
        assert_eq!(
            commit.get(KEY_CURSOR).map(String::as_str),
            Some("2026-10-24T06:00:00.000Z")
        );
        assert!(commit.contains_key(&format!("etag:{base}/delta.json")));
        // The unusable deltaLog.json body must not be cached behind a 304.
        assert!(!commit.contains_key(&format!("etag:{base}/deltaLog.json")));
    }

    #[test]
    fn bad_delta_entry_does_not_block_the_run() {
        let delta = r#"{"fetchTime": "2026-10-24T06:00:00.000Z",
            "new": [{"cveId": "CVE-2026-é12"}, {"cveId": "CVE-2026-1008"},
                    {"cveId": "CVE-2026-1009", "githubLink": "file:///etc/passwd"}],
            "updated": [], "error": []}"#;
        let record = |id: &str| {
            format!(
                r#"{{"cveMetadata": {{"cveId": "{id}", "state": "PUBLISHED"}},
                "containers": {{"cna": {{"title": "t", "descriptions": []}}}}}}"#
            )
        };
        let base = serve(vec![
            ("/delta.json", 200, delta.to_string()),
            ("/CVE-2026-1008.json", 200, record("CVE-2026-1008")),
            ("/CVE-2026-1009.json", 200, record("CVE-2026-1009")),
        ]);
        let db = Db::open_in_memory().unwrap();
        db.set_kv(KEY_CURSOR, "2026-10-24T05:50:00.000Z").unwrap();
        db.set_kv(KEY_LAST_OK, &Utc::now().to_rfc3339()).unwrap();
        let cfg = crate::config::Config::parse("").unwrap();
        let http = crate::http::Http::new(5).unwrap();
        let ctx = Ctx {
            http: &http,
            db: &db,
            cfg: &cfg,
            github_token: None,
            bootstrap: false,
            limit: None,
            release: None,
        };

        let fetched = fetch("cvelist", Some(&base), &ctx).unwrap();
        let ids: Vec<_> = fetched.items.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(ids, vec!["CVE-2026-1008", "CVE-2026-1009"]);
        let commit: std::collections::HashMap<_, _> = fetched.commit.into_iter().collect();
        assert_eq!(
            commit.get(KEY_CURSOR).map(String::as_str),
            Some("2026-10-24T06:00:00.000Z")
        );
    }

    const OLD: &str = "2000-01-01T00:00:00+00:00";

    /// Run `fetch` with nothing new in delta.json, working only through `pending`.
    fn fetch_pending(base: &str, db: &Db) -> Result<Fetched> {
        fetch_pending_with(base, db, "")
    }

    fn fetch_pending_with(base: &str, db: &Db, config: &str) -> Result<Fetched> {
        let cfg = crate::config::Config::parse(config).unwrap();
        let http = crate::http::Http::new(5).unwrap();
        let ctx = Ctx {
            http: &http,
            db,
            cfg: &cfg,
            github_token: None,
            bootstrap: false,
            limit: None,
            release: None,
        };
        fetch("cvelist", Some(base), &ctx)
    }

    fn record_server(extra: Vec<(&'static str, u16, String)>) -> String {
        let delta = r#"{"fetchTime": "2026-10-24T06:00:00.000Z", "new": []}"#;
        let mut routes = vec![("/delta.json", 200, delta.to_string())];
        routes.extend(extra);
        serve(routes)
    }

    fn record(id: &str) -> String {
        format!(
            r#"{{"cveMetadata": {{"cveId": "{id}", "state": "PUBLISHED"}}, "containers": {{"cna": {{"title": "t"}}}}}}"#
        )
    }

    fn pending_db(base: &str, ids: &[&str]) -> Db {
        let db = Db::open_in_memory().unwrap();
        db.set_kv(KEY_CURSOR, "2026-10-24T06:00:00.000Z").unwrap();
        db.set_kv(KEY_LAST_OK, &Utc::now().to_rfc3339()).unwrap();
        for id in ids {
            db.add_pending("cvelist", id, &format!("{base}/r/{id}.json"))
                .unwrap();
        }
        db
    }

    fn attempts(db: &Db, id: &str) -> Option<i64> {
        db.pending("cvelist", 10)
            .unwrap()
            .into_iter()
            .find(|r| r.id == id)
            .map(|r| r.attempts)
    }

    #[test]
    fn young_failing_record_is_kept_and_all_failing_run_errs() {
        let base = record_server(vec![("/CVE-2026-1.json", 500, "boom".to_string())]);
        let db = pending_db(&base, &["CVE-2026-1"]);
        // Already failed many times, but only queued recently.
        db.execute_batch("UPDATE pending SET attempts = 20")
            .unwrap();
        db.set_kv(KEY_CURSOR, "2026-10-01T00:00:00.000Z").unwrap();

        let Err(err) = fetch_pending(&base, &db) else {
            panic!("expected an error");
        };
        assert!(format!("{err:#}").contains("all 1 CVE record downloads failed"));
        let rows = db.pending("cvelist", 10).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].attempts, 21);
        assert!(!db.is_seen("cvelist", "CVE-2026-1").unwrap());
        assert_eq!(db.queue_len(Queue::Digest).unwrap(), 0);
        // The delta cursor still moves, so the next run does not re-read the same delta.
        assert_eq!(
            db.get_kv(KEY_CURSOR).unwrap().as_deref(),
            Some("2026-10-24T06:00:00.000Z")
        );
    }

    #[test]
    fn old_failing_record_goes_to_the_digest() {
        let base = record_server(vec![
            ("/CVE-2026-1.json", 500, "boom".to_string()),
            ("/CVE-2026-2.json", 200, record("CVE-2026-2")),
        ]);
        let db = pending_db(&base, &["CVE-2026-1", "CVE-2026-2"]);
        db.execute_batch(&format!(
            "UPDATE pending SET attempts = {}, queued_at = '{OLD}' WHERE id = 'CVE-2026-1'",
            MAX_RECORD_ATTEMPTS - 1
        ))
        .unwrap();

        let fetched = fetch_pending(&base, &db).unwrap();
        let ids: Vec<_> = fetched.items.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(ids, ["CVE-2026-2"]);
        assert!(db.is_seen("cvelist", "CVE-2026-1").unwrap());
        let pending: Vec<_> = db
            .pending("cvelist", 10)
            .unwrap()
            .into_iter()
            .map(|r| r.id)
            .collect();
        assert_eq!(pending, ["CVE-2026-2"]);
        let digest = db.queue_entries(Queue::Digest).unwrap();
        assert_eq!(digest.len(), 1);
        assert_eq!(digest[0].key, "cvelist:CVE-2026-1");
        assert_eq!(digest[0].item.cve.as_deref(), Some("CVE-2026-1"));
        assert_eq!(
            digest[0].item.url,
            "https://www.cve.org/CVERecord?id=CVE-2026-1"
        );
        assert_eq!(digest[0].reason, "レコード取得に失敗（48時間）");
    }

    #[test]
    fn old_record_with_few_attempts_is_retried() {
        let base = record_server(vec![
            ("/CVE-2026-1.json", 500, "boom".to_string()),
            ("/CVE-2026-2.json", 200, record("CVE-2026-2")),
        ]);
        let db = pending_db(&base, &["CVE-2026-1", "CVE-2026-2"]);
        db.execute_batch(&format!("UPDATE pending SET queued_at = '{OLD}'"))
            .unwrap();

        fetch_pending(&base, &db).unwrap();
        assert_eq!(attempts(&db, "CVE-2026-1"), Some(1));
        assert_eq!(db.queue_len(Queue::Digest).unwrap(), 0);
    }

    #[test]
    fn failing_records_do_not_hold_back_newer_ones() {
        let base = record_server(vec![("/CVE-2026-2.json", 200, record("CVE-2026-2"))]);
        // CVE-2026-1 is older but its record is missing; the batch has room for one.
        let db = pending_db(&base, &["CVE-2026-1", "CVE-2026-2"]);
        let one = "[runtime]\ncvelist_max_records = 1\n";
        let first = fetch_pending_with(&base, &db, one).unwrap();
        assert!(first.items.is_empty());
        let second = fetch_pending_with(&base, &db, one).unwrap();
        let ids: Vec<_> = second.items.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(ids, ["CVE-2026-2"]);
    }

    #[test]
    fn missing_records_do_not_fail_the_source() {
        // One 404 among successes.
        let base = record_server(vec![("/CVE-2026-2.json", 200, record("CVE-2026-2"))]);
        let db = pending_db(&base, &["CVE-2026-1", "CVE-2026-2"]);
        let fetched = fetch_pending(&base, &db).unwrap();
        assert_eq!(fetched.items.len(), 1);
        assert_eq!(attempts(&db, "CVE-2026-1"), Some(1));

        // Only 404s.
        let base = record_server(Vec::new());
        let db = pending_db(&base, &["CVE-2026-1"]);
        assert!(fetch_pending(&base, &db).unwrap().items.is_empty());
    }

    #[test]
    fn uses_api_with_token() {
        let (url, headers) = delta_request(None, Some("t"), "delta.json");
        assert_eq!(url, format!("{API_BASE}/delta.json"));
        assert!(headers
            .iter()
            .any(|(k, v)| *k == "Authorization" && v == "Bearer t"));
        let (url, headers) = delta_request(None, None, "delta.json");
        assert_eq!(url, format!("{BASE}/delta.json"));
        assert!(headers.is_empty());
        let (url, _) = delta_request(Some("https://mirror/cves/"), Some("t"), "deltaLog.json");
        assert_eq!(url, "https://mirror/cves/deltaLog.json");
    }

    #[test]
    fn builds_record_url() {
        assert_eq!(
            record_url(BASE, "CVE-2026-12345"),
            format!("{BASE}/2026/12xxx/CVE-2026-12345.json")
        );
        assert_eq!(
            record_url(BASE, "CVE-2026-0042"),
            format!("{BASE}/2026/0xxx/CVE-2026-0042.json")
        );
    }

    #[test]
    fn record_url_does_not_panic_on_non_ascii() {
        for cve in [
            "CVE-2026-é12",
            "CVE-2026-1é23",
            "CVE-2026-12é",
            "CVE-２０２６-１２３４５",
            "CVE-2026-",
            "CVE-é-1234",
            "😀",
            "",
        ] {
            assert_eq!(record_url(BASE, cve), format!("{BASE}/{cve}.json"));
        }
    }

    #[test]
    fn validates_cve_ids() {
        for ok in ["CVE-2026-1234", "CVE-1999-0001", "CVE-2026-1234567"] {
            assert!(is_valid_cve_id(ok), "{ok}");
        }
        for bad in [
            "CVE-2026-123",
            "CVE-2026-é12",
            "CVE-2026-1é23",
            "CVE-26-1234",
            "cve-2026-1234",
            "CVE-2026-1234-5",
            "CVE-2026-1234 ",
            "CVE-２０２６-１２３４",
            "GHSA-xxxx-xxxx-xxxx",
            "",
        ] {
            assert!(!is_valid_cve_id(bad), "{bad}");
        }
    }

    #[test]
    fn select_new_drops_invalid_ids() {
        let delta = r#"{
          "fetchTime": "2026-10-24T06:00:00.000Z",
          "new": [
            {"cveId": "CVE-2026-1001"},
            {"cveId": "CVE-2026-é12"},
            {"cveId": "../../etc/passwd"},
            {"cveId": "CVE-2026-1002", "githubLink": "https://example/2.json"}
          ]
        }"#;
        let (entries, newest) = select_new(parse_deltas(delta).unwrap(), None);
        let ids: Vec<_> = entries.iter().map(|e| e.cve_id.as_str()).collect();
        assert_eq!(ids, vec!["CVE-2026-1001", "CVE-2026-1002"]);
        // The cursor still moves past the delta with the bad entry.
        assert_eq!(newest.as_deref(), Some("2026-10-24T06:00:00.000Z"));
    }

    #[test]
    fn parses_record() {
        let rec: Value = serde_json::from_str(
            r#"{
          "dataType": "CVE_RECORD",
          "dataVersion": "5.1",
          "cveMetadata": {"cveId": "CVE-2026-5555", "state": "PUBLISHED", "datePublished": "2026-10-24T05:00:00.000Z"},
          "containers": {
            "cna": {
              "title": "nginx  resolver heap overflow",
              "descriptions": [
                {"lang": "es", "value": "Desbordamiento"},
                {"lang": "en", "value": "A heap   overflow in the nginx resolver."}
              ],
              "affected": [
                {"vendor": "F5", "product": "NGINX Open Source", "versions": []},
                {"vendor": "n/a", "product": "n/a"},
                {"vendor": "Acme", "product": "lib", "packageName": "acme-lib"}
              ],
              "metrics": [{"cvssV3_1": {"baseScore": 8.1, "baseSeverity": "HIGH"}}]
            },
            "adp": [
              {"metrics": [
                {"cvssV4_0": {"baseScore": 9.2, "baseSeverity": "CRITICAL"}},
                {"other": {"type": "kev", "content": {"dateAdded": "2026-10-24"}}}
              ]}
            ]
          }
        }"#,
        )
        .unwrap();
        let item = parse_record("cvelist", &rec).unwrap();
        assert_eq!(item.id, "CVE-2026-5555");
        assert_eq!(item.title, "nginx resolver heap overflow");
        assert_eq!(item.summary, "A heap overflow in the nginx resolver.");
        assert_eq!(item.products, vec!["F5 NGINX Open Source", "Acme lib"]);
        assert_eq!(item.packages, vec!["acme-lib"]);
        assert_eq!(item.cvss, Some(9.2));
        assert_eq!(item.severity.as_deref(), Some("CRITICAL"));
        assert!(item.kev);
    }

    #[test]
    fn skips_rejected_and_falls_back_to_description() {
        let rejected: Value = serde_json::from_str(
            r#"{"cveMetadata": {"cveId": "CVE-2026-1", "state": "REJECTED"}, "containers": {"cna": {}}}"#,
        )
        .unwrap();
        assert!(parse_record("cvelist", &rejected).is_none());

        let no_title: Value = serde_json::from_str(
            r#"{"cveMetadata": {"cveId": "CVE-2026-2", "state": "PUBLISHED"},
                "containers": {"cna": {"descriptions": [{"lang": "en-US", "value": "Short desc."}]}}}"#,
        )
        .unwrap();
        let item = parse_record("cvelist", &no_title).unwrap();
        assert_eq!(item.title, "Short desc.");
        assert_eq!(item.cvss, None);
        assert!(!item.kev);
    }
}
