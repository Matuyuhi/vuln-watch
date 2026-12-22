//! CVE List records held back by `rules.require_remedy` must not use up the batch (#139).

use super::*;
use crate::http::test_server::{self, Server};

const CONFIG: &str = r#"
[rules]
require_remedy = true
urgent_cvss = 9.0

[runtime]
cvelist_max_records = 1

[[source]]
kind = "cvelist"

[[source]]
kind = "ghsa"
"#;

/// Urgent by CVSS but without a fix, so it is held back.
const HELD: &str = "CVE-2026-1001";
/// Queued after `HELD`; digest by CVSS is off, so it is ignored once decided.
const LATER: &str = "CVE-2026-1002";

fn record(id: &str, score: f32) -> String {
    format!(
        r#"{{"cveMetadata": {{"cveId": "{id}", "state": "PUBLISHED"}},
            "containers": {{"cna": {{"title": "t",
                "metrics": [{{"cvssV3_1": {{"baseScore": {score}}}}}]}}}}}}"#
    )
}

fn cvelist_server() -> Server {
    test_server::start(|path| match path {
        "/delta.json" => (
            200,
            vec![],
            r#"{"fetchTime": "2026-12-01T00:00:00.000Z", "new": []}"#.into(),
        ),
        p if p.contains(HELD) => (200, vec![], record(HELD, 9.8)),
        p if p.contains(LATER) => (200, vec![], record(LATER, 1.0)),
        _ => (404, vec![], String::new()),
    })
}

/// One pass over the cvelist source: fetch, decide, commit.
fn run_cvelist(cfg: &Config, db: &mut Db, http: &Http, s: &mut RunSummary) {
    let source = src(cfg, "cvelist");
    process_source(cfg, db, http, &secrets(), &opts(), source, None, s).unwrap();
}

/// How often the record of `id` was downloaded.
fn downloads(srv: &Server, id: &str) -> usize {
    srv.requests().iter().filter(|r| r.contains(id)).count()
}

fn setup(srv: &Server) -> (Config, Db) {
    let mut cfg = Config::parse(CONFIG).unwrap();
    cfg.sources[0].url = Some(srv.base.clone());
    let db = Db::open_in_memory().unwrap();
    db.set_kv("init:cvelist", "2026-12-01T00:00:00Z").unwrap();
    for id in [HELD, LATER] {
        let link = format!("{}/{id}.json", srv.base);
        db.add_pending("cvelist", id, &link).unwrap();
    }
    (cfg, db)
}

#[test]
fn held_record_is_downloaded_once_and_frees_its_slot() {
    let srv = cvelist_server();
    let (cfg, mut db) = setup(&srv);
    let http = Http::new(5).unwrap();
    let mut s = RunSummary::default();
    for _ in 0..3 {
        run_cvelist(&cfg, &mut db, &http, &mut s);
    }

    assert_eq!(downloads(&srv, HELD), 1);
    assert_eq!(downloads(&srv, LATER), 1);
    assert!(db.is_seen("cvelist", LATER).unwrap());
    assert_eq!(db.pending_count("cvelist").unwrap(), 0);
}

#[test]
fn row_stuck_before_the_upgrade_is_cleaned_up_without_a_download() {
    let srv = cvelist_server();
    let (cfg, mut db) = setup(&srv);
    // State left by an older version: decided and held back, but still queued.
    db.mark_seen("cvelist", &awaiting_remedy_id(HELD)).unwrap();
    let http = Http::new(5).unwrap();
    run_cvelist(&cfg, &mut db, &http, &mut RunSummary::default());

    assert_eq!(downloads(&srv, HELD), 0);
    assert_eq!(downloads(&srv, LATER), 1);
}

#[test]
fn held_cve_is_sent_when_another_source_brings_the_fix() {
    let srv = cvelist_server();
    let (cfg, mut db) = setup(&srv);
    let http = Http::new(5).unwrap();
    let mut s = RunSummary::default();
    for _ in 0..2 {
        run_cvelist(&cfg, &mut db, &http, &mut s);
    }
    assert_eq!(db.queue_len(Queue::Outbox).unwrap(), 0);

    let fix = fixed_item("ghsa", "GHSA-aaaa-bbbb-cccc", HELD);
    handle(&cfg, &mut db, "ghsa", fetched(vec![fix], "c1"), &mut s);
    assert_eq!(keys(&db, Queue::Outbox), [HELD]);
}
