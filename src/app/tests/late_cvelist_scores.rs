//! CVE records that get their CVSS score after they were first read (#168).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use super::*;
use crate::http::test_server::{self, Server};

const CONFIG: &str = r#"
[[source]]
kind = "cvelist"

[[source]]
kind = "ghsa"
"#;

/// The CVE that `updated` lists again and again.
const LATE: &str = "CVE-2026-1001";
/// Listed in `new` of the second sync.
const NEWER: &str = "CVE-2026-1002";
/// The record of this one cannot be downloaded.
const BROKEN: &str = "CVE-2026-1003";

/// A record of `LATE` as CISA has filled it in so far.
#[derive(Clone, Copy)]
enum Cisa {
    Nothing,
    /// The score and the SSVC value of "Exploitation".
    Rated(f32, &'static str),
}

fn record(id: &str, cisa: Cisa) -> String {
    let adp = match cisa {
        Cisa::Nothing => String::new(),
        Cisa::Rated(score, exploitation) => format!(
            r#", "adp": [{{"metrics": [
                {{"cvssV3_1": {{"baseScore": {score}}}}},
                {{"other": {{"type": "ssvc", "content": {{"options": [
                    {{"Exploitation": "{exploitation}"}}, {{"Automatable": "yes"}}]}}}}}}]}}]"#
        ),
    };
    format!(
        r#"{{"cveMetadata": {{"cveId": "{id}", "state": "PUBLISHED"}},
            "containers": {{"cna": {{"title": "t"}}{adp}}}}}"#
    )
}

/// One state of the CVE List: the ids in `new` and `updated`, and the record of `LATE`.
type Sync = (&'static [&'static str], &'static [&'static str], Cisa);

/// A CVE List that moves through `syncs`, and the database of a source that reads it.
struct Feed {
    srv: Server,
    current: Arc<AtomicUsize>,
    cfg: Config,
    db: Db,
    http: Http,
    summary: RunSummary,
}

impl Feed {
    fn new(syncs: &'static [Sync]) -> Self {
        let current = Arc::new(AtomicUsize::new(0));
        let now = Arc::clone(&current);
        let srv = test_server::start(move |path| {
            let n = now.load(Ordering::SeqCst);
            let (new, updated, late) = syncs[n];
            let list = |ids: &[&str]| {
                let entries = ids.iter().map(|id| format!(r#"{{"cveId": "{id}"}}"#));
                entries.collect::<Vec<_>>().join(",")
            };
            match path {
                "/delta.json" => (
                    200,
                    vec![],
                    format!(
                        r#"{{"fetchTime": "2026-12-01T00:0{n}:00.000Z",
                            "new": [{}], "updated": [{}]}}"#,
                        list(new),
                        list(updated)
                    ),
                ),
                p if p.contains(LATE) => (200, vec![], record(LATE, late)),
                p if p.contains(NEWER) => (200, vec![], record(NEWER, Cisa::Nothing)),
                _ => (500, vec![], String::new()),
            }
        });
        let mut cfg = Config::parse(CONFIG).unwrap();
        cfg.sources[0].url = Some(srv.base.clone());
        let db = Db::open_in_memory().unwrap();
        db.set_kv("init:cvelist", "2026-12-01T00:00:00Z").unwrap();
        Feed {
            srv,
            current,
            cfg,
            db,
            http: Http::new(5).unwrap(),
            summary: RunSummary::default(),
        }
    }

    /// One pass over the source. Returns whether it brought anything new.
    fn run(&mut self) -> bool {
        // The previous pass was a moment ago, so delta.json is enough.
        let now = chrono::Utc::now().to_rfc3339();
        self.db.set_kv("cvelist:last_ok_at", &now).unwrap();
        let source = src(&self.cfg, "cvelist");
        process_source(
            &self.cfg,
            &mut self.db,
            &self.http,
            &secrets(),
            &opts(),
            source,
            None,
            &mut self.summary,
        )
        .unwrap()
    }

    /// The CVE List syncs; then one pass over the source.
    fn sync_and_run(&mut self) -> bool {
        self.current.fetch_add(1, Ordering::SeqCst);
        self.run()
    }

    fn downloads(&self, id: &str) -> usize {
        let requests = self.srv.requests();
        requests.iter().filter(|r| r.contains(id)).count()
    }

    fn digest(&self) -> Vec<String> {
        keys(&self.db, Queue::Digest)
    }
}

#[test]
fn late_score_with_a_public_exploit_goes_to_the_digest_once() {
    let mut feed = Feed::new(&[
        (&[LATE], &[], Cisa::Nothing),
        (&[], &[LATE], Cisa::Rated(9.8, "poc")),
        (&[], &[LATE], Cisa::Rated(9.8, "active")),
    ]);
    assert!(feed.run());
    assert!(feed.digest().is_empty());

    let brought_new = feed.sync_and_run();
    assert_eq!(feed.digest(), [LATE]);
    assert_eq!(feed.summary.digested, 1);
    // It must not hide that the source brings nothing new (`stale_after_hours`).
    assert!(!brought_new);

    feed.db.dequeue(Queue::Digest, LATE).unwrap();
    feed.sync_and_run();
    assert!(feed.digest().is_empty(), "listed a second time");
}

#[test]
fn late_score_waits_until_an_exploit_is_public() {
    let mut feed = Feed::new(&[
        (&[LATE], &[], Cisa::Nothing),
        (&[], &[LATE], Cisa::Rated(9.8, "none")),
        (&[], &[LATE], Cisa::Rated(9.8, "poc")),
    ]);
    feed.run();
    feed.sync_and_run();
    assert!(feed.digest().is_empty());
    feed.sync_and_run();
    assert_eq!(feed.digest(), [LATE]);
}

#[test]
fn late_score_below_the_limit_is_not_listed() {
    let mut feed = Feed::new(&[
        (&[LATE], &[], Cisa::Nothing),
        (&[], &[LATE], Cisa::Rated(8.8, "active")),
    ]);
    feed.run();
    feed.sync_and_run();
    assert!(feed.digest().is_empty());
}

#[test]
fn late_score_can_be_urgent() {
    let mut feed = Feed::new(&[
        (&[LATE], &[], Cisa::Nothing),
        (&[], &[LATE], Cisa::Rated(9.8, "active")),
    ]);
    feed.cfg.rules.urgent_cvss = Some(9.5);
    feed.run();
    feed.sync_and_run();
    assert_eq!(keys(&feed.db, Queue::Outbox), [LATE]);
}

#[test]
fn score_at_the_first_read_needs_no_public_exploit() {
    let mut feed = Feed::new(&[(&[LATE], &[], Cisa::Rated(9.8, "none"))]);
    feed.run();
    assert_eq!(feed.digest(), [LATE]);
}

#[test]
fn a_record_is_not_downloaded_again_without_need() {
    const SYNCS: &[Sync] = &[
        (&[LATE], &[], Cisa::Nothing),
        (&[], &[LATE], Cisa::Rated(9.8, "poc")),
    ];
    // Told as urgent in the meantime, by its score or because CISA lists it as exploited.
    for key in [LATE.to_string(), format!("{LATE}#kev")] {
        let mut feed = Feed::new(SYNCS);
        feed.run();
        feed.db.set_alerted(&key, Level::Urgent).unwrap();
        feed.sync_and_run();
        assert_eq!(feed.downloads(LATE), 1, "{key}");
    }

    // First read too long ago.
    let mut feed = Feed::new(SYNCS);
    feed.run();
    feed.db
        .execute_batch("UPDATE unscored SET since = '2000-01-01T00:00:00+00:00'")
        .unwrap();
    feed.sync_and_run();
    assert_eq!(feed.downloads(LATE), 1);

    // Never read by this source.
    let mut feed = Feed::new(&[(&[], &[LATE], Cisa::Rated(9.8, "poc"))]);
    feed.run();
    assert_eq!(feed.downloads(LATE), 0);

    // Had a score when it was first read.
    let mut feed = Feed::new(&[
        (&[LATE], &[], Cisa::Rated(5.0, "none")),
        (&[], &[LATE], Cisa::Rated(5.0, "poc")),
    ]);
    feed.run();
    feed.sync_and_run();
    assert_eq!(feed.downloads(LATE), 1);
}

#[test]
fn new_records_come_before_records_read_again() {
    let mut feed = Feed::new(&[
        (&[LATE], &[], Cisa::Nothing),
        (&[NEWER], &[LATE], Cisa::Rated(9.8, "poc")),
    ]);
    feed.cfg.runtime.cvelist_max_records = 1;
    feed.run();

    feed.sync_and_run();
    assert_eq!((feed.downloads(NEWER), feed.downloads(LATE)), (1, 1));
    assert!(feed.digest().is_empty());

    // The next pass has room for it, although no sync lists it any more.
    feed.run();
    assert_eq!((feed.downloads(NEWER), feed.downloads(LATE)), (1, 2));
    assert_eq!(feed.digest(), [LATE]);
}

#[test]
fn a_failed_download_is_tried_again_and_does_not_fail_the_source() {
    let mut feed = Feed::new(&[
        (&[LATE], &[], Cisa::Nothing),
        (&[], &[LATE], Cisa::Rated(9.8, "poc")),
    ]);
    feed.run();
    let broken = format!("{}/{BROKEN}.json", feed.srv.base);
    let queue = crate::sources::cvelist::recheck_queue("cvelist");
    feed.db.add_pending(&queue, BROKEN, &broken).unwrap();

    feed.sync_and_run();
    feed.run();
    assert_eq!(feed.digest(), [LATE]);
    let left = feed.db.pending(&queue, 10).unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!((left[0].id.as_str(), left[0].attempts), (BROKEN, 2));

    // Given up like any other record, but without a line in the digest: nothing is known
    // about it that would matter.
    feed.db
        .execute_batch("UPDATE pending SET attempts = 20, queued_at = '2000-01-01T00:00:00+00:00'")
        .unwrap();
    feed.run();
    assert_eq!(feed.db.pending_count(&queue).unwrap(), 0);
    assert_eq!(feed.digest(), [LATE]);
}
