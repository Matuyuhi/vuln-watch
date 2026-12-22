//! A run that was killed is noticed by the next one.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use super::*;
use crate::app::killed_run::{NO_SOURCE, STAGE_KEY};
use crate::http::test_server::{self, Server};

const CONFIG: &str = r#"
[runtime]
alert_after_failures = 3

[[source]]
kind = "feed"
name = "stuck"
url = "http://set.below"

[[source]]
kind = "kev"
"#;

const LEFT_OVER: &str = "CVE-2026-0002"; // queued by `outbox_with_one_urgent`
const NEW_KEV: &str = "CVE-2026-1001";

/// A database file, so that the test server can look at it while a source is fetched.
struct StateFile(PathBuf);

impl StateFile {
    fn new(test: &str) -> Self {
        let name = format!("vuln-watch-killed-{test}-{}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&dir);
        Self(dir)
    }

    fn path(&self) -> PathBuf {
        self.0.join("state.db")
    }
}

impl Drop for StateFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What the database held while a source was fetched: request path, stage, outbox length.
type Seen = Arc<Mutex<Vec<(String, Option<String>, i64)>>>;

fn server(state: PathBuf) -> (Server, Seen) {
    let seen = Seen::default();
    let log = Arc::clone(&seen);
    let srv = test_server::start(move |path| {
        let db = Db::open_read_only(&state).unwrap();
        let stage = db.get_kv(STAGE_KEY).unwrap();
        let queued = db.queue_len(Queue::Outbox).unwrap();
        log.lock().unwrap().push((path.to_string(), stage, queued));
        let body = if path == "/kev" {
            format!(r#"{{"vulnerabilities": [{{"cveID": "{NEW_KEV}"}}]}}"#)
        } else {
            "<rss version=\"2.0\"><channel><title>t</title></channel></rss>".to_string()
        };
        (200, vec![], body)
    });
    (srv, seen)
}

fn setup(test: &str) -> (StateFile, Config, Db, Seen) {
    let state = StateFile::new(test);
    let mut cfg = Config::parse(CONFIG).unwrap();
    let db = Db::open(&state.path()).unwrap();
    let (srv, seen) = server(state.path());
    for s in &mut cfg.sources {
        let name = s.name();
        s.url = Some(format!("{}/{name}", srv.base));
        db.set_kv(&format!("init:{name}"), "2026-12-01T00:00:00Z")
            .unwrap();
    }
    (state, cfg, db, seen)
}

/// Leave the database as a run killed in `stage` does; its lease has expired since.
fn kill_in(db: &Db, stage: &str) {
    db.set_kv(STAGE_KEY, stage).unwrap();
    db.set_kv(RUN_LOCK_KEY, "2000-01-01T00:00:00Z 1-1").unwrap();
}

fn run_once(cfg: &Config, db: &mut Db, http: &Http, notifier: &Notifier) -> RunSummary {
    run(cfg, db, http, notifier, &secrets(), &opts()).unwrap()
}

/// Notice a kill without getting past the sources, as when every run is killed.
fn notice(cfg: &Config, db: &Db, notifier: &Notifier) {
    let mut s = RunSummary::default();
    report_killed_run(cfg, db, notifier, &mut s, &mut None).unwrap();
}

fn contents(notifier: &Notifier) -> Vec<String> {
    notifier.sent().into_iter().map(|m| m.content).collect()
}

#[test]
fn stage_is_kept_during_a_run_and_removed_when_it_ends() {
    let (_state, cfg, mut db, seen) = setup("stage");
    let http = Http::new(5).unwrap();
    let notifier = recorder(&http, vec![]);

    run_once(&cfg, &mut db, &http, &notifier);

    let stages: Vec<_> = seen.lock().unwrap().iter().map(|s| s.1.clone()).collect();
    assert_eq!(stages, [Some("stuck".into()), Some("kev".into())]);
    assert_eq!(db.get_kv(STAGE_KEY).unwrap(), None);
    // Only the KEV item: a run that ended is not reported.
    run_once(&cfg, &mut db, &http, &notifier);
    assert_eq!(notifier.sent().len(), 1);
}

#[test]
fn a_run_that_ends_with_an_error_is_not_a_killed_one() {
    let (_state, cfg, mut db, _seen) = setup("error");
    let http = Http::new(5).unwrap();
    let notifier = recorder(&http, vec![(0, Fail::Transient)]);
    assert!(run(&cfg, &mut db, &http, &notifier, &secrets(), &opts()).is_err());
    assert_eq!(db.get_kv(STAGE_KEY).unwrap(), None);
}

#[test]
fn next_run_sends_first_and_reads_the_source_last() {
    let (_state, cfg, mut db, seen) = setup("next");
    outbox_with_one_urgent(&db);
    kill_in(&db, "stuck");
    let http = Http::new(5).unwrap();
    let notifier = recorder(&http, vec![]);

    run_once(&cfg, &mut db, &http, &notifier);

    let sent = contents(&notifier);
    assert_eq!(sent.len(), 3, "{sent:#?}");
    assert!(sent[0].contains(LEFT_OVER));
    assert_eq!(
        sent[1],
        "⚠️ 前回の実行が `stuck` の処理中に強制終了しました。\
         メモリ不足、時間切れ、再起動などが考えられます。残っていた通知は先に送りました。"
    );
    assert!(sent[2].contains(NEW_KEV));
    // The outbox was already empty when the source was read: the KEV item went out before.
    let seen: Vec<_> = seen
        .lock()
        .unwrap()
        .iter()
        .map(|s| (s.0.clone(), s.2))
        .collect();
    assert_eq!(seen, [("/kev".to_string(), 0), ("/stuck".to_string(), 0)]);

    // It got through this time: back to the config order, and no second message.
    let (order, _) = crate::app::killed_run::order_sources(&db, &cfg.sources).unwrap();
    assert_eq!(order[0].name(), "stuck");
    run_once(&cfg, &mut db, &http, &notifier);
    assert_eq!(notifier.sent().len(), 3);
}

#[test]
fn a_source_that_kills_every_run_is_told_once_then_reported_as_failing() {
    let (_state, cfg, db, _seen) = setup("again");
    let http = Http::new(5).unwrap();
    let notifier = recorder(&http, vec![]);
    for _ in 0..cfg.runtime.alert_after_failures {
        kill_in(&db, "stuck");
        notice(&cfg, &db, &notifier);
    }
    let sent = contents(&notifier);
    assert_eq!(sent.len(), 2, "{sent:#?}");
    assert!(sent[0].contains("強制終了しました"));
    assert!(sent[0].contains("送信待ちの通知はありませんでした"));
    assert!(sent[1].contains("`stuck` の取得が3回連続で失敗"));
}

#[test]
fn message_is_retried_when_discord_is_down() {
    let (_state, cfg, mut db, seen) = setup("retry");
    kill_in(&db, "stuck");
    let http = Http::new(5).unwrap();
    // The report fails, the KEV item after it goes out.
    let notifier = recorder(&http, vec![(0, Fail::Transient)]);

    run_once(&cfg, &mut db, &http, &notifier);
    assert_eq!(seen.lock().unwrap().len(), 2, "the sources are still read");
    assert_eq!(notifier.sent().len(), 1);

    run_once(&cfg, &mut db, &http, &notifier);
    run_once(&cfg, &mut db, &http, &notifier);
    let sent = contents(&notifier);
    assert_eq!(sent.len(), 2, "{sent:#?}");
    assert!(sent[1].contains("`stuck` の処理中に強制終了しました"));
}

#[test]
fn a_kill_outside_the_sources_names_none() {
    let (_state, cfg, mut db, _seen) = setup("no-source");
    kill_in(&db, NO_SOURCE);
    let http = Http::new(5).unwrap();
    let notifier = recorder(&http, vec![]);
    run_once(&cfg, &mut db, &http, &notifier);
    assert!(contents(&notifier)[0].starts_with("⚠️ 前回の実行が途中で強制終了しました。"));
    assert!(db.kv_with_prefix("fail:").unwrap().is_empty());
}

#[test]
fn a_run_that_lost_its_lock_leaves_the_stage_of_the_new_one() {
    let db = Db::open_in_memory().unwrap();
    let held = db.try_lease(RUN_LOCK_KEY, run_lock_ttl()).unwrap().unwrap();
    db.set_kv(STAGE_KEY, "kev").unwrap();
    crate::app::killed_run::finish(&db, RUN_LOCK_KEY, "2000-01-01T00:00:00Z 1-1").unwrap();
    assert_eq!(db.get_kv(STAGE_KEY).unwrap().as_deref(), Some("kev"));
    crate::app::killed_run::finish(&db, RUN_LOCK_KEY, &held).unwrap();
    assert_eq!(db.get_kv(STAGE_KEY).unwrap(), None);
}
