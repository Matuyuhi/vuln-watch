//! `[installed]` that cannot be loaded pauses only the sources that need it (#116).

use super::*;
use crate::http::test_server::{self, Server};

const MISSING_STATUS: &str = "/nonexistent/dpkg/status";
const ALERT_AFTER: usize = 2;
const KEV_CVE: &str = "CVE-2026-1001";
const USN: &str = "USN-9001-1";

/// Serves one KEV entry, one USN and an advisory tree.
fn server() -> Server {
    test_server::start(|path| {
        let body = match path {
            "/kev.json" => format!(r#"{{"vulnerabilities": [{{"cveID": "{KEV_CVE}"}}]}}"#),
            "/notices.json" => format!(
                r#"{{"notices": [{{"id": "{USN}", "title": "nginx vulnerability",
                    "release_packages": {{"noble": [
                        {{"name": "nginx", "version": "2.0", "is_source": false}}]}}}}]}}"#
            ),
            _ => r#"{"tree": []}"#.to_string(),
        };
        (200, vec![("ETag", "\"v1\"".to_string())], body)
    })
}

/// Sources of `kinds` read from `base`, with an unreadable dpkg status file.
fn broken_cfg(base: &str, kinds: &[&str]) -> Config {
    let sources: String = kinds
        .iter()
        .map(|kind| format!("[[source]]\nkind = \"{kind}\"\n"))
        .collect();
    let mut cfg = Config::parse(&format!(
        "[runtime]\nalert_after_failures = {ALERT_AFTER}\n\
         [installed]\nenabled = true\ndpkg_status = \"{MISSING_STATUS}\"\nrelease = \"noble\"\n\
         {sources}"
    ))
    .unwrap();
    // Set after parsing: the config accepts only https here.
    for s in &mut cfg.sources {
        let path = match s.name().as_str() {
            "kev" => "/kev.json",
            "usn" => "/notices.json",
            _ => "",
        };
        s.url = Some(format!("{base}{path}"));
    }
    cfg
}

/// A database in which every source of `cfg` is past its first run.
fn db_after_first_run(cfg: &Config) -> Db {
    let db = Db::open_in_memory().unwrap();
    for s in &cfg.sources {
        let key = format!("init:{}", s.name());
        db.set_kv(&key, "2026-12-01T00:00:00Z").unwrap();
    }
    db
}

#[test]
fn other_sources_and_the_outbox_keep_working() {
    let srv = server();
    let cfg = broken_cfg(&srv.base, &["usn", "advisory", "kev"]);
    let mut db = db_after_first_run(&cfg);
    outbox_with_one_urgent(&db);
    let http = Http::new(5).unwrap();
    let notifier = recorder(&http, vec![]);

    let summary = run(&cfg, &mut db, &http, &notifier, &secrets(), &opts()).unwrap();

    assert_eq!(summary.failed_sources, ["usn", "advisory"]);
    // The entry left by an earlier run and the new KEV item.
    assert_eq!(summary.urgent, 2);
    assert!(notifier.sent().iter().any(|m| m.content.contains(KEV_CVE)));
    assert_eq!(db.queue_len(Queue::Outbox).unwrap(), 0);
}

#[test]
fn paused_source_leaves_no_trace_and_catches_up_later() {
    let srv = server();
    let mut cfg = broken_cfg(&srv.base, &["usn"]);
    let mut db = db_after_first_run(&cfg);
    let http = Http::new(5).unwrap();
    let notifier = recorder(&http, vec![]);

    run(&cfg, &mut db, &http, &notifier, &secrets(), &opts()).unwrap();
    assert!(srv.requests().is_empty(), "{:?}", srv.requests());
    assert!(!db.is_seen("usn", USN).unwrap());
    assert!(db.kv_with_prefix("etag:").unwrap().is_empty());

    // Readable again: the notice published meanwhile is decided as usual.
    cfg.installed.dpkg_status = "/dev/null".into();
    let summary = run(&cfg, &mut db, &http, &notifier, &secrets(), &opts()).unwrap();
    assert!(summary.failed_sources.is_empty());
    assert!(db.is_seen("usn", USN).unwrap());
    assert!(!db.kv_with_prefix("etag:").unwrap().is_empty());
}

#[test]
fn owner_is_told_once_which_source_is_paused_and_why() {
    let srv = server();
    let cfg = broken_cfg(&srv.base, &["usn"]);
    let mut db = db_after_first_run(&cfg);
    let http = Http::new(5).unwrap();
    let notifier = recorder(&http, vec![]);

    for _ in 0..ALERT_AFTER + 1 {
        run(&cfg, &mut db, &http, &notifier, &secrets(), &opts()).unwrap();
    }

    let sent = notifier.sent();
    assert_eq!(sent.len(), 1);
    for part in ["`usn`", "[installed]", MISSING_STATUS] {
        assert!(sent[0].content.contains(part), "{}", sent[0].content);
    }
}

#[test]
fn strict_run_fails_even_without_a_paused_source() {
    let srv = server();
    for kinds in [&["usn", "kev"][..], &["kev"]] {
        let cfg = broken_cfg(&srv.base, kinds);
        let mut db = db_after_first_run(&cfg);
        let http = Http::new(5).unwrap();
        let notifier = recorder(&http, vec![]);
        // `run_opts` is strict.
        let result = run(&cfg, &mut db, &http, &notifier, &secrets(), &run_opts());
        assert!(result.is_err(), "{kinds:?}");
        // Only the exit status differs: the KEV item was still sent.
        assert_eq!(notifier.sent().len(), 1);
    }
}
