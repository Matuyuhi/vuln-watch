//! The owner is told once when config.toml stops loading, and once when it loads again.

use std::path::Path;

use super::*;
use crate::app::broken_config::tell;

/// Loads, and has nothing to fetch.
const FIXED: &str = "[[source]]\nkind = \"kev\"\nenabled = false\n";
const PATH: &str = "/etc/vuln-watch/config.toml";
const REASON: &str = "3行目: unknown field `exclud`";

fn contents(notifier: &Notifier) -> Vec<String> {
    notifier.sent().into_iter().map(|m| m.content).collect()
}

fn tell_about(reason: &str, db: &Db, notifier: &Notifier) -> Result<()> {
    tell(Path::new(PATH), reason, db, notifier)
}

fn run_with_fixed_config(db: &mut Db, http: &Http, notifier: &Notifier) {
    let cfg = Config::parse(FIXED).unwrap();
    run(&cfg, db, http, notifier, &secrets(), &opts()).unwrap();
}

#[test]
fn each_reason_is_told_once() {
    let http = Http::new(5).unwrap();
    let notifier = recorder(&http, vec![]);
    let db = Db::open_in_memory().unwrap();
    for _ in 0..3 {
        tell_about(REASON, &db, &notifier).unwrap();
    }
    let sent = contents(&notifier);
    assert_eq!(sent.len(), 1);
    assert!(
        sent[0].contains(PATH) && sent[0].contains("exclud"),
        "{sent:?}"
    );
    // Nothing on this machine to restore it from.
    assert!(!sent[0].contains(".bak"), "{sent:?}");

    tell_about("別の理由", &db, &notifier).unwrap();
    assert_eq!(notifier.sent().len(), 2);
}

#[test]
fn recovery_is_told_once() {
    let http = Http::new(5).unwrap();
    let notifier = recorder(&http, vec![]);
    let mut db = Db::open_in_memory().unwrap();
    run_with_fixed_config(&mut db, &http, &notifier);
    assert!(notifier.sent().is_empty());

    tell_about(REASON, &db, &notifier).unwrap();
    run_with_fixed_config(&mut db, &http, &notifier);
    run_with_fixed_config(&mut db, &http, &notifier);
    let sent = contents(&notifier);
    assert_eq!(sent.len(), 2);
    assert!(sent[1].starts_with('✅'), "{sent:?}");

    // The same mistake later is news again.
    tell_about(REASON, &db, &notifier).unwrap();
    assert_eq!(notifier.sent().len(), 3);
}

#[test]
fn messages_that_fail_are_sent_by_a_later_run() {
    let http = Http::new(5).unwrap();
    let failing = vec![(0, Fail::Transient), (2, Fail::Transient)];
    let notifier = recorder(&http, failing);
    let mut db = Db::open_in_memory().unwrap();
    assert!(tell_about(REASON, &db, &notifier).is_err());
    tell_about(REASON, &db, &notifier).unwrap();

    run_with_fixed_config(&mut db, &http, &notifier);
    run_with_fixed_config(&mut db, &http, &notifier);
    let sent = contents(&notifier);
    assert_eq!(sent.len(), 2);
    assert!(sent[1].starts_with('✅'), "{sent:?}");
}

#[test]
fn nothing_is_sent_while_another_run_is_in_progress() {
    let http = Http::new(5).unwrap();
    let notifier = recorder(&http, vec![]);
    let db = Db::open_in_memory().unwrap();
    let lock = db.try_lease(RUN_LOCK_KEY, run_lock_ttl()).unwrap().unwrap();
    tell_about(REASON, &db, &notifier).unwrap();
    assert!(notifier.sent().is_empty());

    db.release_lease(RUN_LOCK_KEY, &lock).unwrap();
    tell_about(REASON, &db, &notifier).unwrap();
    assert_eq!(notifier.sent().len(), 1);
}

#[test]
fn long_reason_cannot_break_the_message() {
    let http = Http::new(5).unwrap();
    let notifier = recorder(&http, vec![]);
    let db = Db::open_in_memory().unwrap();
    let path = format!("/{}/config.toml", "d".repeat(3000));
    let reason = "``` [x](https://evil.example) ".repeat(200);
    tell(Path::new(&path), &reason, &db, &notifier).unwrap();
    let sent = contents(&notifier);
    assert!(sent[0].chars().count() <= 2000);
    assert_eq!(sent[0].matches("```").count(), 2);
    assert!(sent[0].ends_with("でも確かめられます。"), "{sent:?}");
}

#[test]
fn dry_run_leaves_the_message_to_a_real_run() {
    let http = Http::new(5).unwrap();
    let notifier = recorder(&http, vec![]);
    let mut db = Db::open_in_memory().unwrap();
    tell_about(REASON, &db, &notifier).unwrap();
    let cfg = Config::parse(FIXED).unwrap();
    let dry = RunOptions {
        dry_run: true,
        ..opts()
    };
    run(&cfg, &mut db, &http, &notifier, &secrets(), &dry).unwrap();
    assert_eq!(notifier.sent().len(), 1);
}
