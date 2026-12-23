//! Which CVEs a feed post stands for: new posts are not taken for old CVEs, and the CVEs a
//! post reports are not notified a second time (#104).

use super::*;
use crate::http::test_server::{self, Server};

const CONFIG: &str = r#"
[[watch]]
name = "foo"

[[source]]
kind = "cvelist"

[[source]]
kind = "ghsa"

[[source]]
kind = "kev"

[[source]]
kind = "feed"
name = "list"
url = "http://set.below"

[[source]]
kind = "feed"
name = "releases"
url = "http://set.below"
mode = "digest"
"#;

const OLD_CVE: &str = "CVE-2025-1234";
const CVE_A: &str = "CVE-2026-1111";
const CVE_B: &str = "CVE-2026-2222";

/// A server whose feeds hold one post, and the state of a host that reads them.
struct Host {
    cfg: Config,
    db: Db,
    http: Http,
    _server: Server,
}

impl Host {
    fn with_post(title: &str, body: &str) -> Self {
        let feed = format!(
            "<rss version=\"2.0\"><channel><title>t</title><item><title>{title}</title>\
             <guid>https://example.com/post/1</guid><description>{body}</description>\
             </item></channel></rss>"
        );
        let server = test_server::start(move |_| (200, vec![], feed.clone()));
        let mut cfg = Config::parse(CONFIG).unwrap();
        let db = Db::open_in_memory().unwrap();
        for s in &mut cfg.sources {
            db.set_kv(&format!("init:{}", s.name()), "2026-12-01T00:00:00Z")
                .unwrap();
            s.url = Some(server.base.clone());
        }
        Self {
            cfg,
            db,
            http: Http::new(5).unwrap(),
            _server: server,
        }
    }

    /// Read a feed, then send what is urgent. Returns the ids sent.
    fn read_feed(&mut self, name: &str) -> Vec<String> {
        let source = src(&self.cfg, name);
        let mut summary = RunSummary::default();
        process_source(
            &self.cfg,
            &mut self.db,
            &self.http,
            &secrets(),
            &opts(),
            source,
            None,
            &mut summary,
        )
        .unwrap();
        self.send_urgent()
    }

    /// Another source brings `item`; then send what is urgent. Returns the keys sent.
    fn receive(&mut self, item: Item) -> Vec<String> {
        let source = item.source.clone();
        let items = fetched(vec![item], "c");
        let mut summary = RunSummary::default();
        handle(&self.cfg, &mut self.db, &source, items, &mut summary);
        self.send_urgent()
    }

    fn send_urgent(&self) -> Vec<String> {
        let queued = keys(&self.db, Queue::Outbox);
        let notifier = recorder(&self.http, vec![]);
        let mut summary = RunSummary::default();
        flush_outbox(&self.cfg, &self.db, &notifier, &mut summary, &mut None).unwrap();
        assert_eq!(notifier.sent().len(), queued.len());
        queued
    }
}

/// The CVE record of a vulnerability in the watched product: urgent, without a fix.
fn record(cve: &str) -> Item {
    let mut item = Item::new("cvelist", cve);
    item.cve = Some(cve.into());
    item.title = "foo: overflow".into();
    item
}

/// The same with a fix, as a GitHub advisory.
fn advisory_with_fix(cve: &str) -> Item {
    let mut item = record(cve);
    item.source = "ghsa".into();
    item.id = format!("GHSA-for-{cve}");
    item.remedy = true;
    item
}

const POST: &str = "list:https://example.com/post/1";

#[test]
fn new_post_that_mentions_a_notified_cve_is_sent() {
    let mut host = Host::with_post(
        "foo: bypass of a previous fix",
        &format!("This is an incomplete fix for {OLD_CVE}."),
    );
    assert_eq!(host.receive(record(OLD_CVE)), [OLD_CVE]);

    assert_eq!(host.read_feed("list"), [POST]);
}

#[test]
fn release_note_that_mentions_a_notified_cve_reaches_the_digest() {
    let mut host = Host::with_post("foo 1.2.3", &format!("Security: {OLD_CVE}"));
    host.receive(record(OLD_CVE));

    host.read_feed("releases");
    assert_eq!(
        keys(&host.db, Queue::Digest),
        ["releases:https://example.com/post/1"]
    );
}

#[test]
fn post_is_sent_once_however_often_it_is_read() {
    let mut host = Host::with_post("foo: bypass", &format!("See {OLD_CVE}."));
    assert_eq!(host.read_feed("list"), [POST]);

    assert!(host.read_feed("list").is_empty());
}

#[test]
fn post_titled_with_a_notified_cve_is_a_repeat() {
    let mut host = Host::with_post(&format!("{CVE_A}: foo overflow"), "Details.");
    host.receive(record(CVE_A));

    assert!(host.read_feed("list").is_empty());
}

#[test]
fn record_of_the_cve_in_the_title_is_a_repeat() {
    let mut host = Host::with_post(&format!("{CVE_A}: foo overflow"), "Details.");
    assert_eq!(host.read_feed("list"), [CVE_A]);

    assert!(host.receive(record(CVE_A)).is_empty());
}

#[test]
fn records_of_all_cves_in_the_title_are_repeats() {
    let mut host = Host::with_post(&format!("foo 10.x: {CVE_A}, {CVE_B}"), "Details.");
    assert_eq!(host.read_feed("list"), [POST]);

    assert!(host.receive(record(CVE_A)).is_empty());
    assert!(host.receive(record(CVE_B)).is_empty());
}

#[test]
fn records_of_cves_listed_only_in_the_body_are_repeats() {
    let body = format!("This release fixes {CVE_A} and {CVE_B}.");
    let mut host = Host::with_post("Multiple vulnerabilities in foo", &body);
    assert_eq!(host.read_feed("list"), [POST]);

    assert!(host.receive(record(CVE_A)).is_empty());
    assert!(host.receive(record(CVE_B)).is_empty());
}

#[test]
fn record_of_a_cve_mentioned_beside_the_one_in_the_title_is_sent() {
    let mut host = Host::with_post(
        &format!("{CVE_A}: foo overflow"),
        &format!("Not to be confused with {CVE_B}."),
    );
    assert_eq!(host.read_feed("list"), [CVE_A]);

    assert_eq!(host.receive(record(CVE_B)), [CVE_B]);
}

#[test]
fn kev_entry_for_a_reported_cve_is_still_sent() {
    let mut host = Host::with_post(&format!("foo 10.x: {CVE_A}, {CVE_B}"), "Details.");
    host.read_feed("list");

    let sent = host.receive(kev_item("kev", CVE_A));
    assert_eq!(sent, [format!("{CVE_A}#kev")]);
}

#[test]
fn fix_for_a_reported_cve_is_followed_up_once() {
    let mut host = Host::with_post(&format!("foo 10.x: {CVE_A}, {CVE_B}"), "Details.");
    host.read_feed("list");

    let sent = host.receive(advisory_with_fix(CVE_A));
    assert_eq!(sent, [format!("{CVE_A}#remedy")]);
    let mut again = advisory_with_fix(CVE_A);
    again.id = "GHSA-another".into();
    assert!(host.receive(again).is_empty());
}

#[test]
fn mention_does_not_reopen_the_follow_up_of_an_old_cve() {
    let mut host = Host::with_post("foo: bypass", &format!("See {OLD_CVE}."));
    host.receive(record(OLD_CVE));
    host.db
        .execute_batch("UPDATE alerted SET at = '2026-01-01T00:00:00+00:00'")
        .unwrap();
    assert_eq!(host.read_feed("list"), [POST]);

    assert!(host.receive(advisory_with_fix(OLD_CVE)).is_empty());
}

#[test]
fn urgent_record_after_a_digest_post_is_still_sent() {
    let mut host = Host::with_post("foo 1.2.3", &format!("Fixes {CVE_A} and {CVE_B}."));
    host.read_feed("releases");
    assert_eq!(host.db.alerted_level(CVE_A).unwrap(), Some(Level::Digest));

    assert_eq!(host.receive(record(CVE_A)), [CVE_A]);
}
