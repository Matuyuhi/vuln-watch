//! A feed whose body is too large to parse within the unit's MemoryMax fails on its own;
//! the rest of the run goes on (#131).

use super::*;
use crate::http::test_server::{self, Server};

const CONFIG: &str = r#"
[runtime]
alert_after_failures = 1

[[source]]
kind = "kev"

[[source]]
kind = "feed"
name = "huge"
url = "http://set.below"

[[source]]
kind = "feed"
name = "small"
url = "http://set.below"
"#;

const KEV_CVE: &str = "CVE-2026-1001";
/// Larger than any real feed, far smaller than what the source kinds used to accept.
const HUGE_FEED_BYTES: usize = 5 * 1024 * 1024;

fn feed(description: &str) -> String {
    format!(
        "<rss version=\"2.0\"><channel><title>t</title><item><title>a</title>\
         <guid>1</guid><description>{description}</description></item></channel></rss>"
    )
}

fn server() -> Server {
    test_server::start(|path| {
        let body = match path {
            "/kev" => format!(r#"{{"vulnerabilities": [{{"cveID": "{KEV_CVE}"}}]}}"#),
            "/huge" => feed(&"a".repeat(HUGE_FEED_BYTES)),
            _ => feed("small"),
        };
        (200, vec![("ETag", "\"v1\"".to_string())], body)
    })
}

#[test]
fn only_the_oversized_feed_fails() {
    let srv = server();
    let mut cfg = Config::parse(CONFIG).unwrap();
    let mut db = Db::open_in_memory().unwrap();
    for s in &mut cfg.sources {
        let name = s.name();
        s.url = Some(format!("{}/{name}", srv.base));
        db.set_kv(&format!("init:{name}"), "2026-12-01T00:00:00Z")
            .unwrap();
    }
    let http = Http::new(5).unwrap();
    let notifier = recorder(&http, vec![]);

    let summary = run(&cfg, &mut db, &http, &notifier, &secrets(), &opts()).unwrap();

    assert_eq!(summary.failed_sources, ["huge"]);
    assert_eq!(srv.requests(), ["GET /kev", "GET /huge", "GET /small"]);
    assert!(db.is_seen("small", "1").unwrap());
    // Not remembered: a 304 later would hide that the feed was never read.
    let huge_etag = format!("etag:{}/huge", srv.base);
    assert_eq!(db.get_kv(&huge_etag).unwrap(), None);

    let sent = notifier.sent();
    assert_eq!(sent.len(), 2, "the failure and the urgent item");
    assert!(sent[0].content.contains("`huge`"), "{}", sent[0].content);
    assert!(
        sent[0].content.contains("larger than"),
        "{}",
        sent[0].content
    );
    assert!(sent[1].content.contains(KEV_CVE), "{}", sent[1].content);
}
