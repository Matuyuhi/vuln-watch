//! deltaLog.json is far larger than any single record, so each has its own limit (#131).

use super::*;
use crate::http::BodyLimit;

/// JSON allows trailing whitespace: `json` padded to one byte over the document limit.
fn over_document_limit(json: &str) -> String {
    let padding = BodyLimit::DOCUMENT.bytes() as usize + 1 - json.len();
    format!("{json}{}", " ".repeat(padding))
}

#[test]
fn delta_log_larger_than_a_record_may_be_is_read() {
    let log = r#"[{"fetchTime": "2026-10-24T07:00:00.000Z", "new": [{"cveId": "CVE-2026-1001"}]}]"#;
    let base = serve(vec![
        ("/deltaLog.json", 200, over_document_limit(log)),
        ("/CVE-2026-1001.json", 200, record("CVE-2026-1001")),
    ]);
    let db = pending_db(&base, &[]);
    // The previous run is too old, so the log is read instead of delta.json.
    db.set_kv(KEY_LAST_OK, OLD).unwrap();

    let items = fetch_pending(&base, &db).unwrap().items;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].id, "CVE-2026-1001");
}

#[test]
fn oversized_record_fails_alone() {
    let base = record_server(vec![
        (
            "/CVE-2026-1001.json",
            200,
            over_document_limit(&record("CVE-2026-1001")),
        ),
        ("/CVE-2026-1002.json", 200, record("CVE-2026-1002")),
    ]);
    let db = pending_db(&base, &["CVE-2026-1001", "CVE-2026-1002"]);

    let items = fetch_pending(&base, &db).unwrap().items;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].id, "CVE-2026-1002");
    // Retried later, and listed in the digest if it never fits.
    assert_eq!(attempts(&db, "CVE-2026-1001"), Some(1));
}
