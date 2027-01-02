use serde_json::json;

use super::*;

/// The assessment as CISA writes it.
fn assessment(exploitation: &str) -> Value {
    json!({"other": {"type": "ssvc", "content": {
        "id": "CVE-2026-1001",
        "role": "CISA Coordinator",
        "options": [
            {"Exploitation": exploitation},
            {"Automatable": "yes"},
            {"Technical Impact": "total"}
        ],
        "version": "2.0.3"
    }}})
}

#[test]
fn public_or_used_exploits_count() {
    let score = json!({"cvssV3_1": {"baseScore": 9.8}});
    for (value, known) in [("poc", true), ("active", true), ("none", false)] {
        let metrics = json!([score, assessment(value)]);
        assert_eq!(exploit_known(Some(&metrics)), known, "{value}");
    }
}

#[test]
fn anything_else_is_not_known() {
    assert!(!exploit_known(None));
    for metrics in [
        json!([]),
        json!("poc"),
        json!([{"cvssV3_1": {"baseScore": 9.8}}]),
        json!([{"other": {"type": "kev", "content": {"options": [{"Exploitation": "active"}]}}}]),
        json!([{"other": {"type": "ssvc", "content": {"options": "poc"}}}]),
        json!([{"other": {"type": "ssvc", "content": {"options": [{"Automatable": "poc"}]}}}]),
    ] {
        assert!(!exploit_known(Some(&metrics)), "{metrics}");
    }
}
