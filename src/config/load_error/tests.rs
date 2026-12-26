use super::*;
use crate::config::Config;

fn reason_for(text: &str) -> String {
    let err = Config::parse(text).unwrap_err().context("invalid config");
    reason(&err, Some(text))
}

#[test]
fn names_the_line_and_the_unknown_option() {
    let reason = reason_for("[rules]\ndigest = true\nexclud = []\n");
    assert!(reason.starts_with("3行目: "), "{reason}");
    assert!(reason.contains("unknown field `exclud`"), "{reason}");
}

#[test]
fn does_not_quote_the_line() {
    for line in [
        "heartbeat_url = https://hc-ping.com/SECRET",
        "heartbeat_url = \"https://hc-ping.com/SECRET",
        "heartbeat_url \"https://hc-ping.com/SECRET\"",
        "heartbeat_url = [\"https://hc-ping.com/SECRET\"]",
        "heartbeat_url = \"http://hc-ping.com/SECRET\"",
        "https://hc-ping.com/SECRET",
    ] {
        let reason = reason_for(&format!("[runtime]\n{line}\n"));
        assert!(!reason.contains("SECRET"), "{line}: {reason}");
        assert!(!reason.is_empty(), "{line}");
    }
}

#[test]
fn failed_validation_is_told_as_it_is() {
    let reason = reason_for("[[source]]\nkind = \"kev\"\n\n[[source]]\nkind = \"kev\"\n");
    assert!(
        reason.starts_with("duplicate source name `kev`"),
        "{reason}"
    );
}

#[test]
fn missing_file_and_changed_file() {
    let err = Config::load(std::path::Path::new("/nonexistent/config.toml")).unwrap_err();
    assert!(reason(&err, None).contains("No such file"));

    // The file got shorter since it failed to load.
    let err = Config::parse("[rules]\nexclud = []\n").unwrap_err();
    assert!(reason(&err, Some("")).starts_with("unknown field"));
}
