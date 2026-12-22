//! What `run` makes of the ways a parser can end, with shell scripts in its place.

use super::*;

const TIMEOUT_IN_TESTS: Duration = Duration::from_secs(5);

fn parser(script: &str) -> ParserProcess {
    ParserProcess {
        program: "/bin/sh".into(),
        args: vec!["-c".into(), script.into()],
        timeout: TIMEOUT_IN_TESTS,
    }
}

fn error(parser: &ParserProcess) -> String {
    format!("{:#}", parser.parse("body").unwrap_err())
}

#[test]
fn returns_the_items() {
    let item = Item::new("s", "1");
    let json = serde_json::to_string(&vec![item.clone()]).unwrap();
    // Reads all of stdin first, like the real one.
    let p = parser(&format!("cat >/dev/null; echo '{json}'"));
    assert_eq!(p.parse(&"x".repeat(1_000_000)).unwrap(), [item]);
}

#[test]
fn passes_on_what_is_wrong_with_the_feed() {
    let p = parser("echo 'parsing feed for s: no root element' >&2; exit 1");
    assert_eq!(error(&p), "parsing feed for s: no root element");
}

#[test]
fn a_parser_that_is_stopped_is_an_error_with_the_reason() {
    let e = error(&parser(
        "echo 'memory allocation of 8 bytes failed' >&2; kill -ABRT $$",
    ));
    assert!(e.contains("the feed parser stopped"), "{e}");
    assert!(e.contains("memory allocation of 8 bytes failed"), "{e}");
}

#[test]
fn a_parser_that_hangs_is_stopped() {
    let mut p = parser("exec sleep 60");
    p.timeout = Duration::from_millis(100);
    let start = std::time::Instant::now();
    assert!(error(&p).contains("took longer than 100ms"));
    assert!(start.elapsed() < TIMEOUT_IN_TESTS);
}

#[test]
fn useless_or_endless_output_is_an_error() {
    assert!(error(&parser("echo '{}'")).contains("reading the items"));
    assert!(!error(&parser("yes >&2")).is_empty());
    assert!(!error(&parser("yes")).is_empty());
}

#[test]
fn credentials_are_not_passed_on() {
    // cargo sets this for every test.
    assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
    let e = error(&parser("echo \"dir=$CARGO_MANIFEST_DIR.\" >&2; exit 1"));
    assert_eq!(e, "dir=.");
}
