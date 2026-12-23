use super::*;

fn ids(range: std::ops::Range<u32>) -> Vec<String> {
    range.map(|n| format!("CVE-2026-{n}")).collect()
}

#[test]
fn no_cve() {
    let found = PostCves::find("foo 1.2.3 released", "Bug fixes.");
    assert_eq!(
        (found.cve, found.covered, found.shown),
        (None, vec![], None)
    );
}

#[test]
fn one_in_the_title_identifies_the_post() {
    let found = PostCves::find("CVE-2026-1111: foo", "About CVE-2026-1111.");
    assert_eq!(found.cve.as_deref(), Some("CVE-2026-1111"));
    assert!(found.covered.is_empty());
    assert_eq!(found.shown, None);
}

#[test]
fn others_in_the_body_are_shown_but_not_covered() {
    let found = PostCves::find("CVE-2026-1111: foo", "Similar to CVE-2025-9999.");
    assert_eq!(found.cve.as_deref(), Some("CVE-2026-1111"));
    assert!(found.covered.is_empty());
    assert_eq!(found.shown.as_deref(), Some("CVE-2026-1111, CVE-2025-9999"));
}

#[test]
fn several_in_the_title_are_covered_without_those_in_the_body() {
    let found = PostCves::find("foo: CVE-2026-1111, CVE-2026-1112", "See CVE-2025-9999.");
    assert_eq!(found.cve, None);
    assert_eq!(found.covered, ["CVE-2026-1111", "CVE-2026-1112"]);
    assert_eq!(
        found.shown.as_deref(),
        Some("CVE-2026-1111, CVE-2026-1112, CVE-2025-9999")
    );
}

#[test]
fn one_only_in_the_body_does_not_identify_the_post() {
    let found = PostCves::find("foo: bypass", "Incomplete fix for CVE-2025-1234.");
    assert_eq!(found.cve, None);
    assert_eq!(found.covered, ["CVE-2025-1234"]);
    assert_eq!(found.shown.as_deref(), Some("CVE-2025-1234"));
}

#[test]
fn ids_that_are_not_shown_are_not_covered() {
    for (title, body) in [
        ("foo".to_string(), ids(1000..1010).join(" ")),
        (ids(1000..1010).join(" "), String::new()),
    ] {
        let found = PostCves::find(&title, &body);
        assert_eq!(found.covered, ids(1000..1008));
        assert!(found.shown.unwrap().ends_with("CVE-2026-1007 他2件"));
    }
}
