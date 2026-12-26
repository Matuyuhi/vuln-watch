//! The pocket tells whether a fix needs Ubuntu Pro (#106).

use super::*;

const NOTICES: &str = r#"{"notices": [{
    "id": "USN-1-1",
    "release_packages": {"noble": [
        {"name": "src", "version": "2+esm1", "is_source": true, "pocket": "esm-apps"},
        {"name": "apps", "version": "2+esm1", "is_source": false, "pocket": "esm-apps"},
        {"name": "infra", "version": "2+esm1", "is_source": false, "pocket": "esm-infra"},
        {"name": "security", "version": "2", "is_source": false, "pocket": "security"},
        {"name": "updates", "version": "2", "is_source": false, "pocket": "updates"},
        {"name": "fips", "version": "2", "is_source": false, "pocket": "fips-updates"},
        {"name": "none", "version": "2", "is_source": false},
        {"name": "null", "version": "2", "is_source": false, "pocket": null}
    ], "jammy": [
        {"name": "other-release", "version": "1", "is_source": false, "pocket": "esm-apps"}
    ]}
}]}"#;

#[test]
fn only_packages_in_esm_pockets_are_marked() {
    let (items, _) = parse("usn", NOTICES, Some("noble")).unwrap();
    let marked = [("apps", "esm-apps"), ("infra", "esm-infra")];
    assert_eq!(
        items[0].fixed_esm,
        marked.map(|(package, pocket)| (package.to_string(), pocket.to_string()))
    );
    let fixed: Vec<&str> = items[0].fixed.iter().map(|(p, _)| p.as_str()).collect();
    let all = [
        "apps", "infra", "security", "updates", "fips", "none", "null",
    ];
    assert_eq!(fixed, all);
}

#[test]
fn nothing_is_marked_without_a_release() {
    let (items, _) = parse("usn", NOTICES, None).unwrap();
    assert!(items[0].fixed_esm.is_empty());
}
