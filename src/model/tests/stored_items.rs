//! Items are stored as JSON in the outbox and the digest queue, across upgrades.

use super::*;

#[test]
fn item_stored_before_covered_cves_existed_still_loads() {
    let mut item = Item::new("list", "1");
    let stored = serde_json::to_string(&item).unwrap();
    assert!(!stored.contains("covered_cves"));
    assert_eq!(serde_json::from_str::<Item>(&stored).unwrap(), item);

    item.covered_cves = vec!["CVE-2026-1111".into()];
    let stored = serde_json::to_string(&item).unwrap();
    assert_eq!(serde_json::from_str::<Item>(&stored).unwrap(), item);
}

#[test]
fn item_stored_before_fixed_esm_existed_still_loads() {
    let mut item = Item::new("usn", "USN-1-1");
    item.fixed = vec![("python3-pip".into(), "24.0+esm1".into())];
    let stored = serde_json::to_string(&item).unwrap();
    assert!(!stored.contains("fixed_esm"));
    assert_eq!(serde_json::from_str::<Item>(&stored).unwrap(), item);

    item.fixed_esm = vec![("python3-pip".into(), "esm-apps".into())];
    let stored = serde_json::to_string(&item).unwrap();
    assert_eq!(serde_json::from_str::<Item>(&stored).unwrap(), item);
}
