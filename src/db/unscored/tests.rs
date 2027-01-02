use chrono::Duration;

use super::*;

const SOURCE: &str = "cvelist";

#[test]
fn keeps_the_time_of_the_first_read() {
    let db = Db::open_in_memory().unwrap();
    db.add_unscored(SOURCE, "CVE-2026-1001").unwrap();
    db.execute_batch("UPDATE unscored SET since = '2000-01-01T00:00:00+00:00'")
        .unwrap();
    db.add_unscored(SOURCE, "CVE-2026-1001").unwrap();
    db.add_unscored(SOURCE, "CVE-2026-1002").unwrap();
    assert_eq!(
        db.unscored(SOURCE).unwrap(),
        ["CVE-2026-1001", "CVE-2026-1002"]
    );

    let an_hour_ago = Utc::now() - Duration::hours(1);
    assert_eq!(db.prune_unscored(SOURCE, an_hour_ago).unwrap(), 1);
    assert_eq!(db.unscored(SOURCE).unwrap(), ["CVE-2026-1002"]);
}

#[test]
fn sources_are_apart() {
    let db = Db::open_in_memory().unwrap();
    db.add_unscored(SOURCE, "CVE-2026-1001").unwrap();
    assert!(db.unscored("mirror").unwrap().is_empty());
    let tomorrow = Utc::now() + Duration::days(1);
    assert_eq!(db.prune_unscored("mirror", tomorrow).unwrap(), 0);
    assert_eq!(db.unscored(SOURCE).unwrap().len(), 1);
}
