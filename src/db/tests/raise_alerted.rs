//! `raise_alerted` never lowers a level and keeps the time of a row it does not raise (#104).

use super::*;

const KEY: &str = "CVE-2026-1001";
const LONG_AGO: &str = "2026-01-01T00:00:00+00:00";

/// The level and time of `KEY` after it was at `before` long ago and is raised to `to`.
fn raised(before: Level, to: Level) -> (Option<Level>, bool) {
    let db = Db::open_in_memory().unwrap();
    db.raise_alerted(KEY, before).unwrap();
    db.execute_batch(&format!("UPDATE alerted SET at = '{LONG_AGO}'"))
        .unwrap();
    db.raise_alerted(KEY, to).unwrap();
    let at = db.alerted_at(KEY).unwrap().unwrap();
    (db.alerted_level(KEY).unwrap(), at.to_rfc3339() == LONG_AGO)
}

#[test]
fn raises_a_lower_level() {
    let (level, same_time) = raised(Level::Digest, Level::Urgent);
    assert_eq!(level, Some(Level::Urgent));
    assert!(!same_time);
}

#[test]
fn keeps_the_same_or_a_higher_level_with_its_time() {
    for to in [Level::Digest, Level::Urgent] {
        assert_eq!(raised(Level::Urgent, to), (Some(Level::Urgent), true));
    }
}
