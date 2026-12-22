//! Which `pending` rows `prune_pending_seen` drops (#139).

use super::*;

const SOURCE: &str = "cvelist";

fn pending_ids(db: &Db) -> Vec<String> {
    db.pending(SOURCE, 10)
        .unwrap()
        .into_iter()
        .map(|r| r.id)
        .collect()
}

#[test]
fn drops_held_back_rows_and_keeps_undecided_ones() {
    let db = Db::open_in_memory().unwrap();
    for id in ["CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003"] {
        db.add_pending(SOURCE, id, "link").unwrap();
    }
    db.mark_seen(SOURCE, &awaiting_remedy_id("CVE-2026-1001"))
        .unwrap();
    db.mark_seen(SOURCE, "CVE-2026-1002").unwrap();

    assert_eq!(db.prune_pending_seen(SOURCE).unwrap(), 2);
    assert_eq!(pending_ids(&db), ["CVE-2026-1003"]);
}

#[test]
fn ignores_markers_of_other_sources() {
    let db = Db::open_in_memory().unwrap();
    db.add_pending(SOURCE, "CVE-2026-1001", "link").unwrap();
    db.mark_seen("ghsa", &awaiting_remedy_id("CVE-2026-1001"))
        .unwrap();

    assert_eq!(db.prune_pending_seen(SOURCE).unwrap(), 0);
    assert_eq!(pending_ids(&db), ["CVE-2026-1001"]);
}
