//! `find_cves` runs on whole feed entries, whose size the feed's host controls (#135).

use std::time::{Duration, Instant};

use super::find_cves;

/// Enough ids for the quadratic version to need over 20 s in a debug build.
const DISTINCT_IDS: usize = 60_000;
/// Far above the linear time (about 0.1 s in a debug build) and far below the quadratic one,
/// so the result does not depend on the speed of the machine.
const TIME_LIMIT: Duration = Duration::from_secs(8);

#[test]
fn many_distinct_ids_take_linear_time() {
    let ids: Vec<String> = (0..DISTINCT_IDS)
        .map(|n| format!("CVE-2026-{}", 1_000_000 + n))
        .collect();
    let text = ids.join(" ");

    let start = Instant::now();
    let found = find_cves(&text);
    let took = start.elapsed();

    assert!(took < TIME_LIMIT, "took {took:?}");
    assert_eq!(found, ids);
}

#[test]
fn repeated_ids_keep_the_order_of_first_appearance() {
    let text = "CVE-2026-2000 cve-2026-1000 CVE-2026-2000 CVE-2026-3000 CVE-2026-1000";
    assert_eq!(
        find_cves(text),
        ["CVE-2026-2000", "CVE-2026-1000", "CVE-2026-3000"]
    );
}
