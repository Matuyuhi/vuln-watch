//! A record without a CVSS score is ignored when it is first read, unless a watch entry
//! matches it. CISA often adds the score days later, so the record is read again when the
//! CVE List updates it.

use std::collections::HashSet;

use anyhow::Result;
use chrono::{DateTime, Duration, Utc};

use super::{download, parse_record, parse_time, record_url, worn_out, Delta};
use crate::db::Db;
use crate::model::{kev_key, Item, Level};
use crate::sources::Ctx;

/// How long after the first read the updates of a record are followed. Nearly all scores
/// that come later come within this time.
const FOLLOW_DAYS: i64 = 14;

/// The `pending` source of the records to read again, apart from the new ones of `name`.
pub fn recheck_queue(name: &str) -> String {
    format!("{name}:recheck")
}

/// Queue the records that are still without a score and updated after `cursor`.
pub(super) fn queue_updated(
    name: &str,
    base: &str,
    deltas: &[Delta],
    cursor: Option<DateTime<Utc>>,
    db: &Db,
) -> Result<()> {
    db.prune_unscored(name, Utc::now() - Duration::days(FOLLOW_DAYS))?;
    let updated: HashSet<&str> = deltas
        .iter()
        .filter(|d| parse_time(&d.fetch_time).is_some_and(|t| cursor.is_none_or(|c| t > c)))
        .flat_map(|d| &d.updated)
        .map(|e| e.cve_id.as_str())
        .collect();
    for cve in db.unscored(name)? {
        if updated.contains(cve.as_str()) && !told_urgent(db, &cve)? {
            db.add_pending(&recheck_queue(name), &cve, &record_url(base, &cve))?;
        }
    }
    Ok(())
}

/// Nothing in an update could raise it any further.
fn told_urgent(db: &Db, cve: &str) -> Result<bool> {
    for key in [cve.to_string(), kev_key(cve)] {
        if db.alerted_level(&key)? == Some(Level::Urgent) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Read up to `max` of the queued records again. They stay queued until the caller has
/// decided them. The first failed download ends the pass, since the next ones would most
/// likely fail too; it is tried again after the others and never fails the source.
pub(super) fn fetch(name: &str, max: usize, ctx: &Ctx) -> Result<Vec<Item>> {
    let queue = recheck_queue(name);
    let mut items = Vec::new();
    for row in ctx.db.pending(&queue, max)? {
        match download(ctx, &row) {
            Ok(record) => match parse_record(name, &record) {
                Some(item) => items.push(item),
                // Rejected in the meantime.
                None => ctx.db.remove_pending(&queue, &row.id)?,
            },
            Err(e) => {
                tracing::warn!("{name}: reading {} again failed: {e:#}", row.id);
                if worn_out(&row, Utc::now()) {
                    ctx.db.remove_pending(&queue, &row.id)?;
                } else {
                    ctx.db.bump_pending_attempt(&queue, &row.id)?;
                }
                break;
            }
        }
    }
    Ok(items)
}
