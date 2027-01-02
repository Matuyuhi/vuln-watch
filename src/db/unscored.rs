//! Items that were ignored while they had no CVSS score.

use anyhow::Result;
use chrono::{DateTime, Utc};
use rusqlite::params;

use super::{now, Db};

impl Db {
    /// Remember since when `id` has been waiting for a score.
    pub fn add_unscored(&self, source: &str, id: &str) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO unscored (source, id, since) VALUES (?1, ?2, ?3)",
            params![source, id, now()],
        )?;
        Ok(())
    }

    /// The ids of `source` that are waiting, oldest first.
    pub fn unscored(&self, source: &str) -> Result<Vec<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT id FROM unscored WHERE source = ?1 ORDER BY since, rowid")?;
        let ids = stmt.query_map(params![source], |r| r.get(0))?;
        Ok(ids.collect::<rusqlite::Result<_>>()?)
    }

    /// Forget the ids that have been waiting since before `cutoff`.
    pub fn prune_unscored(&self, source: &str, cutoff: DateTime<Utc>) -> Result<usize> {
        Ok(self.conn.execute(
            "DELETE FROM unscored WHERE source = ?1 AND since < ?2",
            params![source, cutoff.to_rfc3339()],
        )?)
    }
}

#[cfg(test)]
mod tests;
