//! Notice that the previous run was killed (out of memory, unit timeout, reboot), which no
//! code of that run can report.
//!
//! A run keeps the stage it is in as a kv entry and removes it when it ends by itself, also
//! with an error. An entry found by the next run was therefore left by a killed one.

use anyhow::Result;

use crate::config::SourceConfig;
use crate::db::Db;
use crate::text::truncate;

/// kv: name of the source being processed, or `NO_SOURCE`.
pub(super) const STAGE_KEY: &str = "run:stage";
/// The stage before, between and after the sources (loading, sending).
pub(super) const NO_SOURCE: &str = "";
/// kv prefix + stage: when a run was last found killed there. Kept until a run gets past
/// every stage, so that a source that kills each run stays last.
const KILLED_PREFIX: &str = "killed:";
/// kv prefix + stage: the owner was told about it.
const TOLD_PREFIX: &str = "killalert:";
/// Source names have no length limit in the config.
const MAX_NAME_CHARS: usize = 100;

/// Record the stage the current run enters: a source name or `NO_SOURCE`.
pub(super) fn enter(db: &Db, stage: &str) -> Result<()> {
    db.set_kv(STAGE_KEY, stage)
}

/// The current run ended by itself. Does nothing when it no longer holds its lease `held`:
/// the entry then belongs to the run that took over.
pub(super) fn finish(db: &Db, lease_key: &str, held: &str) -> Result<()> {
    db.del_kv_if_leased(STAGE_KEY, lease_key, held)
}

/// The stage a killed run left behind, if any. Remembers it and starts the stages of the
/// current run.
pub(super) fn take_left_over(db: &Db) -> Result<Option<String>> {
    let stage = db.get_kv(STAGE_KEY)?;
    if let Some(stage) = &stage {
        let now = chrono::Utc::now().to_rfc3339();
        db.set_kv(&format!("{KILLED_PREFIX}{stage}"), &now)?;
    }
    enter(db, NO_SOURCE)?;
    Ok(stage)
}

/// Stages where a run was killed, the most recent one last.
fn killed_stages(db: &Db) -> Result<Vec<String>> {
    let mut rows = db.kv_with_prefix(KILLED_PREFIX)?;
    rows.sort_by(|(_, a), (_, b)| a.cmp(b));
    Ok(rows
        .into_iter()
        .filter_map(|(key, _)| key.strip_prefix(KILLED_PREFIX).map(str::to_string))
        .collect())
}

/// Killed stages the owner has not been told about yet.
pub(super) fn untold(db: &Db) -> Result<Vec<String>> {
    let mut untold = Vec::new();
    for stage in killed_stages(db)? {
        if db.get_kv(&format!("{TOLD_PREFIX}{stage}"))?.is_none() {
            untold.push(stage);
        }
    }
    Ok(untold)
}

pub(super) fn mark_told(db: &Db, stage: &str) -> Result<()> {
    db.set_kv(&format!("{TOLD_PREFIX}{stage}"), "1")
}

/// A run got past every stage: forget the kills the owner knows about.
pub(super) fn clear_told(db: &Db) -> Result<()> {
    for (key, _) in db.kv_with_prefix(TOLD_PREFIX)? {
        if let Some(stage) = key.strip_prefix(TOLD_PREFIX) {
            db.del_kv(&format!("{KILLED_PREFIX}{stage}"))?;
        }
        db.del_kv(&key)?;
    }
    Ok(())
}

/// The enabled sources in config order, except that those where a run was killed come last.
/// Also returns how many of them come before the first such source.
pub(super) fn order_sources<'a>(
    db: &Db,
    sources: &'a [SourceConfig],
) -> Result<(Vec<&'a SourceConfig>, usize)> {
    let killed = killed_stages(db)?;
    let position = |s: &SourceConfig| killed.iter().position(|k| *k == s.name());
    let mut ordered: Vec<_> = sources.iter().filter(|s| s.enabled).collect();
    // Stable, and `None` sorts first.
    ordered.sort_by_key(|s| position(s));
    let safe = ordered.iter().filter(|s| position(s).is_none()).count();
    Ok((ordered, safe))
}

/// The DM about a run killed in `stage`; `sent`: left-over notifications sent just before.
pub(super) fn message(stage: &str, sent: usize) -> String {
    let place = if stage == NO_SOURCE {
        "途中で".to_string()
    } else {
        format!(" `{}` の処理中に", truncate(stage, MAX_NAME_CHARS))
    };
    let rest = if sent > 0 {
        "残っていた通知は先に送りました。"
    } else {
        "送信待ちの通知はありませんでした。"
    };
    format!(
        "⚠️ 前回の実行が{place}強制終了しました。メモリ不足、時間切れ、再起動などが考えられます。{rest}"
    )
}
