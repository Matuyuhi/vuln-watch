//! Tell the owner that config.toml does not load. Every run then ends before it reads a
//! source, so none of the other alerts can say why notifications stopped.

use std::path::Path;

use anyhow::Result;

use super::{fallback_delivery, run_lock_ttl, Secrets, RUN_LOCK_KEY};
use crate::config::{load_error, Config};
use crate::db::Db;
use crate::discord::{Message, Notifier};
use crate::http::Http;
use crate::text::{code_block, truncate};
use crate::watch::backup_path;

/// kv: the reason the owner was told. Deleted once the config loads again.
const TOLD_KEY: &str = "config:broken";
/// Discord's limit for a message is 2000.
const MAX_MESSAGE_CHARS: usize = 1900;
const MAX_PATH_CHARS: usize = 200;

/// `Config::load(path)` failed with `err` in a run that is not a dry run. Sends one message
/// per distinct reason.
pub fn report(
    path: &Path,
    err: &anyhow::Error,
    db: &Db,
    http: &Http,
    secrets: &Secrets,
) -> Result<()> {
    let text = std::fs::read_to_string(path).ok();
    let reason = load_error::reason(err, text.as_deref());
    let target = fallback_delivery::target(text.as_deref(), db, secrets)?;
    tell(path, &reason, db, &Notifier::new(http, target))
}

pub(super) fn tell(path: &Path, reason: &str, db: &Db, notifier: &Notifier) -> Result<()> {
    // The timer's run and one from a shell must not both send it.
    let Some(lock) = db.try_lease(RUN_LOCK_KEY, run_lock_ttl())? else {
        tracing::info!("another run is in progress, leaving the message about the config to it");
        return Ok(());
    };
    let result = tell_once(path, reason, db, notifier);
    db.release_lease(RUN_LOCK_KEY, &lock)?;
    result
}

fn tell_once(path: &Path, reason: &str, db: &Db, notifier: &Notifier) -> Result<()> {
    if db.get_kv(TOLD_KEY)?.as_deref() == Some(reason) {
        return Ok(());
    }
    notifier.send(db, &Message::text(message(path, reason)))?;
    db.set_kv(TOLD_KEY, reason)
}

fn message(path: &Path, reason: &str) -> String {
    let shown = truncate(&path.display().to_string(), MAX_PATH_CHARS);
    let head =
        format!("⚠️ 設定ファイル `{shown}` を読み込めません。直るまで脆弱性の通知は届きません。\n");
    let mut tail = "\n直ると、次の実行のときに復旧を知らせます。\
                    書き方の誤りは `sudo vuln-watch doctor` でも確かめられます。"
        .to_string();
    if backup_path(path).exists() {
        tail.push_str(
            "`vuln-watch watch` で最後に変更する前の内容は、同じ場所の `.bak` ファイルにあります。",
        );
    }
    let room = MAX_MESSAGE_CHARS - head.chars().count() - tail.chars().count();
    format!("{head}{}{tail}", code_block(reason, room))
}

/// The config of this run loaded: keep what a later message would need, and say that it is
/// back if the owner was told that it was broken. Nothing here may stop the run.
pub(super) fn loaded(cfg: &Config, db: &Db, notifier: &Notifier) {
    if let Err(e) = fallback_delivery::remember(db, &cfg.discord) {
        tracing::warn!("could not keep the delivery settings: {e:#}");
    }
    if let Err(e) = tell_recovery(db, notifier) {
        tracing::warn!("could not report that the config loads again: {e:#}");
    }
}

fn tell_recovery(db: &Db, notifier: &Notifier) -> Result<()> {
    if db.get_kv(TOLD_KEY)?.is_none() {
        return Ok(());
    }
    notifier.send(
        db,
        &Message::text("✅ 設定ファイルを読み込めるようになりました。通知を再開します。"),
    )?;
    db.del_kv(TOLD_KEY)
}
