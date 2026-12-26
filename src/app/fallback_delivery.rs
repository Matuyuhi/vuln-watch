//! Where to send a message when config.toml, which says that, does not load.

use anyhow::Result;

use super::{discord_target, Secrets};
use crate::config::{DeliveryMode, DiscordConfig};
use crate::db::Db;
use crate::discord::Target;

/// kv: `discord.mode` / `discord.user_id` of the last config that loaded.
const MODE_KEY: &str = "config:discord_mode";
const USER_ID_KEY: &str = "config:discord_user_id";

/// Keep the delivery settings of a config that loaded.
pub(super) fn remember(db: &Db, discord: &DiscordConfig) -> Result<()> {
    keep(db, MODE_KEY, Some(discord.mode.as_str()))?;
    keep(db, USER_ID_KEY, discord.user_id.as_deref())
}

fn keep(db: &Db, key: &str, value: Option<&str>) -> Result<()> {
    if db.get_kv(key)?.as_deref() == value {
        return Ok(());
    }
    match value {
        Some(value) => db.set_kv(key, value),
        None => db.del_kv(key),
    }
}

/// The target of the config with the content `text`, which does not load. What cannot be
/// read from it is taken from the last config that did, e.g. everything after a TOML syntax
/// error. `DISCORD_USER_ID` comes first, as always.
pub(super) fn target(text: Option<&str>, db: &Db, secrets: &Secrets) -> Result<Target> {
    let file = text.and_then(|t| t.parse::<toml::Table>().ok());
    let setting = |name: &str| file.as_ref()?.get("discord")?.get(name);

    let mode = setting("mode").and_then(|v| DeliveryMode::from_name(v.as_str()?));
    let mode = match mode {
        Some(mode) => Some(mode),
        None => db
            .get_kv(MODE_KEY)?
            .and_then(|name| DeliveryMode::from_name(&name)),
    };
    let user_id = match setting("user_id") {
        // An id without quotes is one of the errors to report.
        Some(toml::Value::Integer(id)) => Some(id.to_string()),
        Some(toml::Value::String(id)) => Some(id.clone()),
        _ => db.get_kv(USER_ID_KEY)?,
    };
    let with_mode = |mode| {
        let discord = DiscordConfig {
            mode,
            user_id: user_id.clone(),
            username: None,
        };
        discord_target(&discord, secrets)
    };
    match mode {
        Some(mode) => with_mode(mode),
        None => with_mode(DeliveryMode::Dm).or_else(|_| with_mode(DeliveryMode::Webhook)),
    }
}

#[cfg(test)]
mod tests;
