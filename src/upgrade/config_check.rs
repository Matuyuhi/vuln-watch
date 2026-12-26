//! Check that another release can load the installed config, before it replaces this one.
//! Unknown options are errors, so an older release may reject what this one accepts.

use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{bail, Context, Result};

/// `check-config` also wants credentials, but does not use them. With these, only the
/// config decides about its exit code.
const PLACEHOLDER_CREDENTIALS: [(&str, &str); 3] = [
    ("DISCORD_BOT_TOKEN", "unused"),
    ("DISCORD_USER_ID", "0"),
    (
        "DISCORD_WEBHOOK_URL",
        "https://discord.com/api/webhooks/0/unused",
    ),
];

/// Run `check-config` of the release in `binary`; every release so far has that command. Its
/// error goes to the terminal. `scratch`: any directory but the default state directory, or
/// the command would run as the systemd service.
pub fn run(binary: &Path, config: &Path, scratch: &Path) -> Result<()> {
    let status = Command::new(binary)
        .env_clear()
        .envs(PLACEHOLDER_CREDENTIALS)
        .arg("--config")
        .arg(config)
        .arg("--state-dir")
        .arg(scratch)
        .arg("check-config")
        .stdout(Stdio::null())
        .status()
        .with_context(|| format!("running {}", binary.display()))?;
    if !status.success() {
        bail!("check-config failed ({status})");
    }
    Ok(())
}

#[cfg(test)]
mod tests;
