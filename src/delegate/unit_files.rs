//! Where the settings of the service come from on this host.

use std::fs;
use std::process::Command;

use anyhow::{bail, Context, Result};

use super::service_section;

const UNIT_FILE: &str = "/etc/systemd/system/vuln-watch@.service";
pub const BUNDLED_SERVICE: &str = include_str!("../../deploy/systemd/vuln-watch@.service");

/// The unit that the timers (or `systemctl start`) use for a subcommand.
pub fn unit_for(subcommand: &str) -> String {
    let instance = match subcommand {
        // Checks the config for the timer that polls the sources.
        "check-config" => "run",
        other => other,
    };
    format!("vuln-watch@{instance}.service")
}

/// The `[Service]` settings to pass as `systemd-run -p`: those of the installed unit with its
/// drop-ins (`systemctl edit`), or else of the unit file alone, or of the copy in this binary.
pub fn service_settings(unit: &str) -> Vec<String> {
    let installed = systemctl_cat(unit).or_else(|e| {
        tracing::debug!("{e:#}; reading {UNIT_FILE}");
        fs::read_to_string(UNIT_FILE).with_context(|| format!("reading {UNIT_FILE}"))
    });
    settings_or_bundled(installed, unit)
}

/// `installed` without any setting, e.g. of a masked unit, must not run as root unconfined.
fn settings_or_bundled(installed: Result<String>, unit: &str) -> Vec<String> {
    let settings = installed
        .map(|text| service_section::settings(&text, unit))
        .unwrap_or_else(|e| {
            tracing::debug!("{e:#}");
            Vec::new()
        });
    if !settings.is_empty() {
        return settings;
    }
    tracing::debug!("using the settings of the unit bundled with this version");
    service_section::settings(BUNDLED_SERVICE, unit)
}

/// The unit file and after it every drop-in, in the order systemd applies them.
fn systemctl_cat(unit: &str) -> Result<String> {
    let out = Command::new("systemctl")
        .args(["cat", "--no-pager", unit])
        .output()
        .context("running systemctl")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        bail!(
            "systemctl cat {unit}: {}",
            err.lines().next().unwrap_or("").trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(test)]
mod tests;
