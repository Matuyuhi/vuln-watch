//! Whether the service can read the config: root can read a file that it cannot.

use std::path::Path;
use std::process::Output;

use anyhow::Result;

use crate::delegate::probe;

/// The config that the unit file names.
const CONFIG: &str = "/etc/vuln-watch/config.toml";

#[derive(Debug, PartialEq, Eq)]
pub enum Access {
    Readable,
    /// With the error of the service.
    Unreadable(String),
    /// With the reason why it is not known.
    Unknown(String),
}

/// None: not the config of the service, or it is not possible to act as the service here.
pub fn access(config: &Path, root: bool) -> Option<Access> {
    let service_exists = Path::new(super::UNIT_DIR)
        .join(super::SERVICE_UNIT)
        .exists();
    if config != Path::new(CONFIG) || !root || !service_exists || !super::systemd_is_running() {
        return None;
    }
    Some(interpret(probe::run(&["cat", "--", CONFIG])))
}

fn interpret(probe: Result<Output>) -> Access {
    let out = match probe {
        Ok(out) if out.status.success() => return Access::Readable,
        Ok(out) => out,
        Err(e) => return Access::Unknown(format!("{e:#}")),
    };
    let stderr = String::from_utf8_lossy(&out.stderr);
    let error = stderr.lines().last().unwrap_or_default().trim();
    // "/usr/bin/cat: /etc/...: Permission denied". An error of systemd-run names no file.
    match error.find(CONFIG) {
        Some(at) => Access::Unreadable(error[at..].to_string()),
        None if error.is_empty() => Access::Unknown(out.status.to_string()),
        None => Access::Unknown(error.to_string()),
    }
}

/// How to make `config` readable. `target`: the file itself, if `config` is a link.
pub fn hint(config: &Path, target: Option<&Path>) -> String {
    match target.filter(|t| *t != config) {
        Some(target) => format!(
            "every run fails; it is a link to {}, and the service cannot see /home or /root: \
             put the file itself there",
            target.display()
        ),
        None => {
            let dir = config.parent().unwrap_or(config);
            format!(
                "every run fails: sudo chmod 755 {} && sudo chmod 644 {}",
                dir.display(),
                config.display()
            )
        }
    }
}

#[cfg(test)]
mod tests;
