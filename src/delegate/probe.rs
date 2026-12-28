//! Find out what the service may do, without its credentials and state.

use std::process::{Command, Output, Stdio};

use anyhow::{Context, Result};

use super::unit_files::{service_settings, unit_for};

/// The state directory must not change its owner while a timer uses it, and the check needs
/// no secrets.
const LEFT_OUT: [&str; 2] = ["StateDirectory", "EnvironmentFile"];

/// Run `command` as the user of the service, in its sandbox. Only stderr is captured, in
/// English.
pub fn run(command: &[&str]) -> Result<Output> {
    Command::new("systemd-run")
        .args(args(&service_settings(&unit_for("run")), command))
        .stdout(Stdio::null())
        .output()
        .context("running systemd-run")
}

fn args(properties: &[String], command: &[&str]) -> Vec<String> {
    let mut args = ["--quiet", "--wait", "--pipe", "--collect"]
        .map(String::from)
        .to_vec();
    args.push("--description=vuln-watch (doctor)".into());
    let kept = properties
        .iter()
        .filter(|p| !LEFT_OUT.iter().any(|key| p.starts_with(key)));
    args.extend(kept.map(|p| format!("--property={p}")));
    args.push("--setenv=LC_ALL=C".into());
    args.push("--".into());
    args.extend(command.iter().map(|c| c.to_string()));
    args
}

#[cfg(test)]
mod tests;
