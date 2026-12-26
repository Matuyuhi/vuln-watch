use std::collections::BTreeSet;
use std::path::Path;

use super::apt_sources;
use crate::config::EsmSetting;

const APT_DIR: &str = "/etc/apt";

/// The pockets of a normal Ubuntu Pro subscription, as shown by `doctor`.
const KNOWN_POCKETS: [&str; 2] = ["esm-apps", "esm-infra"];

/// Which Ubuntu Pro (ESM) pockets this machine installs updates from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EsmAccess {
    /// `[installed] esm = "enabled"` or `"disabled"`: the same for every pocket.
    Configured(bool),
    /// The pockets in the apt sources.
    Detected(BTreeSet<String>),
}

impl Default for EsmAccess {
    fn default() -> Self {
        EsmAccess::Detected(BTreeSet::new())
    }
}

impl EsmAccess {
    pub fn load(setting: EsmSetting) -> Self {
        match setting {
            EsmSetting::Auto => EsmAccess::Detected(apt_sources::esm_pockets(Path::new(APT_DIR))),
            EsmSetting::Enabled => EsmAccess::Configured(true),
            EsmSetting::Disabled => EsmAccess::Configured(false),
        }
    }

    pub fn includes(&self, pocket: &str) -> bool {
        match self {
            EsmAccess::Configured(enabled) => *enabled,
            EsmAccess::Detected(pockets) => pockets.contains(pocket),
        }
    }

    /// e.g. "esm-apps: not enabled, esm-infra: not enabled".
    pub fn describe(&self) -> String {
        let states = KNOWN_POCKETS.map(|pocket| {
            let not = if self.includes(pocket) { "" } else { "not " };
            format!("{pocket}: {not}enabled")
        });
        let source = match self {
            EsmAccess::Configured(_) => " (set by installed.esm)",
            EsmAccess::Detected(_) => "",
        };
        format!("{}{source}", states.join(", "))
    }
}

#[cfg(test)]
mod tests;
