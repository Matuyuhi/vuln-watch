use serde::Deserialize;

/// `[installed] esm`: whether this machine can install updates from the Ubuntu Pro (ESM)
/// pockets.
#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum EsmSetting {
    /// Look at the apt sources of this machine.
    #[default]
    Auto,
    Enabled,
    Disabled,
}

#[cfg(test)]
mod tests;
