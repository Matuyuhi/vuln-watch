//! Why a config does not load, in a form that may leave the host.

/// The reason in `err` (from `Config::load`). `text` is the file, if it could be read.
///
/// A TOML error prints the line it is about, and that line can hold a secret such as
/// `heartbeat_url`. Only its number and the message are used.
pub fn reason(err: &anyhow::Error, text: Option<&str>) -> String {
    let toml = err
        .chain()
        .find_map(|c| c.downcast_ref::<toml::de::Error>());
    let Some(toml) = toml else {
        return err.root_cause().to_string();
    };
    let before = toml.span().and_then(|at| text?.get(..at.start));
    match before {
        Some(before) => {
            let line = before.matches('\n').count() + 1;
            format!("{line}行目: {}", toml.message())
        }
        None => toml.message().to_string(),
    }
}

#[cfg(test)]
mod tests;
