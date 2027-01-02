use serde_json::Value;

/// Values of the SSVC decision point "Exploitation" for a public proof of concept and for
/// exploitation in the wild. The third one is "none".
const EXPLOIT_KNOWN: [&str; 2] = ["poc", "active"];

/// Whether the SSVC assessment in the `metrics` of an ADP container (CISA adds it to most
/// CVE records) says that an exploit is public or in use.
pub(super) fn exploit_known(metrics: Option<&Value>) -> bool {
    let metrics = metrics.and_then(Value::as_array).into_iter().flatten();
    metrics
        .filter_map(|m| m.get("other"))
        .filter(|other| other.get("type").and_then(Value::as_str) == Some("ssvc"))
        .filter_map(|other| other.get("content")?.get("options")?.as_array())
        .flatten()
        .filter_map(|option| option.get("Exploitation")?.as_str())
        .any(|value| EXPLOIT_KNOWN.iter().any(|k| value.eq_ignore_ascii_case(k)))
}

#[cfg(test)]
mod tests;
