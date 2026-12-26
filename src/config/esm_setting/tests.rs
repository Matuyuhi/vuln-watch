use super::*;
use crate::config::Config;

fn parse(installed: &str) -> anyhow::Result<EsmSetting> {
    let config = Config::parse(&format!("[installed]\nenabled = true\n{installed}\n"))?;
    Ok(config.installed.esm)
}

#[test]
fn defaults_to_auto_and_can_be_set() {
    assert_eq!(parse("").unwrap(), EsmSetting::Auto);
    assert_eq!(parse("esm = \"auto\"").unwrap(), EsmSetting::Auto);
    assert_eq!(parse("esm = \"enabled\"").unwrap(), EsmSetting::Enabled);
    assert_eq!(parse("esm = \"disabled\"").unwrap(), EsmSetting::Disabled);
}

#[test]
fn other_values_are_rejected() {
    for value in ["\"on\"", "true", "\"\""] {
        assert!(parse(&format!("esm = {value}")).is_err(), "{value}");
    }
}
