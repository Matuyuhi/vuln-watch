use super::*;

fn detected(pockets: &[&str]) -> EsmAccess {
    EsmAccess::Detected(pockets.iter().map(|p| p.to_string()).collect())
}

#[test]
fn detected_pockets_are_told_apart() {
    let access = detected(&["esm-infra"]);
    assert!(access.includes("esm-infra"));
    assert!(!access.includes("esm-apps"));
    assert_eq!(
        access.describe(),
        "esm-apps: not enabled, esm-infra: enabled"
    );
}

#[test]
fn the_setting_overrides_the_detection() {
    let on = EsmAccess::load(EsmSetting::Enabled);
    assert!(on.includes("esm-apps") && on.includes("esm-infra"));
    assert_eq!(
        on.describe(),
        "esm-apps: enabled, esm-infra: enabled (set by installed.esm)"
    );

    let off = EsmAccess::load(EsmSetting::Disabled);
    assert!(!off.includes("esm-apps") && !off.includes("esm-infra"));

    assert!(matches!(
        EsmAccess::load(EsmSetting::Auto),
        EsmAccess::Detected(_)
    ));
}
