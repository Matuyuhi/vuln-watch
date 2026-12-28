use super::*;

#[test]
fn every_subcommand_uses_its_own_instance() {
    assert_eq!(unit_for("run"), "vuln-watch@run.service");
    assert_eq!(unit_for("digest"), "vuln-watch@digest.service");
    assert_eq!(unit_for("test-notify"), "vuln-watch@test-notify.service");
    assert_eq!(unit_for("check-config"), "vuln-watch@run.service");
}

fn assert_is_bundled(settings: &[String]) {
    for want in [
        "Type=oneshot",
        "EnvironmentFile=/etc/vuln-watch/env",
        "DynamicUser=yes",
        "StateDirectory=vuln-watch",
        "ProtectHome=yes",
        "SystemCallFilter=~@privileged",
        "CapabilityBoundingSet=",
    ] {
        assert!(settings.iter().any(|p| p == want), "missing {want}");
    }
    assert!(!settings.iter().any(|p| p.starts_with("ExecStart")));
    // [Unit] settings are not service properties.
    assert!(!settings.iter().any(|p| p.starts_with("After=")));
}

#[test]
fn without_an_installed_unit_the_bundled_one_keeps_the_sandbox() {
    let unit = unit_for("run");
    assert_is_bundled(&settings_or_bundled(Err(anyhow::anyhow!("none")), &unit));
    // `systemctl cat` of a masked unit prints no settings.
    let masked = "# Unit vuln-watch@run.service is masked.\n";
    assert_is_bundled(&settings_or_bundled(Ok(masked.into()), &unit));
}

#[test]
fn the_installed_unit_comes_first() {
    let installed = "[Service]\nDynamicUser=yes\nMemoryMax=1G\n";
    assert_eq!(
        settings_or_bundled(Ok(installed.into()), &unit_for("run")),
        ["DynamicUser=yes", "MemoryMax=1G"]
    );
}
