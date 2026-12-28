use super::*;

#[test]
fn keeps_the_user_and_the_sandbox_but_not_the_secrets_and_the_state() {
    let args = args(
        &service_settings(&unit_for("run")),
        &["cat", "--", "/etc/x"],
    );
    for want in [
        "--property=DynamicUser=yes",
        "--property=ProtectHome=yes",
        "--property=SystemCallFilter=~@privileged",
    ] {
        assert!(args.iter().any(|a| a == want), "missing {want}: {args:?}");
    }
    for unwanted in ["EnvironmentFile", "StateDirectory"] {
        assert!(!args.iter().any(|a| a.contains(unwanted)), "{args:?}");
    }
    assert!(args.ends_with(&["--", "cat", "--", "/etc/x"].map(String::from)));
}
