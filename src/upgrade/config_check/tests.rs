//! tests/broken_config.rs checks that the exit code of `check-config` tells whether the config loads.

use super::*;

fn check_with(program: &str) -> Result<()> {
    run(
        Path::new(program),
        Path::new("/etc/vuln-watch/config.toml"),
        Path::new("/tmp"),
    )
}

#[test]
fn accepts_only_a_successful_check() {
    assert!(check_with("/bin/true").is_ok());
    let err = check_with("/bin/false").unwrap_err();
    assert!(err.to_string().contains("check-config failed"), "{err:#}");
}

#[test]
fn binary_that_does_not_start_is_refused() {
    let err = check_with("/nonexistent/vuln-watch").unwrap_err();
    assert!(err.to_string().contains("/nonexistent/vuln-watch"));
}
