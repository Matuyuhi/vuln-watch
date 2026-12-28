use std::os::unix::process::ExitStatusExt;
use std::process::ExitStatus;

use super::*;

fn finished(code: i32, stderr: &str) -> Result<Output> {
    Ok(Output {
        // The exit code is in the second byte of the wait status.
        status: ExitStatus::from_raw(code << 8),
        stdout: Vec::new(),
        stderr: stderr.into(),
    })
}

#[test]
fn an_error_of_the_reader_means_unreadable() {
    assert_eq!(interpret(finished(0, "")), Access::Readable);
    // systemd starts the reader with its full path.
    for reader in ["cat", "/usr/bin/cat"] {
        let error = format!("{CONFIG}: Permission denied");
        assert_eq!(
            interpret(finished(1, &format!("{reader}: {error}\n"))),
            Access::Unreadable(error)
        );
    }
}

#[test]
fn a_probe_that_did_not_run_says_nothing_about_the_file() {
    for (probe, reason) in [
        (
            finished(1, "Unknown assignment: Foo=1\n"),
            "Unknown assignment: Foo=1",
        ),
        (finished(226, ""), "exit status: 226"),
        (Err(anyhow::anyhow!("no systemd-run")), "no systemd-run"),
    ] {
        assert_eq!(interpret(probe), Access::Unknown(reason.into()));
    }
}

#[test]
fn only_the_config_of_the_service_is_probed_and_only_as_root() {
    assert_eq!(access(Path::new("/tmp/config.toml"), true), None);
    assert_eq!(access(Path::new(CONFIG), false), None);
}

#[test]
fn the_hint_tells_a_link_from_a_plain_file() {
    let config = Path::new(CONFIG);
    let chmod = "sudo chmod 755 /etc/vuln-watch && sudo chmod 644 /etc/vuln-watch/config.toml";
    assert!(hint(config, None).contains(chmod));
    assert!(hint(config, Some(config)).contains(chmod));
    let linked = hint(config, Some(Path::new("/home/me/config.toml")));
    assert!(linked.contains("/home/me/config.toml"), "{linked}");
    assert!(!linked.contains("chmod"), "{linked}");
}
