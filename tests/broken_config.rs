//! What the real binary does when config.toml does not load: `run` tells the owner on
//! Discord, everything else only fails.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::mpsc::{channel, Receiver};

const PROGRAM: &str = env!("CARGO_BIN_EXE_vuln-watch");
const GOOD: &str = "[discord]\nmode = \"dm\"\nuser_id = \"1\"\n";
const BROKEN: &str = "[discord]\nmode = \"dm\"\nuser_id = \"1\"\nunknown_option = 1\n";

/// A state directory with a config.toml, removed at the end.
struct Host(PathBuf);

impl Host {
    fn new(test: &str, config: &str) -> Self {
        let name = format!("vuln-watch-config-{test}-{}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("config.toml"), config).unwrap();
        Self(dir)
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(PROGRAM);
        command
            .env_clear()
            .arg("--config")
            .arg(self.0.join("config.toml"))
            .arg("--state-dir")
            .arg(&self.0)
            .args(args);
        command
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A proxy that refuses every connection and reports where it was meant to go.
fn proxy() -> (String, Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut lines = BufReader::new(stream.try_clone().unwrap()).lines();
            let request = lines.next().unwrap().unwrap();
            while lines.next().is_some_and(|l| l.is_ok_and(|l| !l.is_empty())) {}
            let _ = tx.send(request);
            let _ = write!(stream, "HTTP/1.1 502 Bad Gateway\r\n\r\n");
        }
    });
    (url, rx)
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Runs `args` with a bot token. Returns the output and the connections it tried.
fn with_token(host: &Host, args: &[&str]) -> (Output, Vec<String>) {
    let (proxy, requests) = proxy();
    let out = host
        .command(args)
        .env("DISCORD_BOT_TOKEN", "secret-token")
        .env("HTTPS_PROXY", proxy)
        .output()
        .unwrap();
    (out, requests.try_iter().collect())
}

#[test]
fn run_contacts_discord_and_fails() {
    let host = Host::new("run", BROKEN);
    let (out, requests) = with_token(&host, &["run"]);
    assert!(!out.status.success());
    assert!(
        requests.iter().any(|r| r.contains("discord.com:443")),
        "{requests:?} {}",
        stderr(&out)
    );
    assert!(stderr(&out).contains("unknown_option"), "{}", stderr(&out));
    assert!(!stderr(&out).contains("secret-token"), "{}", stderr(&out));
}

#[test]
fn run_without_credentials_only_fails() {
    let host = Host::new("none", BROKEN);
    let out = host.command(&["run"]).output().unwrap();
    assert!(!out.status.success());
    assert!(stderr(&out).contains("unknown_option"), "{}", stderr(&out));
}

#[test]
fn other_commands_do_not_contact_discord() {
    for args in [&["run", "--dry-run"][..], &["digest"], &["check-config"]] {
        let host = Host::new(args.last().unwrap(), BROKEN);
        let (out, requests) = with_token(&host, args);
        assert!(!out.status.success(), "{args:?}");
        assert!(requests.is_empty(), "{args:?}: {requests:?}");
    }
}

/// `upgrade` decides by this whether another release can load the config.
#[test]
fn check_config_exits_by_whether_the_config_loads() {
    for (config, loads) in [(GOOD, true), (BROKEN, false)] {
        let host = Host::new(if loads { "good" } else { "bad" }, config);
        let out = host
            .command(&["check-config"])
            .env("DISCORD_BOT_TOKEN", "unused")
            .output()
            .unwrap();
        assert_eq!(out.status.success(), loads, "{}", stderr(&out));
    }
}
