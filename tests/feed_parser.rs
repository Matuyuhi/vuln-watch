//! The feed parser as a process of the real binary.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::process::{Command, Output, Stdio};

const PROGRAM: &str = env!("CARGO_BIN_EXE_vuln-watch");
const ENOUGH_MEMORY: usize = 100_000_000;
const LITTLE_MEMORY: usize = 1_000_000;

fn feed(posts: usize) -> String {
    let items: String = (0..posts)
        .map(|i| {
            format!(
                "<item><title>CVE-2026-{}: post</title><guid>{i}</guid>\
                 <description>{}</description></item>",
                10_000 + i,
                "text ".repeat(100)
            )
        })
        .collect();
    format!("<rss version=\"2.0\"><channel><title>t</title>{items}</channel></rss>")
}

fn parse_feed(body: &str, max_memory_bytes: usize) -> Output {
    let mut child = Command::new(PROGRAM)
        .args(["parse-feed", "--source=news"])
        .arg(format!("--max-memory-bytes={max_memory_bytes}"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Fails when the parser has stopped early.
    let _ = child.stdin.take().unwrap().write_all(body.as_bytes());
    child.wait_with_output().unwrap()
}

#[test]
fn prints_the_items() {
    let out = parse_feed(&feed(3), ENOUGH_MEMORY);
    assert!(out.status.success(), "{out:?}");
    let items: Vec<serde_json::Value> = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(items.len(), 3);
    assert_eq!(items[0]["source"], "news");
    assert_eq!(items[0]["cve"], "CVE-2026-10000");
}

#[test]
fn stops_at_its_memory_limit() {
    let out = parse_feed(&feed(3000), LITTLE_MEMORY);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    let errors = String::from_utf8_lossy(&out.stderr);
    assert!(errors.contains("memory"), "{errors}");
}

/// Serves an ordinary feed at `/ok` and something else at any other path.
fn serve() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut lines = BufReader::new(stream.try_clone().unwrap()).lines();
            let request = lines.next().unwrap().unwrap();
            while lines.next().is_some_and(|l| l.is_ok_and(|l| !l.is_empty())) {}
            let body = if request.contains(" /ok ") {
                feed(1)
            } else {
                "<html></html>".to_string()
            };
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    base
}

#[test]
fn run_reads_feeds_through_it() {
    let base = serve();
    let config = std::env::temp_dir().join(format!("vuln-watch-feed-{}.toml", std::process::id()));
    let source = |name: &str| {
        format!("[[source]]\nkind = \"feed\"\nname = \"{name}\"\nurl = \"{base}/{name}\"\n")
    };
    let text = format!(
        "[discord]\nmode = \"dm\"\n{}{}",
        source("broken"),
        source("ok")
    );
    std::fs::write(&config, text).unwrap();
    let out = Command::new(PROGRAM)
        .arg("--config")
        .arg(&config)
        .args(["run", "--dry-run"])
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&config);

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(
        stdout.contains("[ok]") && stdout.contains("CVE-2026-10000"),
        "{stdout}"
    );
    assert!(stderr.contains("parsing feed for broken"), "{stderr}");
}
