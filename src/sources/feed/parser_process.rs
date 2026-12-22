//! Parse a feed in a process of its own, with limits on memory and time.
//!
//! Feeds come from any host the owner adds, and the whole unit shares one memory limit and
//! one timeout. In a separate process a feed that needs too much of either fails like any
//! other broken feed, and the run goes on with the next source.

use std::ffi::OsString;
use std::io::{BufReader, Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};

use crate::model::Item;
use crate::text::truncate;

const BYTES_PER_MIB: usize = 1024 * 1024;
/// Memory the parser may allocate. Ordinary posts up to the size limit for feeds need about
/// 22 MB, and tiny entries up to that limit still fit. Half of the unit's `MemoryMax=256M`:
/// the run itself needs its share at the same time.
const MAX_MEMORY_BYTES: usize = 128 * BYTES_PER_MIB;
/// Parsing takes well under a second.
const TIMEOUT: Duration = Duration::from_secs(30);
/// Upper bound of the JSON read back. Tiny entries up to the size limit for feeds give 18 MB,
/// ordinary posts a quarter of that.
const MAX_OUTPUT_BYTES: u64 = 20 * BYTES_PER_MIB as u64;
const MAX_ERROR_BYTES: u64 = 2000;
/// Part of the parser's error output put into the message for the owner.
const MAX_ERROR_CHARS: usize = 300;

pub struct ParserProcess {
    program: OsString,
    args: Vec<OsString>,
    timeout: Duration,
}

impl ParserProcess {
    /// This program again, as the parser for feeds of `source`.
    pub fn for_source(source: &str) -> Result<Self> {
        Ok(Self {
            program: this_program()?,
            args: vec![
                "parse-feed".into(),
                format!("--source={source}").into(),
                format!("--max-memory-bytes={MAX_MEMORY_BYTES}").into(),
            ],
            timeout: TIMEOUT,
        })
    }

    pub fn parse(&self, body: &str) -> Result<Vec<Item>> {
        let mut child = Command::new(&self.program)
            .args(&self.args)
            // It handles text from outside and needs none of the credentials.
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("starting the feed parser")?;
        let result = self.exchange(&mut child, body);
        // Already gone in the normal case; never leave it behind in the others.
        let _ = child.kill();
        let _ = child.wait();
        result
    }

    /// Send the feed, read the items. stdin, stdout and stderr each get a thread, so that
    /// no full pipe can block the others or the timeout.
    fn exchange(&self, child: &mut Child, body: &str) -> Result<Vec<Item>> {
        let (Some(mut stdin), Some(stdout), Some(stderr)) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take())
        else {
            bail!("the feed parser has no pipes");
        };
        let (tx, rx) = mpsc::channel();
        std::thread::scope(|s| {
            // A parser that stops early closes the pipe; its exit status tells why.
            s.spawn(move || stdin.write_all(body.as_bytes()));
            s.spawn(move || {
                let output = BufReader::new(stdout.take(MAX_OUTPUT_BYTES));
                tx.send(serde_json::from_reader::<_, Vec<Item>>(output))
            });
            let errors = s.spawn(move || {
                let mut text = Vec::new();
                let _ = stderr.take(MAX_ERROR_BYTES).read_to_end(&mut text);
                String::from_utf8_lossy(&text).trim().to_string()
            });

            let items = rx.recv_timeout(self.timeout);
            if !matches!(items, Ok(Ok(_))) {
                // Timed out, or the output is of no use: unblocks the threads. A parser
                // that has already ended keeps its exit status.
                let _ = child.kill();
            }
            let status = child.wait().context("waiting for the feed parser")?;
            let errors = errors.join().unwrap_or_default();
            match items {
                Err(_) => Err(anyhow!(
                    "the feed parser took longer than {:?}",
                    self.timeout
                )),
                Ok(Ok(items)) if status.success() => Ok(items),
                // An early end of the output is explained by how the parser ended, below.
                Ok(Err(e)) if status.success() || !e.is_eof() => {
                    Err(e).context("reading the items from the feed parser")
                }
                // It says itself what is wrong with the feed.
                Ok(_) if status.code().is_some() && !errors.is_empty() => {
                    bail!("{}", truncate(&errors, MAX_ERROR_CHARS))
                }
                Ok(_) => Err(anyhow!(
                    "the feed parser stopped ({status}), it may use at most {} MB: {}",
                    MAX_MEMORY_BYTES / BYTES_PER_MIB,
                    truncate(&errors, MAX_ERROR_CHARS)
                )),
            }
        })
    }
}

/// On Linux the running binary itself, also when an upgrade has replaced the file since.
fn this_program() -> Result<OsString> {
    if cfg!(target_os = "linux") {
        return Ok("/proc/self/exe".into());
    }
    Ok(std::env::current_exe()
        .context("locating this binary")?
        .into())
}

#[cfg(test)]
mod tests;
