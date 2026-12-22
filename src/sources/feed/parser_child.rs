//! The other side of `ParserProcess`: the hidden `parse-feed` command.

use std::io::{Read, Write};

use anyhow::{Context, Result};

/// Read a feed from stdin and write its items as JSON to stdout.
pub fn run(source: &str) -> Result<()> {
    let mut body = String::new();
    std::io::stdin()
        .read_to_string(&mut body)
        .context("reading the feed from stdin")?;
    let items = super::parse(source, &body)?;
    // The items are what is needed from here on.
    drop(body);
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    serde_json::to_writer(&mut out, &items).context("writing the items")?;
    out.flush().context("writing the items")
}
