//! The Ubuntu Pro (ESM) pockets in the apt sources of this machine. `pro attach` writes
//! one file per service there and `pro disable` removes it; both are world-readable,
//! unlike the token in apt's auth.conf.d.

use std::collections::{BTreeSet, HashMap};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

/// Serves every pocket under its own path: `https://esm.ubuntu.com/apps/ubuntu`.
const ESM_HOST: &str = "esm.ubuntu.com";

/// The values that apt reads as "no".
const APT_NO: [&str; 6] = ["no", "false", "without", "off", "disable", "0"];

/// Pocket names as Ubuntu Security Notices write them, e.g. "esm-apps".
pub fn esm_pockets(apt_dir: &Path) -> BTreeSet<String> {
    let mut pockets = pockets_in_list(&read(&apt_dir.join("sources.list")));
    for path in parts(&apt_dir.join("sources.list.d")) {
        match path.extension().and_then(|e| e.to_str()) {
            Some("list") => pockets.extend(pockets_in_list(&read(&path))),
            Some("sources") => pockets.extend(pockets_in_deb822(&read(&path))),
            _ => {}
        }
    }
    pockets
}

fn parts(dir: &Path) -> Vec<PathBuf> {
    match std::fs::read_dir(dir) {
        Ok(entries) => entries.flatten().map(|e| e.path()).collect(),
        Err(e) => {
            warn_unless_missing(dir, &e);
            Vec::new()
        }
    }
}

fn read(path: &Path) -> String {
    match std::fs::read(path) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(e) => {
            warn_unless_missing(path, &e);
            String::new()
        }
    }
}

fn warn_unless_missing(path: &Path, e: &std::io::Error) {
    if e.kind() != ErrorKind::NotFound {
        tracing::warn!("reading apt sources {}: {e}", path.display());
    }
}

/// One-line format: `deb [options] uri suite components`.
fn pockets_in_list(text: &str) -> BTreeSet<String> {
    text.lines()
        .map(|line| line.split('#').next().unwrap_or_default())
        .filter(|line| line.split_whitespace().next() == Some("deb"))
        .flat_map(str::split_whitespace)
        .filter_map(esm_pocket)
        .collect()
}

/// deb822 format: stanzas of `Field: value`, divided by empty lines.
fn pockets_in_deb822(text: &str) -> BTreeSet<String> {
    let mut pockets = BTreeSet::new();
    let mut stanza = HashMap::new();
    let mut field = String::new();
    for line in text.lines().chain([""]) {
        if line.trim().is_empty() {
            if is_used_for_packages(&stanza) {
                pockets.extend(words(&stanza, "uris").filter_map(esm_pocket));
            }
            stanza.clear();
        } else if line.starts_with('#') {
            continue;
        } else if line.starts_with([' ', '\t']) {
            // Continues the value of the field above.
            let value: &mut String = stanza.entry(field.clone()).or_default();
            value.push_str(line);
        } else if let Some((name, value)) = line.split_once(':') {
            field = name.trim().to_ascii_lowercase();
            stanza.insert(field.clone(), value.to_string());
        }
    }
    pockets
}

fn is_used_for_packages(stanza: &HashMap<String, String>) -> bool {
    let disabled =
        words(stanza, "enabled").any(|value| APT_NO.contains(&value.to_ascii_lowercase().as_str()));
    !disabled && words(stanza, "types").any(|kind| kind == "deb")
}

fn words<'a>(stanza: &'a HashMap<String, String>, field: &str) -> impl Iterator<Item = &'a str> {
    stanza
        .get(field)
        .into_iter()
        .flat_map(|value| value.split_whitespace())
}

/// "esm-apps" for `https://esm.ubuntu.com/apps/ubuntu`; None for any other repository.
fn esm_pocket(uri: &str) -> Option<String> {
    let (_, address) = uri.split_once("://")?;
    let (host, path) = address.split_once('/')?;
    let service = path.split('/').next().filter(|s| !s.is_empty())?;
    (host == ESM_HOST).then(|| format!("esm-{service}"))
}

#[cfg(test)]
mod tests;
