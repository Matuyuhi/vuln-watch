//! dpkg does not check the encoding of control fields, so its status file can hold bytes
//! that are not UTF-8 (#116).

use std::path::PathBuf;

use super::*;

/// "é" in Latin-1; not valid UTF-8 on its own.
const LATIN1_E_ACUTE: &[u8] = b"\xE9";

/// A status file on disk, removed when dropped.
struct StatusFile(PathBuf);

impl StatusFile {
    fn new(test: &str, content: &[u8]) -> Self {
        let name = format!("vuln-watch-{test}-{}", std::process::id());
        let path = std::env::temp_dir().join(name);
        std::fs::write(&path, content).unwrap();
        Self(path)
    }

    fn load(&self) -> Result<Installed> {
        Installed::load(&InstalledConfig {
            enabled: true,
            dpkg_status: self.0.display().to_string(),
            release: Some("noble".into()),
            ..InstalledConfig::default()
        })
    }
}

impl Drop for StatusFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn paragraph(package: &[u8], version: &[u8], maintainer: &[u8]) -> Vec<u8> {
    [
        b"Package: ",
        package,
        b"\nStatus: install ok installed\nMaintainer: Ren",
        maintainer,
        b"\nVersion: ",
        version,
        b"\nDescription: caf",
        maintainer,
        b"\n\n",
    ]
    .concat()
}

#[test]
fn bad_bytes_in_free_text_fields_do_not_matter() {
    let content = [
        paragraph(b"latin1-agent", b"1.0", LATIN1_E_ACUTE),
        paragraph(b"nginx", b"1.24.0-2ubuntu7.5", b"e"),
    ]
    .concat();
    let installed = StatusFile::new("free-text", &content).load().unwrap();

    assert_eq!(installed.package_count(), 2);
    assert_eq!(installed.version("latin1-agent"), Some("1.0"));
    assert_eq!(installed.version("nginx"), Some("1.24.0-2ubuntu7.5"));
}

#[test]
fn packages_with_a_damaged_name_or_version_are_skipped() {
    let content = [
        paragraph(b"bad\xE9name", b"1.0", b"e"),
        paragraph(b"badversion", b"1.0\xE9", b"e"),
        paragraph(b"nginx", b"1.24.0-2ubuntu7.5", b"e"),
    ]
    .concat();
    let installed = StatusFile::new("name-version", &content).load().unwrap();

    assert_eq!(installed.package_count(), 1);
    assert_eq!(installed.version("nginx"), Some("1.24.0-2ubuntu7.5"));
}
