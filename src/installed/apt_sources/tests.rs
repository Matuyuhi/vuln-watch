use super::*;

/// As written by ubuntu-pro-client 38 on Ubuntu 24.04.
const PRO_SOURCES: &str = "\
# Written by ubuntu-pro-client
Types: deb
URIs: https://esm.ubuntu.com/apps/ubuntu
Suites: noble-apps-security noble-apps-updates
Components: main
Signed-By: /usr/share/keyrings/ubuntu-pro-esm-apps.gpg
";

/// As written by ubuntu-pro-client on Ubuntu 22.04 and older.
const PRO_LIST: &str = "\
deb https://esm.ubuntu.com/infra/ubuntu jammy-infra-security main
# deb-src https://esm.ubuntu.com/infra/ubuntu jammy-infra-security main
";

/// The archive that every Ubuntu machine has.
const ARCHIVE: &str = "\
Types: deb
URIs: http://archive.ubuntu.com/ubuntu/
Suites: noble noble-updates
Components: main universe
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
";

fn names(pockets: BTreeSet<String>) -> Vec<String> {
    pockets.into_iter().collect()
}

/// An apt configuration directory on disk, removed when dropped.
struct AptDir(PathBuf);

impl AptDir {
    fn new(test: &str, files: &[(&str, &str)]) -> Self {
        let name = format!("vuln-watch-apt-{test}-{}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        std::fs::create_dir_all(dir.join("sources.list.d")).unwrap();
        for (file, text) in files {
            std::fs::write(dir.join(file), text).unwrap();
        }
        Self(dir)
    }

    fn pockets(&self) -> Vec<String> {
        names(esm_pockets(&self.0))
    }
}

impl Drop for AptDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn finds_the_files_that_pro_writes() {
    let dir = AptDir::new(
        "pro",
        &[
            ("sources.list", "# moved to ubuntu.sources\n"),
            ("sources.list.d/ubuntu.sources", ARCHIVE),
            ("sources.list.d/ubuntu-esm-apps.sources", PRO_SOURCES),
            ("sources.list.d/ubuntu-esm-infra.list", PRO_LIST),
        ],
    );
    assert_eq!(dir.pockets(), ["esm-apps", "esm-infra"]);
}

#[test]
fn finds_a_line_in_sources_list() {
    let dir = AptDir::new("main", &[("sources.list", PRO_LIST)]);
    assert_eq!(dir.pockets(), ["esm-infra"]);
}

#[test]
fn a_machine_without_pro_has_none() {
    let dir = AptDir::new(
        "plain",
        &[
            ("sources.list.d/ubuntu.sources", ARCHIVE),
            // apt ignores other extensions.
            ("sources.list.d/ubuntu-esm-apps.sources.save", PRO_SOURCES),
        ],
    );
    assert!(dir.pockets().is_empty());
    assert!(esm_pockets(&dir.0.join("missing")).is_empty());
}

#[test]
fn ignores_lines_that_apt_does_not_use() {
    for text in [
        "# deb https://esm.ubuntu.com/apps/ubuntu noble-apps-security main",
        "deb-src https://esm.ubuntu.com/apps/ubuntu noble-apps-security main",
        "deb http://archive.ubuntu.com/ubuntu noble main # https://esm.ubuntu.com/apps/ubuntu",
        "deb https://example.com/esm.ubuntu.com/apps noble main",
    ] {
        assert!(pockets_in_list(text).is_empty(), "{text}");
    }
    let with_options =
        "deb [arch=amd64 signed-by=/k.gpg] https://esm.ubuntu.com/apps/ubuntu n main";
    assert_eq!(names(pockets_in_list(with_options)), ["esm-apps"]);
}

#[test]
fn ignores_stanzas_that_apt_does_not_use() {
    for stanza in [
        format!("Enabled: no\n{PRO_SOURCES}"),
        format!("{PRO_SOURCES}enabled: False\n"),
        PRO_SOURCES.replace("Types: deb", "Types: deb-src"),
        PRO_SOURCES.replace("URIs:", "# URIs:"),
    ] {
        assert!(pockets_in_deb822(&stanza).is_empty(), "{stanza}");
    }
    assert_eq!(
        names(pockets_in_deb822(&format!("Enabled: yes\n{PRO_SOURCES}"))),
        ["esm-apps"]
    );
}

#[test]
fn reads_every_stanza_and_values_over_several_lines() {
    let text = format!(
        "{ARCHIVE}\nTypes: deb deb-src\nURIs:\n https://esm.ubuntu.com/infra/ubuntu\n\
         # comment\n https://esm.ubuntu.com/apps/ubuntu/\nSuites: s\n\n\nEnabled: no\n{PRO_SOURCES}"
    );
    assert_eq!(names(pockets_in_deb822(&text)), ["esm-apps", "esm-infra"]);
}
