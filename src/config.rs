use std::collections::HashSet;
use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::Deserialize;

mod esm_setting;
pub mod load_error;

pub use esm_setting::EsmSetting;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub discord: DiscordConfig,
    #[serde(default)]
    pub rules: Rules,
    #[serde(default)]
    pub runtime: Runtime,
    #[serde(default)]
    pub installed: InstalledConfig,
    #[serde(default, rename = "watch")]
    pub watches: Vec<Watch>,
    #[serde(default, rename = "source")]
    pub sources: Vec<SourceConfig>,
}

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DeliveryMode {
    /// Direct message from a bot (needs DISCORD_BOT_TOKEN and user_id).
    #[default]
    Dm,
    /// Incoming webhook of a channel (needs DISCORD_WEBHOOK_URL).
    Webhook,
}

impl DeliveryMode {
    /// As written in the config.
    pub fn as_str(self) -> &'static str {
        match self {
            DeliveryMode::Dm => "dm",
            DeliveryMode::Webhook => "webhook",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        [DeliveryMode::Dm, DeliveryMode::Webhook]
            .into_iter()
            .find(|mode| mode.as_str() == name)
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscordConfig {
    #[serde(default)]
    pub mode: DeliveryMode,
    /// Discord user id to DM. Can be overridden by the DISCORD_USER_ID env var.
    pub user_id: Option<String>,
    /// Display name when sending through a webhook.
    pub username: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rules {
    /// Items in CISA KEV are always urgent.
    #[serde(default = "default_true")]
    pub kev_urgent: bool,
    /// A watch-list match is urgent when CVSS >= this (or when CVSS is unknown);
    /// otherwise it goes to the daily digest.
    #[serde(default = "default_watch_urgent_cvss")]
    pub watch_urgent_cvss: f32,
    /// Any item with CVSS >= this is urgent even without a watch-list match. Unset = disabled.
    #[serde(default)]
    pub urgent_cvss: Option<f32>,
    /// Any item with CVSS >= this goes to the digest. Unset = disabled.
    #[serde(default = "default_digest_cvss")]
    pub digest_cvss: Option<f32>,
    /// Items whose text contains any of these (case-insensitive, word match) are ignored
    /// unless they are in KEV or match the watch list.
    #[serde(default)]
    pub exclude_keywords: Vec<String>,
    /// false = items that would go to the digest are dropped, and urgent items over
    /// `max_urgent_per_run` whose list message Discord rejects wait for the next run instead.
    #[serde(default = "default_true")]
    pub digest: bool,
    /// true = urgent only when a fix or mitigation is published; the rest is dropped and
    /// reported when a source with the fix (USN, GHSA, ...) brings the same CVE again.
    /// Sources with `mode = "urgent"` are not affected.
    #[serde(default)]
    pub require_remedy: bool,
    /// true = when a CVE already sent urgent without a fix later arrives urgent with one
    /// (e.g. a GHSA with a patched version), send one "fix available" follow-up.
    #[serde(default = "default_true")]
    pub remedy_followup: bool,
}

impl Default for Rules {
    fn default() -> Self {
        Self {
            kev_urgent: true,
            watch_urgent_cvss: default_watch_urgent_cvss(),
            urgent_cvss: None,
            digest_cvss: default_digest_cvss(),
            exclude_keywords: Vec::new(),
            digest: true,
            require_remedy: false,
            remedy_followup: true,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Runtime {
    /// Maximum individual urgent messages per run; the rest go out as list messages.
    #[serde(default = "default_max_urgent")]
    pub max_urgent_per_run: usize,
    /// Send a warning after this many consecutive failures of one source.
    #[serde(default = "default_alert_after")]
    pub alert_after_failures: u32,
    #[serde(default = "default_timeout")]
    pub http_timeout_secs: u64,
    /// Pinged after every successful run (e.g. healthchecks.io). HEARTBEAT_URL env overrides.
    #[serde(default)]
    pub heartbeat_url: Option<String>,
    /// Send a digest message even when there is nothing to report.
    #[serde(default)]
    pub digest_send_empty: bool,
    /// Upper bound of CVE records fetched per run from the CVE List.
    #[serde(default = "default_cvelist_max")]
    pub cvelist_max_records: usize,
}

impl Default for Runtime {
    fn default() -> Self {
        Self {
            max_urgent_per_run: default_max_urgent(),
            alert_after_failures: default_alert_after(),
            http_timeout_secs: default_timeout(),
            heartbeat_url: None,
            digest_send_empty: false,
            cvelist_max_records: default_cvelist_max(),
        }
    }
}

/// What to do with a notice whose packages are installed but already at the fixed version.
#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AlreadyFixed {
    #[default]
    Digest,
    Ignore,
}

/// Match Ubuntu Security Notices against the packages installed on this machine.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstalledConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_dpkg_status")]
    pub dpkg_status: String,
    #[serde(default = "default_os_release")]
    pub os_release: String,
    /// Ubuntu codename such as "noble". Default: read from os_release.
    #[serde(default)]
    pub release: Option<String>,
    #[serde(default)]
    pub already_fixed: AlreadyFixed,
    /// Whether fixes in the Ubuntu Pro (ESM) pockets can be installed here.
    #[serde(default)]
    pub esm: EsmSetting,
}

impl Default for InstalledConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            dpkg_status: default_dpkg_status(),
            os_release: default_os_release(),
            release: None,
            already_fixed: AlreadyFixed::Digest,
            esm: EsmSetting::Auto,
        }
    }
}

fn default_dpkg_status() -> String {
    "/var/lib/dpkg/status".into()
}
fn default_os_release() -> String {
    "/etc/os-release".into()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Watch {
    pub name: String,
    /// Words matched (case-insensitive, at word boundaries) against title, summary and products.
    /// Defaults to `[name]` when both `keywords` and `packages` are empty.
    #[serde(default)]
    pub keywords: Vec<String>,
    /// Exact package names (e.g. "com.squareup.okhttp3:okhttp", "tokio").
    #[serde(default)]
    pub packages: Vec<String>,
    /// Only apply to these source names (empty = all sources).
    #[serde(default)]
    pub sources: Vec<String>,
    /// false: matches only go to the digest (for noisy targets).
    #[serde(default = "default_true")]
    pub urgent: bool,
    /// Words blanked out (case-insensitive, at word boundaries) before this entry's keywords
    /// are matched, e.g. "ingress-nginx" for the nginx entry. Exact `packages` are not affected.
    #[serde(default)]
    pub exclude: Vec<String>,
}

impl Watch {
    pub fn applies_to(&self, source: &str) -> bool {
        self.sources.is_empty() || self.sources.iter().any(|s| s == source)
    }

    pub fn effective_keywords(&self) -> Vec<String> {
        if self.keywords.is_empty() && self.packages.is_empty() {
            vec![self.name.to_lowercase()]
        } else {
            self.keywords.iter().map(|k| k.to_lowercase()).collect()
        }
    }

    pub fn exclude_terms(&self) -> Vec<String> {
        self.exclude.iter().map(|e| e.to_lowercase()).collect()
    }
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SourceKind {
    Kev,
    Ghsa,
    Cvelist,
    Feed,
    /// Ubuntu Security Notices (JSON API, with per-release package versions).
    Usn,
    /// Advisories written by the scheduled Claude research, read from a GitHub repository.
    Advisory,
}

impl SourceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SourceKind::Kev => "kev",
            SourceKind::Ghsa => "ghsa",
            SourceKind::Cvelist => "cvelist",
            SourceKind::Feed => "feed",
            SourceKind::Usn => "usn",
            SourceKind::Advisory => "advisory",
        }
    }

    /// Whether decisions on items of this kind use the packages of `[installed]`.
    pub fn uses_installed(self) -> bool {
        match self {
            SourceKind::Usn | SourceKind::Advisory => true,
            SourceKind::Kev | SourceKind::Ghsa | SourceKind::Cvelist | SourceKind::Feed => false,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SourceMode {
    /// Apply the normal rules (KEV / watch list / CVSS).
    #[default]
    Filter,
    /// Every new entry is urgent.
    Urgent,
    /// Every new entry goes to the digest.
    Digest,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceConfig {
    pub kind: SourceKind,
    /// Unique name. Defaults to the kind.
    pub name: Option<String>,
    /// Feed URL (required for `feed`), or an override for other kinds.
    pub url: Option<String>,
    #[serde(default)]
    pub mode: SourceMode,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Drop entries whose title starts with any of these (case-insensitive), e.g. ["Re:"].
    #[serde(default)]
    pub ignore_title_prefixes: Vec<String>,
    /// `usn` only: Ubuntu codename to query. Default: installed.release / os-release.
    #[serde(default)]
    pub release: Option<String>,
    /// `advisory` only: branch of the repository to read. Default: "advisories".
    #[serde(default)]
    pub branch: Option<String>,
    /// `advisory` only: notify only advisories that match a `[[watch]]` entry (or a `deb`
    /// package installed here and older than its fix). Default: false (all advisories).
    #[serde(default)]
    pub require_watch: bool,
    /// Warn once when fetches succeed but nothing new arrived for this many hours.
    /// 0 = off. Default depends on the kind (see `default_stale_after_hours`).
    #[serde(default)]
    pub stale_after_hours: Option<u64>,
}

impl SourceConfig {
    pub fn name(&self) -> String {
        self.name
            .clone()
            .unwrap_or_else(|| self.kind.as_str().to_string())
    }

    /// 0 = staleness check off.
    pub fn stale_after_hours(&self) -> u64 {
        self.stale_after_hours
            .unwrap_or_else(|| default_stale_after_hours(self.kind))
    }
}

/// How long a source may go without new items before it looks broken. Feeds and
/// advisories can be quiet for weeks, so they are off unless set.
fn default_stale_after_hours(kind: SourceKind) -> u64 {
    match kind {
        SourceKind::Cvelist => 12,
        SourceKind::Ghsa => 72,
        SourceKind::Usn => 168,
        SourceKind::Kev => 720,
        SourceKind::Feed | SourceKind::Advisory => 0,
    }
}

fn default_true() -> bool {
    true
}
fn default_watch_urgent_cvss() -> f32 {
    7.0
}
fn default_digest_cvss() -> Option<f32> {
    Some(9.0)
}
fn default_max_urgent() -> usize {
    10
}
fn default_alert_after() -> u32 {
    5
}
fn default_timeout() -> u64 {
    30
}
fn default_cvelist_max() -> usize {
    300
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read config {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("invalid config {}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Self> {
        let mut cfg: Config = toml::from_str(text)?;
        if cfg.sources.is_empty() {
            cfg.sources = default_sources();
        }
        // Like an empty HEARTBEAT_URL, an empty value means "not set".
        if cfg
            .runtime
            .heartbeat_url
            .as_deref()
            .is_some_and(|u| u.trim().is_empty())
        {
            cfg.runtime.heartbeat_url = None;
        }
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<()> {
        let mut names = HashSet::new();
        for s in &self.sources {
            let name = s.name();
            if !names.insert(name.clone()) {
                bail!("duplicate source name `{name}` (set `name` to make it unique)");
            }
            if s.require_watch && s.kind != SourceKind::Advisory {
                bail!(
                    "source `{name}`: `require_watch` is only for kind = \"advisory\" \
                     (other sources already follow the watch list unless mode is set)"
                );
            }
            if s.kind == SourceKind::Feed && s.url.is_none() {
                bail!("source `{name}` (kind = \"feed\") needs `url`");
            }
            // Only feeds may be plain http: the other sources are HTTPS APIs, and ghsa /
            // advisory would send GITHUB_TOKEN to the first request.
            if let (false, Some(url)) = (s.kind == SourceKind::Feed, &s.url) {
                if !is_https(url) {
                    bail!("source `{name}`: `url` must start with https:// (got {url})");
                }
            }
        }
        // The heartbeat URL embeds a token: never echo it, only its scheme.
        if let Some(url) = &self.runtime.heartbeat_url {
            if !is_https(url) {
                bail!(
                    "runtime.heartbeat_url must start with https:// (got {}); \
                     set it as HEARTBEAT_URL in /etc/vuln-watch/env instead",
                    url_scheme(url)
                );
            }
        }
        for w in &self.watches {
            if w.name.trim().is_empty() {
                bail!("watch entry with empty name");
            }
            if w.exclude.iter().any(|e| e.trim().is_empty()) {
                bail!("watch `{}` has an empty `exclude` term", w.name);
            }
            for s in &w.sources {
                if !names.contains(s) {
                    bail!("watch `{}` refers to unknown source `{s}`", w.name);
                }
            }
        }
        Ok(())
    }
}

/// Whether `url` uses https (case-insensitive, leading whitespace ignored).
pub fn is_https(url: &str) -> bool {
    url.trim_start()
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
}

/// A printable description of the scheme of a secret URL, without any other part of it.
pub fn url_scheme(url: &str) -> String {
    match url.trim_start().split_once("://") {
        Some((scheme, _))
            if !scheme.is_empty()
                && scheme.len() <= 16
                && scheme
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c)) =>
        {
            format!("{}://", scheme.to_ascii_lowercase())
        }
        _ => "no scheme".to_string(),
    }
}

pub fn default_sources() -> Vec<SourceConfig> {
    [SourceKind::Kev, SourceKind::Ghsa, SourceKind::Cvelist]
        .into_iter()
        .map(|kind| SourceConfig {
            kind,
            name: None,
            url: None,
            mode: SourceMode::Filter,
            enabled: true,
            ignore_title_prefixes: Vec::new(),
            release: None,
            branch: None,
            require_watch: false,
            stale_after_hours: None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_minimal_config() {
        let cfg = Config::parse("").unwrap();
        assert_eq!(cfg.sources.len(), 3);
        assert!(cfg.rules.kev_urgent);
        assert_eq!(cfg.discord.mode, DeliveryMode::Dm);
    }

    #[test]
    fn require_watch_only_for_advisory() {
        let ok = "[[source]]\nkind = \"advisory\"\nrequire_watch = true\n";
        assert!(Config::parse(ok).unwrap().sources[0].require_watch);
        let bad = "[[source]]\nkind = \"ghsa\"\nrequire_watch = true\n";
        let err = Config::parse(bad).unwrap_err().to_string();
        assert!(err.contains("require_watch"), "{err}");
    }

    #[test]
    fn heartbeat_url_must_be_https_and_is_not_echoed() {
        let ok = "[runtime]\nheartbeat_url = \"https://hc-ping.com/secret-uuid\"\n";
        assert!(Config::parse(ok).unwrap().runtime.heartbeat_url.is_some());
        let upper = "[runtime]\nheartbeat_url = \"HTTPS://hc-ping.com/secret-uuid\"\n";
        assert!(Config::parse(upper).is_ok());
        let empty = "[runtime]\nheartbeat_url = \" \"\n";
        assert!(Config::parse(empty)
            .unwrap()
            .runtime
            .heartbeat_url
            .is_none());
        for (url, scheme) in [
            ("http://hc-ping.com/secret-uuid", "http://"),
            ("hc-ping.com/secret-uuid", "no scheme"),
            ("ftp://user:secret-uuid@host/", "ftp://"),
        ] {
            let text = format!("[runtime]\nheartbeat_url = \"{url}\"\n");
            let err = format!("{:#}", Config::parse(&text).unwrap_err());
            assert!(err.contains("heartbeat_url"), "{err}");
            assert!(err.contains(scheme), "{err}");
            assert!(!err.contains("secret-uuid"), "{err}");
            assert!(!err.contains("hc-ping.com"), "{err}");
        }
    }

    #[test]
    fn url_helpers() {
        assert!(is_https(" https://x/"));
        assert!(!is_https("http://x/"));
        assert!(!is_https("https:/x"));
        assert_eq!(url_scheme("HTTP://a/b"), "http://");
        assert_eq!(url_scheme("a/b://c"), "no scheme");
        assert_eq!(url_scheme(""), "no scheme");
    }

    #[test]
    fn rejects_non_https_url_except_for_feed() {
        for kind in ["ghsa", "advisory", "kev", "usn", "cvelist"] {
            let text =
                format!("[[source]]\nkind = \"{kind}\"\nurl = \"http://api.github.com/x\"\n");
            let err = Config::parse(&text).unwrap_err().to_string();
            assert!(err.contains("must start with https://"), "{kind}: {err}");
            let text = text.replace("http://", "https://");
            assert!(Config::parse(&text).is_ok(), "{kind}");
        }
        let feed = "[[source]]\nkind = \"feed\"\nurl = \"http://example.com/rss\"\n";
        assert!(Config::parse(feed).is_ok());
    }

    #[test]
    fn parses_example_config() {
        let text = include_str!("../config.example.toml");
        let cfg = Config::parse(text).unwrap();
        assert!(!cfg.watches.is_empty());
        assert!(cfg.sources.iter().any(|s| s.kind == SourceKind::Feed));
    }

    #[test]
    fn rejects_empty_watch_exclude() {
        let ok = "[[watch]]\nname = \"nginx\"\nexclude = [\"ingress-nginx\"]\n";
        assert_eq!(
            Config::parse(ok).unwrap().watches[0].exclude,
            ["ingress-nginx"]
        );
        let bad = "[[watch]]\nname = \"nginx\"\nexclude = [\" \"]\n";
        let err = Config::parse(bad).unwrap_err().to_string();
        assert!(err.contains("empty `exclude`"), "{err}");
    }

    #[test]
    fn rejects_feed_without_url() {
        let err = Config::parse("[[source]]\nkind = \"feed\"\nname = \"x\"\n").unwrap_err();
        assert!(format!("{err:#}").contains("needs `url`"));
    }

    #[test]
    fn rejects_duplicate_names() {
        let err =
            Config::parse("[[source]]\nkind = \"kev\"\n[[source]]\nkind = \"kev\"\n").unwrap_err();
        assert!(format!("{err:#}").contains("duplicate"));
    }

    #[test]
    fn stale_after_hours_defaults_by_kind_and_can_be_off() {
        let cfg = Config::parse(
            "[[source]]\nkind = \"cvelist\"\n\
             [[source]]\nkind = \"feed\"\nurl = \"https://example.com/rss\"\n\
             [[source]]\nkind = \"kev\"\nstale_after_hours = 0\n\
             [[source]]\nkind = \"usn\"\nstale_after_hours = 24\n",
        )
        .unwrap();
        let hours: Vec<u64> = cfg.sources.iter().map(|s| s.stale_after_hours()).collect();
        assert_eq!(hours, [12, 0, 0, 24]);
        let defaults = Config::parse("").unwrap();
        let hours: Vec<u64> = defaults
            .sources
            .iter()
            .map(|s| s.stale_after_hours())
            .collect();
        assert_eq!(hours, [720, 72, 12]);
    }

    #[test]
    fn watch_defaults_to_name() {
        let w = Watch {
            name: "Nginx".into(),
            keywords: vec![],
            packages: vec![],
            sources: vec![],
            urgent: true,
            exclude: vec![],
        };
        assert_eq!(w.effective_keywords(), vec!["nginx"]);
        assert!(w.applies_to("anything"));
    }
}
