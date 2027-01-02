# vuln-watch

[日本語](README.ja.md)

## Table of Contents

- [Sources](#sources)
- [Rules](#rules)
  - [Installed packages](#installed-packages)
- [Reliability](#reliability)
- [Setup](#setup)
  - [Discord](#1-discord)
  - [Install](#2-install)
  - [Configure](#3-configure)
  - [Start](#4-start)
- [Usage](#usage)
- [Operations](#operations)
- [Development](#development)
  - [Releasing](#releasing)
- [License](#license)

Polls vulnerability sources every two minutes and sends a Discord DM when something affects you: an exploited CVE, an advisory for a package you depend on, or an Ubuntu patch for a package installed on the host. Everything else is batched into a daily digest.

Single Rust binary, run by a systemd timer. State is kept in SQLite.

```
systemd timer (2 min) ─▶ vuln-watch run
                           ├─ CISA KEV            exploited in the wild
                           ├─ GitHub Advisory DB  package advisories
                           ├─ CVE List            new CVE records
                           ├─ Ubuntu USN          patches, matched against dpkg
                           └─ RSS / Atom          oss-security, release feeds
                                  │
                         new items only (seen-set, ETag)
                                  │
                         rules ─┬─▶ urgent  → Discord DM
                                └─▶ digest  → daily at 08:00
```

## Sources

| Kind | Source | Latency |
|---|---|---|
| `kev` | [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | poll interval |
| `ghsa` | [GitHub Advisory Database](https://github.com/advisories) (reviewed) | poll interval |
| `cvelist` | [CVEProject/cvelistV5](https://github.com/CVEProject/cvelistV5) | ~7 min sync + poll interval |
| `usn` | [Ubuntu Security Notices](https://ubuntu.com/security/notices) (JSON API) | poll interval |
| `feed` | Any RSS/Atom feed, e.g. [oss-security](https://seclists.org/oss-sec/) | poll interval |
| `advisory` | Advisories written by a scheduled Claude research run, read from a GitHub branch ([details](#claude-advisories)) | research schedule + poll interval |

oss-security often carries a disclosure before a CVE record exists.

## Rules

| Condition | Result |
|---|---|
| Listed in CISA KEV | urgent |
| Installed package older than the fixed version in a USN | urgent |
| Kernel USN already installed, but the running kernel is older (reboot pending) | urgent |
| Strong watch match (package, product or title) with CVSS ≥ 7.0 or no score | urgent |
| Strong watch match with CVSS < 7.0 | digest |
| Watch term found only in the description | digest, flagged for review |
| USN for an installed package that is already patched | digest (or ignored) |
| No watch match, CVSS ≥ 9.0 | digest |
| Anything else | ignored |

- Watch entries with `urgent = false` only go to the digest.
- Keywords match whole words, and `-`, `/`, `.` and `_` are word boundaries, so `nginx` also matches `ingress-nginx` and `nginx-ui`. `exclude = ["ingress-nginx", "nginx-ui"]` on a watch entry blanks those terms out (whole-word, case-insensitive) of the product, package, title and description text before that entry's keywords are matched: `Kubernetes ingress-nginx` no longer matches `nginx`, while `nginx and ingress-nginx` still does. Exact `packages` matches are not affected. This also applies to advisories. `[rules] exclude_keywords` cannot do this, because it only applies to items that match no watch entry.
- When several watch entries match, the order in the config does not matter: a strong match from an `urgent = true` entry wins over a strong match from an `urgent = false` entry, which wins over a description-only match. The same applies to advisories below.
- The digest lists items that match a watch entry or an installed package first; items included only for their CVSS score follow under a separate heading.
- Many CVE records have no score when they are published; CISA adds it days later. Such a record is read again when the CVE List updates it, for 14 days. A score ≥ 9.0 that comes this way is listed only if CISA says that an exploit is public or in use (SSVC `Exploitation` is `poc` or `active`), because most of these CVEs are for software you do not watch. The other rows of the table apply as usual.
- Messages name the affected product when the title does not.
- Each notification shows which field and term matched.
- A CVE reported by several sources is notified once. If it later enters KEV, it is notified again.
- A feed post counts as being about a CVE only when its title names that CVE. A post that mentions a CVE only in its text is notified even if that CVE already was, because it may report a new problem, e.g. a bypass of the earlier fix. If the title names several CVEs, those count as notified with the post; if it names none, those in the text do (only the up to 8 shown in the message). Their CVE records are then not sent again.
- If a CVE was sent urgent without a fix (e.g. from a CVE record or oss-security) and a source later brings the fix in an item that is also urgent (e.g. a GHSA with a patched version, or the same GHSA updated with one), one follow-up "🩹 【修正版が公開・既報】" is sent with the fixed version. It is sent once per CVE, only within 30 days of the first message (sent by this version or later), and not for KEV items (they are notified again anyway). `[rules] remedy_followup = false` turns it off. With `require_remedy = true` the first message already has the fix, so nothing changes.
- Rejected CVEs and withdrawn GHSAs are skipped.
- On the first run each source records existing items without notifying.
- A source failing repeatedly triggers a warning; recovery is reported too.
- At most `max_urgent_per_run` urgent messages per run; the rest are sent in the same run as one compact list message (id, link, title, score, reason). Only if Discord rejects the list do those items go to the digest.

Thresholds, exclusions and the watch list are set in [`config.example.toml`](config.example.toml).

#### Only problems with a fix, no digest

Two `[rules]` switches turn vuln-watch into "tell me when there is a problem and something to do about it":

- `require_remedy = true`: an urgent item is sent only when a fix or mitigation is published: a GHSA with a patched version, a USN (unless this machine needs [Ubuntu Pro](#installed-packages) for the fix and does not have it), a KEV entry (its required action), or an advisory with actions or fixed versions. CVE records and plain feeds (oss-security, release feeds) carry no fix, so they no longer notify on their own. A CVE dropped this way is not marked as notified, so it is sent when USN or GHSA later brings the fix, or when the same advisory is updated with a patched version. Sources with `mode = "urgent"` are not affected.
- `digest = false`: items that would go to the digest are dropped, urgent items over `max_urgent_per_run` whose list message Discord rejects wait in the outbox for the next run, and a cvelist record given up after 48 hours is only logged. `vuln-watch digest` and the digest retry in `run` send nothing; items queued before the switch stay in the queue. Disable the digest timer too: `sudo systemctl disable --now vuln-watch-digest.timer`.

### Installed packages

With `[installed] enabled = true`, USN entries are compared with `/var/lib/dpkg/status` using dpkg version ordering. The file is re-read on every run, so a package counts as patched as soon as `apt upgrade` has run. The release codename is read from `/etc/os-release`. A USN for a package that is not installed is ignored, even if it matches the watch list.

Some fixes are published only for [Ubuntu Pro](https://ubuntu.com/pro) (`esm-apps` for universe packages, `esm-infra` for the rest once a release is past its standard support), and `apt upgrade` does nothing for them on a machine without it. Such a notice is still urgent, but its reason says `Ubuntu Pro の esm-apps でのみ修正` and it tells you to enable Pro or remove the package. Which of the two this machine uses is read from the apt sources in `/etc/apt` on every run; if it gets them another way (e.g. from a mirror), set `[installed] esm = "enabled"`, or `"disabled"` for the opposite. `vuln-watch doctor` shows the result.

If the file cannot be read, only the `usn` and `advisory` sources pause, because only they use it; the other sources and the sending of queued messages go on. A paused source counts as failed, so the "source failing" DM names it and the cause after `runtime.alert_after_failures` runs, and it catches up once the file is readable again. Text that is not UTF-8 in the file (e.g. a Latin-1 package description) does no harm.

A kernel fix only takes effect after a reboot. For a kernel USN whose packages are installed, the running kernel (`uname -r`, e.g. `6.8.0-145-generic`) is also compared: if its `linux-image-<release>` package is older than the fixed version for the same flavour, the notice is urgent with `再起動待ち` (reboot pending) instead of patched; if no fixed kernel image is installed yet, it is urgent as not applied (`未適用`). HWE and `virtual` metapackages count for the `generic` flavour. A running kernel that dpkg does not know (custom kernel, container) is not compared. `vuln-watch doctor` shows the running kernel it detected.

### Claude advisories

Some problems never get a CVE but still mean "update this now" for many products, e.g. compromised CA keys that Electron apps, Go binaries and `ca-certificates` must drop. A scheduled Claude research run writes such advisories, with the actions to take and their sources, as one TOML file each under `advisories/` of a GitHub branch (by default the `advisories` branch of this repository). `kind = "advisory"` reads that branch through the GitHub API; only files whose blob changed since the last run are downloaded, and `GITHUB_TOKEN` is used when set.

| Condition | Result |
|---|---|
| A `deb` package of the advisory is installed and older than its fixed version | urgent |
| Otherwise, severity `low` | digest |
| Only match is a watch entry with `urgent = false` | digest |
| Anything else, with or without a watch match | urgent |

- Advisories are few, and the default repository merges each one only after CI has checked its format, reference URLs, quotes and CVE ids, so they are urgent by default. Nobody reviews them by hand first. The reason shows the matching watch entry or installed package, if any.
- With `require_watch = true` on the source, only advisories that match a watch entry, or that list a `deb` package installed here and older than its fixed version, are notified. Others are ignored ("ウォッチ不一致"), also with `mode = "urgent"`. Matching advisories follow the table above. Default `false`: advisories are notified with or without a watch match.
- Advisories with `confidence = "unverified"`, or without a `primary` reference, are never urgent.
- Advisories past `expires`, and those with `status = "resolved"` or `"withdrawn"`, are skipped.
- An advisory file that cannot be read (invalid TOML, a string where a list is expected such as `actions = "..."`, an unknown key, ...) is sent as an urgent message "アドバイザリを読み込めませんでした: <file name>" with a link to the file and the error (to the digest if the source has `mode = "digest"`). Watches, `require_watch` and `require_remedy` do not apply. The same file content is reported once; a fixed file is read as usual.
- A new `revision` of an advisory is notified again; other edits are not.
- Every message is labelled `Claude 調査` with its confidence. Urgent messages list the actions and sources; digest lines show the actions and link to the advisory file, which lists the sources. Check the sources before acting.

## Reliability

- Urgent messages go into an outbox before cursors and ETags are committed. If Discord is unreachable, they are retried on the next run. A message Discord refuses as invalid is resent as plain text, so it cannot block the ones queued after it.
- Titles, descriptions, product names and other text from sources are shown as plain text: Markdown in them is escaped, so a crafted CVE or advisory cannot show a masked link (`[text](https://…)`) whose text hides its target. Item links are only `http`/`https` URLs without credentials; an item without one is shown without a link, and a link too long for the message is left out rather than cut.
- The digest removes items from its queue as each message is sent, so a failure part way never resends what was already delivered. If the digest fails, the next `run` (at least 5 minutes later) resends the remaining items with a "（再送）" header; a failed retry is only logged and does not hold up urgent messages.
- Only one `run` works at a time. A manual `sudo vuln-watch run` started while the timer's run is in progress is skipped (exit code 0, one line on stderr), so the same urgent message is never sent twice. A run killed by the unit timeout blocks later runs for at most 6 minutes.
- A run that was killed (out of memory, unit timeout, crash, reboot) cannot report it, so the next one does: it first sends the messages left in the outbox, then a DM that names the source the run stopped at, and reads that source after all others until a run gets past it. The kill counts as a failure of that source, so one that kills every run is also reported after `alert_after_failures`. Runs that never start are not noticed this way; set `HEARTBEAT_URL` for that.
- If `config.toml` does not load (a typo, an unknown option, a file the service cannot read), no source is read and nothing else is sent. The run then sends one DM with the reason, one more for each different reason, and one when the config loads again. The recipient comes from `/etc/vuln-watch/env`, from the parts of `config.toml` that can be read, or else from the last config that loaded. Without a usable bot token or webhook URL the reason is only in the log; `HEARTBEAT_URL` covers that case too.
- GitHub advisories are read in `updated` order and paged back to the last position, so advisories reviewed long after publication are not missed. A catch-up walk stops after 20 pages (2,000 advisories, e.g. after long downtime or a bulk update by GitHub); the range it could not reach is then read on later runs, oldest first, up to 5 pages per run while more than 30 API requests remain in the rate-limit window (so polling keeps working without `GITHUB_TOKEN`), and goes through the usual rules and de-duplication. `vuln-watch doctor` warns while such a range is still unread.
- New CVE ids are queued and processed in batches of `cvelist_max_records`. A missed sync (detected from elapsed time, or from commit history when `GITHUB_TOKEN` is set) is filled from `deltaLog.json`, which covers about 30 days. If that file cannot be read, the source falls back to `delta.json` and logs a warning that CVEs from the missed syncs may be skipped. A CVE record that fails to download is retried on every run; it is given up only after 10 failed runs **and** 48 hours in the queue, and is then listed in the digest with "レコード取得に失敗（48時間）" and a cve.org link instead of being dropped silently. When every record download in a run fails (other than HTTP 404), the source counts as failed, so the usual source failure alert fires; the queued ids are kept. Records that keep failing are tried after the other queued ones, so they never hold back newer CVEs. Records that are [read again for their score](#rules) get only the room that new CVEs leave in the batch; one that fails is retried in the same way, but never counts as a failure of the source and is not listed when it is given up.
- USN is paged back to the last seen notice.
- Plain RSS feeds only expose their latest entries; long downtime can drop items from those feeds. Set `HEARTBEAT_URL` to be alerted when runs stop.
- A response larger than its limit (4 MB for a feed, 8 MB for the KEV catalog, an API page, a CVE record or an advisory file, 64 MB for `deltaLog.json`) counts as a failure of that source or record, so one oversized feed does not use up the memory of the whole run.
- Feeds are parsed in a separate process that may use at most 128 MB of memory and 30 seconds, and that does not get the credentials. A feed that needs more counts as a failure of that source, and the run goes on.
- A source that fails is reported after `alert_after_failures` failures in a row. A source whose fetches succeed but return nothing new for `stale_after_hours` (per `[[source]]`; default `cvelist` 12, `ghsa` 72, `usn` 168, `kev` 720, `feed` / `advisory` 0 = off) is reported once with "新しい項目がありません", and again with "新しい項目が届きました" when new items arrive. This catches a source that breaks silently, such as an API field rename or a feed that moved. The USN `notices` field and the cvelist delta `new` field are required, so a format change there fails loudly instead of reading as empty.

## Setup

### 1. Discord

DM delivery (default):

1. Create an application in the [Discord Developer Portal](https://discord.com/developers/applications). Under **Bot**, reset and copy the token.
2. Under **OAuth2 → URL Generator**, select the `bot` scope (no permissions) and invite the bot to a server you are in. Bots can only DM users they share a server with.
3. Enable Developer Mode in Discord, right-click your name and copy your user ID.

Channel delivery: set `discord.mode = "webhook"` and `DISCORD_WEBHOOK_URL`.

### 2. Install

On x86_64 / aarch64 Linux with systemd (glibc 2.35 or later, e.g. Ubuntu 22.04+, Debian 12+):

```bash
curl -fsSL https://raw.githubusercontent.com/Matuyuhi/vuln-watch/main/install.sh | sudo bash
```

This downloads the latest [release](https://github.com/Matuyuhi/vuln-watch/releases) for the machine, checks it against `SHA256SUMS`, and installs `/usr/local/bin/vuln-watch`, the systemd units, and `/etc/vuln-watch/{config.toml,env}` if they do not exist yet. To pick a version, append `-s -- --version 1.2.0` to `bash`.

<details>
<summary>Manual install from a release archive</summary>

```bash
VERSION=1.2.0                                   # see the releases page
NAME=vuln-watch-v$VERSION-$(uname -m)-unknown-linux-gnu
curl -fsSLO https://github.com/Matuyuhi/vuln-watch/releases/download/v$VERSION/$NAME.tar.gz
curl -fsSLO https://github.com/Matuyuhi/vuln-watch/releases/download/v$VERSION/SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify $NAME.tar.gz --repo Matuyuhi/vuln-watch   # optional, build provenance
tar -xzf $NAME.tar.gz
sudo ./$NAME/deploy/install.sh
```

</details>

<details>
<summary>Build from source</summary>

Requires Rust 1.89 or newer (`rust-version` in `Cargo.toml`; check with `rustc --version`, update with `rustup update`).

```bash
git clone https://github.com/Matuyuhi/vuln-watch.git
cd vuln-watch
sudo ./deploy/install.sh
```

</details>

### 3. Configure

`/etc/vuln-watch/env` (mode 600):

| Variable | |
|---|---|
| `DISCORD_BOT_TOKEN` | required for DM delivery |
| `DISCORD_USER_ID` | recipient; overrides `discord.user_id` |
| `DISCORD_WEBHOOK_URL` | required for webhook delivery. Must be `https://discord.com/api/webhooks/…` (also `discordapp.com`, `ptb.` / `canary.discord.com`, `/api/v<N>/webhooks/…`, a `?thread_id=` query); anything else (e.g. `http://`) is refused at startup and by `doctor` |
| `GITHUB_TOKEN` | recommended; a fine-grained token with no permissions is enough. Raises the API limit from 60 to 5,000 requests/hour and reads the CVE List through the API instead of the CDN (up to 5 min faster). Only sent to `https://api.github.com`: a `ghsa` / `advisory` `url` (or a `next` page link) on another host is read without it, with one warning per run. |
| `HEARTBEAT_URL` | optional; pinged after every successful run (e.g. healthchecks.io). Must start with `https://`; otherwise it is not pinged and a warning is logged. Set it here, not as `runtime.heartbeat_url` in `config.toml`: that file is readable by every local user, and anyone who knows the URL can keep the heartbeat green while vuln-watch is down. `runtime.heartbeat_url` still works (it must also be `https://`), but `run` logs a warning and `doctor` warns about it. |

`/etc/vuln-watch/config.toml`: adjust the watch list and sources. The watch list can also be edited with `vuln-watch watch` (see [Usage](#usage)). A source `url` must start with `https://` (only `kind = "feed"` may use `http://`).

### 4. Start

```bash
sudo vuln-watch doctor

sudo vuln-watch test-notify

sudo systemctl enable --now vuln-watch-run.timer vuln-watch-digest.timer
sudo journalctl -u 'vuln-watch@*' -f
```

The digest time is set in `deploy/systemd/vuln-watch-digest.timer` (08:00 Asia/Tokyo).

## Usage

```
vuln-watch [--config PATH] [--state-dir DIR] <COMMAND>

  run [--dry-run] [--limit N] [--strict]   poll all sources once
  digest [--dry-run]                       send the queued digest
  test-notify                              send a test message
  check-config                             validate config and credentials
  doctor [--offline]                       diagnose the installation (as root)
  explain ID [--offline]                   what vuln-watch knows and decides for a CVE / GHSA id
  upgrade [--check] [--version V] [--pre]  update to the latest release (as root)
  watch list                               show the watch list
  watch add NAME [-k WORD] [-p PKG]...     add a watch entry (as root)
  watch edit NAME [-k ...] [--rm-keyword ...]  change a watch entry (as root)
  watch remove NAME                        remove a watch entry (as root)
```

`--state-dir` defaults to `$STATE_DIRECTORY` (`/var/lib/vuln-watch` under systemd).

On an installed host, `run`, `digest`, `test-notify` and `check-config` started from a shell run as the systemd service: with `sudo`, vuln-watch re-runs itself through `systemd-run` with the settings of `vuln-watch@.service`, so it gets the credentials from `/etc/vuln-watch/env` and shares state with the timers, while the output and exit code stay in your terminal (`sudo vuln-watch digest`, `sudo vuln-watch run --strict`). Without `sudo` they stop with a hint, except `run --dry-run`, which needs neither. Pass `--state-dir` to run locally against a separate state directory instead.

To change the settings of the service (a proxy, `MemoryMax`, …), use `sudo systemctl edit vuln-watch@.service`. The timers and the commands above both apply such a drop-in, and it survives `upgrade`, which overwrites the unit file itself. `sudo systemctl edit vuln-watch@run.service` changes only `run` (and `check-config`); its `override.conf` replaces the one of `vuln-watch@.service` for them.

`vuln-watch watch` edits the `[[watch]]` entries of config.toml in place, keeping comments and formatting, and writes nothing unless the result passes the same validation as the service (unknown sources, empty values, duplicate names are rejected; repeated or very short keywords get a warning). `add` / `edit` take `-k/--keyword`, `-p/--package`, `-s/--source`, `--exclude` (repeatable) and `--urgent` / `--no-urgent`; `edit` also takes `--rm-keyword`, `--rm-package`, `--rm-source` and `--rm-exclude`. Names match case-insensitively. `--dry-run` prints the result without writing; otherwise the previous file is kept as `config.toml.bak`. Changes apply from the next timer run, no restart needed. `watch list` and `--dry-run` work without `sudo`.

```bash
sudo vuln-watch watch add PHP -k php -p php/php-src
sudo vuln-watch watch edit php -k laravel --no-urgent
sudo vuln-watch watch edit nginx --exclude ingress-nginx --exclude nginx-ui
sudo vuln-watch watch remove PHP
```

`--dry-run` prints decisions instead of sending and keeps no state:

```bash
cargo run -- --config config.example.toml run --dry-run --limit 5
```

Set `installed.enabled = false` on machines without dpkg.

## Operations

- **Diagnose**: `sudo vuln-watch doctor` checks the installation and prints ok / warn / FAIL per item: a stale `vuln-watch` earlier on PATH, a newer release, a config that no longer parses or that the service cannot read (it does not run as root, and cannot see `/home`), missing or example credentials in `/etc/vuln-watch/env`, lines in it that systemd ignores or that vuln-watch does not read, and its permissions, a heartbeat URL that is not `https://` or is set in the world-readable `config.toml`, unit files and `daemon-reload`, whether the timers are enabled and the last run succeeded, sources failing repeatedly, when each source last returned something new (warning when it is over `stale_after_hours`), undelivered urgent messages, and leftovers of an interrupted upgrade. It sends nothing to Discord and exits with 1 when something fails; `--offline` skips the release check. Run it after installing or upgrading.
- **Why (no) DM?**: `sudo vuln-watch explain CVE-2026-12345` (or a `GHSA-xxxx-xxxx-xxxx` id, any case) shows, in three parts: the state — which sources have seen the id (also when held back by `require_remedy`), the level and time recorded in `alerted` (also `#kev`; `Digest` is recorded when the item is queued, not when the digest is delivered), and whether it waits in the outbox, the digest queue or `pending` (cvelist records still to fetch, with failed attempts); the current data — the CVE record from cvelistV5 and the GitHub advisories for the CVE, of each `type` the enabled ghsa sources read (or the GHSA advisory), with the fields the rules use (title, products, packages, CVSS, KEV, remedy); and the decision with the current config — level and reason (as a DM or digest line shows it) for each enabled source of that kind, with `[installed]` applied, plus the best watch match or "no watch match" (or that the source drops it by `ignore_title_prefixes`). A GHSA advisory is decided only for the ghsa sources whose `url` can list it (its `type` and `ecosystem` filters are checked; other filters are named as not checked). The state includes the related ids found in the current data (the GHSA ids of a CVE, the CVE of a GHSA id). It is read-only: state.db is opened read-only like `doctor`, nothing is sent and nothing is stored. Without `sudo` the state is not readable and only the other two parts are shown; `--offline` shows only the state. A record or advisory that does not exist yet is reported as "not found at the source". `GITHUB_TOKEN` is used only if it is set in your shell environment, and only for `https://api.github.com`; without it the GitHub API allows 60 requests per hour.
- **Update**: `sudo vuln-watch upgrade` installs the latest release the same way as `install.sh` (`--check` only reports, `--version 1.2.0` picks a version, `--pre` includes pre-releases). A version that cannot load your current `config.toml` is not installed, e.g. an older one that does not know an option you use; `--force` installs it anyway. Config and state are kept; check [CHANGELOG.md](CHANGELOG.md) for changes to `config.example.toml`. From source: `git pull && sudo ./deploy/install.sh`.
- **Sandbox**: the unit uses `DynamicUser`, `ProtectSystem=strict` and a syscall filter; the process can only make outbound connections and write its state directory.
- **Uninstall**:

  ```bash
  sudo systemctl disable --now vuln-watch-run.timer vuln-watch-digest.timer
  sudo rm /etc/systemd/system/vuln-watch* /usr/local/bin/vuln-watch
  sudo rm -r /etc/vuln-watch /var/lib/private/vuln-watch
  ```

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo deny check
```

CI workflows:

- [CI](.github/workflows/ci.yml): fmt, clippy, tests.
- [Live smoke test](.github/workflows/smoke.yml): weekly dry run against the real sources, to catch upstream format changes.
- [Dependencies](.github/workflows/deps.yml): daily [cargo-deny](deny.toml) check (RustSec, licenses, banned crates, sources). Dependabot opens update PRs weekly.
- [CodeQL](.github/workflows/codeql.yml): static analysis of the Rust code and the workflows on every push and PR, plus weekly. Results are under *Security → Code scanning*.
- [Release](.github/workflows/release.yml): cuts and publishes a release (see below).

### Releasing

Releases are made entirely from GitHub Actions.

1. List the changes under `## [Unreleased]` in [CHANGELOG.md](CHANGELOG.md) as they are merged.
2. Open *Actions → Release → Run workflow* on `main` and enter the version (e.g. `0.2.0`). Versions with a suffix such as `0.2.0-rc.1` are published as pre-releases.
3. The workflow bumps `Cargo.toml`/`Cargo.lock`, dates the changelog, runs fmt/clippy/tests, pushes a `release: v0.2.0` commit to `main` with the `v0.2.0` tag, builds and smoke-tests the x86_64 and aarch64 binaries, and publishes the archives with `SHA256SUMS`, a build provenance attestation, and the changelog section as release notes.

Check *dry run* to do everything except pushing and publishing; the archives are attached to the run as artifacts. Dry runs also work on branches other than `main`.

If `main` is protected, allow GitHub Actions to push to it (add it to the bypass list of the ruleset), or the push step fails.

## License

[MIT](LICENSE)
