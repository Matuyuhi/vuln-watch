# AGENTS.md

This file provides guidance to coding agents (Claude Code, Codex, etc.) when working with code in this repository.

## Commands

CI (`.github/workflows/ci.yml`) runs exactly these; all must pass:

```bash
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo deny check            # daily in deps.yml: RustSec, licenses, banned crates
```

- Single test: `cargo test <name_substring>` (e.g. `cargo test strong_match_wins_over_earlier_weak_match`). Tests are `#[cfg(test)] mod tests` per module, inline or one file per topic in `src/<module>/tests/`; `tests/` holds only what needs the real binary as a process.
- Local end-to-end without sending or persisting anything: `cargo run -- --config config.example.toml run --dry-run --limit 5`. This hits the real sources over the network. Set `installed.enabled = false` on machines without dpkg (e.g. macOS).
- When `/etc/vuln-watch/env` exists, systemd is running and `--state-dir` is the default, `run` / `digest` / `test-notify` / `check-config` re-run themselves under `systemd-run` with the [Service] settings of `vuln-watch@.service` and its drop-ins (`src/delegate.rs`); they need root, except `run --dry-run`. Never open the production state.db as root: files it creates would be unwritable for the DynamicUser.

## Architecture

Single synchronous binary (blocking `reqwest`, no async runtime) invoked every 2 minutes by a systemd timer; each invocation is one pass, all state in SQLite (`src/db.rs`).

Flow of `run` (`src/app.rs`):

1. `sources::fetch` dispatches on `SourceKind` to `src/sources/{kev,ghsa,cvelist,usn,feed}.rs`. Each returns `Fetched { items, commit }`: normalized `model::Item`s plus kv pairs (cursors, ETags) that must only be persisted after the items are handled.
2. First run of a source (`init:<name>` kv missing) is a bootstrap: items are marked seen and nothing is notified.
3. Each unseen item goes through `rules::evaluate_with` → `Decision { level: Ignore | Digest | Urgent, reason }`.
4. Urgent items are written to the `outbox` table, digest items to `digest_queue`; then `fetched.commit` is written. `flush_outbox` sends urgent messages afterwards (capped by `max_urgent_per_run`, overflow to digest). This ordering is the delivery guarantee — don't commit cursors before enqueueing.
5. The run's current stage (a source name) is kept in kv `run:stage` and removed when the run ends; one found by the next run means the previous one was killed (`src/app/killed_run.rs`).
6. Per-source failure counters (`fail:<name>`, `failalert:<name>` kv) drive the "source failing / recovered" messages.

When `Config::load` fails, `main.rs` never gets to `app::run`; `src/app/broken_config.rs` then sends the reason, to the target `src/app/fallback_delivery.rs` finds. The reason must not quote the file (`src/config/load_error.rs`): it can hold secrets.

De-duplication keys (`src/model.rs`): `dedupe_key` is the CVE id when known, otherwise `source:id`; `alert_key` adds `#kev` so a CVE that later enters KEV is notified again. A feed post gets a `cve` only from its title (`src/sources/feed/post_cves.rs`); the CVEs it reports otherwise go to `covered_cves` and are recorded as notified with it. The `alerted` table stores the highest level already sent per key.

`pending` table holds discovered-but-unprocessed work (e.g. CVE ids from cvelist awaiting record fetch, processed in batches of `cvelist_max_records`).

Other modules:

- `config.rs` — TOML schema; `config.example.toml` is the reference and is what the smoke test runs against.
- `sources/feed/` — `run` parses feeds by starting itself as `vuln-watch parse-feed` (hidden command) with a limit on memory (`memory_limit.rs`, the global allocator) and time.
- `installed.rs` — parses `/var/lib/dpkg/status` and `/etc/os-release`, dpkg version ordering for USN matching. Re-read every run. `installed/` reads from `/etc/apt` which Ubuntu Pro (ESM) pockets the machine uses; `rules/pro_only_fixes.rs` changes the reason and the action when a fix is only there.
- `discord.rs` — message formatting and delivery (bot DM or webhook). User-facing message text is Japanese.
- `doctor.rs` / `upgrade.rs` — run without loading the config (handled before `Config::load` in `main.rs`) so they work when the config is broken. `doctor` reads the config as the service does, too (`doctor/service_config.rs`, `delegate/probe.rs`). `upgrade` mirrors `install.sh` (release download + `SHA256SUMS` check).
- `deploy/` — systemd units (`vuln-watch@.service` is a template: `vuln-watch@run`, `@digest`, `@test-notify`), `install.sh` for source installs. Root `install.sh` is the curl installer for releases.

## Conventions

- User-facing changes update `README.md`, `README.ja.md` (keep both in sync) and `CHANGELOG.md` under `## [Unreleased]` in the same change.
- Commit messages: Conventional Commits (`feat:`, `fix:`, `feat(doctor):`, `docs:`).
- Releases are cut only via the Release workflow (Actions → Release → Run workflow); it bumps the version (`scripts/bump-version.sh`), dates the changelog and tags. Don't bump `Cargo.toml` versions by hand.
- Always add entries under `## [Unreleased]`, also between a pre-release and the final release; never edit a released section. The final release folds its pre-release sections (`X.Y.Z-rc.*`) into `## [X.Y.Z]` by category (`scripts/changelog-release.py`, tested with `--self-test` in CI).
- The weekly smoke workflow parses `[source]`-prefixed lines from `run --dry-run` stdout; keep that output format stable.

## Working with coding agents

- Write reports to the owner in Japanese. A pull request has a Japanese title (after the `fix:` or `docs:` prefix) and a short description in plain English.
- Run the tests for what you changed once, and the full checks above once before the push. Leave to CI what cannot run locally. Do not rerun what passed unless the code changed since.
- Do not benchmark or compare old and new unless asked. For a speed or size change, set one target number first, then measure once before and once after.
- When a number can judge an improvement (speed, size, memory), do not ask which ones to make: make them all, one draft pull request per topic. Ask first about design and behavior.
- Do what was asked. List other things you notice at the end, with the work you suggest next, and leave them alone.
- Check what another bot reports (a review, a subagent) against the code before acting on it. When it is wrong, answer with the evidence instead of following it.
- Outside tests, give a number that has a meaning a name.
- Check a bug that is hard to reproduce, or a change to the delivery order, secrets or a release, as much as it needs.
