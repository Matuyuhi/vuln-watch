//! A USN whose fix is only in Ubuntu Pro must not be sent with "run apt upgrade" (#106).

use super::*;
use crate::config::EsmSetting;
use crate::installed::EsmAccess;
use crate::sources::usn;

const CONFIG: &str = r#"
[installed]
enabled = true

[[source]]
kind = "usn"
"#;

/// Shaped like a real one: every binary package of the release is in `esm-apps`.
const PIP: &str = r#"{"notices": [{
    "id": "USN-9852-1",
    "title": "pip vulnerabilities",
    "description": "Several security issues were fixed in pip.",
    "is_hidden": false,
    "cves_ids": ["CVE-2026-1111"],
    "release_packages": {"noble": [
        {"name": "python-pip", "version": "24.0+dfsg-1ubuntu1.3+esm6", "is_source": true},
        {"name": "python3-pip", "version": "24.0+dfsg-1ubuntu1.3+esm6",
         "is_source": false, "pocket": "esm-apps"}
    ]}
}]}"#;

const UNPATCHED: (&str, &str) = ("python3-pip", "24.0+dfsg-1ubuntu1.3");

/// Decide the notice as a run would, on a machine with `installed`.
fn run(cfg: &Config, db: &mut Db, installed: &Installed) -> RunSummary {
    let source = src(cfg, "usn");
    let (items, _) = usn::parse("usn", PIP, installed.release.as_deref()).unwrap();
    let fetched = Fetched {
        items,
        ..Fetched::default()
    };
    let im = InstalledMatch {
        installed,
        already_fixed: cfg.installed.already_fixed,
    };
    let mut summary = RunSummary::default();
    handle_fetched(
        cfg,
        db,
        source,
        fetched,
        false,
        &opts(),
        Some(&im),
        &mut summary,
    )
    .unwrap();
    summary
}

/// The queued message: its reason and what it tells the owner to do.
fn queued(db: &Db) -> Vec<(String, String)> {
    let action = |item: &Item| {
        let found = item.extra.iter().find(|(k, _)| k == "対処");
        found.map(|(_, v)| v.clone()).unwrap_or_default()
    };
    db.queue_entries(Queue::Outbox)
        .unwrap()
        .iter()
        .map(|e| (e.reason.clone(), action(&e.item)))
        .collect()
}

#[test]
fn without_pro_the_message_says_that_only_pro_has_the_fix() {
    let cfg = Config::parse(CONFIG).unwrap();
    let mut db = Db::open_in_memory().unwrap();
    run(&cfg, &mut db, &Installed::from_pairs("noble", &[UNPATCHED]));

    let queued = queued(&db);
    let [(reason, action)] = &queued[..] else {
        panic!("{queued:?}");
    };
    assert_eq!(
        reason,
        "インストール済み・未適用（Ubuntu Pro の esm-apps でのみ修正）: \
         python3-pip 24.0+dfsg-1ubuntu1.3 → 24.0+dfsg-1ubuntu1.3+esm6"
    );
    assert!(action.contains("sudo pro attach"), "{action}");
    assert!(action.contains("パッケージを削除"), "{action}");
}

#[test]
fn held_back_until_pro_is_enabled_with_require_remedy() {
    let mut cfg = Config::parse(CONFIG).unwrap();
    cfg.rules.require_remedy = true;
    let mut db = Db::open_in_memory().unwrap();
    let without_pro = Installed::from_pairs("noble", &[UNPATCHED]);

    // Counted once, however often the same page is read.
    assert_eq!(run(&cfg, &mut db, &without_pro).ignored, 1);
    assert_eq!(run(&cfg, &mut db, &without_pro).ignored, 0);
    assert!(queued(&db).is_empty());

    let with_pro = without_pro.with_esm(EsmAccess::load(EsmSetting::Enabled));
    run(&cfg, &mut db, &with_pro);
    let queued = queued(&db);
    let [(reason, action)] = &queued[..] else {
        panic!("{queued:?}");
    };
    assert!(
        reason.starts_with("インストール済み・未適用: python3-pip"),
        "{reason}"
    );
    assert!(
        action.starts_with("sudo apt update && sudo apt upgrade"),
        "{action}"
    );
}
