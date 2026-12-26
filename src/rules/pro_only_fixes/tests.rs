use crate::config::{AlreadyFixed, EsmSetting, Rules, SourceMode};
use crate::installed::{EsmAccess, Installed};
use crate::model::{Item, Level, ACTION};
use crate::rules::{adapt_action, evaluate_with, InstalledMatch};

const USUAL_ACTION: &str = "sudo apt upgrade";
const PRO_ACTION: &str = "Ubuntu Pro を有効にして\
    （sudo pro attach、契約済みなら sudo pro enable esm-apps）\
    sudo apt upgrade するか、不要ならパッケージを削除";

/// A notice that fixes every package at version 2; `esm` ones only in that pocket.
fn notice(packages: &[&str], esm: &[(&str, &str)]) -> Item {
    let mut item = Item::new("usn", "USN-1-1");
    item.fixed = packages
        .iter()
        .map(|p| (p.to_string(), "2".into()))
        .collect();
    item.fixed_esm = esm
        .iter()
        .map(|(p, k)| (p.to_string(), k.to_string()))
        .collect();
    item.remedy = true;
    item.extra = vec![(ACTION.into(), USUAL_ACTION.into())];
    item
}

fn machine(packages: &[(&str, &str)], pro: &[&str]) -> Installed {
    let pockets = pro.iter().map(|p| p.to_string()).collect();
    Installed::from_pairs("noble", packages).with_esm(EsmAccess::Detected(pockets))
}

/// Level, reason and action on `machine`.
fn decide(item: &Item, machine: &Installed, rules: &Rules) -> (Level, String, String) {
    let im = InstalledMatch {
        installed: machine,
        already_fixed: AlreadyFixed::Digest,
    };
    let decision = evaluate_with(item, SourceMode::Filter, rules, &[], Some(&im));
    let mut item = item.clone();
    adapt_action(&mut item, Some(&im));
    (decision.level, decision.reason, item.extra[0].1.clone())
}

fn message(item: &Item, machine: &Installed) -> (String, String) {
    let (level, reason, action) = decide(item, machine, &Rules::default());
    assert_eq!(level, Level::Urgent, "{reason}");
    (reason, action)
}

#[test]
fn without_pro_both_the_reason_and_the_action_name_it() {
    let item = notice(&["pip"], &[("pip", "esm-apps")]);
    // esm-infra alone does not bring a fix from esm-apps.
    for pro in [&[][..], &["esm-infra"]] {
        let (reason, action) = message(&item, &machine(&[("pip", "1")], pro));
        assert_eq!(
            reason,
            "インストール済み・未適用（Ubuntu Pro の esm-apps でのみ修正）: pip 1 → 2"
        );
        assert_eq!(action, PRO_ACTION);
    }
}

#[test]
fn with_pro_nothing_changes() {
    let item = notice(&["pip"], &[("pip", "esm-apps")]);
    let detected = machine(&[("pip", "1")], &["esm-apps"]);
    let configured = Installed::from_pairs("noble", &[("pip", "1")])
        .with_esm(EsmAccess::load(EsmSetting::Enabled));
    for machine in [detected, configured] {
        let (reason, action) = message(&item, &machine);
        assert_eq!(reason, "インストール済み・未適用: pip 1 → 2");
        assert_eq!(action, USUAL_ACTION);
    }
}

#[test]
fn a_mixed_notice_keeps_the_usual_text_and_names_the_pro_packages() {
    let item = notice(&["lib", "pip"], &[("pip", "esm-apps")]);
    let (reason, action) = message(&item, &machine(&[("lib", "1"), ("pip", "1")], &[]));
    assert_eq!(
        reason,
        "インストール済み・未適用: lib 1 → 2, pip 1 → 2\
         （pip は Ubuntu Pro の esm-apps でのみ修正）"
    );
    assert_eq!(action, format!("{USUAL_ACTION}。pip は、{PRO_ACTION}"));
}

#[test]
fn only_outdated_packages_count() {
    let item = notice(&["lib", "pip"], &[("pip", "esm-apps")]);
    // The one in ESM is not installed, or not outdated.
    for installed in [&[("lib", "1")][..], &[("lib", "1"), ("pip", "2")]] {
        let (reason, action) = message(&item, &machine(installed, &[]));
        assert_eq!(reason, "インストール済み・未適用: lib 1 → 2");
        assert_eq!(action, USUAL_ACTION);
    }
    // The other one is already updated: only Pro has a fix for the rest.
    let (reason, action) = message(&item, &machine(&[("lib", "2"), ("pip", "1")], &[]));
    assert!(reason.contains("でのみ修正）: pip 1 → 2"), "{reason}");
    assert_eq!(action, PRO_ACTION);
}

#[test]
fn both_pockets_and_many_packages_are_summed_up() {
    let names = ["a", "b", "c", "d", "e"];
    let esm = names.map(|n| (n, if n == "a" { "esm-infra" } else { "esm-apps" }));
    let (reason, action) = message(
        &notice(&names, &esm),
        &machine(&names.map(|n| (n, "1")), &[]),
    );
    assert_eq!(
        reason,
        "インストール済み・未適用（Ubuntu Pro の esm-infra・esm-apps でのみ修正）: \
         a 1 → 2, b 1 → 2, c 1 → 2 他2件"
    );
    assert!(
        action.contains("sudo pro enable esm-infra esm-apps"),
        "{action}"
    );
}

#[test]
fn require_remedy_holds_back_what_only_pro_fixes() {
    let rules = Rules {
        require_remedy: true,
        ..Rules::default()
    };
    let item = notice(&["lib", "pip"], &[("pip", "esm-apps")]);

    let (level, reason, _) = decide(&item, &machine(&[("pip", "1")], &[]), &rules);
    assert_eq!(level, Level::Ignore);
    assert!(reason.starts_with("対処未公開: "), "{reason}");

    for (packages, pro) in [
        (&[("pip", "1")][..], &["esm-apps"][..]),
        (&[("lib", "1"), ("pip", "1")], &[]),
    ] {
        let (level, reason, _) = decide(&item, &machine(packages, pro), &rules);
        assert_eq!(level, Level::Urgent, "{reason}");
    }
}
