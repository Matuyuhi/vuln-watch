use super::*;
use crate::config::{Config, SourceMode};
use crate::rules::evaluate;

const CONFIG: &str = r#"
[[watch]]
name = "nginx"
"#;

fn told(item: &Item) -> bool {
    let cfg = Config::parse(CONFIG).unwrap();
    let decision = evaluate(item, SourceMode::Filter, &cfg.rules, &cfg.watches);
    tell_late_score(item, &decision)
}

fn scored(cvss: f32, exploit_known: bool) -> Item {
    let mut item = Item::new("cvelist", "CVE-2026-1001");
    item.title = "Some product".into();
    item.cvss = Some(cvss);
    item.exploit_known = exploit_known;
    item
}

#[test]
fn a_critical_score_needs_a_known_exploit() {
    assert!(told(&scored(9.8, true)));
    assert!(!told(&scored(9.8, false)));
    assert!(!told(&scored(8.8, true)));
}

#[test]
fn what_matters_to_the_owner_does_not() {
    let mut watched = scored(5.0, false);
    watched.title = "nginx crash".into();
    assert!(told(&watched));

    let mut exploited = scored(5.0, false);
    exploited.kev = true;
    assert!(told(&exploited));
}
