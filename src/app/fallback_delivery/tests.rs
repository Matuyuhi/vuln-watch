use super::*;

const WEBHOOK: &str = "https://discord.com/api/webhooks/1/abc";

fn secrets(token: bool, webhook: bool, user_id: Option<&str>) -> Secrets {
    Secrets {
        bot_token: token.then(|| "token".into()),
        webhook_url: webhook.then(|| WEBHOOK.into()),
        user_id: user_id.map(Into::into),
        github_token: None,
        heartbeat_url: None,
    }
}

/// `dm:<user id>`, `webhook`, or `none`.
fn found(text: Option<&str>, db: &Db, secrets: &Secrets) -> String {
    match target(text, db, secrets) {
        Ok(Target::Dm { user_id, .. }) => format!("dm:{user_id}"),
        Ok(Target::Webhook { .. }) => "webhook".into(),
        Ok(_) => "other".into(),
        Err(_) => "none".into(),
    }
}

fn empty() -> Db {
    Db::open_in_memory().unwrap()
}

/// The state after a config with these settings has loaded.
fn after(mode: DeliveryMode, user_id: &str) -> Db {
    let db = empty();
    let discord = DiscordConfig {
        mode,
        user_id: Some(user_id.into()),
        username: None,
    };
    remember(&db, &discord).unwrap();
    db
}

#[test]
fn settings_are_read_from_a_config_with_another_error() {
    let text = "[discord]\nmode = \"dm\"\nuser_id = \"42\"\n[rules]\nunknown = 1\n";
    let both = secrets(true, true, None);
    assert_eq!(found(Some(text), &empty(), &both), "dm:42");
    let text = text.replace("\"dm\"", "\"webhook\"");
    assert_eq!(found(Some(&text), &empty(), &both), "webhook");
}

#[test]
fn user_id_without_quotes_is_used() {
    let text = "[discord]\nuser_id = 42\n";
    assert_eq!(
        found(Some(text), &empty(), &secrets(true, false, None)),
        "dm:42"
    );
}

#[test]
fn last_good_settings_are_used_after_a_syntax_error_or_without_the_file() {
    let syntax_error = "[discord]\nuser_id = \"42\n";
    for text in [Some(syntax_error), None] {
        let both = secrets(true, true, None);
        let dm = after(DeliveryMode::Dm, "7");
        assert_eq!(found(text, &dm, &both), "dm:7");
        let webhook = after(DeliveryMode::Webhook, "7");
        assert_eq!(found(text, &webhook, &both), "webhook");
    }
}

#[test]
fn environment_overrides_the_user_id() {
    let db = after(DeliveryMode::Dm, "7");
    let env = secrets(true, false, Some("99"));
    let text = "[discord]\nuser_id = \"42\"\nunknown = 1\n";
    assert_eq!(found(Some(text), &db, &env), "dm:99");
    assert_eq!(found(None, &db, &env), "dm:99");
}

#[test]
fn without_any_setting_a_dm_comes_before_the_webhook() {
    let db = empty();
    assert_eq!(found(None, &db, &secrets(true, true, Some("99"))), "dm:99");
    // Nobody to send a DM to.
    assert_eq!(found(None, &db, &secrets(true, true, None)), "webhook");
    assert_eq!(found(None, &db, &secrets(true, false, None)), "none");
    assert_eq!(found(None, &db, &secrets(false, false, None)), "none");
}

#[test]
fn chosen_mode_without_its_credentials_is_not_replaced() {
    let text = "[discord]\nmode = \"dm\"\nuser_id = \"42\"\nunknown = 1\n";
    assert_eq!(
        found(Some(text), &empty(), &secrets(false, true, None)),
        "none"
    );
}

#[test]
fn removed_user_id_is_forgotten() {
    let db = after(DeliveryMode::Dm, "7");
    remember(&db, &DiscordConfig::default()).unwrap();
    assert_eq!(found(None, &db, &secrets(true, false, None)), "none");
}
