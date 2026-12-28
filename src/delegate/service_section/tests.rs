use super::*;

const UNIT: &str = "vuln-watch@run.service";

fn of(text: &str) -> Vec<String> {
    settings(text, UNIT)
}

/// As `systemctl cat` prints a unit with a drop-in of the template and one of the instance.
const WITH_DROP_INS: &str = "\
# /etc/systemd/system/vuln-watch@.service
[Unit]
Description=vuln-watch (%i)

[Service]
Type=oneshot
ExecStart=/usr/local/bin/vuln-watch %i
MemoryMax=256M
SystemCallFilter=@system-service
SystemCallFilter=~@privileged

# /etc/systemd/system/vuln-watch@.service.d/proxy.conf
[Unit]
After=proxy.service
[Service]
ExecStartPre=/bin/true
Environment=FOO=bar
MemoryMax=512M

# /etc/systemd/system/vuln-watch@run.service.d/override.conf
[Service]
SystemCallFilter=
SystemCallFilter=@system-service @resources
";

#[test]
fn drop_ins_are_applied_after_the_unit_file() {
    assert_eq!(
        of(WITH_DROP_INS),
        [
            "Type=oneshot",
            "MemoryMax=256M",
            "Environment=FOO=bar",
            // systemd-run applies them in this order: the last one wins.
            "MemoryMax=512M",
            "SystemCallFilter=",
            "SystemCallFilter=@system-service @resources",
        ]
    );
}

#[test]
fn repeated_keys_are_all_kept() {
    let text = "[Unit]\nDescription=x\n[Service]\n# c\nSystemCallFilter=@system-service\nSystemCallFilter=~@privileged\n[Install]\nWantedBy=x\n";
    assert_eq!(
        of(text),
        [
            "SystemCallFilter=@system-service",
            "SystemCallFilter=~@privileged"
        ]
    );
}

#[test]
fn an_empty_value_resets_only_its_own_key() {
    let text = "[Service]\nEnvironment=A=1\nMemoryMax=1G\nEnvironment=\nEnvironment=B=2\n";
    assert_eq!(
        of(text),
        ["MemoryMax=1G", "Environment=", "Environment=B=2"]
    );
}

#[test]
fn a_line_goes_on_after_a_backslash() {
    let text = "[Service]\nEnvironment=\"A=1\" \\\n# comment\n  \"B=2\"\nNice=5\\";
    assert_eq!(of(text), ["Environment=\"A=1\"  \"B=2\"", "Nice=5"]);
}

#[test]
fn specifiers_are_expanded() {
    let text = "[Service]\nEnvironment=HTTPS_PROXY=http://u:p%%40ss@proxy N=%n I=%i P=%p T=%t";
    assert_eq!(
        of(text),
        ["Environment=HTTPS_PROXY=http://u:p%40ss@proxy N=vuln-watch@run.service I=run P=vuln-watch T=%t"]
    );
}

#[test]
fn keys_that_systemd_ignores_are_left_out() {
    assert_eq!(of("[Service]\nX-Note=mine\nNice=5\n"), ["Nice=5"]);
}
