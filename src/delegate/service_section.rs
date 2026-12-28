//! The `[Service]` settings of a unit, as `systemd-run -p` takes them.

/// systemd ignores keys with this prefix; `systemd-run` rejects them.
const IGNORED_KEY_PREFIX: &str = "X-";

/// `KEY=VALUE` for every `[Service]` setting of `unit` in `text`, minus `Exec*`. `text` is a
/// unit file, or one with its drop-ins after it: they are applied in that order.
pub fn settings(text: &str, unit: &str) -> Vec<String> {
    let mut in_service = false;
    let mut settings: Vec<(String, String)> = Vec::new();
    for line in logical_lines(text) {
        if line.starts_with('[') {
            in_service = line == "[Service]";
            continue;
        }
        let Some((key, value)) = line.split_once('=').filter(|_| in_service) else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        // ExecStart carries `%i`; the command line is ours to build.
        if key.starts_with("Exec") || key.starts_with(IGNORED_KEY_PREFIX) {
            continue;
        }
        if value.is_empty() {
            // Resets what the lines before it have set.
            settings.retain(|(k, _)| k != key);
        }
        settings.push((key.to_string(), expand_specifiers(value, unit)));
    }
    settings
        .into_iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect()
}

/// Lines without comments and empty ones. A line that ends with `\` goes on in the next one,
/// also over comments in between.
fn logical_lines(text: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut started = String::new();
    for line in text.lines().map(str::trim) {
        if line.starts_with(['#', ';']) {
            continue;
        }
        match line.strip_suffix('\\') {
            Some(part) => {
                started.push_str(part);
                started.push(' ');
            }
            None => {
                started.push_str(line);
                lines.push(std::mem::take(&mut started));
            }
        }
    }
    lines.push(started);
    lines.retain(|line| !line.trim().is_empty());
    lines
}

/// systemd replaces these in a unit file, but not in the arguments of `systemd-run`. A `%` in
/// a value, e.g. in the password of a proxy URL, is written `%%`.
fn expand_specifiers(value: &str, unit: &str) -> String {
    let name = unit.strip_suffix(".service").unwrap_or(unit);
    let (prefix, instance) = name.split_once('@').unwrap_or((name, ""));
    let mut out = String::new();
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('%') => out.push('%'),
            Some('i' | 'I') => out.push_str(instance),
            Some('n') => out.push_str(unit),
            Some('N') => out.push_str(name),
            Some('p' | 'P') => out.push_str(prefix),
            other => {
                out.push('%');
                out.extend(other);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests;
