//! Which CVEs a feed post is about.
//!
//! A post often refers to an older CVE in its text ("bypass of the fix for CVE-..."). Taking
//! that CVE for the post's own id would drop the post as already notified, so only an id in
//! the title identifies a post.

use crate::model::find_cves;

/// Ids shown in the notification. Only ids the owner was shown may count as notified.
const MAX_SHOWN: usize = 8;

#[derive(Debug, PartialEq)]
pub struct PostCves {
    /// The post is about exactly this CVE.
    pub cve: Option<String>,
    /// Without `cve`: the CVEs the post reports, which makes their records repeats.
    pub covered: Vec<String>,
    /// Text for the notification, when `cve` alone does not say it all.
    pub shown: Option<String>,
}

impl PostCves {
    pub fn find(title: &str, body: &str) -> Self {
        let in_title = find_cves(title);
        // Those in the title come first.
        let all = find_cves(&format!("{title} {body}"));
        let first = |ids: &[String]| ids.iter().take(MAX_SHOWN).cloned().collect();
        let (cve, covered) = match in_title.as_slice() {
            // Nothing in the title tells references in passing from the CVEs reported.
            [] => (None, first(&all)),
            [only] => (Some(only.clone()), Vec::new()),
            several => (None, first(several)),
        };
        let shown = (all.len() > usize::from(cve.is_some())).then(|| shown_text(&all));
        Self {
            cve,
            covered,
            shown,
        }
    }
}

fn shown_text(ids: &[String]) -> String {
    let mut text = ids[..ids.len().min(MAX_SHOWN)].join(", ");
    if ids.len() > MAX_SHOWN {
        text.push_str(&format!(" 他{}件", ids.len() - MAX_SHOWN));
    }
    text
}

#[cfg(test)]
mod tests;
