use std::cmp::Ordering;

use super::{first_few, InstalledMatch};
use crate::installed::cmp_deb_version;
use crate::model::Item;

/// The outdated packages of this machine whose fix is published only in an Ubuntu Pro
/// (ESM) pocket that the machine does not use: `apt upgrade` does nothing for them.
pub(super) struct ProOnlyFixes {
    packages: Vec<String>,
    /// Without duplicates, e.g. "esm-apps".
    pockets: Vec<String>,
    /// No outdated package has a fix that this machine can install as it is.
    pub(super) no_other_fix: bool,
}

impl ProOnlyFixes {
    pub(super) fn find(item: &Item, im: &InstalledMatch) -> Option<Self> {
        let mut found = ProOnlyFixes {
            packages: Vec::new(),
            pockets: Vec::new(),
            no_other_fix: true,
        };
        for (package, fixed) in &item.fixed {
            let outdated = im
                .installed
                .version(package)
                .is_some_and(|v| cmp_deb_version(v, fixed) == Ordering::Less);
            if !outdated {
                continue;
            }
            let pocket = item.fixed_esm.iter().find(|(p, _)| p == package);
            match pocket.filter(|(_, pocket)| !im.installed.esm.includes(pocket)) {
                Some((_, pocket)) => {
                    found.packages.push(package.clone());
                    if !found.pockets.contains(pocket) {
                        found.pockets.push(pocket.clone());
                    }
                }
                None => found.no_other_fix = false,
            }
        }
        (!found.packages.is_empty()).then_some(found)
    }

    /// The reason of a notice whose outdated packages are `outdated`.
    pub(super) fn reason(&self, outdated: &str) -> String {
        let pockets = self.pockets.join("・");
        if self.no_other_fix {
            format!("インストール済み・未適用（Ubuntu Pro の {pockets} でのみ修正）: {outdated}")
        } else {
            let packages = first_few(&self.packages);
            format!(
                "インストール済み・未適用: {outdated}\
                 （{packages} は Ubuntu Pro の {pockets} でのみ修正）"
            )
        }
    }

    /// What the owner can do, given `usual` for the packages with a normal update.
    pub(super) fn action(&self, usual: &str) -> String {
        let pockets = self.pockets.join(" ");
        let action = format!(
            "Ubuntu Pro を有効にして（sudo pro attach、契約済みなら sudo pro enable {pockets}）\
             sudo apt upgrade するか、不要ならパッケージを削除"
        );
        if self.no_other_fix {
            action
        } else {
            format!("{usual}。{} は、{action}", first_few(&self.packages))
        }
    }
}

#[cfg(test)]
mod tests;
