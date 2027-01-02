use super::is_score_only;
use crate::model::{Decision, Item, Level};

/// Whether to tell about an item that was ignored before it had a CVSS score. About 300 a
/// month get a critical score late, nearly all for software that no watch entry names, so
/// the score alone is not enough: an exploit must be public or in use.
pub fn tell_late_score(item: &Item, decision: &Decision) -> bool {
    match decision.level {
        Level::Ignore => false,
        Level::Digest | Level::Urgent => item.exploit_known || !is_score_only(&decision.reason),
    }
}

#[cfg(test)]
mod tests;
