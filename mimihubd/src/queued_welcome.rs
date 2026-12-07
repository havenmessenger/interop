//! A queued Welcome and the ratchet tree that came with it.
//!
//! A Welcome a hub fans out carries its `RatchetTreeOption` beside it (protocol-07 §5.5, draft-ietf-mls-ratchet-tree-
//! options §3), and a Welcome whose GroupInfo leaves the tree out cannot be joined without it. So a Welcome is queued
//! with that option in a column of its own beside the Welcome's bytes, and the lane hands the client both: the Welcome
//! as `bytes`, the option beside it. The Welcome's bytes stay the Welcome alone, so a hub that does not read the column
//! still serves a joinable Welcome. The client joins with the tree and checks it against the Welcome's GroupInfo, whose
//! signed GroupContext names the tree's hash; nothing here vouches for the tree. A Welcome queued before the column, or
//! one that came without a tree option, has none.

use mimi_core::protocol_wire::ratchet_tree_option_len;

/// The `RatchetTreeOption` to keep with a Welcome: `option` when it reads as exactly one, none otherwise.
pub(crate) fn kept_option(option: Option<&[u8]>) -> Option<&[u8]> {
    option.filter(|option| {
        !option.is_empty() && ratchet_tree_option_len(option).is_ok_and(|len| len == option.len())
    })
}

#[cfg(test)]
#[path = "queued_welcome_tests.rs"]
mod tests;
