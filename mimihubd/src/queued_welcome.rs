//! A queued Welcome and the ratchet tree that came with it.
//!
//! A Welcome a hub fans out carries its `RatchetTreeOption` beside it (protocol-07 §5.5, draft-ietf-mls-ratchet-tree-
//! options §3), and a Welcome whose GroupInfo leaves the tree out cannot be joined without it. So a Welcome is queued
//! with that option after it, as the fanout carried them, and the lane hands the client both: the Welcome as `bytes`,
//! the option beside it. The client joins with the tree and checks it against the Welcome's GroupInfo, whose signed
//! GroupContext names the tree's hash; nothing here vouches for the tree. A Welcome queued before this, or one that
//! came without a tree option, reads with none.

use mimi_core::protocol_wire::ratchet_tree_option_len;
use openmls::prelude::tls_codec::Deserialize as _;
use openmls::prelude::MlsMessageIn;

/// The bytes to queue for `welcome` (an MLSMessage) and the `RatchetTreeOption` it came with: the option after the
/// Welcome when it reads as exactly one, the Welcome alone otherwise.
pub(crate) fn with_tree(welcome: &[u8], ratchet_tree_option: Option<&[u8]>) -> Vec<u8> {
    match ratchet_tree_option {
        Some(option)
            if !option.is_empty()
                && ratchet_tree_option_len(option).is_ok_and(|len| len == option.len()) =>
        {
            [welcome, option].concat()
        }
        _ => welcome.to_vec(),
    }
}

/// A queued Welcome's bytes as the Welcome and the `RatchetTreeOption` queued after it, if any. Bytes whose Welcome
/// does not read are given back whole, with no option.
pub(crate) fn split(bytes: &[u8]) -> (&[u8], Option<&[u8]>) {
    let end = std::panic::catch_unwind(|| {
        let mut rest = bytes;
        MlsMessageIn::tls_deserialize(&mut rest)
            .ok()
            .map(|_| bytes.len() - rest.len())
    })
    .ok()
    .flatten();
    match end {
        Some(end) if end < bytes.len() => (&bytes[..end], Some(&bytes[end..])),
        _ => (bytes, None),
    }
}

#[cfg(test)]
#[path = "queued_welcome_tests.rs"]
mod tests;
