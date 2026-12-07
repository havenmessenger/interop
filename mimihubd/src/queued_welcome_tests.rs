//! A Welcome queued with the tree option that came with it, and read back as the two.

use openmls::prelude::tls_codec::Serialize as _;

use super::*;
use crate::mls_fixtures::Member;

/// The Welcome Alice's Commit makes adding Bob, as an MLSMessage.
fn welcome() -> Vec<u8> {
    let alice = Member::new("mimi://hub.example/u/alice");
    let bob = Member::new("mimi://hub.example/u/bob");
    let mut group = alice.create_group(b"mimi://hub.example/r/room");
    let (_commit, welcome, _info) = group
        .add_members(&alice.provider, &alice.signer, &[bob.key_package()])
        .unwrap();
    welcome.tls_serialize_detached().unwrap()
}

/// A Welcome queued with a tree option reads back as the Welcome and that option; queued alone, or with an option that
/// is empty or does not read as one, as the Welcome alone. Revert check: queue the Welcome without its option, and the
/// tree is lost.
#[test]
fn a_welcome_reads_back_with_the_tree_it_came_with() {
    let welcome = welcome();
    let full = [&[1u8][..], &[3], b"abc"].concat();
    for option in [full.clone(), vec![2, 1, b'u'], vec![3], vec![4]] {
        let queued = with_tree(&welcome, Some(&option));
        assert_eq!(
            split(&queued),
            (welcome.as_slice(), Some(option.as_slice())),
            "PLANT-WELCOME-TREE-KEPT: option {option:?}"
        );
    }
    for option in [None, Some(&[][..]), Some(&[1u8, 9][..]), Some(&[7u8][..])] {
        let queued = with_tree(&welcome, option);
        assert_eq!(queued, welcome, "{option:?}");
        assert_eq!(split(&queued), (welcome.as_slice(), None));
    }
}

/// Bytes whose Welcome does not read are given back whole, with no tree.
#[test]
fn bytes_that_are_not_a_welcome_are_given_back_whole() {
    assert_eq!(split(b"not a welcome"), (&b"not a welcome"[..], None));
}
