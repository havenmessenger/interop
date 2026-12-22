//! A room and the `update` requests that change it, as the tests of what an accepted request leaves behind use them.

use mimi_core::participant_list::{
    encode_participant_list_data, encode_participant_list_update, ParticipantListData,
    ParticipantListUpdate, UserRolePair,
};
use mimi_core::protocol_wire::{GroupInfoOption, GroupInfoRepresentation, HandshakeBundle};
use openmls::prelude::tls_codec::Serialize as _;
use openmls::prelude::{KeyPackage, MlsGroup};

use crate::didwebvh_fixtures::{commit_welcoming, Change};
use crate::mls_fixtures::Member;
use crate::peer::PeerIdentity;
use crate::room_tree::PARTICIPANT_LIST_COMPONENT;
use crate::{Provider, UpdateRefusal};

pub(crate) const DOMAIN: &str = "hub.example";
pub(crate) const NOW: u64 = 1_700_000_000;
pub(crate) const ROOM: &str = "mimi://hub.example/r/room";
/// The committer, a user of another provider.
pub(crate) const ALICE: &str = "mimi://member.example/u/alice";
/// A user of this hub.
pub(crate) const BOB: &str = "mimi://hub.example/u/bob";
/// A user of a third provider.
pub(crate) const CAROL: &str = "mimi://c.example/u/carol";

pub(crate) fn list(users: &[&str]) -> Vec<u8> {
    encode_participant_list_data(&ParticipantListData {
        participants: users.iter().map(|user| pair(user)).collect(),
    })
    .unwrap()
}

fn pair(user: &str) -> UserRolePair {
    UserRolePair {
        user_uri: user.to_string(),
        role_index: 1,
    }
}

/// Alice's Commit adding `key_packages`, listing `added` beside `listed`, as its `update` request.
pub(crate) fn adds(
    alice: &Member,
    group: &mut MlsGroup,
    key_packages: Vec<KeyPackage>,
    listed: &[&str],
    added: &[&str],
) -> Vec<u8> {
    let update = ParticipantListUpdate {
        added_participants: added.iter().map(|user| pair(user)).collect(),
        ..ParticipantListUpdate::default()
    };
    let after: Vec<&str> = listed.iter().chain(added).copied().collect();
    request(
        alice,
        group,
        Change {
            key_packages,
            updates: vec![(
                PARTICIPANT_LIST_COMPONENT,
                encode_participant_list_update(&update).unwrap(),
                list(&after),
            )],
            ..Change::default()
        },
    )
}

/// Alice's Commit of `change`, as its `update` request.
pub(crate) fn request(alice: &Member, group: &mut MlsGroup, change: Change<'_>) -> Vec<u8> {
    let (commit, group_info, tree, welcome) = commit_welcoming(group, alice, change);
    HandshakeBundle::Commit {
        proposal_or_commit: commit,
        welcome: welcome.map(|welcome| welcome.tls_serialize_detached().unwrap()),
        group_info_option: GroupInfoOption {
            representation: GroupInfoRepresentation::Full,
            payload: group_info,
        },
        ratchet_tree_option: [&[1u8][..], &tree].concat(),
    }
    .encode()
    .unwrap()
}

/// What the hub answers `request` from Alice's provider.
pub(crate) fn answer(hub: &Provider, request: &[u8]) -> Result<(), UpdateRefusal> {
    hub.apply_update_request(
        ROOM,
        request,
        Some(&PeerIdentity::signed("member.example")),
        NOW,
    )
}

/// Whether the hub took `request` from Alice's provider.
pub(crate) fn taken(hub: &Provider, request: &[u8]) -> bool {
    answer(hub, request).is_ok()
}
