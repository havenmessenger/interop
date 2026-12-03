//! A room's seed checks the `room_metadata` its GroupContext carries as an update's is checked: it must decode within
//! bounds and name the room being seeded (protocol-07 §10.4). A seed that passes keeps it as the room's metadata, and
//! the room's later Commits are taken as any tracked room's are.

use mimi_core::participant_list::{
    encode_participant_list_data, ParticipantListData, UserRolePair,
};
use mimi_core::protocol_wire::{GroupInfoOption, GroupInfoRepresentation};
use mimi_core::room_metadata::{encode_room_metadata, RoomMetadata, ROOM_METADATA_COMPONENT_ID};
use openmls::prelude::tls_codec::Serialize as _;

use crate::mls_fixtures::{add_and_join, add_commit, group_info_after, Member};
use crate::peer::PeerIdentity;
use crate::Provider;

pub(super) const ROOM: &str = "mimi://hub.example/r/room";
const GROUP: &[u8] = b"mimi://example.com/g/room";

pub(super) fn metadata_naming(room: &str) -> Vec<u8> {
    encode_room_metadata(&RoomMetadata {
        room_uri: room.to_string(),
        room_name: "Table".to_string(),
        descriptions: Vec::new(),
        avatar: String::new(),
        subject: String::new(),
        mood: String::new(),
    })
}

/// `p` given Alice's group, created with `room_metadata` (or none) in its GroupContext and Bob added, seeded from the
/// bundle after that Commit; whether the room is tracked.
pub(super) fn seed_into(p: &Provider, room_metadata: Option<Vec<u8>>) -> bool {
    seed_listing(
        p,
        room_metadata,
        &["mimi://example.com/u/alice", "mimi://example.com/u/bob"],
    )
}

/// [`seed_into`], with the GroupContext's participant list naming `listed` (which must include Alice and Bob, whose
/// clients the tree holds).
pub(super) fn seed_listing(p: &Provider, room_metadata: Option<Vec<u8>>, listed: &[&str]) -> bool {
    let alice = Member::new("mimi://example.com/u/alice");
    let bob = Member::new("mimi://example.com/u/bob");
    // Every client in a seeded tree is a listed user's.
    let listed = encode_participant_list_data(&ParticipantListData {
        participants: listed
            .iter()
            .map(|user_uri| UserRolePair {
                user_uri: user_uri.to_string(),
                role_index: 1,
            })
            .collect(),
    })
    .unwrap();
    let components: Vec<(u16, Vec<u8>)> = room_metadata
        .map(|data| (ROOM_METADATA_COMPONENT_ID, data))
        .into_iter()
        .chain([(crate::room_tree::PARTICIPANT_LIST_COMPONENT, listed)])
        .collect();
    let mut group = alice.create_group_with(GROUP, &components);
    let _bob_group = add_and_join(&mut group, &alice, &bob);
    let tree = group
        .export_ratchet_tree()
        .tls_serialize_detached()
        .unwrap();
    p.seed_room_tree(
        ROOM,
        0,
        Some(&PeerIdentity::signed("example.com")),
        &GroupInfoOption {
            representation: GroupInfoRepresentation::Full,
            payload: group_info_after(&group, &alice),
        },
        &[&[1u8][..], &tree].concat(),
    );
    p.room_tracking(ROOM).unwrap().is_some()
}

/// Whether a new hub seeds the room from a GroupContext carrying `room_metadata`.
fn seeds_with(room_metadata: Vec<u8>) -> bool {
    seed_into(
        &Provider::in_memory("hub.example").unwrap(),
        Some(room_metadata),
    )
}

/// A GroupContext whose room metadata names this room seeds it (its URI compared canonically); one naming another room,
/// or one that does not decode, leaves the room untracked. Revert check: skip the comparison, and the room naming
/// another room seeds.
#[test]
fn a_seed_whose_room_metadata_names_another_room_is_refused() {
    assert!(
        seeds_with(metadata_naming(ROOM)),
        "the room's own name seeds"
    );
    assert!(
        seeds_with(metadata_naming("mimi://HUB.example/r/room")),
        "a host compared canonically"
    );
    assert!(
        !seeds_with(metadata_naming("mimi://hub.example/r/another")),
        "PLANT-SEED-METADATA-ROOM: a seed whose room metadata names another room was taken"
    );
    assert!(
        !seeds_with(b"not a RoomMetaData".to_vec()),
        "a room metadata that does not decode"
    );
}

/// The metadata a seeded room's GroupContext carries is the room's metadata from then on, byte for byte, as an update's
/// is kept as sent; a GroupContext with none leaves the room with none, over what the hub held before. Revert check:
/// store nothing at seeding, and the seeded room has no metadata.
#[test]
fn a_seed_keeps_its_group_contexts_room_metadata() {
    let p = Provider::in_memory("hub.example").unwrap();
    let sent = metadata_naming(ROOM);
    assert!(seed_into(&p, Some(sent.clone())));
    assert_eq!(
        p.room_metadata(ROOM).unwrap(),
        Some(sent),
        "PLANT-SEED-METADATA-STORED: a seeded room's metadata is not its GroupContext's"
    );

    let p = Provider::in_memory("hub.example").unwrap();
    p.store
        .set_room_metadata(ROOM, &metadata_naming(ROOM), 1)
        .unwrap();
    assert!(seed_into(&p, None));
    assert_eq!(
        p.room_metadata(ROOM).unwrap(),
        None,
        "a GroupContext without metadata leaves the room with none"
    );
}

/// A user the GroupContext lists with no client in the tree does not stop the seed (protocol-07 §7.5, an inactive
/// participant), while a listed entry that names no provider still does.
#[test]
fn a_group_context_listing_an_inactive_participant_seeds() {
    let p = Provider::in_memory("hub.example").unwrap();
    assert!(
        seed_listing(
            &p,
            None,
            &[
                "mimi://example.com/u/alice",
                "mimi://example.com/u/bob",
                "mimi://example.com/u/carol",
            ],
        ),
        "PLANT-SEED-CONTEXT-INACTIVE: a GroupContext listing a user with no client did not seed"
    );
    assert!(
        !seed_listing(
            &Provider::in_memory("hub.example").unwrap(),
            None,
            &[
                "mimi://example.com/u/alice",
                "mimi://example.com/u/bob",
                "carol",
            ],
        ),
        "a listed entry that names no provider does not seed"
    );
}

/// A room seeded from a GroupContext naming it in its `room_metadata` takes its next Commit as any tracked room does: an
/// Add stages and merges, the tree moves to the next epoch, and the room's metadata is still the one it was seeded
/// with. Revert check: refuse a Commit to a group carrying room metadata, and the Add does not stage.
#[test]
fn a_room_seeded_with_its_metadata_takes_its_next_commit() {
    let p = Provider::in_memory("hub.example").unwrap();
    let alice = Member::new("mimi://example.com/u/alice");
    let bob = Member::new("mimi://example.com/u/bob");
    let carol = Member::new("mimi://example.com/u/carol");
    let listed = encode_participant_list_data(&ParticipantListData {
        participants: ["alice", "bob", "carol"]
            .iter()
            .map(|name| UserRolePair {
                user_uri: format!("mimi://example.com/u/{name}"),
                role_index: 1,
            })
            .collect(),
    })
    .unwrap();
    let metadata = metadata_naming(ROOM);
    let mut group = alice.create_group_with(
        GROUP,
        &[
            (ROOM_METADATA_COMPONENT_ID, metadata.clone()),
            (crate::room_tree::PARTICIPANT_LIST_COMPONENT, listed),
        ],
    );
    let (_commit, group_info, tree) = add_commit(&mut group, &alice, &[&bob]);
    p.seed_room_tree(
        ROOM,
        0,
        Some(&PeerIdentity::signed("example.com")),
        &GroupInfoOption {
            representation: GroupInfoRepresentation::Full,
            payload: group_info,
        },
        &[&[1u8][..], &tree].concat(),
    );
    let tracking = p
        .room_tracking(ROOM)
        .unwrap()
        .expect("the room is seeded with its metadata");
    let (commit, group_info, _tree) = add_commit(&mut group, &alice, &[&carol]);
    let staged = p
        .stage_tracked_commit(
            ROOM,
            &tracking,
            &commit,
            Some(&GroupInfoOption {
                representation: GroupInfoRepresentation::Full,
                payload: group_info,
            }),
        )
        .expect("PLANT-SEEDED-METADATA-COMMIT: the next Commit of a room seeded with its metadata stages");
    p.merge_tracked_commit(staged).unwrap();
    let group = openmls::prelude::PublicGroup::load(
        &p.store.groups(),
        &openmls::prelude::GroupId::from_slice(GROUP),
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        group.group_context().epoch().as_u64(),
        2,
        "the tree moved on"
    );
    assert_eq!(group.members().count(), 3);
    assert_eq!(p.room_metadata(ROOM).unwrap(), Some(metadata));
}
