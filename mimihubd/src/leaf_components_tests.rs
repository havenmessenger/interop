//! The components a tracked room's leaves must list, and the state it must name (mls-extensions-11 §5), through the
//! hub's own paths with openmls groups: a new or renewed leaf held to what the room requires, state a Commit newly holds
//! held to `app_components`, a room's first Commit held to every rule, and a later seed of an existing room taken with
//! its gaps.

use super::*;
use crate::leaf_components::{
    CONTEXT_UNNAMED_COMPONENT, LEAF_MISSES_APP_COMPONENT, LEAF_MISSES_SAFE_AAD,
};
use crate::mls_fixtures::{leaf_components, leaf_naming_components};
use crate::room_tree::BASE_ROOM_POLICY_COMPONENT;
use mimi_core::app_components::{encode_component_ids, APP_COMPONENTS, SAFE_AAD};
use mimi_core::room_metadata::{encode_room_metadata, RoomMetadata, ROOM_METADATA_COMPONENT_ID};
use mimi_core::room_policy_wire::encode_base_room_policy;

const CAROL: &str = "mimi://example.com/u/carol";

/// A leaf as mimid's clients make it: `mls_group_info` (0x0004) and the MIMI components 0x0020-0x0029.
const MIMID_LEAF: [u16; 11] = [
    0x0004, 0x0020, 0x0021, 0x0022, 0x0023, 0x0024, 0x0025, 0x0026, 0x0027, 0x0028, 0x0029,
];

fn metadata() -> Vec<u8> {
    encode_room_metadata(&RoomMetadata {
        room_uri: ROOM.to_string(),
        room_name: "Table".to_string(),
        descriptions: Vec::new(),
        avatar: String::new(),
        subject: String::new(),
        mood: String::new(),
    })
}

/// Alice's Commit adding `key_package`'s client for Carol, listed as a member in the same Commit, left pending on her
/// side: the Commit as MLSMessage bytes.
fn add_carol(p: &Provider, room: &mut Room, key_package: KeyPackage) -> Vec<u8> {
    let (component, update, after) = list_update(
        p,
        &ParticipantListUpdate {
            added_participants: vec![UserRolePair {
                user_uri: CAROL.into(),
                role_index: MEMBER,
            }],
            ..Default::default()
        },
    );
    let mut stage = room
        .group
        .commit_builder()
        .propose_adds([key_package])
        .add_proposals(vec![Proposal::AppDataUpdate(Box::new(
            AppDataUpdateProposal::update(component, update),
        ))])
        .load_psks(room.alice.provider.storage())
        .unwrap();
    let mut updater = stage.app_data_dictionary_updater();
    updater.set(openmls::component::ComponentData::from_parts(
        component,
        after.into(),
    ));
    stage.with_app_data_dictionary_updates(updater.changes());
    let (commit, _welcome, _group_info) = stage
        .build(
            room.alice.provider.rand(),
            room.alice.provider.crypto(),
            &room.alice.signer,
            |_| true,
        )
        .unwrap()
        .stage_commit(&room.alice.provider)
        .unwrap()
        .into_contents();
    commit.tls_serialize_detached().unwrap()
}

/// An Add whose KeyPackage leaf doesn't list a component the room requires (the roles list) is refused, naming the
/// rule; the same Add with a leaf listing it is taken. Revert check: skip the new-leaf rule, and Carol joins a room
/// whose requirements her leaf doesn't meet.
#[test]
fn an_add_whose_leaf_misses_a_required_component_is_refused() {
    let p = Provider::in_memory("hub.example").unwrap();
    let mut room = tracked_room(&p, Some(&roles(true)));
    let carol = Member::new(CAROL);
    let commit = add_carol(
        &p,
        &mut room,
        carol.key_package_naming_components(&[PARTICIPANT_LIST_COMPONENT]),
    );
    let refused = apply(&p, &commit);
    assert!(
        matches!(&refused, Err(UpdateRefusal::Invalid(why)) if *why == LEAF_MISSES_APP_COMPONENT),
        "PLANT-LEAF-RULE-ADD: a client whose leaf misses a required component was added: {refused:?}"
    );
    room.group
        .clear_pending_commit(room.alice.provider.storage())
        .unwrap();

    let commit = add_carol(&p, &mut room, carol.key_package());
    let taken = apply(&p, &commit);
    assert!(taken.is_ok(), "a conforming leaf was refused: {taken:?}");
}

/// A member's renewal whose path leaf no longer lists a component the room requires is refused, naming the rule.
/// Revert check: leave the update path's leaf out of the new-leaf rule, and Bob's renewal is taken.
#[test]
fn a_renewal_whose_leaf_drops_a_required_component_is_refused() {
    let p = Provider::in_memory("hub.example").unwrap();
    let mut room = tracked_room(&p, Some(&roles(true)));
    let commit = room
        .bob_group
        .self_update(
            &room.bob.provider,
            &room.bob.signer,
            LeafNodeParameters::builder()
                .with_extensions(leaf_naming_components(&[PARTICIPANT_LIST_COMPONENT]))
                .build(),
        )
        .unwrap()
        .into_contents()
        .0;
    let refused = apply(&p, &commit.tls_serialize_detached().unwrap());
    assert!(
        matches!(&refused, Err(UpdateRefusal::Invalid(why)) if *why == LEAF_MISSES_APP_COMPONENT),
        "PLANT-LEAF-RULE-PATH: a renewed leaf missing a required component was taken: {refused:?}"
    );
}

/// A Commit that sets the base policy without naming it in `app_components` is refused: the resulting GroupContext
/// would hold state it doesn't name. Revert check: skip the GroupContext rule, and the room holds an unnamed component.
#[test]
fn a_commit_that_holds_unnamed_state_is_refused() {
    let p = Provider::in_memory("hub.example").unwrap();
    let mut room = tracked_room(&p, Some(&roles(true)));
    let base = encode_base_room_policy(&BaseRoomPolicy::default(), None);
    let commit = app_data_commit(
        &mut room.group,
        &room.alice,
        &[(BASE_ROOM_POLICY_COMPONENT, base.clone(), base)],
    );
    let refused = apply(&p, &commit);
    assert!(
        matches!(&refused, Err(UpdateRefusal::Invalid(why)) if *why == CONTEXT_UNNAMED_COMPONENT),
        "PLANT-CONTEXT-RULE: a Commit left the room holding state it doesn't name: {refused:?}"
    );
}

/// A room's first Commit is held to every rule: a seed whose GroupContext holds state it doesn't name, or whose leaf
/// misses a requirement, is not taken. Revert check: skip the seed check, and the room is tracked with its gaps.
#[test]
fn a_rooms_first_commit_with_a_gap_does_not_seed_it() {
    let p = Provider::in_memory("hub.example").unwrap();
    let room = room_with(
        Some(&roles(true)),
        &[
            (ROOM_METADATA_COMPONENT_ID, metadata()),
            (
                APP_COMPONENTS,
                encode_component_ids(&[PARTICIPANT_LIST_COMPONENT, ROLES_LIST_COMPONENT]),
            ),
        ],
        None,
    );
    seed_at(&p, &room, 0);
    assert!(
        p.room_tracking(ROOM).unwrap().is_none(),
        "PLANT-SEED-RULE: a first Commit holding an unnamed component seeded the room"
    );

    let p = Provider::in_memory("hub.example").unwrap();
    let room = room_with(
        Some(&roles(true)),
        &[],
        Some((&leaf_components(), &[PARTICIPANT_LIST_COMPONENT])),
    );
    seed_at(&p, &room, 0);
    assert!(
        p.room_tracking(ROOM).unwrap().is_none(),
        "PLANT-SEED-RULE: a first Commit with a leaf missing a requirement seeded the room"
    );
}

/// A room that requires a Safe AAD component, founded by clients whose leaves list no `safe_aad`, is not seeded: the
/// leaf rule reads `safe_aad` as it reads `app_components`. Revert check: read `app_components` alone, and it is.
#[test]
fn a_seed_whose_leaves_miss_a_required_safe_aad_component_is_refused() {
    let p = Provider::in_memory("hub.example").unwrap();
    let room = room_with(
        Some(&roles(true)),
        &[
            (SAFE_AAD, encode_component_ids(&[0x0020])),
            (
                APP_COMPONENTS,
                encode_component_ids(&[PARTICIPANT_LIST_COMPONENT, ROLES_LIST_COMPONENT]),
            ),
        ],
        None,
    );
    let tree = room
        .group
        .export_ratchet_tree()
        .tls_serialize_detached()
        .unwrap();
    let refused = p
        .verify_seed(
            ROOM,
            0,
            Some(&PeerIdentity::signed("example.com")).into(),
            &GroupInfoOption {
                representation: GroupInfoRepresentation::Full,
                payload: group_info_after(&room.group, &room.alice),
            },
            &[&[1u8][..], &tree].concat(),
            &[ALICE.to_string(), BOB.to_string()],
        )
        .err()
        .flatten();
    assert_eq!(
        refused,
        Some(LEAF_MISSES_SAFE_AAD),
        "PLANT-LEAF-RULE-SAFE-AAD: a leaf missing a required Safe AAD component was taken"
    );
}

/// An existing room handed to the hub at a later epoch is tracked with its gaps (logged, not refused), and takes a
/// Commit that changes nothing it requires: Bob's leaf misses the roles list it requires and its GroupContext holds room
/// metadata it doesn't name, and Alice's renewal is taken. Revert checks: refuse a later seed's gaps, and the room is
/// never tracked; hold every Commit to the room's whole state, and the room is stuck.
#[test]
fn an_existing_room_with_gaps_is_tracked_and_moves_on() {
    let p = Provider::in_memory("hub.example").unwrap();
    let mut room = room_with(
        Some(&roles(true)),
        &[
            (ROOM_METADATA_COMPONENT_ID, metadata()),
            (
                APP_COMPONENTS,
                encode_component_ids(&[PARTICIPANT_LIST_COMPONENT, ROLES_LIST_COMPONENT]),
            ),
        ],
        Some((&leaf_components(), &[PARTICIPANT_LIST_COMPONENT])),
    );
    // One more epoch, so the hub is handed the room after a later Commit, as an existing room is.
    room.group
        .self_update(&room.alice.provider, &room.alice.signer, Default::default())
        .unwrap();
    room.group
        .merge_pending_commit(&room.alice.provider)
        .unwrap();
    seed_at(&p, &room, 1);
    assert!(
        p.room_tracking(ROOM).unwrap().is_some(),
        "PLANT-SEED-LATER: a later seed of an existing room with gaps was refused"
    );

    let commit = room
        .group
        .self_update(&room.alice.provider, &room.alice.signer, Default::default())
        .unwrap()
        .into_contents()
        .0;
    let taken = apply(&p, &commit.tls_serialize_detached().unwrap());
    assert!(
        taken.is_ok(),
        "PLANT-STUCK-ROOM: a Commit changing nothing the room requires was refused: {taken:?}"
    );
}

/// A room founded with createRoom's `app_components`, whose members' leaves are shaped as mimid's clients make them, is
/// seeded and takes their Commits.
#[test]
fn a_mimid_leaf_meets_a_create_room_rooms_requirements() {
    let p = Provider::in_memory("hub.example").unwrap();
    let base = encode_base_room_policy(&BaseRoomPolicy::default(), None);
    let mut room = tracked_room_with(
        &p,
        Some(&roles(true)),
        &[
            (BASE_ROOM_POLICY_COMPONENT, base),
            (
                APP_COMPONENTS,
                encode_component_ids(&crate::client_lane_rooms::LANE_ROOM_NAMED_COMPONENT_IDS),
            ),
        ],
        Some((&MIMID_LEAF, &MIMID_LEAF)),
    );
    let commit = room
        .bob_group
        .self_update(
            &room.bob.provider,
            &room.bob.signer,
            LeafNodeParameters::builder()
                .with_extensions(leaf_naming_components(&MIMID_LEAF))
                .build(),
        )
        .unwrap()
        .into_contents()
        .0;
    let taken = apply(&p, &commit.tls_serialize_detached().unwrap());
    assert!(
        taken.is_ok(),
        "a mimid-shaped renewal was refused: {taken:?}"
    );
}
