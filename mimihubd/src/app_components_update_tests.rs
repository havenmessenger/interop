//! A tracked Commit that changes the room's `app_components` (mls-extensions-11 §5.1), through the hub's own `update`
//! path with openmls Commits: a component it adds is listed by every member, a component it drops takes its state with
//! it, the value is a ComponentsList and the last update wins, and a bare change needs `canChangeRoomMembershipStyle`.

use super::*;
use crate::app_components_update::{DROPPED_KEEPS_STATE, MEMBER_MISSES_ADDED};
use crate::mls_fixtures::app_data_commit_removing;
use crate::room_tree::BASE_ROOM_POLICY_COMPONENT;
use mimi_core::app_components::{encode_component_ids, APP_COMPONENTS};
use mimi_core::room_metadata::{encode_room_metadata, RoomMetadata, ROOM_METADATA_COMPONENT_ID};
use mimi_core::room_policy_wire::encode_base_room_policy;

const LIST: u16 = PARTICIPANT_LIST_COMPONENT;
const ROLES: u16 = ROLES_LIST_COMPONENT;
const METADATA: u16 = ROOM_METADATA_COMPONENT_ID;
const BASE: u16 = BASE_ROOM_POLICY_COMPONENT;

/// Every component a fixture leaf may list here.
const ALL: [u16; 4] = [LIST, METADATA, ROLES, BASE];

fn named(ids: &[u16]) -> Vec<u8> {
    encode_component_ids(ids)
}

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

fn base_policy() -> Vec<u8> {
    encode_base_room_policy(&BaseRoomPolicy::default(), None)
}

/// A room with roles (Alice an admin holding `canChangeRoomMembershipStyle`, Bob a member holding nothing) and a base
/// policy, whose `app_components` names the list, the roles and the base policy; Alice's leaf lists [`ALL`] and Bob's
/// `bobs`.
fn room(p: &Provider, bobs: &[u16]) -> Room {
    tracked_room_with(
        p,
        Some(&roles(true)),
        &[
            (BASE, base_policy()),
            (APP_COMPONENTS, named(&[LIST, ROLES, BASE])),
        ],
        Some((&ALL, bobs)),
    )
}

fn hub_app_data(p: &Provider, component: u16) -> Option<Vec<u8>> {
    let tracking = p.room_tracking(ROOM).unwrap().unwrap();
    let group = PublicGroup::load(&p.store.groups(), &GroupId::from_slice(&tracking.group_id))
        .unwrap()
        .unwrap();
    crate::room_tree::app_data(group.group_context(), component).map(<[u8]>::to_vec)
}

fn adding_metadata() -> Vec<(u16, Vec<u8>, Vec<u8>)> {
    let after = named(&[LIST, ROLES, BASE, METADATA]);
    vec![
        (APP_COMPONENTS, after.clone(), after),
        (METADATA, metadata(), metadata()),
    ]
}

/// Bob, a member with no capability, adds room metadata to `app_components` and sets it in one Commit, every member
/// listing it: taken, the addition authorized by the metadata's own rule. The room then names it and holds it.
#[test]
fn an_addition_with_its_state_that_every_member_lists_is_taken() {
    let p = Provider::in_memory("hub.example").unwrap();
    let mut room = room(&p, &ALL);
    let commit = app_data_commit(&mut room.bob_group, &room.bob, &adding_metadata());
    let taken = apply(&p, &commit);
    assert!(taken.is_ok(), "the addition was refused: {taken:?}");
    assert_eq!(
        hub_app_data(&p, APP_COMPONENTS),
        Some(named(&[LIST, ROLES, BASE, METADATA]))
    );
    assert_eq!(hub_app_data(&p, METADATA), Some(metadata()));
}

/// The same Commit with Bob's leaf not listing room metadata is refused, naming the rule, and the room is unchanged.
/// Revert check: skip the member check, and the room requires a component Bob's leaf does not list.
#[test]
fn an_addition_a_member_does_not_list_is_refused() {
    let p = Provider::in_memory("hub.example").unwrap();
    let mut room = room(&p, &[LIST, ROLES, BASE]);
    let commit = app_data_commit(&mut room.group, &room.alice, &adding_metadata());
    let refused = apply(&p, &commit);
    assert!(
        matches!(&refused, Err(UpdateRefusal::Invalid(why)) if *why == MEMBER_MISSES_ADDED),
        "PLANT-APP-COMPONENTS-MEMBER-CHECK: the room now requires a component a member does not list: {refused:?}"
    );
    assert_eq!(
        hub_app_data(&p, APP_COMPONENTS),
        Some(named(&[LIST, ROLES, BASE]))
    );
}

/// Alice drops the base policy from `app_components` and leaves the base policy in place: refused, naming the rule.
/// Revert check: skip the dropped-state check, and the room holds state it doesn't name.
#[test]
fn a_removal_that_leaves_its_state_is_refused() {
    let p = Provider::in_memory("hub.example").unwrap();
    let mut room = room(&p, &ALL);
    let after = named(&[LIST, ROLES]);
    let commit = app_data_commit(
        &mut room.group,
        &room.alice,
        &[(APP_COMPONENTS, after.clone(), after)],
    );
    let refused = apply(&p, &commit);
    assert!(
        matches!(&refused, Err(UpdateRefusal::Invalid(why)) if *why == DROPPED_KEEPS_STATE),
        "PLANT-APP-COMPONENTS-DROPPED-STATE: a removal left its state in the room: {refused:?}"
    );
    assert_eq!(hub_app_data(&p, BASE), Some(base_policy()));
}

/// Alice drops room metadata, which the room names and holds no state for: taken. Dropping the base policy and removing
/// its state in the same Commit is refused, as any remove of a room-policy component is (the hub reads updates to
/// those components, not removes), so a component that holds state can't be dropped here.
#[test]
fn a_removal_with_no_state_left_behind_is_taken() {
    let p = Provider::in_memory("hub.example").unwrap();
    let mut room = tracked_room_with(
        &p,
        Some(&roles(true)),
        &[
            (BASE, base_policy()),
            (APP_COMPONENTS, named(&[LIST, ROLES, BASE, METADATA])),
        ],
        Some((&ALL, &ALL)),
    );
    let after = named(&[LIST, ROLES, BASE]);
    let commit = app_data_commit(
        &mut room.group,
        &room.alice,
        &[(APP_COMPONENTS, after.clone(), after.clone())],
    );
    let taken = apply(&p, &commit);
    assert!(taken.is_ok(), "the removal was refused: {taken:?}");
    assert_eq!(hub_app_data(&p, APP_COMPONENTS), Some(after));
    room.group
        .merge_pending_commit(&room.alice.provider)
        .unwrap();

    let after = named(&[LIST, ROLES]);
    let commit = app_data_commit_removing(
        &mut room.group,
        &room.alice,
        &[(APP_COMPONENTS, after.clone(), after)],
        &[BASE],
    );
    let refused = apply(&p, &commit);
    assert!(
        matches!(&refused, Err(UpdateRefusal::Invalid(why)) if why.contains("not one this hub can read")),
        "a remove of the base policy was read: {refused:?}"
    );
    assert_eq!(hub_app_data(&p, BASE), Some(base_policy()));
}

/// An `app_components` change beside an update to a component this hub has no rule for is refused as unreadable: the
/// unread filter lets `app_components` through, not every component. Revert check: open the filter to every component,
/// and the Commit is taken.
#[test]
fn an_unread_component_beside_an_app_components_change_is_refused() {
    let p = Provider::in_memory("hub.example").unwrap();
    let mut room = room(&p, &[LIST, METADATA, ROLES, BASE, 0xF0F1]);
    let after = named(&[LIST, ROLES, BASE, 0xF0F1]);
    let commit = app_data_commit(
        &mut room.group,
        &room.alice,
        &[
            (APP_COMPONENTS, after.clone(), after),
            (0xF0F1, vec![1, 2, 3], vec![1, 2, 3]),
        ],
    );
    let refused = apply(&p, &commit);
    assert!(
        matches!(&refused, Err(UpdateRefusal::Invalid(why)) if why.contains("not one this hub can read")),
        "PLANT-APP-COMPONENTS-UNREAD: a component with no rule was taken beside app_components: {refused:?}"
    );
    assert_eq!(hub_app_data(&p, 0xF0F1), None);
}

/// An `app_components` update that doesn't decode as a ComponentsList is refused, as §5.1 says.
/// Revert check: take the value undecoded, and the room holds a list nobody can read.
#[test]
fn an_app_components_update_that_is_not_a_components_list_is_refused() {
    let p = Provider::in_memory("hub.example").unwrap();
    let mut room = room(&p, &ALL);
    let garbage = vec![0x05, 0x00, 0x22, 0x00];
    let commit = app_data_commit(
        &mut room.group,
        &room.alice,
        &[(APP_COMPONENTS, garbage.clone(), garbage)],
    );
    let refused = apply(&p, &commit);
    assert!(
        matches!(&refused, Err(UpdateRefusal::Invalid(why)) if why.contains("ComponentsList") || why.contains("list of component IDs")),
        "PLANT-APP-COMPONENTS-UNDECODED: an app_components value that is not a ComponentsList was taken: {refused:?}"
    );
    assert_eq!(
        hub_app_data(&p, APP_COMPONENTS),
        Some(named(&[LIST, ROLES, BASE]))
    );
}

/// Two updates to `app_components` in one Commit: the last becomes the entry (§5.1), and it is the one held to the
/// rules. Revert check: take the first, and the room names what the first update said.
#[test]
fn of_two_app_components_updates_the_last_wins() {
    let p = Provider::in_memory("hub.example").unwrap();
    let mut room = room(&p, &ALL);
    let first = named(&[LIST, ROLES, BASE, METADATA]);
    let last = named(&[LIST, ROLES, BASE, METADATA, 0x0024]);
    let commit = app_data_commit(
        &mut room.group,
        &room.alice,
        &[
            (APP_COMPONENTS, first.clone(), first),
            (APP_COMPONENTS, last.clone(), last.clone()),
        ],
    );
    // Alice's and Bob's leaves don't list 0x0024, which only the last update names: refused on the last.
    let refused = apply(&p, &commit);
    assert!(
        matches!(&refused, Err(UpdateRefusal::Invalid(why)) if *why == MEMBER_MISSES_ADDED),
        "PLANT-APP-COMPONENTS-LAST-WINS: the first of two updates was the one held to the rules: {refused:?}"
    );
    room.group
        .clear_pending_commit(room.alice.provider.storage())
        .unwrap();

    let other = named(&[LIST, ROLES, BASE, 0x0024]);
    let last = named(&[LIST, ROLES, BASE, METADATA]);
    let commit = app_data_commit(
        &mut room.group,
        &room.alice,
        &[
            (APP_COMPONENTS, other.clone(), other),
            (APP_COMPONENTS, last.clone(), last.clone()),
        ],
    );
    let taken = apply(&p, &commit);
    assert!(taken.is_ok(), "the last update was refused: {taken:?}");
    assert_eq!(hub_app_data(&p, APP_COMPONENTS), Some(last));
}

/// A bare addition (no state with it) needs `canChangeRoomMembershipStyle`: Bob, a member without it, is refused;
/// Alice, an admin with it, makes it. Revert check: authorize a bare change for any member, and Bob narrows who may
/// join the room.
#[test]
fn a_bare_addition_needs_can_change_room_membership_style() {
    let p = Provider::in_memory("hub.example").unwrap();
    let mut room = room(&p, &ALL);
    let after = named(&[LIST, ROLES, BASE, METADATA]);
    let update = [(APP_COMPONENTS, after.clone(), after.clone())];
    let bobs = app_data_commit(&mut room.bob_group, &room.bob, &update);
    let refused = apply(&p, &bobs);
    assert!(
        matches!(&refused, Err(UpdateRefusal::Policy(why)) if why.contains("canChangeRoomMembershipStyle")),
        "PLANT-APP-COMPONENTS-BARE-CAPABILITY: a member without canChangeRoomMembershipStyle changed the room's required \
         components: {refused:?}"
    );
    assert_eq!(
        hub_app_data(&p, APP_COMPONENTS),
        Some(named(&[LIST, ROLES, BASE]))
    );

    let alices = app_data_commit(&mut room.group, &room.alice, &update);
    let taken = apply(&p, &alices);
    assert!(
        taken.is_ok(),
        "Alice's bare addition was refused: {taken:?}"
    );
    assert_eq!(hub_app_data(&p, APP_COMPONENTS), Some(after));
}

/// In a room whose tree the hub does not keep (taken as `untracked_rooms = "accept"` allows), an `app_components`
/// change is refused, by name: the member check needs the tree. Revert check: let the untracked guard name it as a
/// did_webvh change, and the refusal says so.
#[test]
fn an_app_components_change_in_an_untracked_room_is_refused_by_name() {
    let accept = crate::policy::HubPolicy {
        untracked_rooms: crate::policy::UntrackedRooms::Accept,
        ..crate::policy::HubPolicy::default()
    };
    let p = Provider::in_memory("hub.example")
        .unwrap()
        .with_policy(accept);
    let alice = Member::new(ALICE);
    let mut group = alice.create_group(GROUP);
    p.add_participant(ROOM, ALICE, NOW).unwrap();
    let after = named(&[METADATA]);
    let commit = app_data_commit(
        &mut group,
        &alice,
        &[(APP_COMPONENTS, after.clone(), after)],
    );
    let refused = apply(&p, &commit);
    assert!(
        matches!(&refused, Err(UpdateRefusal::Policy(why)) if why.contains("app_components change to a room whose ratchet tree")),
        "PLANT-APP-COMPONENTS-UNTRACKED: an untracked room's app_components change was not refused by name: {refused:?}"
    );
    assert!(p.room_tracking(ROOM).unwrap().is_none());
}
