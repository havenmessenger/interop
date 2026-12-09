//! A member's Commit that references no proposals and renews only its own path (RFC 9420 §12.4), through the hub's own
//! `update` path with openmls Commits: taken in a room whose tree the hub keeps, held to the successor rule on the
//! renewed leaf, and refused in a room whose tree the hub does not keep.

use super::*;

fn tree_of(p: &Provider) -> PublicGroup {
    let tracking = p.room_tracking(ROOM).unwrap().unwrap();
    PublicGroup::load(&p.store.groups(), &GroupId::from_slice(&tracking.group_id))
        .unwrap()
        .unwrap()
}

/// Bob renews his own path with no proposal (openmls `self_update`): the hub takes it, the room moves to the next epoch
/// with the tree Bob holds after it, and the list is unchanged. Revert check: take only Commits that change a list or a
/// client, and Bob's renewal is refused as carrying no change.
#[test]
fn a_members_commit_renewing_only_its_own_path_is_taken() {
    let p = Provider::in_memory("hub.example").unwrap();
    let mut room = tracked_room(&p, Some(&roles(true)));
    let before = tree_of(&p).group_context().epoch().as_u64();
    let commit = room
        .bob_group
        .self_update(&room.bob.provider, &room.bob.signer, Default::default())
        .unwrap()
        .into_contents()
        .0;
    room.bob_group
        .merge_pending_commit(&room.bob.provider)
        .unwrap();
    let taken = apply(&p, &commit.tls_serialize_detached().unwrap());
    assert!(
        taken.is_ok(),
        "PLANT-KEY-ROTATION: a member's Commit renewing only its own path was refused: {taken:?}"
    );
    let hub = tree_of(&p);
    assert_eq!(hub.group_context().epoch().as_u64(), before + 1);
    assert_eq!(
        hub.export_ratchet_tree().tls_serialize_detached().unwrap(),
        room.bob_group
            .export_ratchet_tree()
            .tls_serialize_detached()
            .unwrap(),
        "the hub's tree is the one Bob holds after his renewal"
    );
    assert_eq!(
        (role_of(&p, ALICE), role_of(&p, BOB)),
        (Some(ADMIN), Some(MEMBER))
    );
}

/// In a room whose tree the hub does not keep (taken as `untracked_rooms = "accept"` allows), a Commit renewing only its
/// committer's path is refused as carrying no change: nothing names its committer, so no successor rule can hold it.
/// Revert check: take such a Commit whatever the room, and Alice's renewal is taken.
#[test]
fn a_commit_renewing_only_its_own_path_in_an_untracked_room_is_refused() {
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
    let commit = group
        .self_update(&alice.provider, &alice.signer, Default::default())
        .unwrap()
        .into_contents()
        .0;
    let refused = apply(&p, &commit.tls_serialize_detached().unwrap());
    assert!(
        matches!(&refused, Err(UpdateRefusal::Invalid(why)) if why.contains("carries no participant-list")),
        "PLANT-KEY-ROTATION-UNTRACKED: a renewal was taken in a room whose tree the hub does not keep: {refused:?}"
    );
    assert!(p.room_tracking(ROOM).unwrap().is_none());
}
