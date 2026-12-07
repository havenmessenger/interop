//! A member's Commit that adds or removes clients and changes no list, through the hub's own `update` path with openmls
//! Commits (room-policy-04 §8.1.1-§8.1.2): a further client of one's own by `canAddOwnClient`, one's own client removed
//! by `canRemoveOwnClient`, another's by `canKick`; refused whole when any client in it is not allowed, and refused in a
//! room whose tree the hub does not keep.

use super::*;
use crate::mls_fixtures::add_commit;

/// Alice an admin that may kick (`kick`); Bob a member that may add and remove its own clients as `member` says.
fn own_client_roles(member: Vec<Capability>, kick: bool) -> Vec<Role> {
    let mut admin = vec![Capability::AddParticipant, Capability::RemoveParticipant];
    if kick {
        admin.push(Capability::Kick);
    }
    vec![
        role(ADMIN, admin, &[(0, &[MEMBER]), (MEMBER, &[0])]),
        role(MEMBER, member, &[(MEMBER, &[0])]),
    ]
}

fn members(p: &Provider) -> usize {
    let tracking = p.room_tracking(ROOM).unwrap().unwrap();
    PublicGroup::load(&p.store.groups(), &GroupId::from_slice(&tracking.group_id))
        .unwrap()
        .unwrap()
        .members()
        .count()
}

fn refused_as(result: &Result<(), UpdateRefusal>, why: &str) -> bool {
    matches!(result, Err(UpdateRefusal::Invalid(said)) if *said == why)
}

/// Bob's Commit adding a further client of his own, merged on his side.
fn bobs_own_client(room: &mut Room) -> Vec<u8> {
    add_commit(&mut room.bob_group, &room.bob, &[&Member::new(BOB)]).0
}

/// Bob adds a further client of his own with canAddOwnClient: the hub takes it, the tree holds three clients and the
/// list is unchanged. Without the capability it is refused, no-add-own-client; a client of Alice's added by Bob is
/// refused, not-own-client. Revert check: skip the Add rule, and both refused Commits are taken.
#[test]
fn a_member_adds_a_further_client_of_its_own_only_with_add_own_client() {
    let p = Provider::in_memory("hub.example").unwrap();
    let mut room = tracked_room(
        &p,
        Some(&own_client_roles(vec![Capability::AddOwnClient], false)),
    );
    let result = apply(&p, &bobs_own_client(&mut room));
    assert!(result.is_ok(), "PLANT-OWN-CLIENT-ADD-ACCEPT: {result:?}");
    assert_eq!(members(&p), 3);
    assert_eq!(
        (role_of(&p, ALICE), role_of(&p, BOB)),
        (Some(ADMIN), Some(MEMBER))
    );

    let p = Provider::in_memory("hub.example").unwrap();
    let mut room = tracked_room(&p, Some(&own_client_roles(Vec::new(), false)));
    let result = apply(&p, &bobs_own_client(&mut room));
    assert!(
        refused_as(&result, crate::list_leaves::NO_ADD_OWN_CLIENT),
        "PLANT-OWN-CLIENT-ADD-CAPABILITY: {result:?}"
    );
    assert_eq!(members(&p), 2);

    let p = Provider::in_memory("hub.example").unwrap();
    let mut room = tracked_room(
        &p,
        Some(&own_client_roles(vec![Capability::AddOwnClient], false)),
    );
    let alices = add_commit(&mut room.bob_group, &room.bob, &[&Member::new(ALICE)]).0;
    let result = apply(&p, &alices);
    assert!(
        refused_as(&result, crate::list_leaves::NOT_OWN_CLIENT),
        "PLANT-OWN-CLIENT-ADD-ANOTHERS: {result:?}"
    );
    assert_eq!(members(&p), 2);
}

/// Bob, with two clients, removes his second with canRemoveOwnClient: taken, and the list keeps him. Without the
/// capability the same Remove is refused. Revert check: let a user remove its own client without the capability, and
/// the second Commit is taken.
#[test]
fn a_member_removes_its_own_client_only_with_remove_own_client() {
    for (may, taken) in [(true, true), (false, false)] {
        let mut member = vec![Capability::AddOwnClient];
        if may {
            member.push(Capability::RemoveOwnClient);
        }
        let p = Provider::in_memory("hub.example").unwrap();
        let mut room = tracked_room(&p, Some(&own_client_roles(member, false)));
        apply(&p, &bobs_own_client(&mut room)).unwrap();
        let (remove, _, _) = room
            .bob_group
            .remove_members(
                &room.bob.provider,
                &room.bob.signer,
                &[LeafNodeIndex::new(2)],
            )
            .unwrap();
        let result = apply(&p, &remove.tls_serialize_detached().unwrap());
        if taken {
            assert!(result.is_ok(), "PLANT-OWN-CLIENT-REMOVE-ACCEPT: {result:?}");
            assert_eq!(members(&p), 2);
            assert_eq!(role_of(&p, BOB), Some(MEMBER));
        } else {
            assert!(
                refused_as(&result, crate::list_leaves::CLIENT_OF_ANOTHER),
                "PLANT-OWN-CLIENT-REMOVE-CAPABILITY: {result:?}"
            );
            assert_eq!(members(&p), 3);
        }
    }
}

/// Alice removes Bob's client, Bob staying listed: taken when her role holds canKick, refused without it. Revert check:
/// drop the canKick check, and the Remove without it is taken.
#[test]
fn a_member_removes_anothers_client_only_with_kick() {
    for (kick, taken) in [(true, true), (false, false)] {
        let p = Provider::in_memory("hub.example").unwrap();
        let mut room = tracked_room(&p, Some(&own_client_roles(Vec::new(), kick)));
        let (remove, _, _) = room
            .group
            .remove_members(
                &room.alice.provider,
                &room.alice.signer,
                &[LeafNodeIndex::new(1)],
            )
            .unwrap();
        let result = apply(&p, &remove.tls_serialize_detached().unwrap());
        if taken {
            assert!(result.is_ok(), "PLANT-OWN-CLIENT-KICK-ACCEPT: {result:?}");
            assert_eq!(members(&p), 1);
            assert_eq!(role_of(&p, BOB), Some(MEMBER), "Bob stays listed");
        } else {
            assert!(
                refused_as(&result, crate::list_leaves::CLIENT_OF_ANOTHER),
                "PLANT-OWN-CLIENT-KICK-REFUSED: {result:?}"
            );
            assert_eq!(members(&p), 2);
        }
    }
}

/// One Commit of Bob's adding a further client of his own (allowed) and removing Alice's client (not allowed: Bob holds
/// no canKick) is refused whole, and the tree does not move. Revert check: judge only the Commit's first client, and
/// the Commit is taken.
#[test]
fn a_commit_with_an_allowed_add_and_a_refused_remove_is_refused_whole() {
    let p = Provider::in_memory("hub.example").unwrap();
    let mut room = tracked_room(
        &p,
        Some(&own_client_roles(vec![Capability::AddOwnClient], false)),
    );
    let second = Member::new(BOB);
    let stage = room
        .bob_group
        .commit_builder()
        .propose_adds(vec![second.key_package()])
        .propose_removals(vec![LeafNodeIndex::new(0)])
        .load_psks(room.bob.provider.storage())
        .unwrap();
    let (commit, _welcome, _group_info) = stage
        .build(
            room.bob.provider.rand(),
            room.bob.provider.crypto(),
            &room.bob.signer,
            |_| true,
        )
        .unwrap()
        .stage_commit(&room.bob.provider)
        .unwrap()
        .into_contents();
    let result = apply(&p, &commit.tls_serialize_detached().unwrap());
    assert!(
        refused_as(&result, crate::list_leaves::CLIENT_OF_ANOTHER),
        "PLANT-OWN-CLIENT-WHOLE: {result:?}"
    );
    assert_eq!(members(&p), 2);
}

/// In a room whose tree the hub does not keep (taken as `untracked_rooms = "accept"` allows), a Commit that adds a
/// client and changes no list is refused, no-change-untracked: nothing names its committer. Revert check: take such a
/// Commit in an untracked room, and Alice's Add is taken.
#[test]
fn a_no_change_commit_in_an_untracked_room_is_refused_by_name() {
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
    let commit = add_commit(&mut group, &alice, &[&Member::new(ALICE)]).0;
    let result = apply(&p, &commit);
    assert!(
        matches!(&result, Err(UpdateRefusal::Invalid(why)) if why.starts_with("no-change-untracked")),
        "PLANT-OWN-CLIENT-UNTRACKED: {result:?}"
    );
}
