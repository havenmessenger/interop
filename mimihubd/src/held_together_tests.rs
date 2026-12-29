//! More is held about one device than one Commit can carry, and the room's next Commit goes through all the same: the hub
//! demands of it what MLS lets it carry, and never less than a leave.

use super::*;
use mimi_core::commit_wire::decode_proposal_message;

fn reference(message: &[u8]) -> Vec<u8> {
    decode_proposal_message(message).unwrap().reference
}

/// Bob's Update of his own leaf, held by the hub.
fn bob_renews(p: &Provider, room: &mut Room) -> Vec<u8> {
    let (bob, group) = (&room.members[1], &mut room.groups[1]);
    let (update, _) = group
        .propose_self_update(&bob.provider, &bob.signer, LeafNodeParameters::default())
        .unwrap();
    let update = update.tls_serialize_detached().unwrap();
    p.hold_update_proposal(ROOM, Some(&peer()), &update, NOW)
        .expect("a member renews its own leaf");
    update
}

fn left_out(answer: Result<(), UpdateRefusal>) -> Vec<Vec<u8>> {
    match answer {
        Err(UpdateRefusal::InvalidProposals(_, names)) => names,
        other => panic!("refused for what it leaves out: {other:?}"),
    }
}

/// Bob renews his leaf and leaves before anybody commits. Alice holds both, and her Commit carries the Remove alone, as
/// RFC 9420 §12.2 has it.
///
/// Revert check: demand the Update too, and no Commit goes through until it expires (PLANT-UPDATE-OF-A-LEAVER). Take the
/// Update for the Remove, and Bob stays in though he left (PLANT-UPDATE-STANDS-IN).
#[test]
fn a_member_that_renews_and_leaves_is_out_with_the_next_commit() {
    let p = Provider::in_memory("hub.example").unwrap();
    let mut room = tracked_room(&p);
    let update = bob_renews(&p, &mut room);
    let leave = leave(&mut room, 1);
    p.hold_leave_proposals(ROOM, Some(&peer()), leave.iter(), NOW)
        .unwrap();

    // Carol's client missed the Remove: hers would keep Bob's device in.
    keep(&mut room, 2, std::slice::from_ref(&update));
    let (carol, group) = (&room.members[2], &mut room.groups[2]);
    let (without, _, _) = group
        .commit_to_pending_proposals(&carol.provider, &carol.signer)
        .unwrap();
    assert!(
        left_out(apply(&p, &without.tls_serialize_detached().unwrap()))
            .contains(&reference(&leave[0])),
        "PLANT-UPDATE-STANDS-IN: who asked to leave is out with the next Commit"
    );

    keep(&mut room, 0, &[vec![update], leave].concat());
    let commit = alices_commit(&mut room, &[]);
    apply(&p, &commit)
        .expect("PLANT-UPDATE-OF-A-LEAVER: the Commit carries all that one Commit can");
    assert_eq!(hub_list(&p), [uri("alice"), uri("carol"), uri("dave")]);
}

/// Bob's client sends two Updates before anybody commits: a Commit carries the later one.
///
/// Revert check: demand both, and no Commit goes through until the first expires (PLANT-EVERY-UPDATE-DEMANDED).
#[test]
fn of_two_updates_of_one_leaf_the_later_one_is_demanded() {
    let p = Provider::in_memory("hub.example").unwrap();
    let mut room = tracked_room(&p);
    let first = bob_renews(&p, &mut room);
    let second = bob_renews(&p, &mut room);

    keep(&mut room, 2, std::slice::from_ref(&first));
    let (carol, group) = (&room.members[2], &mut room.groups[2]);
    let (older, _, _) = group
        .commit_to_pending_proposals(&carol.provider, &carol.signer)
        .unwrap();
    assert_eq!(
        left_out(apply(&p, &older.tls_serialize_detached().unwrap())),
        [reference(&second)],
        "the leaf Bob has moved on from is not put in his place"
    );

    keep(&mut room, 0, &[first, second]);
    let commit = alices_commit(&mut room, &[]);
    apply(&p, &commit).expect("PLANT-EVERY-UPDATE-DEMANDED: one Update for each leaf");
}

/// Bob's client sends its leave again before anybody commits, with other authenticated data, so its Remove has a reference
/// of its own (an equal message has an equal one: the signature is deterministic). Nothing more is held, in the store or in
/// the group the hub keeps, and the Commit of the first goes through.
///
/// Revert check: queue it in the hub's group all the same, and what that group keeps grows past every bound on what a room
/// holds (PLANT-GROUP-KEEPS-MORE).
#[test]
fn a_leave_sent_again_is_kept_once_in_the_hubs_group_too() {
    let p = Provider::in_memory("hub.example").unwrap();
    let mut room = tracked_room(&p);
    let kept = |p: &Provider| {
        tracked_group(p)
            .queued_proposals(&p.store.groups())
            .unwrap()
            .len()
    };
    let first = leave(&mut room, 1);
    room.groups[1].set_aad(b"again".to_vec());
    let again = leave(&mut room, 1);
    assert_ne!(reference(&first[0]), reference(&again[0]));
    let hold = |messages: &[Vec<u8>]| {
        p.hold_leave_proposals(ROOM, Some(&peer()), messages.iter(), NOW)
            .unwrap()
    };
    assert_eq!(hold(&first), first);
    assert_eq!(kept(&p), 2);
    assert!(hold(&again).is_empty());
    assert_eq!(kept(&p), 2, "PLANT-GROUP-KEEPS-MORE");

    keep(&mut room, 0, &first);
    let commit = alices_commit(&mut room, &[]);
    apply(&p, &commit).expect("the leave that is held is carried");
    assert_eq!(hub_list(&p), [uri("alice"), uri("carol"), uri("dave")]);
}

/// Alice's Commit that takes the member at `member`, of the tree and of the list, out by value and carries by reference what
/// her group holds.
fn alice_removes(room: &mut Room, member: u32) -> Vec<u8> {
    let (alice, group) = (&room.members[0], &mut room.groups[0]);
    let mut stage = group
        .commit_builder()
        .propose_removals([LeafNodeIndex::new(member)])
        .add_proposals([Proposal::AppDataUpdate(Box::new(
            AppDataUpdateProposal::update(PARTICIPANT_LIST_COMPONENT, removing(member)),
        ))])
        .load_psks(alice.provider.storage())
        .unwrap();
    let proposals: Vec<AppDataUpdateProposal> =
        stage.app_data_update_proposals().cloned().collect();
    let mut updater = stage.app_data_dictionary_updater();
    resolved(&mut updater, proposals.iter());
    let changes = updater.changes();
    stage.with_app_data_dictionary_updates(changes);
    let (commit, _welcome, _group_info) = stage
        .build(
            alice.provider.rand(),
            alice.provider.crypto(),
            &alice.signer,
            |_| true,
        )
        .unwrap()
        .stage_commit(&alice.provider)
        .unwrap()
        .into_contents();
    commit.tls_serialize_detached().unwrap()
}

/// Alice removes Bob while an Update of his is held: her Commit can't carry both.
///
/// Revert check: demand the Update of a leaf the Commit removes itself, and Bob keeps himself in by sending one every
/// quarter of an hour (PLANT-UPDATE-HOLDS-OFF-A-REMOVAL).
#[test]
fn a_held_update_does_not_keep_its_sender_in_the_room() {
    let p = Provider::in_memory("hub.example").unwrap();
    let mut room = tracked_room(&p);
    let update = bob_renews(&p, &mut room);
    keep(&mut room, 0, &[update]);
    let commit = alice_removes(&mut room, 1);
    apply(&p, &commit).expect("PLANT-UPDATE-HOLDS-OFF-A-REMOVAL: Alice may remove Bob");
    assert_eq!(hub_list(&p), [uri("alice"), uri("carol"), uri("dave")]);
}

/// Bob's leave is held when Alice removes Carol: one Commit takes Bob out by reference and Carol by value, each with their
/// entry of the list. Alice doesn't have to commit Bob's leave first.
///
/// Revert check: take a held change for a second one beside hers, and whoever proposes something in time keeps Carol in
/// (PLANT-REMOVAL-WAITS-FOR-A-LEAVE).
#[test]
fn a_removal_by_value_goes_beside_a_held_leave() {
    let p = Provider::in_memory("hub.example").unwrap();
    let mut room = tracked_room(&p);
    let leave = leave(&mut room, 1);
    p.hold_leave_proposals(ROOM, Some(&peer()), leave.iter(), NOW)
        .unwrap();
    keep(&mut room, 0, &leave);
    let commit = alice_removes(&mut room, 2);
    apply(&p, &commit).expect("PLANT-REMOVAL-WAITS-FOR-A-LEAVE: both go in one Commit");
    assert_eq!(hub_list(&p), [uri("alice"), uri("dave")]);
}
