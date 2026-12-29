//! A leave names every client of the user who leaves, and nobody else's (protocol-07 §3.5). In a room whose tree the hub keeps
//! it holds only such a leave.

use super::*;
use openmls_traits::storage::StorageProvider as _;

/// Alice, Bob with two clients, and Dave: the tree's leaves 0 to 3, of three users.
const BOB_TWICE: [&str; 4] = ["alice", "bob", "bob", "dave"];
const BOB: u32 = 1;

/// The proposal of the member at `from` of the tree to remove `leaf`.
fn removal(room: &mut Room, from: usize, leaf: u32) -> Vec<u8> {
    let (member, group) = (&room.members[from], &mut room.groups[from]);
    let (remove, _) = group
        .propose_remove_member(&member.provider, &member.signer, LeafNodeIndex::new(leaf))
        .unwrap();
    remove.tls_serialize_detached().unwrap()
}

/// The proposal of the member at `from` to take the user at `index` off the list.
fn off_the_list(room: &mut Room, from: usize, index: u32) -> Vec<u8> {
    let (member, group) = (&room.members[from], &mut room.groups[from]);
    let (change, _) = group
        .propose_app_data_update(
            &member.provider,
            &member.signer,
            PARTICIPANT_LIST_COMPONENT,
            AppDataUpdateOperation::Update(removing(index).into()),
        )
        .unwrap();
    change.tls_serialize_detached().unwrap()
}

/// The proposal of the member at `from` to remove `leaf`, where nobody is. Its client makes no such proposal, so it is made
/// on a copy of its group whose tree has the first member there too; what is signed names the leaf alone.
fn removal_of_nobody(room: &Room, from: usize, leaf: usize) -> Vec<u8> {
    let member = &room.members[from];
    let copy = openmls_rust_crypto::OpenMlsRustCrypto::default();
    let mut values = member.provider.storage().values.read().unwrap().clone();
    let stored = values
        .iter_mut()
        .find(|(key, _)| key.starts_with(b"Tree"))
        .map(|(_, tree)| tree)
        .unwrap();
    let mut tree: serde_json::Value = serde_json::from_slice(stored).unwrap();
    let size = (leaf + 1).next_power_of_two();
    for (nodes, count) in [("leaf_nodes", size), ("parent_nodes", size - 1)] {
        let nodes = tree["tree"][nodes].as_array_mut().unwrap();
        while nodes.len() < count {
            nodes.push(serde_json::json!({ "node": null }));
        }
    }
    tree["tree"]["leaf_nodes"][leaf] = tree["tree"]["leaf_nodes"][0].clone();
    *stored = serde_json::to_vec(&tree).unwrap();
    *copy.storage().values.write().unwrap() = values;
    let mut group = MlsGroup::load(copy.storage(), room.groups[from].group_id())
        .unwrap()
        .unwrap();
    let (remove, _) = group
        .propose_remove_member(
            &copy,
            &member.signer,
            LeafNodeIndex::new(u32::try_from(leaf).unwrap()),
        )
        .unwrap();
    remove.tls_serialize_detached().unwrap()
}

fn held(p: &Provider, leave: &[Vec<u8>]) -> Result<Vec<Vec<u8>>, UpdateRefusal> {
    p.hold_leave_proposals(ROOM, Some(&peer()), leave.iter(), NOW)
}

/// A leave that names one client too many, one where nobody is, or one too few is refused whole, and the room's next Commit
/// goes through without it.
///
/// Revert check: hold what a leave names, whoever's it is (PLANT-LEAVE-NOT-ITS-USERS).
#[test]
fn a_leave_that_names_other_clients_than_its_users_is_refused_whole() {
    for wrong in ["another's", "nobody's", "one missing"] {
        let p = Provider::in_memory("hub.example").unwrap();
        let mut room = tracked_room_of(&p, &BOB_TWICE);
        let mut leave = vec![removal(&mut room, 1, 1), off_the_list(&mut room, 1, BOB)];
        if wrong != "one missing" {
            leave.push(removal(&mut room, 1, 2));
        }
        match wrong {
            "another's" => leave.push(removal(&mut room, 1, 3)),
            "nobody's" => leave.push(removal_of_nobody(&room, 1, 9)),
            _ => {}
        }
        let refused = held(&p, &leave).expect_err("PLANT-LEAVE-NOT-ITS-USERS");
        assert!(
            matches!(refused, UpdateRefusal::NotAllowed),
            "PLANT-LEAVE-NOT-ITS-USERS: {wrong}: {refused:?}"
        );
        let leaves = tracked_group(&p)
            .queued_proposals(&p.store.groups())
            .unwrap();
        assert!(leaves.is_empty(), "{wrong}: nothing of it is held");
        let dave = u32::try_from(BOB_TWICE.len() - 2).unwrap();
        let commit = alices_commit_without(&mut room, 3, dave);
        apply(&p, &commit).expect("PLANT-LEAVE-NOT-ITS-USERS: the room goes on");
        assert_eq!(hub_list(&p), [uri("alice"), uri("bob")], "{wrong}");
    }
}

/// Alice's Commit that takes out the client at `leaf` and its user, at `index` of the list.
fn alices_commit_without(room: &mut Room, leaf: u32, index: u32) -> Vec<u8> {
    let (alice, group) = (&room.members[0], &mut room.groups[0]);
    let mut stage = group
        .commit_builder()
        .propose_removals([LeafNodeIndex::new(leaf)])
        .add_proposals([Proposal::AppDataUpdate(Box::new(
            AppDataUpdateProposal::update(PARTICIPANT_LIST_COMPONENT, removing(index)),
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

/// Bob leaves with both his clients, each of which sends the whole leave at once. The first is held, the second answered as
/// done, and Alice's Commit takes both clients out.
///
/// Revert check: take a user for one client (PLANT-ONE-CLIENT-A-USER).
#[test]
fn a_user_with_two_clients_leaves_with_both() {
    let p = Provider::in_memory("hub.example").unwrap();
    let mut room = tracked_room_of(&p, &BOB_TWICE);
    let whole = |room: &mut Room, from: usize| {
        vec![
            removal(room, from, 1),
            removal(room, from, 2),
            off_the_list(room, from, BOB),
        ]
    };
    let first = whole(&mut room, 1);
    let second = whole(&mut room, 2);
    assert_eq!(held(&p, &first).expect("PLANT-ONE-CLIENT-A-USER"), first);
    assert!(held(&p, &second).expect("said already").is_empty());

    keep(&mut room, 0, &first);
    let commit = alices_commit(&mut room, &[]);
    apply(&p, &commit).expect("the Commit takes the leave in");
    assert_eq!(hub_list(&p), [uri("alice"), uri("dave")]);
    assert_eq!(tracked_group(&p).members().count(), 2);
}
