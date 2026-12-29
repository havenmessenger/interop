//! What is held for a room's next Commit never keeps the room without one: the hub holds nothing that no Commit could carry,
//! and demands of it a leave, no more and no less.

use super::*;
use mimi_core::commit_wire::decode_proposal_message;
use openmls_traits::OpenMlsProvider;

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

/// Bob's Update reaches the hub right before a Commit whose maker had not seen it, and one right after another: the Commit
/// may leave out any of them.
///
/// Revert check: demand a held Update, and a member who renews its leaf in time holds off whoever commits
/// (PLANT-UPDATE-DEMANDED).
#[test]
fn a_commit_may_leave_a_held_update_out() {
    let p = Provider::in_memory("hub.example").unwrap();
    let mut room = tracked_room(&p);
    bob_renews(&p, &mut room);
    let commit = alice_removes(&mut room, 3);
    apply(&p, &commit).expect("PLANT-UPDATE-DEMANDED: Alice had not seen it");
    assert_eq!(hub_list(&p), [uri("alice"), uri("bob"), uri("carol")]);

    let p = Provider::in_memory("hub.example").unwrap();
    let mut room = tracked_room(&p);
    let first = bob_renews(&p, &mut room);
    bob_renews(&p, &mut room);
    keep(&mut room, 0, &[first]);
    let commit = alices_commit(&mut room, &[]);
    apply(&p, &commit).expect("PLANT-UPDATE-DEMANDED: Alice had seen the first alone");
}

/// The hub's answer to a Commit that names Bob's Update and does not apply says so by the Update's name.
///
/// Revert check: refuse it as any other, and its maker can't tell what to leave out (PLANT-UPDATE-UNNAMED).
#[test]
fn a_commit_that_does_not_apply_is_told_the_updates_it_names() {
    let p = Provider::in_memory("hub.example").unwrap();
    let mut room = tracked_room(&p);
    let update = bob_renews(&p, &mut room);
    keep(&mut room, 0, std::slice::from_ref(&update));
    let mut commit = alices_commit(&mut room, &[]);
    // The last byte of the signature: after it come the confirmation tag and the membership tag, each with its length.
    let signed = commit.len() - 2 * 33 - 1;
    commit[signed] ^= 1;
    match apply(&p, &commit) {
        Err(UpdateRefusal::InvalidProposals(_, names)) => {
            assert_eq!(names, [reference(&update)], "PLANT-UPDATE-UNNAMED");
        }
        other => panic!("PLANT-UPDATE-UNNAMED: {other:?}"),
    }
}

/// The member's client with a source of randomness that always gives the same: two such clients make the same key.
struct SameKey<'a>(&'a Member);

impl openmls_traits::random::OpenMlsRand for SameKey<'_> {
    type Error = std::convert::Infallible;

    fn random_array<const N: usize>(&self) -> Result<[u8; N], Self::Error> {
        Ok([7; N])
    }

    fn random_vec(&self, len: usize) -> Result<Vec<u8>, Self::Error> {
        Ok(vec![7; len])
    }
}

impl<'a> OpenMlsProvider for SameKey<'a> {
    type CryptoProvider =
        <openmls_rust_crypto::OpenMlsRustCrypto as OpenMlsProvider>::CryptoProvider;
    type RandProvider = Self;
    type StorageProvider =
        <openmls_rust_crypto::OpenMlsRustCrypto as OpenMlsProvider>::StorageProvider;

    fn storage(&self) -> &Self::StorageProvider {
        self.0.provider.storage()
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        self.0.provider.crypto()
    }

    fn rand(&self) -> &Self::RandProvider {
        self
    }
}

/// The Update of the member at `at`, whose new encryption key is the same whoever makes it.
fn renews_to_the_same_key(room: &mut Room, at: usize) -> Vec<u8> {
    let (member, group) = (&room.members[at], &mut room.groups[at]);
    let (update, _) = group
        .propose_self_update(
            &SameKey(member),
            &member.signer,
            LeafNodeParameters::default(),
        )
        .unwrap();
    update.tls_serialize_detached().unwrap()
}

/// Carol's Update brings the key that Bob's held one does, and then the key that Bob's leaf has. An encryption key is one
/// leaf's alone (RFC 9420 §7.3). The room's next Commit goes through after each refusal.
///
/// Revert check: hold it (PLANT-KEY-TWICE).
#[test]
fn an_update_with_another_leafs_encryption_key_is_not_held() {
    let p = Provider::in_memory("hub.example").unwrap();
    let mut room = tracked_room(&p);
    let holds = |update: &[u8]| p.hold_update_proposal(ROOM, Some(&peer()), update, NOW);
    let bobs = renews_to_the_same_key(&mut room, 1);
    holds(&bobs).expect("the first to bring a key may");
    let carols = renews_to_the_same_key(&mut room, 2);
    assert!(
        matches!(holds(&carols), Err(UpdateRefusal::Invalid(_))),
        "PLANT-KEY-TWICE: beside a held Update"
    );

    keep(&mut room, 0, std::slice::from_ref(&bobs));
    let commit = alices_commit(&mut room, &[]);
    apply(&p, &commit).expect("the room goes on");
    room.groups[2]
        .clear_pending_proposals(room.members[2].provider.storage())
        .unwrap();
    keep(&mut room, 2, &[bobs]);
    let ProcessedMessageContent::StagedCommitMessage(staged) = deliver(&mut room, 2, &commit)
    else {
        panic!("Alice's Commit");
    };
    let (carol, group) = (&room.members[2], &mut room.groups[2]);
    group.merge_staged_commit(&carol.provider, *staged).unwrap();
    let carols = renews_to_the_same_key(&mut room, 2);
    assert!(
        matches!(holds(&carols), Err(UpdateRefusal::Invalid(_))),
        "PLANT-KEY-TWICE: beside Bob's leaf"
    );
}

/// The Update of the member at `at` to the signature key of `key`, a client of the same user, which signs the new leaf.
fn renews_to_the_key_of(room: &mut Room, at: usize, key: &Member) -> Vec<u8> {
    let (member, group) = (&room.members[at], &mut room.groups[at]);
    let (update, _) = group
        .propose_self_update_with_new_signer(
            &member.provider,
            &member.signer,
            NewSignerBundle {
                signer: &key.signer,
                credential_with_key: key.credential.clone(),
            },
            LeafNodeParameters::default(),
        )
        .unwrap();
    update.tls_serialize_detached().unwrap()
}

/// Bob has two clients. One renews its leaf to the signature key of the other, and then both bring the same new key: a
/// signature key is one leaf's alone too (RFC 9420 §7.3). A renewal that keeps its own key is held.
///
/// Revert check: look at the encryption key alone, and the members whose clients check both fall out of the room at the
/// Commit the others take (PLANT-SIGNATURE-KEY-TWICE).
#[test]
fn an_update_with_another_leafs_signature_key_is_not_held() {
    let p = Provider::in_memory("hub.example").unwrap();
    let mut room = tracked_room_of(&p, &["alice", "bob", "bob", "dave"]);
    let holds = |update: &[u8]| p.hold_update_proposal(ROOM, Some(&peer()), update, NOW);
    let mut others = Member::new(&uri("bob"));
    std::mem::swap(&mut others.signer, &mut room.members[2].signer);
    others.credential = room.members[2].credential.clone();
    let taken = renews_to_the_key_of(&mut room, 1, &others);
    assert!(
        matches!(holds(&taken), Err(UpdateRefusal::Invalid(_))),
        "PLANT-SIGNATURE-KEY-TWICE: beside the other client's leaf"
    );
    std::mem::swap(&mut others.signer, &mut room.members[2].signer);

    let new = Member::new(&uri("bob"));
    let first = renews_to_the_key_of(&mut room, 1, &new);
    holds(&first).expect("the first to bring a key may");
    let second = renews_to_the_key_of(&mut room, 2, &new);
    assert!(
        matches!(holds(&second), Err(UpdateRefusal::Invalid(_))),
        "PLANT-SIGNATURE-KEY-TWICE: beside a held Update"
    );
    let (dave, group) = (&room.members[3], &mut room.groups[3]);
    let (same, _) = group
        .propose_self_update(&dave.provider, &dave.signer, LeafNodeParameters::default())
        .unwrap();
    holds(&same.tls_serialize_detached().unwrap()).expect("a client may keep its own key");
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
/// Revert check: demand the Update of a leaf the Commit removes itself (PLANT-UPDATE-HOLDS-OFF-A-REMOVAL).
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
