//! A member's Update is held for the room's next Commit when the hub can check it against the room's tree: the new leaf
//! keeps its user, and the request comes from a party that speaks for that user. The next Commit may name it, and is then
//! taken though it changes no list.

use mimi_core::participant_list::{
    encode_participant_list_data, ParticipantListData, UserRolePair,
};
use mimi_core::protocol_wire::{GroupInfoOption, GroupInfoRepresentation};
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_traits::OpenMlsProvider;

use crate::mls_fixtures::{add_and_join, group_info_after, Member};
use crate::peer::PeerIdentity;
use crate::room_tree::PARTICIPANT_LIST_COMPONENT;
use crate::{Provider, UpdateRefusal};

const ROOM: &str = "mimi://hub.example/r/room";
const GROUP: &[u8] = b"mimi://example.com/g/room";
const ALICE: &str = "mimi://example.com/u/alice";
const BOB: &str = "mimi://example.com/u/bob";
const NOW: u64 = 1_700_000_000;

fn peer() -> PeerIdentity {
    PeerIdentity::signed("example.com")
}

struct Room {
    alice: Member,
    bob: Member,
    group: MlsGroup,
    bob_group: MlsGroup,
}

/// Alice's group with Bob added and joined, both listed in its GroupContext; the hub seeded from the bundle after that
/// Commit when `seed`.
fn made_room(p: &Provider, seed: bool) -> Room {
    let alice = Member::new(ALICE);
    let bob = Member::new(BOB);
    let list = ParticipantListData {
        participants: [ALICE, BOB]
            .into_iter()
            .map(|user_uri| UserRolePair {
                user_uri: user_uri.into(),
                role_index: 1,
            })
            .collect(),
    };
    let mut group = alice.create_group_with(
        GROUP,
        &[(
            PARTICIPANT_LIST_COMPONENT,
            encode_participant_list_data(&list).unwrap(),
        )],
    );
    let bob_group = add_and_join(&mut group, &alice, &bob);
    if seed {
        let tree = group
            .export_ratchet_tree()
            .tls_serialize_detached()
            .unwrap();
        p.seed_room_tree(
            ROOM,
            0,
            Some(&peer()),
            &GroupInfoOption {
                representation: GroupInfoRepresentation::Full,
                payload: group_info_after(&group, &alice),
            },
            &[&[1u8][..], &tree].concat(),
        );
        assert!(
            p.room_tracking(ROOM).unwrap().is_some(),
            "the room is tracked"
        );
    }
    Room {
        alice,
        bob,
        group,
        bob_group,
    }
}

/// Bob's Update of his own leaf, with `parameters` (a new key, or a new credential), as his client sends it.
fn bobs_update(room: &mut Room, parameters: LeafNodeParameters) -> Vec<u8> {
    let (message, _) = room
        .bob_group
        .propose_self_update(&room.bob.provider, &room.bob.signer, parameters)
        .unwrap();
    message.tls_serialize_detached().unwrap()
}

/// Bob's Update keeping his user is held, and Alice's next Commit, which takes it in by reference, is accepted though it
/// changes no list.
#[test]
fn a_members_update_is_held_and_its_commit_taken() {
    let p = Provider::in_memory("hub.example").unwrap();
    let mut room = made_room(&p, true);
    let update = bobs_update(&mut room, LeafNodeParameters::default());
    p.hold_update_proposal(ROOM, Some(&peer()), &update, NOW)
        .expect("PLANT-HELD-UPDATE: a member's Update of its own leaf is held");
    let epoch = room.group.epoch().as_u64();
    assert_eq!(p.store.held_proposals(ROOM, epoch, NOW).unwrap().len(), 1);

    alice_keeps(&mut room, &update);
    let (commit, _, _) = room
        .group
        .commit_to_pending_proposals(&room.alice.provider, &room.alice.signer)
        .unwrap();
    p.apply_commit_bundle(
        ROOM,
        &commit.tls_serialize_detached().unwrap(),
        None,
        Some(&peer()),
        NOW,
    )
    .expect("PLANT-HELD-UPDATE-COMMIT: the Commit taking in the held Update is accepted");
}

/// An Update whose new leaf names another user is not a successor of the sender's leaf, and is not held.
#[test]
fn an_update_that_renames_its_user_is_refused() {
    let p = Provider::in_memory("hub.example").unwrap();
    let mut room = made_room(&p, true);
    let renamed = LeafNodeParameters::builder()
        .with_credential_with_key(CredentialWithKey {
            credential: BasicCredential::new(b"mimi://example.com/u/mallory".to_vec()).into(),
            signature_key: room.bob.credential.signature_key.clone(),
        })
        .build();
    let update = bobs_update(&mut room, renamed);
    assert!(
        matches!(
            p.hold_update_proposal(ROOM, Some(&peer()), &update, NOW),
            Err(UpdateRefusal::Invalid(_))
        ),
        "PLANT-UPDATE-SUCCESSOR: an Update naming another user was held"
    );
}

/// A party that does not speak for the sender's user holds no Update for it, and a room whose tree the hub does not keep
/// holds none at all.
#[test]
fn an_update_is_held_only_for_the_senders_provider_in_a_tracked_room() {
    let p = Provider::in_memory("hub.example").unwrap();
    let mut room = made_room(&p, true);
    let update = bobs_update(&mut room, LeafNodeParameters::default());
    assert!(
        matches!(
            p.hold_update_proposal(
                ROOM,
                Some(&PeerIdentity::signed("other.example")),
                &update,
                NOW
            ),
            Err(UpdateRefusal::NotAllowed)
        ),
        "PLANT-UPDATE-SPEAKER: another provider held an Update for this provider's user"
    );

    let untracked = Provider::in_memory("hub.example").unwrap();
    let mut room = made_room(&untracked, false);
    let update = bobs_update(&mut room, LeafNodeParameters::default());
    assert!(matches!(
        untracked.hold_update_proposal(ROOM, Some(&peer()), &update, NOW),
        Err(UpdateRefusal::Invalid(_))
    ));
}

/// Alice takes in Bob's Update, as her client stores it: ready for her next Commit.
fn alice_keeps(room: &mut Room, update: &[u8]) {
    let message = MlsMessageIn::tls_deserialize_exact(update).unwrap();
    let processed = room
        .group
        .process_message(
            &room.alice.provider,
            message.try_into_protocol_message().unwrap(),
        )
        .unwrap();
    let ProcessedMessageContent::ProposalMessage(proposal) = processed.into_content() else {
        panic!("Bob's Update is a proposal");
    };
    room.group
        .store_pending_proposal(room.alice.provider.storage(), *proposal)
        .unwrap();
}

/// A Commit that takes in a held Update and also adds a client by value, with no participant-list change, is refused:
/// only a Commit whose every proposal is a held Update changes no list.
#[test]
fn a_commit_adding_a_client_beside_a_held_update_is_refused() {
    let p = Provider::in_memory("hub.example").unwrap();
    let mut room = made_room(&p, true);
    let update = bobs_update(&mut room, LeafNodeParameters::default());
    p.hold_update_proposal(ROOM, Some(&peer()), &update, NOW)
        .unwrap();
    alice_keeps(&mut room, &update);
    let carol = Member::new("mimi://example.com/u/carol");
    let (commit, _, _) = room
        .group
        .add_members(
            &room.alice.provider,
            &room.alice.signer,
            &[carol.key_package()],
        )
        .unwrap();
    assert!(
        p.apply_commit_bundle(
            ROOM,
            &commit.tls_serialize_detached().unwrap(),
            None,
            Some(&peer()),
            NOW,
        )
        .is_err(),
        "PLANT-HELD-UPDATE-ONLY: a Commit adding a client beside a held Update, with no list change, was taken"
    );
}

/// A Commit naming an Update the hub never held is refused. In a room whose tree the hub keeps, the only room an Update
/// is held in, the room's group cannot stage a Commit naming a proposal it never queued, so it is refused there
/// (`notAllowed`) before the held proposals are read.
#[test]
fn a_commit_naming_an_update_the_hub_never_held_is_refused() {
    let p = Provider::in_memory("hub.example").unwrap();
    let mut room = made_room(&p, true);
    let update = bobs_update(&mut room, LeafNodeParameters::default());
    alice_keeps(&mut room, &update);
    let (commit, _, _) = room
        .group
        .commit_to_pending_proposals(&room.alice.provider, &room.alice.signer)
        .unwrap();
    let result = p.apply_commit_bundle(
        ROOM,
        &commit.tls_serialize_detached().unwrap(),
        None,
        Some(&peer()),
        NOW,
    );
    assert!(
        matches!(result, Err(UpdateRefusal::NotAllowed)),
        "PLANT-UPDATE-UNHELD: a Commit naming an Update the hub never held was answered {result:?}"
    );
}

/// `commit`, a member's PublicMessage Commit, with an inline `Update` proposal of `leaf_node` appended to its proposals
/// vector, its length prefix rewritten. The signature no longer covers the result, as a hostile sender's would not.
fn with_inline_update(commit: &[u8], leaf_node: &[u8]) -> Vec<u8> {
    use openmls::prelude::tls_codec::{DeserializeBytes as _, VLBytes};
    let vl_end = |at: &[u8]| at.len() - VLBytes::tls_deserialize_bytes(at).unwrap().1.len();
    let mut at = 2 + 2; // version, wire format
    at += vl_end(&commit[at..]); // group id
    at += 8; // epoch
    assert_eq!(commit[at], 1, "a member's Commit");
    at += 1 + 4; // sender type, leaf index
    at += vl_end(&commit[at..]); // authenticated data
    assert_eq!(commit[at], 3, "a Commit");
    at += 1; // content type
    let (window, _) = VLBytes::tls_deserialize_bytes(&commit[at..]).unwrap();
    let old_len = vl_end(&commit[at..]);
    // ProposalOrRef: inline (1), proposal type Update (0x0002), the LeafNode.
    let mut proposals = window.as_slice().to_vec();
    proposals.extend_from_slice(&[0x01, 0x00, 0x02]);
    proposals.extend_from_slice(leaf_node);
    let new_window = VLBytes::new(proposals).tls_serialize_detached().unwrap();
    [&commit[..at], &new_window[..], &commit[at + old_len..]].concat()
}

/// A Commit carrying an Update of another member's leaf by value, with no participant-list change, is refused when it is
/// read, by name, and changes nothing: a member's Update reaches a Commit only by reference to one the hub held. No MLS
/// library builds such a Commit, so the bytes are made by hand, as a hostile sender's client would make them.
#[test]
fn a_commit_carrying_another_members_update_by_value_is_refused() {
    let p = Provider::in_memory("hub.example").unwrap();
    let mut room = made_room(&p, true);
    let update = bobs_update(&mut room, LeafNodeParameters::default());
    let mimi_core::commit_wire::ReadProposal::Update(bobs_leaf) =
        mimi_core::commit_wire::decode_proposal_message(&update)
            .unwrap()
            .proposal
    else {
        panic!("Bob's Update reads as one");
    };
    let (commit, _, _) = room
        .group
        .commit_to_pending_proposals(&room.alice.provider, &room.alice.signer)
        .unwrap();
    let forged = with_inline_update(&commit.tls_serialize_detached().unwrap(), &bobs_leaf);
    let epoch = p.store.room_epoch(ROOM).unwrap();
    let rows = p.store.list_participant_rows(ROOM).unwrap().len();
    let result = p.apply_commit_bundle(ROOM, &forged, None, Some(&peer()), NOW);
    assert!(
        matches!(
            result,
            Err(UpdateRefusal::Invalid("the commit is not one this hub can read"))
        ),
        "PLANT-UPDATE-BY-VALUE: a Commit carrying another member's Update by value was answered {result:?}"
    );
    assert_eq!(
        p.store.room_epoch(ROOM).unwrap(),
        epoch,
        "the room's epoch is unchanged"
    );
    assert_eq!(p.store.list_participant_rows(ROOM).unwrap().len(), rows);
}

/// Bob's new leaf no longer lists the credential type Alice's has, which every member's leaf must (RFC 9420 §7.3). His
/// client makes no such leaf, so it is made on a copy of his group that has his own leaf in Alice's place; what is signed
/// doesn't show the tree.
///
/// Revert check: hold it (PLANT-LEAF-WITHOUT-SUPPORT).
#[test]
fn an_update_that_no_longer_supports_the_other_members_is_refused() {
    use crate::didwebvh_fixtures::{commit_welcoming, group, join, Change};
    let p = Provider::in_memory("hub.example").unwrap();
    for user in [ALICE, BOB] {
        p.add_participant(ROOM, user, 1).unwrap();
    }
    let alice = Member::did_webvh(ALICE, "alice");
    let bob = Member::basic_listing_did_webvh(BOB);
    let mut alices = group(&alice, GROUP);
    let (_, group_info, tree, welcome) = commit_welcoming(
        &mut alices,
        &alice,
        Change {
            adds: vec![&bob],
            ..Change::default()
        },
    );
    p.seed_room_tree(
        ROOM,
        0,
        Some(&peer()),
        &GroupInfoOption {
            representation: GroupInfoRepresentation::Full,
            payload: group_info,
        },
        &[&[1u8][..], &tree].concat(),
    );
    assert!(p.room_tracking(ROOM).unwrap().is_some(), "it is tracked");
    let bobs = join(&bob, welcome.expect("a Welcome"), &tree);
    let renews = |capabilities: Capabilities, alone: bool| {
        let copy = openmls_rust_crypto::OpenMlsRustCrypto::default();
        let mut values = bob.provider.storage().values.read().unwrap().clone();
        if alone {
            let stored = values
                .iter_mut()
                .find(|(key, _)| key.starts_with(b"Tree"))
                .map(|(_, tree)| tree)
                .unwrap();
            let mut tree: serde_json::Value = serde_json::from_slice(stored).unwrap();
            tree["tree"]["leaf_nodes"][0] = tree["tree"]["leaf_nodes"][1].clone();
            *stored = serde_json::to_vec(&tree).unwrap();
        }
        *copy.storage().values.write().unwrap() = values;
        let mut group = MlsGroup::load(copy.storage(), bobs.group_id())
            .unwrap()
            .unwrap();
        let parameters = LeafNodeParameters::builder()
            .with_capabilities(capabilities)
            .build();
        let (update, _) = group
            .propose_self_update(&copy, &bob.signer, parameters)
            .unwrap();
        update.tls_serialize_detached().unwrap()
    };
    let hold = |update: &[u8]| p.hold_update_proposal(ROOM, Some(&peer()), update, NOW);
    let less = renews(crate::mls_fixtures::capabilities(), true);
    assert!(
        matches!(hold(&less), Err(UpdateRefusal::Invalid(_))),
        "PLANT-LEAF-WITHOUT-SUPPORT"
    );
    hold(&renews(bob.leaf_capabilities(), false)).expect("one that supports them all is held");
}
