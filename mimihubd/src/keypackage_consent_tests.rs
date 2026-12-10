//! A KeyPackage served for one room puts its user only in rooms the user's consent covers: checked when another hub's
//! `notify` brings the Welcome, when this hub fans one out, and when a Commit to a room this hub hosts adds the client.

use mimi_core::participant_list::{
    encode_participant_list_data, encode_participant_list_update, ParticipantListData,
    ParticipantListUpdate, UserRolePair,
};
use mimi_core::protocol_wire::{GroupInfoOption, GroupInfoRepresentation, HandshakeBundle};
use openmls::prelude::tls_codec::Serialize as _;
use openmls::prelude::KeyPackage;

use crate::didwebvh_fixtures::{commit, group_with, Change};
use crate::mls_fixtures::Member;
use crate::peer::PeerIdentity;
use crate::room_tree::PARTICIPANT_LIST_COMPONENT;
use crate::{Provider, UpdateRefusal};

const DOMAIN: &str = "hub.example";
const NOW: u64 = 1_700_000_000;
/// The requester, a user of another provider.
const ALICE: &str = "mimi://member.example/u/alice";
/// Another requester, of a third provider.
const CAROL: &str = "mimi://c.example/u/carol";
/// Users of this hub.
const BOB: &str = "mimi://hub.example/u/bob";
const DAVE: &str = "mimi://hub.example/u/dave";
/// The room Bob agreed to, and the one Alice tries instead.
const ROOM_A: &str = "mimi://member.example/r/room-a";
const ROOM_B: &str = "mimi://member.example/r/room-b";

/// A hub holding one published KeyPackage of `user` (a name of this hub), returned as sent.
fn published(p: &Provider, user: &str, uri: &str) -> KeyPackage {
    let key_package = Member::new(uri).key_package();
    p.publish_key_package(user, &key_package.tls_serialize_detached().unwrap(), NOW)
        .unwrap();
    key_package
}

/// Alice's Welcome adding the clients of `key_packages`, as another hub's notify carries it.
fn welcome_adding(key_packages: &[KeyPackage]) -> Vec<u8> {
    let alice = Member::new(ALICE);
    let mut group = alice.create_group(b"room");
    let (_commit, welcome, _info) = group
        .add_members(&alice.provider, &alice.signer, key_packages)
        .unwrap();
    welcome.tls_serialize_detached().unwrap()
}

fn notified(p: &Provider, room: &str, key_packages: &[KeyPackage]) -> Vec<String> {
    p.deliver_notified_welcome_to(room, &welcome_adding(key_packages), NOW)
        .unwrap()
}

fn set(p: &Provider, requester: &str, target: &str, room: &str, state: &str) {
    p.store
        .set_consent(requester, target, room, state, NOW)
        .unwrap();
}

/// The core case: Bob let Alice add him to room A, she fetched his KeyPackage for A, and her Welcome is for room B.
#[test]
fn a_welcome_into_a_room_the_grant_does_not_cover_is_dropped() {
    let p = Provider::in_memory(DOMAIN).unwrap();
    let bobs = published(&p, "bob", BOB);
    assert!(p
        .serve_with_consent(ALICE, "bob", Some(ROOM_A), NOW)
        .is_some());
    assert!(
        notified(&p, ROOM_B, &[bobs]).is_empty(),
        "PLANT-KP-CONSENT-NOTIFY: Bob was put in a room he never agreed to"
    );
    assert!(p.fetch_welcome("bob").unwrap().is_none());
}

#[test]
fn a_welcome_into_the_granted_room_is_delivered() {
    let p = Provider::in_memory(DOMAIN).unwrap();
    let bobs = published(&p, "bob", BOB);
    p.serve_with_consent(ALICE, "bob", Some(ROOM_A), NOW)
        .unwrap();
    assert_eq!(notified(&p, ROOM_A, &[bobs]), vec!["bob".to_string()]);
}

/// An any-room grant covers every room, whatever room the fetch named. Plant: read the fetched room instead of
/// re-checking consent for the Welcome's room, and this Welcome is dropped.
#[test]
fn an_any_room_grant_covers_a_welcome_into_another_room() {
    let p = Provider::in_memory(DOMAIN).unwrap();
    let bobs = published(&p, "bob", BOB);
    set(&p, ALICE, BOB, "", "granted");
    p.serve_with_consent(ALICE, "bob", Some(ROOM_A), NOW)
        .unwrap();
    assert_eq!(
        notified(&p, ROOM_B, &[bobs]),
        vec!["bob".to_string()],
        "PLANT-KP-CONSENT-RECHECK: an any-room grant did not cover room B"
    );
}

#[test]
fn a_second_room_grant_covers_its_room() {
    let p = Provider::in_memory(DOMAIN).unwrap();
    let bobs = published(&p, "bob", BOB);
    p.serve_with_consent(ALICE, "bob", Some(ROOM_A), NOW)
        .unwrap();
    set(&p, ALICE, BOB, ROOM_B, "granted");
    assert_eq!(notified(&p, ROOM_B, &[bobs]), vec!["bob".to_string()]);
}

/// Consent is read when the Welcome arrives. Plant: read only the serve record, and the revoked grant still delivers.
#[test]
fn a_revoke_between_fetch_and_welcome_drops_it() {
    let p = Provider::in_memory(DOMAIN).unwrap();
    let bobs = published(&p, "bob", BOB);
    p.serve_with_consent(ALICE, "bob", Some(ROOM_A), NOW)
        .unwrap();
    set(&p, ALICE, BOB, ROOM_A, "revoked");
    assert!(
        notified(&p, ROOM_A, &[bobs]).is_empty(),
        "PLANT-KP-CONSENT-REVOKE: a revoked grant still delivered"
    );
}

/// A KeyPackage never served through keyMaterial has no requester to check: its Welcome is dropped, even with an
/// any-room grant on record. Plant: read no record as any-room, and it is delivered.
#[test]
fn a_key_package_with_no_serve_record_is_not_delivered() {
    let p = Provider::in_memory(DOMAIN).unwrap();
    let bobs = published(&p, "bob", BOB);
    set(&p, ALICE, BOB, "", "granted");
    assert!(
        notified(&p, ROOM_A, &[bobs]).is_empty(),
        "PLANT-KP-CONSENT-NO-RECORD: a KeyPackage with no serve record was delivered"
    );
}

/// A user's own fetch of its KeyPackage covers any room: the requester is the user itself.
#[test]
fn a_key_package_the_user_fetched_for_itself_covers_any_room() {
    let p = Provider::in_memory(DOMAIN).unwrap();
    let bobs = published(&p, "bob", BOB);
    p.serve_with_consent(BOB, "bob", Some(ROOM_A), NOW).unwrap();
    assert_eq!(notified(&p, ROOM_B, &[bobs]), vec!["bob".to_string()]);
}

/// One Welcome naming two of our users: the covered one gets it. Plant: let one denial drop the whole Welcome.
#[test]
fn a_denial_drops_only_that_users_welcome() {
    let p = Provider::in_memory(DOMAIN).unwrap();
    let bobs = published(&p, "bob", BOB);
    let daves = published(&p, "dave", DAVE);
    p.serve_with_consent(ALICE, "bob", Some(ROOM_A), NOW)
        .unwrap();
    p.serve_with_consent(ALICE, "dave", Some(ROOM_B), NOW)
        .unwrap();
    assert_eq!(
        notified(&p, ROOM_B, &[bobs, daves]),
        vec!["dave".to_string()],
        "PLANT-KP-CONSENT-PER-USER: one user's denial decided the other's Welcome"
    );
}

/// With last-resort reuse on, a KeyPackage served twice has two records, and either requester's consent covers the
/// room: the hub cannot tell which one made the Commit.
#[test]
fn a_reused_last_resort_key_package_is_covered_by_any_of_its_requesters() {
    let p = Provider::in_memory(DOMAIN)
        .unwrap()
        .with_last_resort_reuse(true);
    let bob = Member::new(BOB);
    let last = KeyPackage::builder()
        .leaf_node_capabilities(crate::mls_fixtures::capabilities())
        .mark_as_last_resort()
        .build(
            crate::mls_fixtures::SUITE,
            &bob.provider,
            &bob.signer,
            bob.credential.clone(),
        )
        .unwrap()
        .key_package()
        .clone();
    p.publish_key_package("bob", &last.tls_serialize_detached().unwrap(), NOW)
        .unwrap();
    p.serve_with_consent(ALICE, "bob", Some(ROOM_A), NOW)
        .unwrap();
    p.serve_with_consent(CAROL, "bob", None, NOW).unwrap();
    assert_eq!(notified(&p, ROOM_B, &[last]), vec!["bob".to_string()]);
}

/// This hub's own fan-out reads consent again: here it was revoked after the Commit was taken. Plant: skip the check at
/// fan-out, and Bob's Welcome is queued.
#[test]
fn the_hubs_own_fan_out_checks_consent() {
    let p = Provider::in_memory(DOMAIN).unwrap();
    let room = "mimi://hub.example/r/hosted";
    let alice = Member::new("mimi://hub.example/u/alice");
    p.add_participant(room, "mimi://hub.example/u/alice", 1)
        .unwrap();
    let bobs = published(&p, "bob", BOB);
    p.serve_with_consent("mimi://hub.example/u/alice", "bob", Some(room), NOW)
        .unwrap();
    set(&p, "mimi://hub.example/u/alice", BOB, room, "revoked");
    let mut group = alice.create_group(b"hosted");
    let (commit, welcome, _) = group
        .add_members(&alice.provider, &alice.signer, &[bobs])
        .unwrap();
    let welcome = welcome.tls_serialize_detached().unwrap();
    let before = p.store.list_participant_rows(room).unwrap();
    p.fan_out_commit(
        room,
        &commit.tls_serialize_detached().unwrap(),
        Some((&welcome[4..], b"\x01TREE")),
        &before,
        NOW,
    )
    .unwrap();
    assert!(
        p.fetch_welcome("bob").unwrap().is_none(),
        "PLANT-KP-CONSENT-FANOUT: the fan-out queued a Welcome consent no longer covers"
    );
}

// ---- a Commit to a room this hub hosts ----

const HOSTED: &str = "mimi://hub.example/r/peer-room";

fn list(pairs: &[(&str, u32)]) -> Vec<u8> {
    encode_participant_list_data(&ParticipantListData {
        participants: pairs
            .iter()
            .map(|(user, role)| UserRolePair {
                user_uri: (*user).to_string(),
                role_index: *role,
            })
            .collect(),
    })
    .unwrap()
}

/// Alice's first Commit to a room this hub hosts, seeding it, adding Bob's client with `key_package` and listing him.
fn alice_adds_bob(p: &Provider, key_package: KeyPackage) -> Result<(), UpdateRefusal> {
    let alice = Member::new(ALICE);
    let mut group = group_with(
        &alice,
        HOSTED.as_bytes(),
        &[(PARTICIPANT_LIST_COMPONENT, list(&[(ALICE, 1)]))],
    );
    let update = ParticipantListUpdate {
        added_participants: vec![UserRolePair {
            user_uri: BOB.to_string(),
            role_index: 1,
        }],
        ..ParticipantListUpdate::default()
    };
    let (commit, group_info, tree) = commit(
        &mut group,
        &alice,
        Change {
            key_packages: vec![key_package],
            updates: vec![(
                PARTICIPANT_LIST_COMPONENT,
                encode_participant_list_update(&update).unwrap(),
                list(&[(ALICE, 1), (BOB, 1)]),
            )],
            ..Change::default()
        },
    );
    let request = HandshakeBundle::Commit {
        proposal_or_commit: commit,
        welcome: None,
        group_info_option: GroupInfoOption {
            representation: GroupInfoRepresentation::Full,
            payload: group_info,
        },
        ratchet_tree_option: [&[1u8][..], &tree].concat(),
    }
    .encode()
    .unwrap();
    p.apply_update_request(
        HOSTED,
        &request,
        Some(&PeerIdentity::signed("member.example")),
        NOW,
    )
}

/// A Commit to a room this hub hosts that adds Bob's client into a room his consent does not cover is refused before
/// anything changes. Plant: skip the check at Commit acceptance, and the room takes Bob.
#[test]
fn a_hosted_commit_adding_a_user_without_consent_for_the_room_is_refused() {
    let p = Provider::in_memory(DOMAIN).unwrap();
    let bobs = published(&p, "bob", BOB);
    p.serve_with_consent(ALICE, "bob", Some(ROOM_A), NOW)
        .unwrap();
    assert_eq!(
        alice_adds_bob(&p, bobs),
        Err(UpdateRefusal::Policy(
            "a client is added to a room its user's consent does not cover"
        )),
        "PLANT-KP-CONSENT-COMMIT: the hosted room took Bob without his consent for it"
    );
    assert!(p.store.list_participant_rows(HOSTED).unwrap().is_empty());
    assert!(p.room_tracking(HOSTED).unwrap().is_none());
}

#[test]
fn a_hosted_commit_adding_a_consenting_user_is_taken() {
    let p = Provider::in_memory(DOMAIN).unwrap();
    let bobs = published(&p, "bob", BOB);
    p.serve_with_consent(ALICE, "bob", Some(HOSTED), NOW)
        .unwrap();
    assert_eq!(alice_adds_bob(&p, bobs), Ok(()));
}

/// A client its own user adds needs no consent, where the Commit names its committer. Plant: drop the exemption, and
/// Bob's own further client (whose KeyPackage was never served) is refused.
#[test]
fn a_users_own_further_client_needs_no_consent() {
    let p = Provider::in_memory(DOMAIN).unwrap();
    let further = published(&p, "bob", BOB);
    let bob = Member::new(BOB);
    let mut group = bob.create_group(b"own");
    let (commit, _welcome, _info) = group
        .add_members(&bob.provider, &bob.signer, &[further])
        .unwrap();
    let decoded =
        mimi_core::commit_wire::decode_commit_proposals(&commit.tls_serialize_detached().unwrap())
            .unwrap();
    assert_eq!(
        p.require_added_clients_consented(HOSTED, &decoded, Some(BOB)),
        Ok(()),
        "PLANT-KP-CONSENT-OWN-CLIENT: a user's own further client was refused"
    );
    assert_eq!(
        p.require_added_clients_consented(HOSTED, &decoded, Some(ALICE)),
        Err(UpdateRefusal::Policy(
            "a client is added to a room its user's consent does not cover"
        )),
        "another user adding Bob's client needs his consent"
    );
}

/// Every serve is recorded with its requester, target and room; the sweep drops a record past its KeyPackage's life.
#[test]
fn a_serve_is_recorded_and_swept_with_its_key_package() {
    let p = Provider::in_memory(DOMAIN).unwrap();
    let bobs = published(&p, "bob", BOB);
    p.serve_with_consent(ALICE, "bob", Some(ROOM_A), NOW)
        .unwrap();
    let kpref = mimi_core::gate::keypackage_ref(
        &bobs.tls_serialize_detached().unwrap(),
        p.accepted_suites(),
    )
    .unwrap();
    assert_eq!(
        p.store.kpref_served(&kpref).unwrap(),
        vec![crate::store::KprefServed {
            requester: ALICE.to_string(),
            target: BOB.to_string(),
            room: Some(ROOM_A.to_string()),
        }]
    );
    p.store.sweep_expired_kprefs(u64::MAX / 2).unwrap();
    assert!(p.store.kpref_served(&kpref).unwrap().is_empty());
}
