//! Franking in a room: a room whose GroupContext names this hub's agent has every message franked, the same frank in
//! the sender's answer and every copy, and a message without a tag refused; a room that names none takes messages as
//! before; a room may not come to name an agent that is not this hub's, nor change the one it names.

use std::sync::Arc;

use mimi_core::app_components::{encode_component_ids, APP_COMPONENTS, SAFE_AAD};
use mimi_core::commit_wire::DecodedCommit;
use mimi_core::franking::{FRANKING_AGENT, FRANK_AAD};
use mimi_core::protocol_wire::{FanoutMessage, GroupInfoOption, GroupInfoRepresentation};
use openmls::framing::SafeAadItem;
use openmls::prelude::tls_codec::Serialize as _;
use openmls::prelude::MlsGroup;

use super::*;
use crate::mls_fixtures::{app_data_commit, group_info_after, Member};
use crate::store::QueueKind;
use crate::submit::Acceptance;
use crate::{Provider, UpdateRefusal};

const ROOM: &str = "mimi://hub.example/r/room";
const ALICE: &str = "mimi://example.com/u/alice";
const DAVE: &str = "mimi://example.com/u/dave";
const BOB: &str = "mimi://hub.example/u/bob";
const HUB_KEY: [u8; 32] = [0x21; 32];
const SEED: [u8; 32] = [0x43; 32];
const TAG: [u8; 32] = [0x5a; 32];

fn keys() -> FrankingKeys {
    FrankingKeys::parse(
        &format!(
            "[[hub_key]]\nid = \"h\"\nsince = \"2020-01-01\"\nkey = \"{}\"\n[[signing_key]]\nid = \"a\"\nseed = \"{}\"\n",
            STANDARD.encode(HUB_KEY),
            STANDARD.encode(SEED)
        ),
        "hub.example",
    )
    .unwrap()
}

/// A hub that franks with [`keys`], when `franks`, with Alice and Dave of a peer and Bob of its own in `ROOM`.
fn hub(franks: bool) -> Provider {
    let mut p = Provider::in_memory("hub.example").unwrap();
    if franks {
        p = p.with_franking(Arc::new(keys()));
    }
    for member in [ALICE, DAVE, BOB] {
        p.add_participant(ROOM, member, 1).unwrap();
    }
    p
}

/// A foreign hub's agent: another key, under a credential naming another domain.
fn foreign_agent() -> Vec<u8> {
    FrankingKeys::parse(
        &format!(
            "[[hub_key]]\nid = \"h\"\nsince = \"2020-01-01\"\nkey = \"{}\"\n[[signing_key]]\nid = \"a\"\nseed = \"{}\"\n",
            STANDARD.encode([0x31; 32]),
            STANDARD.encode([0x71; 32])
        ),
        "other.example",
    )
    .unwrap()
    .published_agent()
    .to_vec()
}

/// GroupContext components for a room naming `agent` when given, listing both franking components, and `frank_aad` in
/// its `safe_aad` when `safe_aad`.
fn components(agent: Option<&[u8]>, safe_aad: bool) -> Vec<(u16, Vec<u8>)> {
    let mut out = vec![(
        APP_COMPONENTS,
        encode_component_ids(&[FRANK_AAD, FRANKING_AGENT]),
    )];
    if safe_aad {
        out.push((SAFE_AAD, encode_component_ids(&[FRANK_AAD])));
    }
    if let Some(agent) = agent {
        out.push((FRANKING_AGENT, agent.to_vec()));
    }
    out
}

/// Alice's group for `ROOM` with `components`, her leaf listing both franking components.
fn alices_group(alice: &Member, components: &[(u16, Vec<u8>)]) -> MlsGroup {
    alice.create_group_listing(
        b"mimi://example.com/g/room",
        components,
        Some(&[FRANK_AAD, FRANKING_AGENT]),
    )
}

/// The GroupInfo and tree of `group`, as a seeding Commit's bundle carries them.
fn bundle(group: &MlsGroup, by: &Member) -> (GroupInfoOption, Vec<u8>) {
    let tree = group
        .export_ratchet_tree()
        .tls_serialize_detached()
        .unwrap();
    (
        GroupInfoOption {
            representation: GroupInfoRepresentation::Full,
            payload: group_info_after(group, by),
        },
        [&[1u8][..], &tree].concat(),
    )
}

/// `p` keeps `ROOM`'s tree, seeded from Alice's `group` after a Commit of hers. The seed itself is not checked here:
/// the seed check has its own test below.
fn track(p: &Provider, group: &mut MlsGroup, alice: &Member) {
    group
        .self_update(&alice.provider, &alice.signer, Default::default())
        .unwrap();
    group.merge_pending_commit(&alice.provider).unwrap();
    let (info, tree) = bundle(group, alice);
    p.seed_room_tree(
        ROOM,
        0,
        Some(&crate::peer::PeerIdentity::signed("example.com")),
        &info,
        &tree,
    );
    assert!(
        p.room_tracking(ROOM).unwrap().is_some(),
        "the room is tracked"
    );
}

/// A message of Alice's, carrying `tag` in its Safe AAD when given.
fn message(group: &mut MlsGroup, alice: &Member, tag: Option<[u8; 32]>) -> Vec<u8> {
    if let Some(tag) = tag {
        group
            .set_safe_aad(vec![SafeAadItem::new(FRANK_AAD, tag.to_vec())])
            .unwrap();
    }
    group
        .create_message(&alice.provider, &alice.signer, b"hello")
        .unwrap()
        .tls_serialize_detached()
        .unwrap()
}

fn encoded(frank: &Frank) -> Vec<u8> {
    let mut out = Vec::new();
    frank.encode(&mut out).unwrap();
    out
}

/// Whether `frank` verifies as a receiver checks it (§5.4.1.3), computed here by hand: the signature over
/// `FrankingIntegrityTBS` under the agent's key, and `server_frank` under the hub key, for Alice in `ROOM` at `at`.
fn verifies(frank: &Frank, at: u64) -> bool {
    let mut context = vec![u8::try_from(ALICE.len()).unwrap()];
    context.extend_from_slice(ALICE.as_bytes());
    context.push(u8::try_from(ROOM.len()).unwrap());
    context.extend_from_slice(ROOM.as_bytes());
    context.extend_from_slice(&at.to_be_bytes());
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &HUB_KEY);
    let server_frank = ring::hmac::sign(&key, &[TAG.as_slice(), &context].concat());
    let mut tbs = frank.server_frank.to_vec();
    tbs.extend_from_slice(&frank.franking_signature_ciphersuite.to_be_bytes());
    tbs.extend_from_slice(&context);
    let mut signed = Vec::new();
    VLBytes::new(b"MLS 1.0 FrankingIntegrityTBS".to_vec())
        .tls_serialize(&mut signed)
        .unwrap();
    VLBytes::new(tbs).tls_serialize(&mut signed).unwrap();
    let agent = FrankingAgentData::decode(keys().published_agent()).unwrap();
    frank.server_frank.as_slice() == server_frank.as_ref()
        && frank.franking_signature_ciphersuite == 0x0001
        && ring::signature::UnparsedPublicKey::new(
            &ring::signature::ED25519,
            agent.franking_signature_key.as_slice(),
        )
        .verify(&signed, &frank.franking_integrity_signature)
        .is_ok()
}

/// What `p` queued for Bob, and for the peer's provider, as (acceptance time, frank) pairs.
fn copies(
    p: &Provider,
) -> (
    Vec<(Option<u64>, Option<Vec<u8>>)>,
    Vec<(u64, Option<Vec<u8>>)>,
) {
    let local = p
        .store
        .peek_queue(QueueKind::Messages, &[BOB], 0, 10)
        .unwrap()
        .into_iter()
        .map(|item| (item.accepted_ms, item.frank))
        .collect();
    let remote = p
        .store
        .due_outbox_heads(u64::MAX, &[])
        .unwrap()
        .into_iter()
        .map(|row| {
            let fanout = FanoutMessage::decode(&row.body).unwrap();
            let frank = fanout
                .application_parts()
                .unwrap()
                .unwrap()
                .frank
                .map(<[u8]>::to_vec);
            (fanout.timestamp, frank)
        })
        .collect();
    (local, remote)
}

/// In a room naming this hub's agent, a tagged message is franked once, at the acceptance time, and the sender's
/// answer, Bob's copy and the peer's copy carry that one frank and that one time; the frank verifies as a receiver
/// checks it. Revert check: answer `frank: None`, and the sender's answer carries none.
#[test]
fn a_tagged_message_in_a_franking_room_is_franked_the_same_everywhere() {
    let p = hub(true);
    let alice = Member::new(ALICE);
    let mut group = alices_group(&alice, &components(Some(keys().published_agent()), true));
    track(&p, &mut group, &alice);
    let tagged = message(&mut group, &alice, Some(TAG));
    let Acceptance::Accepted {
        accepted_timestamp,
        frank: Some(frank),
    } = p.accept_application_message(ROOM, ALICE, &tagged, 10)
    else {
        panic!("PLANT-FRANK-ANSWER: the tagged message was not answered with a frank");
    };
    assert!(
        verifies(&frank, accepted_timestamp),
        "PLANT-FRANK-VERIFIES: {frank:?}"
    );
    assert!(
        !verifies(&frank, accepted_timestamp + 1),
        "the frank covers its time"
    );
    let (local, remote) = copies(&p);
    assert_eq!(
        local,
        vec![(Some(accepted_timestamp), Some(encoded(&frank)))]
    );
    assert_eq!(remote, vec![(accepted_timestamp, Some(encoded(&frank)))]);
}

/// In a room naming this hub's agent, a message with no franking tag is refused and reaches no one; in a room naming
/// none, the same untagged message is taken, unfranked. Revert check: frank only when a tag is there, and the untagged
/// message goes out unfranked.
#[test]
fn an_untagged_message_is_refused_in_a_franking_room_and_taken_in_another() {
    let p = hub(true);
    let alice = Member::new(ALICE);
    let mut group = alices_group(&alice, &components(Some(keys().published_agent()), true));
    track(&p, &mut group, &alice);
    let untagged = message(&mut group, &alice, None);
    assert_eq!(
        p.accept_application_message(ROOM, ALICE, &untagged, 10),
        Acceptance::Untagged,
        "PLANT-FRANK-UNTAGGED: an untagged message was taken in a franking room"
    );
    assert_eq!(copies(&p), (vec![], vec![]), "nothing was queued");

    let p = hub(true);
    let alice = Member::new(ALICE);
    let mut plain = alices_group(&alice, &components(None, true));
    track(&p, &mut plain, &alice);
    let untagged = message(&mut plain, &alice, None);
    assert!(matches!(
        p.accept_application_message(ROOM, ALICE, &untagged, 10),
        Acceptance::Accepted { frank: None, .. }
    ));
    let (local, remote) = copies(&p);
    assert_eq!(local.len(), 1);
    assert!(
        local[0].1.is_none() && remote[0].1.is_none(),
        "no copy carries a frank"
    );
}

/// A room the hub took before it refused rooms naming an agent that is not its own, here one naming a foreign agent,
/// passes its messages unfranked as before: the hub cannot frank for another's agent.
#[test]
fn a_room_naming_an_agent_the_hub_cannot_frank_with_passes_messages_unfranked() {
    let p = hub(true);
    let alice = Member::new(ALICE);
    let mut group = alices_group(&alice, &components(Some(&foreign_agent()), true));
    track(&p, &mut group, &alice);
    let tagged = message(&mut group, &alice, Some(TAG));
    assert!(matches!(
        p.accept_application_message(ROOM, ALICE, &tagged, 10),
        Acceptance::Accepted { frank: None, .. }
    ));
}

/// A room's agent is set when its tree is seeded and never after: a Commit that changes it, or gives a room that names
/// none an agent, even this hub's own, is refused as a component this hub does not read. Revert check: read
/// `franking_agent` updates as the hub reads `app_components`, and the change to a foreign agent is staged.
#[test]
fn a_commit_never_changes_or_adds_a_rooms_agent() {
    let ours = keys().published_agent().to_vec();
    let foreign = foreign_agent();
    let unread = |answer: Result<crate::room_tree::StagedRoomCommit, UpdateRefusal>| matches!(answer, Err(UpdateRefusal::Invalid(why)) if why.contains("does not read"));
    for (named, to) in [(Some(ours.as_slice()), &foreign), (None, &ours)] {
        let p = hub(true);
        let alice = Member::new(ALICE);
        let mut group = alices_group(&alice, &components(named, true));
        track(&p, &mut group, &alice);
        let tracking = p.room_tracking(ROOM).unwrap().unwrap();
        let commit = app_data_commit(
            &mut group,
            &alice,
            &[(FRANKING_AGENT, to.clone(), to.clone())],
        );
        assert!(
            unread(p.stage_tracked_commit(ROOM, &tracking, &commit, None)),
            "PLANT-FRANK-AGENT-COMMIT: a Commit set the franking agent of a room that named {named:?}"
        );
    }
}

fn no_changes() -> DecodedCommit {
    DecodedCommit {
        epoch: 0,
        updates: Vec::new(),
        adds: Vec::new(),
        removes: Vec::new(),
        references: Vec::new(),
        external: false,
        unread_app_data: Vec::new(),
    }
}

/// A seeding GroupInfo may name this hub's agent with `frank_aad` in its `safe_aad`, and no other: not a foreign
/// agent, not this hub's without `frank_aad`, and none at all on a hub with no franking keys. Revert check: skip the
/// agent check on a seed, and the foreign agent seeds.
#[test]
fn a_seed_names_no_agent_or_this_hubs_own() {
    let ours = keys().published_agent().to_vec();
    let seed = |p: &Provider, components: &[(u16, Vec<u8>)]| {
        let alice = Member::new(ALICE);
        let group = alices_group(&alice, components);
        let (info, tree) = bundle(&group, &alice);
        p.check_seed_keeps_room_state(ROOM, &no_changes(), &info, &tree, None)
    };
    let franks = Provider::in_memory("hub.example")
        .unwrap()
        .with_franking(Arc::new(keys()));
    assert_eq!(seed(&franks, &components(Some(&ours), true)), Ok(()));
    assert_eq!(seed(&franks, &components(None, false)), Ok(()));
    assert_eq!(
        seed(&franks, &components(Some(&foreign_agent()), true)),
        Err(UpdateRefusal::Policy(AgentRefusal::NotOurs.why())),
        "PLANT-FRANK-SEED-FOREIGN: a seed named a franking agent that is not this hub's"
    );
    assert_eq!(
        seed(&franks, &components(Some(&ours), false)),
        Err(UpdateRefusal::Policy(AgentRefusal::NoFrankAad.why()))
    );
    let plain = Provider::in_memory("hub.example").unwrap();
    assert_eq!(
        seed(&plain, &components(Some(&ours), true)),
        Err(UpdateRefusal::Policy(AgentRefusal::NotOurs.why())),
        "a hub that franks nothing refuses a room naming an agent"
    );
}
