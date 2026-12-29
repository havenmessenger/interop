//! A room on another hub, as this provider's users see it: a Welcome from its hub makes the user it names a member, and
//! what the hub fans out after that reaches the member, once, each MLSMessage by itself.

use axum::{
    body::Body,
    http::{Request, StatusCode},
    Extension, Router,
};
use mimi_core::participant_list::{
    encode_participant_list_data, encode_participant_list_update, ParticipantListData,
    ParticipantListUpdate, UserRolePair,
};
use mimi_core::protocol_wire::FanoutMessage;
use openmls::prelude::{tls_codec::Serialize as _, AppDataUpdateOperation};
use tower::ServiceExt;

use super::notify_welcome_tests::welcome_adding;
use super::now_unix;
use super::tests::{app, real_keypackage_for, real_mls_envelope_bytes};
use crate::http::SharedProvider;
use crate::mls_fixtures::{add_and_join, add_commit, Member};
use crate::peer::{PeerCert, PeerIdentity};
use crate::room_tree::PARTICIPANT_LIST_COMPONENT;
use crate::tls::certs_from_pem;
use crate::tls::tests::{issue, make_ca};

const ROOM: &str = "mimi://other.example/r/lounge";

fn the_rooms_hub() -> PeerCert {
    let (ca, _) = make_ca();
    let (cert_pem, _) = issue(&ca, vec!["other.example".to_string()], "other");
    let chain = certs_from_pem(cert_pem.as_bytes()).unwrap();
    PeerCert(Some(PeerIdentity::new(chain[0].clone().into_owned())))
}

async fn notify(router: &Router, fanout: &FanoutMessage) -> StatusCode {
    router
        .clone()
        .layer(Extension(the_rooms_hub()))
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/mimi/pl/notify/{}",
                    ROOM.replace(':', "%3A").replace('/', "%2F")
                ))
                .body(Body::from(fanout.encode().unwrap()))
                .unwrap(),
        )
        .await
        .unwrap()
        .status()
}

/// Bob publishes a KeyPackage here, and the room's hub sends the Welcome adding him.
async fn bob_is_welcomed(router: &Router, p: &SharedProvider) {
    let bobs = real_keypackage_for(b"mimi://havenmessenger.com/u/bob");
    p.lock()
        .unwrap()
        .publish_key_package("bob", &bobs, now_unix())
        .unwrap();
    p.lock()
        .unwrap()
        .serve_with_consent(
            "mimi://other.example/u/alice",
            "bob",
            Some(ROOM),
            now_unix(),
        )
        .unwrap();
    let welcome = FanoutMessage {
        protocol: mimi_core::protocol_wire::PROTOCOL_MLS10,
        timestamp: 1,
        message_and_tail: [welcome_adding(&bobs), vec![4]].concat(),
    };
    assert_eq!(notify(router, &welcome).await, StatusCode::CREATED);
}

fn messages(p: &SharedProvider, user: &str) -> Vec<Vec<u8>> {
    let mut all = Vec::new();
    while let Some(message) = p.lock().unwrap().fetch_message(user).unwrap() {
        all.push(message);
    }
    all
}

/// After the Welcome, a message for the room reaches Bob as its MLSMessage, the tail left off; a second one follows it.
/// Revert check: do not make Bob a member on his Welcome, and the message is refused as for a room with nobody here.
#[tokio::test]
async fn a_welcomed_user_gets_the_rooms_messages_in_order() {
    let (router, p) = app();
    bob_is_welcomed(&router, &p).await;
    let first = real_mls_envelope_bytes();
    let second = real_mls_envelope_bytes();
    assert_eq!(
        notify(&router, &FanoutMessage::application(2, &first)).await,
        StatusCode::CREATED,
        "PLANT-FOLLOW-MEMBER: the welcomed user is not a member"
    );
    assert_eq!(
        notify(&router, &FanoutMessage::commit(3, &second)).await,
        StatusCode::CREATED
    );
    assert_eq!(
        messages(&p, "bob"),
        [first, second],
        "PLANT-FOLLOW-MESSAGE: not the MLSMessages, in order"
    );
}

/// The same message sent again, in another body (another timestamp), is answered 201 and delivered once; the same body
/// again is 201 too. Revert check: drop the per-room check, and Bob gets the message twice.
#[tokio::test]
async fn the_same_message_in_another_body_is_delivered_once() {
    let (router, p) = app();
    bob_is_welcomed(&router, &p).await;
    let message = real_mls_envelope_bytes();
    let once = FanoutMessage::application(2, &message);
    assert_eq!(notify(&router, &once).await, StatusCode::CREATED);
    assert_eq!(notify(&router, &once).await, StatusCode::CREATED);
    assert_eq!(
        notify(&router, &FanoutMessage::application(9, &message)).await,
        StatusCode::CREATED
    );
    assert_eq!(
        messages(&p, "bob").len(),
        1,
        "PLANT-FOLLOW-DEDUP: the message was delivered twice"
    );
}

/// A Welcome naming no user here makes no member: the next message for the room is refused.
#[tokio::test]
async fn a_welcome_for_nobody_here_makes_no_member() {
    let (router, _p) = app();
    let someone_elses = real_keypackage_for(b"mimi://elsewhere.example/u/dana");
    let welcome = FanoutMessage {
        protocol: mimi_core::protocol_wire::PROTOCOL_MLS10,
        timestamp: 1,
        message_and_tail: [welcome_adding(&someone_elses), vec![4]].concat(),
    };
    assert_eq!(notify(&router, &welcome).await, StatusCode::CREATED);
    assert_eq!(
        notify(
            &router,
            &FanoutMessage::application(2, &real_mls_envelope_bytes())
        )
        .await,
        StatusCode::NOT_FOUND
    );
}

/// A body of several FanoutMessages, concatenated (§5.5), from the room's hub.
async fn notify_body(router: &Router, body: Vec<u8>) -> StatusCode {
    router
        .clone()
        .layer(Extension(the_rooms_hub()))
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/mimi/pl/notify/{}",
                    ROOM.replace(':', "%3A").replace('/', "%2F")
                ))
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap()
        .status()
}

fn concatenated(fanouts: &[FanoutMessage]) -> Vec<u8> {
    fanouts
        .iter()
        .flat_map(|fanout| fanout.encode().unwrap())
        .collect()
}

/// Three messages for the room in one body reach Bob, all three, in the body's order, and the body is answered 201.
/// Revert check: deliver only the body's first message, and Bob gets one.
#[tokio::test]
async fn every_message_of_a_batch_is_delivered_in_order() {
    let (router, p) = app();
    bob_is_welcomed(&router, &p).await;
    let (first, second, third) = (
        real_mls_envelope_bytes(),
        real_mls_envelope_bytes(),
        real_mls_envelope_bytes(),
    );
    let body = concatenated(&[
        FanoutMessage::application(2, &first),
        FanoutMessage::commit(3, &second),
        FanoutMessage::application(4, &third),
    ]);
    assert_eq!(notify_body(&router, body).await, StatusCode::CREATED);
    assert_eq!(
        messages(&p, "bob"),
        [first, second, third],
        "PLANT-NOTIFY-BATCH: not every message of the batch, in order"
    );
}

/// A body whose first message is followed by bytes that are not another one is refused 400, and nothing of it is
/// delivered. Revert check: deliver what decodes before the garbage, and Bob gets the first message.
#[tokio::test]
async fn a_batch_with_garbage_after_a_message_delivers_nothing() {
    let (router, p) = app();
    bob_is_welcomed(&router, &p).await;
    let mut body = FanoutMessage::application(2, &real_mls_envelope_bytes())
        .encode()
        .unwrap();
    body.extend_from_slice(b"\x00\x00\x00\x00\x00\x00\x00\x05garbage after the first message");
    assert_eq!(
        notify_body(&router, body).await,
        StatusCode::BAD_REQUEST,
        "PLANT-NOTIFY-BATCH-WHOLE: a body with garbage after a message was taken"
    );
    assert!(
        messages(&p, "bob").is_empty(),
        "PLANT-NOTIFY-BATCH-WHOLE: part of a refused body was delivered"
    );
}

/// A Welcome and the room's next message in one body: the Welcome makes Bob a member first, so the message after it
/// reaches him.
#[tokio::test]
async fn a_welcome_then_a_message_in_one_body_reach_the_new_member() {
    let (router, p) = app();
    let bobs = real_keypackage_for(b"mimi://havenmessenger.com/u/bob");
    p.lock()
        .unwrap()
        .publish_key_package("bob", &bobs, now_unix())
        .unwrap();
    p.lock()
        .unwrap()
        .serve_with_consent(
            "mimi://other.example/u/alice",
            "bob",
            Some(ROOM),
            now_unix(),
        )
        .unwrap();
    let welcome = FanoutMessage {
        protocol: mimi_core::protocol_wire::PROTOCOL_MLS10,
        timestamp: 1,
        message_and_tail: [welcome_adding(&bobs), vec![4]].concat(),
    };
    let message = real_mls_envelope_bytes();
    let body = concatenated(&[welcome, FanoutMessage::application(2, &message)]);
    assert_eq!(notify_body(&router, body).await, StatusCode::CREATED);
    assert_eq!(messages(&p, "bob"), [message]);
}

/// Alice's room with Bob in it, and Bob's leave: the Remove of his leaf and the participant-list change that takes his
/// user off the list, as the two MLSMessage proposals his client sends.
fn a_leave() -> [Vec<u8>; 2] {
    let alice = Member::new("mimi://other.example/u/alice");
    let bob = Member::new("mimi://other.example/u/bob");
    let list = ParticipantListData {
        participants: [("alice", 2), ("bob", 3)]
            .map(|(user, role_index)| UserRolePair {
                user_uri: format!("mimi://other.example/u/{user}"),
                role_index,
            })
            .to_vec(),
    };
    let mut group = alice.create_group_with(
        ROOM.as_bytes(),
        &[(
            PARTICIPANT_LIST_COMPONENT,
            encode_participant_list_data(&list).unwrap(),
        )],
    );
    let mut bobs = add_and_join(&mut group, &alice, &bob);
    let remove = bobs.leave_group(&bob.provider, &bob.signer).unwrap();
    let off_the_list = encode_participant_list_update(&ParticipantListUpdate {
        removed_indices: vec![1],
        ..Default::default()
    })
    .unwrap();
    let (change, _reference) = bobs
        .propose_app_data_update(
            &bob.provider,
            &bob.signer,
            PARTICIPANT_LIST_COMPONENT,
            AppDataUpdateOperation::Update(off_the_list.into()),
        )
        .unwrap();
    [remove, change].map(|proposal| proposal.tls_serialize_detached().unwrap())
}

/// A leave reaches a member here whole: each of its proposals as a message of its own, in the bundle's order, exactly its
/// bytes, whichever of them comes first. The Commit that takes it in names them all.
/// Revert check: hand on the first proposal alone.
#[tokio::test]
async fn every_proposal_of_a_leave_reaches_the_member() {
    let [remove, change] = a_leave();
    for (first, second) in [(&remove, &change), (&change, &remove)] {
        let (router, p) = app();
        bob_is_welcomed(&router, &p).await;
        let leave = FanoutMessage::proposal(2, first, std::slice::from_ref(second)).unwrap();
        assert_eq!(notify(&router, &leave).await, StatusCode::CREATED);
        assert_eq!(notify(&router, &leave).await, StatusCode::CREATED);
        assert_eq!(
            messages(&p, "bob"),
            [first.clone(), second.clone()],
            "PLANT-FOLLOW-WHOLE-LEAVE: the member lacks a proposal the next Commit names"
        );
    }
}

/// The proposals a hub staples to an external Commit are of the epoch that Commit begins (§5.5), so they come after it.
/// Revert check: leave a Commit's tail out.
#[tokio::test]
async fn the_proposals_stapled_to_a_commit_follow_it() {
    let (router, p) = app();
    bob_is_welcomed(&router, &p).await;
    let [remove, change] = a_leave();
    let (alice, carol) = (
        Member::new("mimi://other.example/u/alice"),
        Member::new("mimi://other.example/u/carol"),
    );
    let mut group = alice.create_group(ROOM.as_bytes());
    let (commit, _, _) = add_commit(&mut group, &alice, &[&carol]);
    let mut stapled = FanoutMessage::commit(2, &commit);
    stapled.message_and_tail.truncate(commit.len());
    let list = FanoutMessage::proposal(2, &remove, &[remove.clone(), change.clone()]).unwrap();
    stapled
        .message_and_tail
        .extend_from_slice(&list.message_and_tail[remove.len()..]);
    assert_eq!(notify(&router, &stapled).await, StatusCode::CREATED);
    assert_eq!(
        messages(&p, "bob"),
        [commit, remove, change],
        "PLANT-FOLLOW-STAPLED: the Commit alone, or not first"
    );
}

/// A list that does not read, or holds an application message, which has a frank of its own to carry, refuses the message
/// whole, and nothing notes it as taken: the leave sent well is delivered.
/// Revert check: measure the list and do not read it, and the first proposal is delivered alone.
#[tokio::test]
async fn a_leave_whose_list_does_not_read_is_refused_whole() {
    let (router, p) = app();
    bob_is_welcomed(&router, &p).await;
    let [remove, change] = a_leave();
    for entry in [
        change[..change.len() - 1].to_vec(),
        real_mls_envelope_bytes(),
    ] {
        let broken = FanoutMessage::proposal(2, &remove, &[entry]).unwrap();
        assert_eq!(
            notify(&router, &broken).await,
            StatusCode::BAD_REQUEST,
            "PLANT-FOLLOW-BROKEN-LIST"
        );
        assert_eq!(messages(&p, "bob"), Vec::<Vec<u8>>::new());
    }
    let well = FanoutMessage::proposal(2, &remove, std::slice::from_ref(&change)).unwrap();
    assert_eq!(notify(&router, &well).await, StatusCode::CREATED);
    assert_eq!(messages(&p, "bob"), [remove, change]);
}
