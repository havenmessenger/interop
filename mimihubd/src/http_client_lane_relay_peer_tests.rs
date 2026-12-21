//! The lane relaying to a room's hub on another provider, against a local peer that records what it is sent: what each
//! route posts, where, and what it answers with.

use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use mimi_core::protocol_wire::{
    IdentifierUri, KeyMaterialRequest, KeyMaterialResponse, SubmitMessageRequest,
    SubmitMessageResponse, UpdateRoomResponse, PROTOCOL_MLS10,
};
use openmls::prelude::tls_codec::Serialize as _;

use super::client_lane_tests::{call, lane_reaching, signed, Lane};
use crate::client_lane_rooms::LaneRoomProfile;
use crate::mls_fixtures::Member;
use crate::outbound::tests::{answer, loopback_allowed, resolver, server_with, Pki, Seen, PEER};
use crate::peer_directory::{Directories, PeerAccess, PeerBases};

const ALICE: &str = "mimi://havenmessenger.com/u/alice";
/// A room hosted by the peer.
const ROOM: &str = "mimi://peer.example/r/room";
/// A user of a third provider, which this hub cannot reach: a keyMaterial request for them goes to the room's hub.
const CAROL: &str = "mimi://third.example/u/carol";

/// A peer at `PEER` serving its directory, and answering submitMessage accepted, update wrongEpoch 7, keyMaterial with a
/// KeyPackage, and requestConsent and updateConsent 202; and the lane of a hub that reaches it, and only it.
async fn lane_and_peer(test: &str) -> (Lane, Arc<Mutex<Vec<Seen>>>) {
    let pki = Pki::new();
    let key_package = Member::new(CAROL)
        .key_package()
        .tls_serialize_detached()
        .unwrap();
    let port = Arc::new(Mutex::new(0u16));
    let port_in = port.clone();
    let (addr, seen) = server_with(&pki, PEER, move |seen| {
        let port = *port_in.lock().unwrap();
        let head = seen.head.as_str();
        if head.starts_with("GET /.well-known/mimi-protocol-directory ") {
            let body = format!(
                r#"{{"submitMessage": "https://{PEER}:{port}/v1/submitMessage/{{roomId}}",
                    "update": "https://{PEER}:{port}/v1/update/{{roomId}}",
                    "keyMaterial": "https://{PEER}:{port}/v1/keyMaterial/{{targetUser}}",
                    "requestConsent": "https://{PEER}:{port}/v1/requestConsent/{{targetDomain}}",
                    "updateConsent": "https://{PEER}:{port}/v1/updateConsent/{{requesterDomain}}"}}"#
            );
            return answer("200 OK", "", body.as_bytes());
        }
        // A room whose hub franks: success carries a Frank (§5.4).
        if head.starts_with("POST /v1/submitMessage/") && head.contains("franked") {
            return answer(
                "200 OK",
                "",
                &SubmitMessageResponse::Accepted {
                    accepted_timestamp: 1,
                    frank: Some(mimi_core::protocol_wire::Frank {
                        server_frank: [0x22; 32],
                        franking_signature_ciphersuite: 0x0001,
                        franking_integrity_signature: b"the hub's signature".to_vec(),
                    }),
                }
                .encode(),
            );
        }
        // A room its hub has moved on, and one the sender may not send into.
        if head.starts_with("POST /v1/submitMessage/") && head.contains("moved-on") {
            let too_old = SubmitMessageResponse::EpochTooOld { current_epoch: 7 };
            return answer("200 OK", "", &too_old.encode());
        }
        if head.starts_with("POST /v1/submitMessage/") && head.contains("closed") {
            return answer("200 OK", "", &SubmitMessageResponse::NotAllowed.encode());
        }
        if head.starts_with("POST /v1/submitMessage/") {
            return answer(
                "200 OK",
                "",
                &SubmitMessageResponse::Accepted {
                    accepted_timestamp: PEER_ACCEPTED_AT,
                    frank: None,
                }
                .encode(),
            );
        }
        if head.starts_with("POST /v1/update/") {
            let wrong = UpdateRoomResponse::WrongEpoch {
                error_description: "the room is at epoch 7".into(),
                current_epoch: 7,
            };
            return answer("200 OK", "", &wrong.encode().unwrap());
        }
        // A consent route answers 202 whatever it does with the entry (protocol-07 §5.7: receipt only).
        if head.starts_with("POST /v1/requestConsent/") || head.starts_with("POST /v1/updateConsent/") {
            return answer("202 Accepted", "", b"");
        }
        if head.starts_with("POST /v1/keyMaterial/") && head.contains("garbled") {
            return answer("200 OK", "", b"not a KeyMaterialResponse");
        }
        if head.starts_with("POST /v1/keyMaterial/") {
            let success = KeyMaterialResponse::Success {
                user_uri: IdentifierUri(CAROL.into()),
                key_package: key_package.clone(),
            };
            return answer("200 OK", "", &success.encode().unwrap());
        }
        answer("404 Not Found", "", b"")
    })
    .await;
    *port.lock().unwrap() = addr.port();
    let access = PeerAccess {
        client: Arc::new(pki.client(loopback_allowed(), None, resolver(PEER, &[addr]))),
        directories: Arc::new(Directories::new(
            PeerBases::parse(&format!(r#""{PEER}" = "https://{PEER}:{}""#, addr.port())).unwrap(),
        )),
    };
    let lane = lane_reaching(
        test,
        "havenmessenger.com",
        LaneRoomProfile::neutral(),
        Some(Arc::new(access)),
    );
    (lane, seen)
}

/// A room's hub that has moved to a newer epoch says so (protocol-07 §5.4, `epochTooOld`), and the user reads that by its
/// name, so their client encrypts the message again; a sender the room refuses reads another answer. Revert check:
/// answer every refusal the same, and a message that only needs sending again reads as one that may not be sent.
#[tokio::test]
async fn an_old_epoch_at_the_rooms_hub_is_named() {
    let (l, _) = lane_and_peer("relay-peer-epoch").await;
    for (room, status, problem) in [
        ("moved-on", StatusCode::CONFLICT, "#epoch-too-old"),
        ("closed", StatusCode::FORBIDDEN, "#not-permitted"),
    ] {
        let body = format!(
            r#"{{"room":"mimi://peer.example/r/{room}","message":"{}"}}"#,
            STANDARD.encode(b"ciphertext")
        );
        let (answered, answer) =
            call(&l.router, signed(&l.key, "submitMessage", ALICE, &body)).await;
        assert_eq!(answered, status, "PLANT-RELAY-EPOCH: {room}: {answer}");
        assert!(
            answer["type"].as_str().unwrap().ends_with(problem),
            "{room}: {answer}"
        );
    }
}

fn posted<'a>(seen: &'a [Seen], route: &str) -> Vec<&'a Seen> {
    seen.iter()
        .filter(|seen| seen.head.starts_with(&format!("POST /v1/{route}/")))
        .collect()
}

/// The time the peer's hub answers a message accepted into a room it hosts.
const PEER_ACCEPTED_AT: u64 = 1_767_225_600_123;

/// A message into a room on the peer is posted to the peer's submitMessage for that room, as a SubmitMessageRequest
/// naming the lane user as its sender, and the peer's acceptance, with its acceptance time, is the lane's answer.
#[tokio::test]
async fn a_message_for_a_room_on_another_hub_is_posted_there_as_the_user() {
    let (l, seen) = lane_and_peer("relay-peer-submit").await;
    let message = b"opaque PrivateMessage bytes".to_vec();
    let body =
        serde_json::json!({ "room": ROOM, "message": STANDARD.encode(&message) }).to_string();
    let (status, answer) = call(&l.router, signed(&l.key, "submitMessage", ALICE, &body)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        answer["accepted_timestamp"].as_u64(),
        Some(PEER_ACCEPTED_AT),
        "PLANT-LANE-RELAY-ACCEPTED-AT: the room's hub's acceptance time is not the lane's answer"
    );
    assert!(
        answer.get("frank").is_none(),
        "a hub that franks nothing gives no frank: {answer}"
    );
    let seen = seen.lock().unwrap();
    let posts = posted(&seen, "submitMessage");
    assert_eq!(posts.len(), 1, "one post to the room's hub");
    assert!(posts[0]
        .head
        .contains("mimi%3A%2F%2Fpeer.example%2Fr%2Froom"));
    let expected = SubmitMessageRequest {
        protocol: PROTOCOL_MLS10,
        app_message: message,
        sending_uri: IdentifierUri(ALICE.into()),
    }
    .encode()
    .unwrap();
    assert_eq!(
        posts[0].body, expected,
        "PLANT-LANE-RELAY-SUBMIT: the request names the lane user as its sender"
    );
}

/// An update for a room on the peer is posted there as the bundle the client sent, and the peer's answer is passed on
/// unchanged.
#[tokio::test]
async fn an_update_for_a_room_on_another_hub_is_answered_as_that_hub_answers() {
    let (l, seen) = lane_and_peer("relay-peer-update").await;
    let update = b"an UpdateRequest as the wire carries it".to_vec();
    let body = serde_json::json!({ "room": ROOM, "update": STANDARD.encode(&update) }).to_string();
    let (status, answer) = call(&l.router, signed(&l.key, "update", ALICE, &body)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        answer["answer"], "wrongEpoch",
        "PLANT-LANE-RELAY-UPDATE: the room's hub's answer is the lane's"
    );
    assert_eq!(answer["current_epoch"], 7);
    let seen = seen.lock().unwrap();
    let posts = posted(&seen, "update");
    assert_eq!(posts.len(), 1);
    assert_eq!(
        posts[0].body, update,
        "the bundle is sent as the client sent it"
    );
}

/// keyMaterial for a room on the peer goes to the peer, the room's hub (protocol-07 §5.2), not to the provider of the
/// user asked for, which this hub cannot even reach; its answer is passed on. Revert check: send it to the target's
/// provider and the lane answers 502.
#[tokio::test]
async fn key_material_for_a_room_on_another_hub_goes_to_that_hub() {
    let (l, seen) = lane_and_peer("relay-peer-km").await;
    let alice = Member::new(ALICE);
    let mut request = KeyMaterialRequest::minimal(ALICE, CAROL).unwrap();
    request.room_id = IdentifierUri(ROOM.into());
    request.requester_signature_key = alice.credential.signature_key.clone();
    request.requester_credential = alice.credential.credential.clone();
    request.sign(&alice.signer).unwrap();
    let body =
        serde_json::json!({ "request": STANDARD.encode(request.encode().unwrap()) }).to_string();
    let (status, answer) = call(&l.router, signed(&l.key, "keyMaterial", ALICE, &body)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "PLANT-LANE-RELAY-KM-HUB: the request goes to the room's hub: {answer}"
    );
    let bytes = STANDARD
        .decode(answer["response"].as_str().unwrap())
        .unwrap();
    assert!(matches!(
        KeyMaterialResponse::decode(&bytes, &[0x0001]).unwrap(),
        KeyMaterialResponse::Success { .. }
    ));
    let seen = seen.lock().unwrap();
    let posts = posted(&seen, "keyMaterial");
    assert_eq!(posts.len(), 1);
    assert!(posts[0]
        .head
        .contains("mimi%3A%2F%2Fthird.example%2Fu%2Fcarol"));
}

/// An answer from the room's hub that does not decode as a KeyMaterialResponse is not passed on: 502. Revert check:
/// pass the bytes through undecoded and the lane answers 200.
#[tokio::test]
async fn an_undecodable_key_material_answer_is_not_passed_on() {
    let (l, _seen) = lane_and_peer("relay-peer-km-garbled").await;
    let alice = Member::new(ALICE);
    let mut request = KeyMaterialRequest::minimal(ALICE, "mimi://third.example/u/garbled").unwrap();
    request.room_id = IdentifierUri(ROOM.into());
    request.requester_signature_key = alice.credential.signature_key.clone();
    request.requester_credential = alice.credential.credential.clone();
    request.sign(&alice.signer).unwrap();
    let body =
        serde_json::json!({ "request": STANDARD.encode(request.encode().unwrap()) }).to_string();
    let (status, _) = call(&l.router, signed(&l.key, "keyMaterial", ALICE, &body)).await;
    assert_eq!(
        status,
        StatusCode::BAD_GATEWAY,
        "PLANT-LANE-RELAY-KM-DECODE: a garbled answer is a 502"
    );
}

/// A grant to a user of the peer goes to the peer's updateConsent, and a request of one to its requestConsent, each as
/// the TLS ConsentEntry; the peer answers 202, as a consent route does, and the lane says the peer took it. Revert
/// check: count only 201 as taken, and both answers say false.
#[tokio::test]
async fn consent_sent_to_another_provider_is_taken_on_its_202() {
    use mimi_core::consent::ConsentOperation;
    use mimi_core::protocol_wire::decode_consent_entry;
    const PAT: &str = "mimi://peer.example/u/pat";
    let (l, seen) = lane_and_peer("relay-peer-consent").await;
    let grant = format!(r#"{{"requester":"{PAT}","decision":"grant"}}"#);
    let (status, answer) = call(&l.router, signed(&l.key, "consent", ALICE, &grant)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        answer["notified"], true,
        "PLANT-LANE-CONSENT-202: the peer's 202 to updateConsent was not counted as taken"
    );
    let ask = format!(r#"{{"target":"{PAT}"}}"#);
    let (status, answer) = call(&l.router, signed(&l.key, "requestConsent", ALICE, &ask)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        answer["delivered"], true,
        "the peer's 202 to requestConsent"
    );

    let seen = seen.lock().unwrap();
    let update = posted(&seen, "updateConsent");
    assert_eq!(update.len(), 1);
    assert!(update[0].head.contains("/v1/updateConsent/peer.example "));
    let entry = decode_consent_entry(&update[0].body, &[0x0001]).unwrap();
    assert_eq!(entry.operation, ConsentOperation::Grant);
    assert_eq!(
        (entry.requester_uri.as_str(), entry.target_uri.as_str()),
        (PAT, ALICE)
    );
    let request = posted(&seen, "requestConsent");
    assert_eq!(request.len(), 1);
    let entry = decode_consent_entry(&request[0].body, &[0x0001]).unwrap();
    assert_eq!(entry.operation, ConsentOperation::Request);
    assert_eq!(
        (entry.requester_uri.as_str(), entry.target_uri.as_str()),
        (ALICE, PAT)
    );
}

/// A message into a room on a hub that franks: the hub answers success with a Frank, and the lane's answer is success
/// with that Frank beside it, the bytes the hub sent. Revert check: refuse a success that carries a frank, and the lane
/// answers 502; drop the frank, and the answer has none.
#[tokio::test]
async fn a_message_accepted_with_a_frank_is_answered_as_accepted() {
    let (l, seen) = lane_and_peer("relay-peer-frank").await;
    let body = serde_json::json!({
        "room": "mimi://peer.example/r/franked",
        "message": STANDARD.encode(b"opaque PrivateMessage bytes"),
    })
    .to_string();
    let (status, answer) = call(&l.router, signed(&l.key, "submitMessage", ALICE, &body)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "PLANT-FRANK-RELAY: a franked success was not the lane's success: {answer}"
    );
    let mut sent = Vec::new();
    mimi_core::protocol_wire::Frank {
        server_frank: [0x22; 32],
        franking_signature_ciphersuite: 0x0001,
        franking_integrity_signature: b"the hub's signature".to_vec(),
    }
    .encode(&mut sent)
    .unwrap();
    assert_eq!(
        answer["frank"]
            .as_str()
            .map(|frank| STANDARD.decode(frank).unwrap()),
        Some(sent),
        "PLANT-FRANK-RELAY-PASS: the room's hub's frank is not the lane's answer, byte for byte"
    );
    assert_eq!(posted(&seen.lock().unwrap(), "submitMessage").len(), 1);
}
