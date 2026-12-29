//! The lane's keyMaterial for a room hosted here, and what the lane does with a room on another hub when this hub has
//! no outbound client. Relaying to a real second hub runs against two hubs in a test client.

use axum::http::StatusCode;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use mimi_core::consent::{ConsentEntry, ConsentOperation};
use mimi_core::protocol_wire::{IdentifierUri, KeyMaterialRequest, KeyMaterialResponse};

use super::client_lane_tests::{call, lane, signed, Lane};
use super::tests::real_keypackage_for;
use crate::mls_fixtures::Member;

const ALICE: &str = "mimi://havenmessenger.com/u/alice";
const BOB: &str = "mimi://havenmessenger.com/u/bob";

fn key_material_body(by: &Member, requesting: &str, target: &str, room: &str) -> String {
    let mut request = KeyMaterialRequest::minimal(requesting, target).unwrap();
    request.room_id = IdentifierUri(room.into());
    request.requester_signature_key = by.credential.signature_key.clone();
    request.requester_credential = by.credential.credential.clone();
    request.sign(&by.signer).unwrap();
    serde_json::json!({ "request": STANDARD.encode(request.encode().unwrap()) }).to_string()
}

/// Alice fetches Bob's KeyPackage for her room through the lane: the hub answers it from its store. A request naming
/// someone else is refused. Revert check: skip the lane's request check and the request naming Bob is answered.
#[tokio::test]
async fn key_material_for_a_room_here_is_answered_and_must_be_the_users_own() {
    let l = lane("relay-km-here");
    let (status, body) = call(&l.router, signed(&l.key, "createRoom", ALICE, "{}")).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let room = body["room"].as_str().unwrap().to_string();
    let key_package = real_keypackage_for(BOB.as_bytes());
    l.provider
        .lock()
        .unwrap()
        .publish_key_package("bob", &key_package, super::now_unix())
        .unwrap();
    // Bob has let Alice add him; without it the answer is noConsent, as on the peer route.
    l.provider
        .lock()
        .unwrap()
        .record_consent_decision(
            &ConsentEntry {
                operation: ConsentOperation::Grant,
                requester_uri: ALICE.into(),
                target_uri: BOB.into(),
                room_uri: None,
                client_key_packages: Vec::new(),
                consent_extensions: Vec::new(),
            },
            super::now_unix(),
        )
        .unwrap();

    let alice = Member::new(ALICE);
    let (status, body) = call(
        &l.router,
        signed(
            &l.key,
            "keyMaterial",
            ALICE,
            &key_material_body(&alice, ALICE, BOB, &room),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let bytes = STANDARD.decode(body["response"].as_str().unwrap()).unwrap();
    let accepted = l.provider.lock().unwrap().accepted_suites().to_vec();
    assert!(
        matches!(
            KeyMaterialResponse::decode(&bytes, &accepted).unwrap(),
            KeyMaterialResponse::Success { ref user_uri, .. } if user_uri.0 == BOB
        ),
        "Bob's KeyPackage is served: {:?}",
        KeyMaterialResponse::decode(&bytes, &accepted)
    );

    let bob = Member::new(BOB);
    let (status, _) = call(
        &l.router,
        signed(
            &l.key,
            "keyMaterial",
            ALICE,
            &key_material_body(&bob, BOB, ALICE, &room),
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "PLANT-LANE-KM-OWN: a request naming another user is refused"
    );
}

/// A hub with no outbound client answers 502 for a room on another hub, for each relayed route, and changes nothing.
/// Revert check: take the local path for a remote room and submitMessage answers 403 instead.
#[tokio::test]
async fn a_room_on_another_hub_without_an_outbound_client_is_502() {
    let l = lane("relay-no-outbound");
    let remote = "mimi://a.example/r/room";
    let message =
        serde_json::json!({ "room": remote, "message": STANDARD.encode(b"x") }).to_string();
    let (status, _) = call(&l.router, signed(&l.key, "submitMessage", ALICE, &message)).await;
    assert_eq!(
        status,
        StatusCode::BAD_GATEWAY,
        "PLANT-LANE-RELAY-REMOTE: a room on another hub is sent there"
    );
    let update = serde_json::json!({ "room": remote, "update": STANDARD.encode(b"x") }).to_string();
    let (status, _) = call(&l.router, signed(&l.key, "update", ALICE, &update)).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    let alice = Member::new(ALICE);
    let (status, _) = call(
        &l.router,
        signed(
            &l.key,
            "keyMaterial",
            ALICE,
            &key_material_body(&alice, ALICE, BOB, remote),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
}

/// A keyMaterial request that requires a did_webvh credential type, either one, is answered only with a KeyPackage whose
/// leaf names the did_webvh_heads record in its `app_components` (draft-atwood-mls-didwebvh-credential: a provider
/// "SHOULD return only KeyPackages whose LeafNode lists both") and whose own did_webvh credential is under a type the
/// request names, though Bob's leaves list both types: his KeyPackage that lists the credential alone meets nothing, the
/// one naming the record too meets a request for the type it carries or for both, and a request for the other type alone
/// takes nothing. Revert check: skip the record test, for one type or for both, and the first is served; skip the test of
/// the type carried, and the request for the other type is.
#[tokio::test]
async fn key_material_requiring_did_webvh_is_answered_with_a_key_package_naming_the_record() {
    use crate::didwebvh_fixtures::{heads, PRIVATE_USE, SUGGESTED};
    for (carried, other) in [(SUGGESTED, PRIVATE_USE), (PRIVATE_USE, SUGGESTED)] {
        let asked = BobsKeyMaterial::new(carried).await;
        asked.publish(&asked.bob.key_package());
        let body = asked.ask(&[carried]).await;
        assert!(
            asked.served(&body).is_none(),
            "PLANT-KM-DIDWEBVH-COMPONENT: asked for 0x{carried:04x}, a KeyPackage not naming the record was served: {body}"
        );
        let names_the_record = asked.bob.key_package_naming_components(&[heads()]);
        asked.publish(&names_the_record);
        let body = asked.ask(&[other]).await;
        assert!(
            asked.served(&body).is_none(),
            "PLANT-KM-DIDWEBVH-OTHER-TYPE: asked for 0x{other:04x}, a KeyPackage under 0x{carried:04x} was served: {body}"
        );
        let body = asked.ask(&[carried]).await;
        assert_eq!(
            asked.served(&body),
            Some(serialized(&names_the_record)),
            "the KeyPackage naming the record is served, and was not used up by the request before: {body}"
        );
        let further = asked.bob.key_package_naming_components(&[heads()]);
        asked.publish(&further);
        let body = asked.ask(&[other, carried]).await;
        assert_eq!(
            asked.served(&body),
            Some(serialized(&further)),
            "a request for both types takes a KeyPackage under either: {body}"
        );
    }
}

fn serialized(key_package: &openmls::prelude::KeyPackage) -> Vec<u8> {
    use openmls::prelude::tls_codec::Serialize as _;
    key_package.tls_serialize_detached().unwrap()
}

/// Alice's room on a hub whose user Bob, a did_webvh user, has granted her consent.
struct BobsKeyMaterial {
    lane: Lane,
    room: String,
    alice: Member,
    bob: Member,
}

impl BobsKeyMaterial {
    /// Bob's credential is under `credential_type`.
    async fn new(credential_type: u16) -> Self {
        let l = lane(&format!("relay-km-did-webvh-{credential_type:04x}"));
        let (status, body) = call(&l.router, signed(&l.key, "createRoom", ALICE, "{}")).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let room = body["room"].as_str().unwrap().to_string();
        l.provider
            .lock()
            .unwrap()
            .record_consent_decision(
                &ConsentEntry {
                    operation: ConsentOperation::Grant,
                    requester_uri: ALICE.into(),
                    target_uri: BOB.into(),
                    room_uri: None,
                    client_key_packages: Vec::new(),
                    consent_extensions: Vec::new(),
                },
                super::now_unix(),
            )
            .unwrap();
        Self {
            lane: l,
            room,
            alice: Member::new(ALICE),
            bob: Member::did_webvh_under(credential_type, BOB, "bob"),
        }
    }

    fn publish(&self, key_package: &openmls::prelude::KeyPackage) {
        self.lane
            .provider
            .lock()
            .unwrap()
            .publish_key_package("bob", &serialized(key_package), super::now_unix())
            .unwrap();
    }

    /// The answer to Alice's request for a KeyPackage of Bob's whose leaf supports each of `credential_types`.
    async fn ask(&self, credential_types: &[u16]) -> serde_json::Value {
        use openmls::prelude::{CredentialType, RequiredCapabilitiesExtension};
        let required: Vec<_> = credential_types
            .iter()
            .map(|code| CredentialType::Other(*code))
            .collect();
        let mut request = KeyMaterialRequest::minimal(ALICE, BOB).unwrap();
        request.room_id = IdentifierUri(self.room.clone());
        request.required_capabilities = RequiredCapabilitiesExtension::new(&[], &[], &required);
        request.requester_signature_key = self.alice.credential.signature_key.clone();
        request.requester_credential = self.alice.credential.credential.clone();
        request.sign(&self.alice.signer).unwrap();
        let request = serde_json::json!({ "request": STANDARD.encode(request.encode().unwrap()) })
            .to_string();
        let l = &self.lane;
        let (status, body) = call(&l.router, signed(&l.key, "keyMaterial", ALICE, &request)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    /// The KeyPackage an answer carries, if it carries one.
    fn served(&self, body: &serde_json::Value) -> Option<Vec<u8>> {
        let accepted = self
            .lane
            .provider
            .lock()
            .unwrap()
            .accepted_suites()
            .to_vec();
        let bytes = STANDARD.decode(body["response"].as_str().unwrap()).unwrap();
        match KeyMaterialResponse::decode(&bytes, &accepted).unwrap() {
            KeyMaterialResponse::Success { key_package, .. } => Some(key_package),
            _ => None,
        }
    }
}
