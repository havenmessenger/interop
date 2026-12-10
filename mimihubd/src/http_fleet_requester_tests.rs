//! A requester whose user name is outside what a member's name may be, such as `/u/_fleet`, a provider-level address
//! that asks consent on a fleet's behalf and is never a room member, is a requester like any other: the client lane acts
//! for it, a peer's request from it is recorded, and a grant to it opens KeyPackage access for every room.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Extension;
use mimi_core::consent::{ConsentEntry, ConsentOperation, KeyPackageAccess};
use mimi_core::protocol_wire::encode_consent_entry;
use tower::ServiceExt;

use super::client_lane_tests::{call, lane, signed};
use super::tests::app;
use crate::peer::{PeerCert, PeerIdentity};
use crate::tls::certs_from_pem;
use crate::tls::tests::{issue, make_ca};

const FLEET: &str = "mimi://havenmessenger.com/u/_fleet";
const BOB: &str = "mimi://havenmessenger.com/u/bob";
const PEER_DOMAIN: &str = "mimi-b.havenmessenger.com";
const PEER_FLEET: &str = "mimi://mimi-b.havenmessenger.com/u/_fleet";
const ALICE: &str = "mimi://havenmessenger.com/u/alice";

/// The lane acts for `/u/_fleet`: its ask with no room reaches Bob's requests, and Bob's grant opens his KeyPackages to
/// it for any room. The same steps for a plain name give the same answers.
#[tokio::test]
async fn the_lane_acts_for_a_fleet_address_and_its_grant_covers_every_room() {
    for requester in [FLEET, "mimi://havenmessenger.com/u/fleet"] {
        let l = lane(&format!("fleet-requester-{}", requester.len()));
        let ask = format!(r#"{{"target":"{BOB}"}}"#);
        let (status, body) =
            call(&l.router, signed(&l.key, "requestConsent", requester, &ask)).await;
        assert_eq!(status, StatusCode::OK, "{requester}: {body}");
        let (_, body) = call(&l.router, signed(&l.key, "consentRequests", BOB, "{}")).await;
        let requests = body["requests"].as_array().unwrap();
        assert_eq!(requests.len(), 1, "{requester}: {body}");
        assert_eq!(requests[0]["requester"], requester);

        let grant = format!(r#"{{"requester":"{requester}","decision":"grant"}}"#);
        let (status, body) = call(&l.router, signed(&l.key, "consent", BOB, &grant)).await;
        assert_eq!(status, StatusCode::OK, "{requester}: {body}");
        let access = |room: Option<&str>| {
            l.provider
                .lock()
                .unwrap()
                .keypackage_access(requester, BOB, room)
                .unwrap()
        };
        assert_eq!(access(None), KeyPackageAccess::Allowed, "{requester}");
        assert_eq!(
            access(Some("mimi://havenmessenger.com/r/plaza")),
            KeyPackageAccess::Allowed,
            "{requester}: a grant for no room covers a room"
        );
    }
}

fn identity_for(domain: &str) -> PeerIdentity {
    let (ca, _ca_pem) = make_ca();
    let (cert_pem, _key) = issue(&ca, vec![domain.to_string()], domain);
    let chain = certs_from_pem(cert_pem.as_bytes()).unwrap();
    PeerIdentity::new(chain[0].clone().into_owned())
}

/// A peer's room-less request from its `/u/_fleet` address, on the wire lane with the peer's certificate, is recorded
/// as a request to the target, as one from a member's address is.
#[tokio::test]
async fn a_peers_request_from_its_fleet_address_is_recorded() {
    for requester in [PEER_FLEET, "mimi://mimi-b.havenmessenger.com/u/bob"] {
        let (router, p) = app();
        let entry = encode_consent_entry(&ConsentEntry {
            operation: ConsentOperation::Request,
            requester_uri: requester.into(),
            target_uri: ALICE.into(),
            room_uri: None,
            client_key_packages: Vec::new(),
            consent_extensions: Vec::new(),
        })
        .unwrap();
        let status = router
            .layer(Extension(PeerCert(Some(identity_for(PEER_DOMAIN)))))
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mimi/pl/requestConsent/havenmessenger.com")
                    .body(Body::from(entry))
                    .unwrap(),
            )
            .await
            .unwrap()
            .status();
        assert_eq!(status, StatusCode::ACCEPTED, "{requester}");
        let state = p
            .lock()
            .unwrap()
            .store
            .consent_state(requester, ALICE, "")
            .unwrap();
        assert_eq!(state.as_deref(), Some("requested"), "{requester}");
    }
}
