//! keyMaterial on the wire lane serves a KeyPackage that meets the request's required capabilities, and answers
//! noCompatibleMaterial (taking nothing) when the user has KeyPackages and none meets it.

use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use mimi_core::consent::{ConsentEntry, ConsentOperation};
use mimi_core::protocol_wire::{KeyMaterialRequest, KeyMaterialResponse, KeyMaterialUserCode};
use openmls::prelude::{ExtensionType, RequiredCapabilitiesExtension};
use tower::ServiceExt;

use super::now_unix;
use super::tests::{app, real_keypackage};
use crate::http::SharedProvider;

const REQUESTER: &str = "mimi://a.example/u/alice";
const TARGET: &str = "mimi://havenmessenger.com/u/bob";

fn granted(p: &SharedProvider) {
    p.lock()
        .unwrap()
        .record_consent_decision(
            &ConsentEntry {
                operation: ConsentOperation::Grant,
                requester_uri: REQUESTER.into(),
                target_uri: TARGET.into(),
                room_uri: None,
                client_key_packages: Vec::new(),
                consent_extensions: Vec::new(),
            },
            now_unix(),
        )
        .unwrap();
}

async fn ask(router: Router, required: RequiredCapabilitiesExtension) -> KeyMaterialResponse {
    let mut request = KeyMaterialRequest::minimal(REQUESTER, TARGET).unwrap();
    request.required_capabilities = required;
    let response = router
        .oneshot(
            Request::builder()
                .method("POST")
                .extension(crate::peer::PeerCert(Some(
                    crate::peer::PeerIdentity::signed("a.example"),
                )))
                .uri("/mimi/pl/keyMaterial/bob")
                .body(Body::from(request.encode().unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    KeyMaterialResponse::decode(&bytes, &[0x0001]).unwrap()
}

#[tokio::test]
async fn a_requirement_no_key_package_meets_is_no_compatible_material_and_takes_nothing() {
    let (router, p) = app();
    granted(&p);
    p.lock()
        .unwrap()
        .add_key_package("bob", &real_keypackage(), now_unix() + 100)
        .unwrap();
    let unmet = RequiredCapabilitiesExtension::new(&[ExtensionType::from(0x0006)], &[], &[]);
    let answer = ask(router.clone(), unmet).await;
    // On the wire: userStatus noCompatibleMaterial, no clients (the decoder reads that shape as `Clients`).
    assert!(
        matches!(
            &answer,
            KeyMaterialResponse::Clients {
                user_status: KeyMaterialUserCode::NoCompatibleMaterial,
                clients,
                ..
            } if clients.is_empty()
        ),
        "{answer:?}"
    );
    // Nothing was taken: a request with no requirement still gets the KeyPackage.
    let answer = ask(router, RequiredCapabilitiesExtension::default()).await;
    assert!(
        matches!(answer, KeyMaterialResponse::Success { .. }),
        "{answer:?}"
    );
}

/// A peer's GET for a user's KeyPackage by name.
fn get_by_name(path: &str) -> Request<Body> {
    Request::builder()
        .method("GET")
        .extension(crate::peer::PeerCert(Some(
            crate::peer::PeerIdentity::signed("a.example"),
        )))
        .uri(path)
        .body(Body::empty())
        .unwrap()
}

/// A peer cannot take a KeyPackage by naming a user: the peer listener serves no such route, and the answer is the
/// one any unknown route gets, so it says nothing about the user either. The KeyPackage is still there for the wire
/// route, once the user has consented. Revert check: mount `GET /mimi/v1/keyMaterial` on the peer router again, and
/// the answer is the KeyPackage.
#[tokio::test]
async fn a_peer_cannot_take_a_key_package_by_naming_a_user() {
    let (router, p) = app();
    p.lock()
        .unwrap()
        .add_key_package("bob", &real_keypackage(), now_unix() + 100)
        .unwrap();
    let by_name = router
        .clone()
        .oneshot(get_by_name("/mimi/v1/keyMaterial?user=bob"))
        .await
        .unwrap();
    let unknown = router
        .clone()
        .oneshot(get_by_name("/mimi/v1/noSuchRoute?user=bob"))
        .await
        .unwrap();
    assert_eq!(by_name.status(), unknown.status());
    assert_eq!(by_name.status(), StatusCode::NOT_FOUND);
    let by_name = by_name.into_body().collect().await.unwrap().to_bytes();
    let unknown = unknown.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        by_name, unknown,
        "the answer is an unknown route's, byte for byte"
    );
    granted(&p);
    let answer = ask(router, RequiredCapabilitiesExtension::default()).await;
    assert!(
        matches!(answer, KeyMaterialResponse::Success { .. }),
        "the KeyPackage was not taken: {answer:?}"
    );
}

/// With no consent on record, the wire route answers noConsent and takes nothing: the user's KeyPackage is served once
/// they consent.
#[tokio::test]
async fn with_no_consent_the_wire_route_takes_nothing() {
    let (router, p) = app();
    p.lock()
        .unwrap()
        .add_key_package("bob", &real_keypackage(), now_unix() + 100)
        .unwrap();
    let answer = ask(router.clone(), RequiredCapabilitiesExtension::default()).await;
    let refused = match &answer {
        KeyMaterialResponse::Denied { code, .. } => *code == KeyMaterialUserCode::NoConsent,
        KeyMaterialResponse::Clients { user_status, .. } => {
            *user_status == KeyMaterialUserCode::NoConsent
        }
        _ => false,
    };
    assert!(refused, "{answer:?}");
    granted(&p);
    let answer = ask(router, RequiredCapabilitiesExtension::default()).await;
    assert!(
        matches!(answer, KeyMaterialResponse::Success { .. }),
        "{answer:?}"
    );
}

/// The directory advertises only what is served: keyMaterial by its wire route, never by name.
#[tokio::test]
async fn the_directory_names_no_key_material_by_name() {
    let (_router, p) = app();
    let document = p.lock().unwrap().directory();
    assert!(
        document["endpoints"].get("keyMaterial").is_none(),
        "{document}"
    );
    assert_eq!(
        document["wireEndpoints"]["keyMaterial"],
        "/mimi/pl/keyMaterial/{targetUser}"
    );
}

#[tokio::test]
async fn a_user_with_no_key_packages_is_still_exhausted() {
    let (router, p) = app();
    granted(&p);
    let unmet = RequiredCapabilitiesExtension::new(&[ExtensionType::from(0x0006)], &[], &[]);
    let answer = ask(router, unmet).await;
    assert!(
        matches!(answer, KeyMaterialResponse::Exhausted { .. }),
        "{answer:?}"
    );
}

/// A request that spells the target another way (scheme and host case, a percent-encoded letter) is the same user:
/// the consent grant is found and the KeyPackage served.
#[tokio::test]
async fn another_spelling_of_the_target_finds_its_consent() {
    let (router, p) = app();
    granted(&p);
    p.lock()
        .unwrap()
        .add_key_package("bob", &real_keypackage(), now_unix() + 100)
        .unwrap();
    let request =
        KeyMaterialRequest::minimal(REQUESTER, "MIMI://HavenMessenger.com/u/%62ob").unwrap();
    let response = router
        .oneshot(
            Request::builder()
                .method("POST")
                .extension(crate::peer::PeerCert(Some(
                    crate::peer::PeerIdentity::signed("a.example"),
                )))
                .uri("/mimi/pl/keyMaterial/bob")
                .body(Body::from(request.encode().unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let answer = KeyMaterialResponse::decode(&bytes, &[0x0001]).unwrap();
    assert!(
        matches!(answer, KeyMaterialResponse::Success { .. }),
        "{answer:?}"
    );
}

/// One requester may ask for one target's KeyPackages only so often in an hour on the provider path, as on the client
/// lane: past it, 429 `key-material-rate-limited`, and another target is still answered. Revert check: skip the count,
/// and the request past the limit is answered.
#[tokio::test]
async fn a_requester_past_the_per_target_limit_is_told_to_wait() {
    let (router, p) = app();
    granted(&p);
    let status_for = |target: &'static str, path: &'static str| {
        let router = router.clone();
        async move {
            let request = KeyMaterialRequest::minimal(REQUESTER, target).unwrap();
            let response = router
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .extension(crate::peer::PeerCert(Some(
                            crate::peer::PeerIdentity::signed("a.example"),
                        )))
                        .uri(format!("/mimi/pl/keyMaterial/{path}"))
                        .body(Body::from(request.encode().unwrap()))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            let wait = response
                .headers()
                .get(axum::http::header::RETRY_AFTER)
                .map(|value| value.to_str().unwrap().parse::<u64>().unwrap());
            let body = response.into_body().collect().await.unwrap().to_bytes();
            (status, String::from_utf8_lossy(&body).to_string(), wait)
        }
    };
    for _ in 0..crate::client_lane_relay::KEY_MATERIAL_PER_TARGET_PER_HOUR {
        assert_eq!(status_for(TARGET, "bob").await.0, StatusCode::OK);
    }
    let (status, body, wait) = status_for(TARGET, "bob").await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "PLANT-KM-PROVIDER-RATE: a request past the per-target limit was answered"
    );
    assert!(body.contains("key-material-rate-limited"), "{body}");
    assert!(
        matches!(wait, Some(1..=3600)),
        "PLANT-KM-PROVIDER-RETRY-AFTER: the 429 does not say when the hour ends: {wait:?}"
    );
    assert_eq!(
        status_for("mimi://havenmessenger.com/u/carol", "carol")
            .await
            .0,
        StatusCode::OK
    );
}
