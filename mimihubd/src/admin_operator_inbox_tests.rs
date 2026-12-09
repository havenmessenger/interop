//! The operator standing in for a local test user's inbox: taking a Welcome with the room and tree option it came
//! with, and listing the consent requests made of the user.

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use mimi_core::consent::{ConsentEntry, ConsentOperation};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

use super::*;
use crate::http::build_router;
use crate::Provider;

const DOMAIN: &str = "mimi.havenmessenger.com";
const ROOM: &str = "mimi://mimi.havenmessenger.com/r/c2";
const ALICE: &str = "mimi://mimi.havenmessenger.com/u/alice";
const CAROL: &str = "mimi://mimid.example/u/carol";

/// A hub whose policy lists Alice as a test user the operator may stand in for.
fn hub() -> SharedProvider {
    let policy = crate::policy::HubPolicy {
        operator_consent_test_users: vec!["alice".into()],
        ..crate::policy::HubPolicy::default()
    };
    Arc::new(Mutex::new(
        Provider::in_memory(DOMAIN).unwrap().with_policy(policy),
    ))
}

/// GET `uri` on `router`, asking for JSON when `json`: the status, the content type, and the body.
async fn get(router: Router, uri: &str, json: bool) -> (StatusCode, String, Vec<u8>) {
    let mut request = Request::builder().method(Method::GET).uri(uri);
    if json {
        request = request.header(header::ACCEPT, "application/json");
    }
    let response = router
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .map(|value| value.to_str().unwrap().to_owned())
        .unwrap_or_default();
    let body = http_body_util::BodyExt::collect(response.into_body())
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, content_type, body)
}

fn queue_welcome(shared: &SharedProvider, room: Option<&str>, bytes: &[u8], tree: Option<&[u8]>) {
    shared
        .lock()
        .unwrap()
        .store
        .enqueue_room_welcome("alice", room, bytes, tree, 1)
        .unwrap();
}

const WELCOME: &str = "/mimi/v1/operator/welcome?user=alice";

/// Asked for JSON, the take hands out each Welcome with the room and the `RatchetTreeOption` its own row was queued
/// with, oldest first, and leaves out what a row has none of; the row is gone after. Revert check: take the bytes
/// alone, as the route did, and the tree a joiner needs is lost with the row.
#[tokio::test]
async fn a_json_take_hands_out_the_welcome_with_its_room_and_tree() {
    let shared = hub();
    queue_welcome(&shared, Some(ROOM), b"welcome-1", Some(&[1, 9, 9]));
    queue_welcome(&shared, Some(ROOM), b"welcome-2", Some(&[1, 7]));
    queue_welcome(&shared, None, b"welcome-3", None);

    let (status, content_type, body) = get(build_admin_router(shared.clone()), WELCOME, true).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        content_type.starts_with("application/json"),
        "{content_type}"
    );
    let item: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(item["bytes"], STANDARD.encode(b"welcome-1"), "{item}");
    assert_eq!(item["room"], ROOM, "{item}");
    assert_eq!(
        item["ratchet_tree_option"],
        STANDARD.encode([1, 9, 9]),
        "PLANT-OPERATOR-WELCOME-TREE: the take did not hand out the tree its row was queued with: {item}"
    );

    let (_, _, body) = get(build_admin_router(shared.clone()), WELCOME, true).await;
    let item: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        (item["bytes"].clone(), item["ratchet_tree_option"].clone()),
        (
            serde_json::json!(STANDARD.encode(b"welcome-2")),
            serde_json::json!(STANDARD.encode([1, 7]))
        ),
        "PLANT-OPERATOR-WELCOME-ROW: the tree is not the taken row's: {item}"
    );

    let (_, _, body) = get(build_admin_router(shared.clone()), WELCOME, true).await;
    let item: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(item["bytes"], STANDARD.encode(b"welcome-3"));
    let fields: Vec<&String> = item.as_object().unwrap().keys().collect();
    assert_eq!(fields, ["bytes"], "a row with no room or tree: {item}");

    let (status, _, _) = get(build_admin_router(shared), WELCOME, true).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "the rows are gone");
}

/// Not asked for JSON, the take answers the Welcome's bytes alone, as it always has. Revert check: answer JSON by
/// default, and the callers that read the bytes get JSON.
#[tokio::test]
async fn a_plain_take_still_answers_the_bytes() {
    let shared = hub();
    queue_welcome(&shared, Some(ROOM), b"welcome-1", Some(&[1, 9]));
    let (status, content_type, body) = get(build_admin_router(shared), WELCOME, false).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body, b"welcome-1",
        "PLANT-OPERATOR-WELCOME-RAW: the default take is not the bytes"
    );
    assert!(
        !content_type.starts_with("application/json"),
        "{content_type}"
    );
}

/// A request Carol's provider made of Alice for consent.
fn carol_asks_alice(shared: &SharedProvider) {
    shared
        .lock()
        .unwrap()
        .process_request_consent(
            &ConsentEntry {
                operation: ConsentOperation::Request,
                requester_uri: CAROL.into(),
                target_uri: ALICE.into(),
                room_uri: None,
                client_key_packages: Vec::new(),
                consent_extensions: Vec::new(),
            },
            Some(&crate::peer::PeerIdentity::signed("mimid.example")),
            crate::http::now_unix(),
        )
        .unwrap();
}

/// The operator lists the consent requests made of a test user, by name or URI, and pages past them; a local user the
/// policy does not list and another provider's user are refused; the peer listener has no such route. Revert check:
/// drop the test-user gate, and the operator reads any user's requests.
#[tokio::test]
async fn the_operator_lists_a_test_users_consent_requests() {
    let shared = hub();
    carol_asks_alice(&shared);
    for user in ["alice", "mimi%3A%2F%2Fmimi.havenmessenger.com%2Fu%2Falice"] {
        let uri = format!("/mimi/v1/operator/consentRequests?user={user}");
        let (status, content_type, body) =
            get(build_admin_router(shared.clone()), &uri, false).await;
        assert_eq!(status, StatusCode::OK, "{user}");
        assert!(content_type.starts_with("application/json"));
        let listed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let requests = listed["requests"].as_array().unwrap();
        assert_eq!(requests.len(), 1, "{listed}");
        assert_eq!(requests[0]["requester"], CAROL);
        let after = format!("{uri}&after={}", requests[0]["seq"]);
        let (_, _, body) = get(build_admin_router(shared.clone()), &after, false).await;
        let listed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            listed["requests"].as_array().unwrap().len(),
            0,
            "paged past it"
        );
    }

    for user in ["bob", "mimi%3A%2F%2Fmimid.example%2Fu%2Fcarol"] {
        let uri = format!("/mimi/v1/operator/consentRequests?user={user}");
        let (status, _, _) = get(build_admin_router(shared.clone()), &uri, false).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "PLANT-OPERATOR-CONSENT-REQUESTS-GATE: the operator read {user}'s requests"
        );
    }
    let (status, _, _) = get(
        build_router(shared),
        "/mimi/v1/operator/consentRequests?user=alice",
        false,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "the peer listener has no such route"
    );
}
