//! The operator's routes: served on their own loopback listener, and not by the router peers reach.

use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
    Router,
};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

use super::*;
use crate::http::build_router;
use crate::Provider;

const ROOM: &str = "mimi://mimi.havenmessenger.com/r/x";
const ALICE: &str = "mimi://mimi.havenmessenger.com/u/alice";

const POLICY: &str = r#"{
    "base": {"fixed_membership": false, "parent_dependant": false, "discoverable": false},
    "roles": [{"role_index": 3, "role_name": "member", "capabilities": ["SendMessage"]}]
}"#;

fn provider() -> SharedProvider {
    Arc::new(Mutex::new(
        Provider::in_memory("mimi.havenmessenger.com").unwrap(),
    ))
}

async fn send(router: Router, method: Method, uri: &str, body: Option<&str>) -> StatusCode {
    let mut request = Request::builder().method(method).uri(uri);
    if body.is_some() {
        request = request.header("content-type", "application/json");
    }
    router
        .oneshot(
            request
                .body(body.map_or_else(Body::empty, |body| Body::from(body.to_owned())))
                .unwrap(),
        )
        .await
        .unwrap()
        .status()
}

/// The operator's three routes, each with a request that would change something.
fn operator_requests() -> [(String, Option<&'static str>); 3] {
    [
        (format!("/mimi/v1/roomPolicy?room={ROOM}"), Some(POLICY)),
        (
            format!("/mimi/v1/memberRole?room={ROOM}&member={ALICE}&role=3"),
            None,
        ),
        (
            format!("/mimi/v1/addParticipant?room={ROOM}&member={ALICE}"),
            None,
        ),
    ]
}

/// The router peers reach does not have the operator's routes: each is a 404, and the room is left as it was. Revert
/// check: mount `roomPolicy` on `build_router` again, and it answers 201.
#[tokio::test]
async fn the_peer_router_does_not_mount_the_operator_routes() {
    let shared = provider();
    for (uri, body) in operator_requests() {
        assert_eq!(
            send(build_router(shared.clone()), Method::POST, &uri, body).await,
            StatusCode::NOT_FOUND,
            "PLANT-ADMIN-PEER-ROUTE: a peer reached {uri}"
        );
    }
    assert!(
        shared.lock().unwrap().room_policy(ROOM).unwrap().is_none(),
        "no policy was stored"
    );
}

/// The operator's listener sets a policy, a role and a participant in a room this hub hosts.
#[tokio::test]
async fn the_operator_router_changes_a_hosted_room() {
    let shared = provider();
    for (uri, body) in operator_requests() {
        assert_eq!(
            send(build_admin_router(shared.clone()), Method::POST, &uri, body).await,
            StatusCode::CREATED,
            "{uri}"
        );
    }
    assert!(shared.lock().unwrap().room_policy(ROOM).unwrap().is_some());
}

/// A room another hub hosts is still refused on the operator's listener.
#[tokio::test]
async fn the_operator_router_refuses_a_room_this_hub_does_not_host() {
    let foreign = "mimi://other.example/r/x";
    assert_eq!(
        send(
            build_admin_router(provider()),
            Method::POST,
            &format!("/mimi/v1/roomPolicy?room={foreign}"),
            Some(POLICY),
        )
        .await,
        StatusCode::BAD_REQUEST
    );
}

/// The operator's listener serves its three routes and nothing a peer asks for.
#[tokio::test]
async fn the_operator_router_mounts_nothing_else() {
    for (method, uri) in [
        (Method::GET, "/.well-known/mimi-protocol-directory"),
        (Method::GET, "/mimi/v1/keyMaterial?user=alice"),
        (Method::POST, "/mimi/v1/authorizeSender?room=x&sender=y"),
        (Method::POST, "/mimi/pl/update/x"),
        (Method::POST, "/mimi/pl/notify/x"),
    ] {
        assert_eq!(
            send(build_admin_router(provider()), method.clone(), uri, None).await,
            StatusCode::NOT_FOUND,
            "{method} {uri} reached something"
        );
    }
}

/// Loopback addresses, IPv4 and IPv6, are taken.
#[test]
fn a_loopback_address_is_taken() {
    for value in ["127.0.0.1:8445", "127.8.9.10:8445", "[::1]:8445"] {
        assert_eq!(
            admin_bind_addr(value).unwrap(),
            value.parse::<SocketAddr>().unwrap()
        );
    }
}

/// Anything that is not a loopback ip:port is refused: every interface, a LAN or public address, a hostname, and a
/// value that is not an address. Revert check: take any address that parses, and `0.0.0.0` is accepted.
#[test]
fn an_address_other_hosts_can_reach_is_refused() {
    for value in [
        "0.0.0.0:8445",
        "[::]:8445",
        "198.51.100.5:8445",
        "192.168.1.20:8445",
        "203.0.113.7:8445",
        "[fe80::1]:8445",
        "localhost:8445",
        "127.0.0.1",
        "",
    ] {
        assert!(
            admin_bind_addr(value).is_err(),
            "PLANT-ADMIN-LOOPBACK: {value:?} was taken"
        );
    }
}

/// `untrackRoom` is the operator's: the peer router does not have it, and on the operator's listener it answers 404 for a
/// room the hub does not track and 400 for one it does not host. Revert check: mount it on `build_router`, and a peer
/// reaches it.
#[tokio::test]
async fn untrack_room_is_on_the_operator_listener_only() {
    let shared = provider();
    let uri = format!("/mimi/v1/untrackRoom?room={ROOM}");
    // A room this hub does not host: the handler would answer 400, so a 404 here is the route not being there.
    assert_eq!(
        send(
            build_router(shared.clone()),
            Method::POST,
            "/mimi/v1/untrackRoom?room=mimi://other.example/r/x",
            None
        )
        .await,
        StatusCode::NOT_FOUND,
        "PLANT-ADMIN-UNTRACK: a peer reached untrackRoom"
    );
    assert_eq!(
        send(build_admin_router(shared.clone()), Method::POST, &uri, None).await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        send(
            build_admin_router(shared),
            Method::POST,
            "/mimi/v1/untrackRoom?room=mimi://other.example/r/x",
            None
        )
        .await,
        StatusCode::BAD_REQUEST
    );
}

/// The operator sees each outbox queue and can drop one; the router peers reach has neither route. Revert check: mount
/// the outbox routes on the peer router, and a peer reads the hub's queues.
#[tokio::test]
async fn the_operator_sees_and_drops_an_outbox_queue_and_a_peer_cannot() {
    let p = provider();
    {
        let hub = p.lock().unwrap();
        hub.store
            .enqueue_fanout(ROOM, "peer.example", b"one", 5)
            .unwrap();
        hub.store
            .enqueue_fanout(ROOM, "peer.example", b"two", 6)
            .unwrap();
    }
    let admin = build_admin_router(p.clone());
    let response = admin
        .clone()
        .oneshot(
            Request::builder()
                .uri("/mimi/v1/outbox")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = http_body_util::BodyExt::collect(response.into_body())
        .await
        .unwrap()
        .to_bytes();
    let queues: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(queues[0]["domain"], "peer.example");
    assert_eq!(queues[0]["depth"], 2);

    for (method, uri) in [
        (Method::GET, "/mimi/v1/outbox".to_string()),
        (
            Method::POST,
            format!("/mimi/v1/dropOutbox?room={ROOM}&domain=peer.example"),
        ),
    ] {
        assert_eq!(
            send(build_router(p.clone()), method, &uri, None).await,
            StatusCode::NOT_FOUND,
            "PLANT-ADMIN-OUTBOX: {uri} reached through the peer router"
        );
    }
    assert_eq!(
        send(
            admin,
            Method::POST,
            &format!("/mimi/v1/dropOutbox?room={ROOM}&domain=peer.example"),
            None
        )
        .await,
        StatusCode::OK
    );
    assert!(p.lock().unwrap().store.outbox_queues().unwrap().is_empty());
}

const PEER_USER: &str = "mimi://mimid.example/u/carol";

fn grant(target: &str) -> String {
    format!(r#"{{"operation":2,"requester_uri":"{PEER_USER}","target_uri":"{target}"}}"#)
}

/// A hub whose policy lists Alice (by bare name) as a test user the operator may record consent for, and, by mistake, a
/// user of another provider.
fn hub_with_test_user() -> SharedProvider {
    let policy = crate::policy::HubPolicy {
        operator_consent_test_users: vec!["alice".into(), "mimi://elsewhere.example/u/dave".into()],
        ..crate::policy::HubPolicy::default()
    };
    Arc::new(Mutex::new(
        Provider::in_memory("mimi.havenmessenger.com")
            .unwrap()
            .with_policy(policy),
    ))
}

async fn operator_grant(shared: &SharedProvider, target: &str) -> StatusCode {
    send(
        build_admin_router(shared.clone()),
        Method::POST,
        "/mimi/v1/operator/consent",
        Some(&grant(target)),
    )
    .await
}

fn access(shared: &SharedProvider, target: &str) -> crate::KeyPackageAccess {
    shared
        .lock()
        .unwrap()
        .keypackage_access(PEER_USER, target, None)
        .unwrap()
}

/// A grant the operator records for a test user the policy lists is that user's decision: a peer's request for its key
/// material is then allowed, not refused for want of consent.
#[tokio::test]
async fn the_operator_records_a_listed_test_users_consent_decision() {
    let shared = hub_with_test_user();
    assert_eq!(access(&shared, ALICE), crate::KeyPackageAccess::NoConsent);
    assert_eq!(operator_grant(&shared, ALICE).await, StatusCode::NO_CONTENT);
    assert_eq!(
        access(&shared, ALICE),
        crate::KeyPackageAccess::Allowed,
        "PLANT-OPERATOR-CONSENT: the operator's grant for a test user is recorded as the user's decision"
    );
}

/// The operator decides no consent for a user the policy does not list, a default hub lists no one, another provider's
/// user is refused even when the policy lists it, and the peer listener has no such route.
#[tokio::test]
async fn the_operator_records_no_decision_for_a_user_the_policy_does_not_list() {
    let shared = hub_with_test_user();
    let bob = "mimi://mimi.havenmessenger.com/u/bob";
    assert_eq!(
        operator_grant(&shared, bob).await,
        StatusCode::FORBIDDEN,
        "PLANT-OPERATOR-CONSENT-LISTED: a local user the policy does not list is refused"
    );
    assert_eq!(access(&shared, bob), crate::KeyPackageAccess::NoConsent);

    let default_hub = provider();
    assert_eq!(
        operator_grant(&default_hub, ALICE).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        access(&default_hub, ALICE),
        crate::KeyPackageAccess::NoConsent
    );

    let remote = "mimi://elsewhere.example/u/dave";
    assert_eq!(
        operator_grant(&shared, remote).await,
        StatusCode::FORBIDDEN,
        "PLANT-OPERATOR-CONSENT-LOCAL: a decision for another provider's user is refused"
    );
    assert_eq!(access(&shared, remote), crate::KeyPackageAccess::NoConsent);

    assert_eq!(
        send(
            build_router(shared),
            Method::POST,
            "/mimi/v1/operator/consent",
            Some(&grant(ALICE)),
        )
        .await,
        StatusCode::NOT_FOUND,
        "the peer listener has no operator route"
    );
}

fn decision(operation: u8, requester: &str) -> String {
    format!(r#"{{"operation":{operation},"requester_uri":"{requester}","target_uri":"{ALICE}"}}"#)
}

async fn operator_decides(shared: &SharedProvider, operation: u8, requester: &str) -> StatusCode {
    send(
        build_admin_router(shared.clone()),
        Method::POST,
        "/mimi/v1/operator/consent",
        Some(&decision(operation, requester)),
    )
    .await
}

/// The consent outbox's due heads; the fan-out outbox must stay empty.
fn queued(shared: &SharedProvider) -> Vec<crate::store::OutboxRow> {
    let provider = shared.lock().unwrap();
    assert!(
        provider
            .store
            .due_outbox_heads(u64::MAX, &[])
            .unwrap()
            .is_empty(),
        "a consent message reached the fan-out outbox"
    );
    provider.store.due_consent_heads(u64::MAX, &[]).unwrap()
}

/// A grant the operator records for a test user, for a requester of another provider, is queued in the outbox as an
/// `updateConsent` to the requester's provider, carrying the decision as the TLS ConsentEntry, as a lane grant is.
/// Revert check: record the operator's grant without queueing it, and the requester's provider never learns of it.
#[tokio::test]
async fn the_operators_grant_is_queued_for_the_requesters_provider() {
    use mimi_core::consent::ConsentOperation;
    let shared = hub_with_test_user();
    assert_eq!(operator_grant(&shared, ALICE).await, StatusCode::NO_CONTENT);
    let rows = queued(&shared);
    assert_eq!(
        rows.len(),
        1,
        "PLANT-OPERATOR-CONSENT-QUEUED: the operator's grant was not queued for the requester's provider"
    );
    assert_eq!(
        (
            rows[0].endpoint(),
            rows[0].variable(),
            rows[0].room_uri.as_str(),
            rows[0].domain.as_str()
        ),
        (
            "updateConsent",
            "requesterDomain",
            "mimid.example",
            "mimid.example"
        )
    );
    let entry = mimi_core::protocol_wire::decode_consent_entry(&rows[0].body, &[0x0001]).unwrap();
    assert_eq!(entry.operation, ConsentOperation::Grant);
    assert_eq!(
        (entry.requester_uri.as_str(), entry.target_uri.as_str()),
        (PEER_USER, ALICE)
    );
}

/// A grant for a requester of this provider queues nothing (the decision is already here), and a revoke for one of
/// another provider queues nothing unless the policy's `consent_revoke_notifies` says so (§8). Revert check: queue
/// every decision, and the local grant and the default revoke are queued.
#[tokio::test]
async fn the_operator_queues_no_local_decision_and_a_revoke_only_on_the_setting() {
    let shared = hub_with_test_user();
    let bob = "mimi://mimi.havenmessenger.com/u/bob";
    assert_eq!(
        operator_decides(&shared, 2, bob).await,
        StatusCode::NO_CONTENT
    );
    assert!(queued(&shared).is_empty(), "Bob is here: nothing to send");
    assert_eq!(
        operator_decides(&shared, 3, PEER_USER).await,
        StatusCode::NO_CONTENT
    );
    assert!(
        queued(&shared).is_empty(),
        "PLANT-OPERATOR-CONSENT-REVOKE: a revoke was queued by default"
    );

    let notifies = hub_with_test_user();
    notifies.lock().unwrap().policy.consent_revoke_notifies = true;
    assert_eq!(
        operator_decides(&notifies, 3, PEER_USER).await,
        StatusCode::NO_CONTENT
    );
    let rows = queued(&notifies);
    assert_eq!(rows.len(), 1, "the revoke is queued on the setting");
    let entry = mimi_core::protocol_wire::decode_consent_entry(&rows[0].body, &[0x0001]).unwrap();
    assert_eq!(
        entry.operation,
        mimi_core::consent::ConsentOperation::Revoke
    );
}

/// The operator sees a queued updateConsent in the consent outbox listing and drops its domain's queue; the peer
/// listener has neither route. Revert check: mount them on the peer router, and a peer lists the hub's consent queues.
#[tokio::test]
async fn the_operator_sees_and_drops_a_consent_queue_and_a_peer_cannot() {
    let shared = hub_with_test_user();
    assert_eq!(operator_grant(&shared, ALICE).await, StatusCode::NO_CONTENT);
    let listing = build_admin_router(shared.clone())
        .oneshot(
            Request::builder()
                .uri("/mimi/v1/consentOutbox")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(listing.status(), StatusCode::OK);
    let body = http_body_util::BodyExt::collect(listing.into_body())
        .await
        .unwrap()
        .to_bytes();
    let queues: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(queues[0]["domain"], "mimid.example", "{queues}");
    assert_eq!(queues[0]["head_endpoint"], "updateConsent", "{queues}");

    for (method, uri) in [
        (Method::GET, "/mimi/v1/consentOutbox"),
        (
            Method::POST,
            "/mimi/v1/dropConsentOutbox?domain=mimid.example",
        ),
    ] {
        assert_eq!(
            send(build_router(shared.clone()), method, uri, None).await,
            StatusCode::NOT_FOUND,
            "PLANT-ADMIN-CONSENT-OUTBOX: {uri} reached through the peer router"
        );
    }
    assert_eq!(
        send(
            build_admin_router(shared.clone()),
            Method::POST,
            "/mimi/v1/dropConsentOutbox?domain=mimid.example",
            None
        )
        .await,
        StatusCode::OK
    );
    assert!(queued(&shared).is_empty(), "the queue was not dropped");
}
