//! The hub operator's own routes: setting a room's policy, a member's role and its participants on this hub.
//!
//! These are not MIMI routes; protocol-07 has no endpoint for them, and a peer changes a room's roster or policy through
//! `update`. They are served only on a listener of their own, bound to a loopback address, with no client certificate:
//! the operator is whoever can reach that address on the hub's host, the same person who can run `mimihubd enroll` or
//! open the hub's store. The peer-facing listener does not mount them, so a peer gets a 404.
//!
//!   POST /mimi/v1/roomPolicy?room=                  (P1-P6, set a room's RBAC policy)
//!   POST /mimi/v1/memberRole?room=&member=&role=    (P1, assign a member's role)
//!   POST /mimi/v1/addParticipant?room=&member=      (R1, register a room participant)
//!   POST /mimi/v1/untrackRoom?room=                 (drop a room's ratchet tree; its next full bundle seeds it again)
//!   GET  /mimi/v1/outbox                            (each queue of fan-out waiting for another provider)
//!   POST /mimi/v1/dropOutbox?room=&domain=          (drop one such queue, every row of it)
//!   GET  /mimi/v1/consentOutbox                     (each queue of consent messages waiting for another provider)
//!   POST /mimi/v1/dropConsentOutbox?domain=         (drop one such queue, every row of it)
//!   POST /mimi/v1/operator/keyMaterial?user=        (publish a KeyPackage for a user of this provider)
//!   GET  /mimi/v1/operator/welcome?user=            (take one Welcome queued for a user of this provider; its bytes,
//!                                                    or with `Accept: application/json` its room and tree option too)
//!   GET  /mimi/v1/operator/consentRequests?user=&after=  (the consent requests made of a test user of this provider)
//!   GET  /mimi/v1/operator/message?user=            (take one message queued for a user of this provider)
//!   POST /mimi/v1/operator/consent                  (record a user of this provider's grant or revoke)
//!
//! The last five are the operator's way to stand in for a local user, for demos and tests: on the provider path a peer
//! does them only for its own users, and a local user records its own consent decisions through its client lane.
//!
//! The listener is safe without credentials only while nothing a peer sends can make the hub connect to it. The hub's
//! one outbound client (`outbound.rs`) refuses loopback unless the operator allowlists it, and speaks only TLS, which
//! this plain-HTTP listener does not answer.

use std::net::SocketAddr;

use axum::extract::{Query, State};
use axum::response::{IntoResponse, Response};
use axum::{
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;

use crate::http::{
    add_participant, server_header, set_member_role, set_room_policy, untrack_room, SharedProvider,
};

/// The operator's routes and nothing else, for the loopback listener [`admin_bind_addr`] accepts.
pub fn build_admin_router(provider: SharedProvider) -> Router {
    Router::new()
        .route("/mimi/v1/roomPolicy", post(set_room_policy))
        .route("/mimi/v1/memberRole", post(set_member_role))
        .route("/mimi/v1/addParticipant", post(add_participant))
        .route("/mimi/v1/untrackRoom", post(untrack_room))
        .route("/mimi/v1/outbox", get(outbox))
        .route("/mimi/v1/dropOutbox", post(drop_outbox))
        .route("/mimi/v1/consentOutbox", get(consent_outbox))
        .route("/mimi/v1/dropConsentOutbox", post(drop_consent_outbox))
        .route(
            "/mimi/v1/operator/keyMaterial",
            post(publish_for_local_user),
        )
        .route("/mimi/v1/operator/welcome", get(take_welcome))
        .route(
            "/mimi/v1/operator/consentRequests",
            get(consent_requests_for_local_user),
        )
        .route("/mimi/v1/operator/message", get(take_message))
        .route("/mimi/v1/operator/consent", post(decide_for_local_user))
        .with_state(provider)
        .layer(axum::middleware::map_response(crate::problem::fallback))
        .layer(axum::middleware::map_response(server_header))
}

fn lock(provider: &SharedProvider) -> std::sync::MutexGuard<'_, crate::Provider> {
    provider
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Every outbox queue: room, domain, depth, oldest row, and its head's attempts and last outcome.
async fn outbox(State(provider): State<SharedProvider>) -> Response {
    match lock(&provider).store.outbox_queues() {
        Ok(queues) => Json(queues).into_response(),
        Err(_) => crate::problem::INTERNAL_ERROR.response(),
    }
}

#[derive(Deserialize)]
struct DropOutboxQuery {
    room: String,
    domain: String,
}

/// Drop the queue for one room and domain; answers how many rows it held.
async fn drop_outbox(
    State(provider): State<SharedProvider>,
    Query(query): Query<DropOutboxQuery>,
) -> Response {
    match lock(&provider)
        .store
        .drop_outbox_queue(&query.room, &query.domain)
    {
        Ok(dropped) => {
            eprintln!(
                "[mimihubd] outbox: the operator dropped {dropped} row(s) for {} to {}",
                query.room, query.domain
            );
            Json(serde_json::json!({ "dropped": dropped })).into_response()
        }
        Err(_) => crate::problem::INTERNAL_ERROR.response(),
    }
}

/// Every consent outbox queue: domain, depth, oldest row, and its head's endpoint, attempts and last outcome.
async fn consent_outbox(State(provider): State<SharedProvider>) -> Response {
    match lock(&provider).store.consent_outbox_queues() {
        Ok(queues) => Json(queues).into_response(),
        Err(_) => crate::problem::INTERNAL_ERROR.response(),
    }
}

#[derive(Deserialize)]
struct DropConsentOutboxQuery {
    domain: String,
}

/// Drop one domain's consent queue; answers how many rows it held.
async fn drop_consent_outbox(
    State(provider): State<SharedProvider>,
    Query(query): Query<DropConsentOutboxQuery>,
) -> Response {
    match lock(&provider).store.drop_consent_queue(&query.domain) {
        Ok(dropped) => {
            eprintln!(
                "[mimihubd] consent outbox: the operator dropped {dropped} row(s) to {}",
                query.domain
            );
            Json(serde_json::json!({ "dropped": dropped })).into_response()
        }
        Err(_) => crate::problem::INTERNAL_ERROR.response(),
    }
}

/// The address the operator's listener binds, from its setting: an `ip:port` whose address is loopback (127.0.0.0/8 or
/// `::1`). Anything else is refused, a hostname included, because the listener asks for no credential and must not be
/// reachable from another machine.
pub fn admin_bind_addr(value: &str) -> anyhow::Result<SocketAddr> {
    let addr: SocketAddr = value.parse().map_err(|_| {
        anyhow::anyhow!(
            "MIMI_ADMIN_BIND_ADDR={value} is not an ip:port; the operator listener takes a loopback address, such as 127.0.0.1:8445"
        )
    })?;
    if !addr.ip().is_loopback() {
        anyhow::bail!(
            "MIMI_ADMIN_BIND_ADDR={value} is not a loopback address; the operator listener asks for no credential, so it binds 127.0.0.1 or ::1 only"
        );
    }
    Ok(addr)
}

#[cfg(test)]
#[path = "admin_operator_inbox_tests.rs"]
mod operator_inbox_tests;
#[cfg(test)]
#[path = "admin_tests.rs"]
mod tests;

/// Publish a KeyPackage for a user of this provider (a bare name, or a URI on its domain): 204, or 400 when the suite
/// gate refuses it; 403 for another provider's user, whom only that provider publishes for.
async fn publish_for_local_user(
    State(p): State<SharedProvider>,
    Query(q): Query<crate::http::UserQuery>,
    body: axum::body::Bytes,
) -> Response {
    let g = crate::http::lock(&p);
    if !g.is_local_user(&q.user) {
        return crate::problem::NOT_PERMITTED.response();
    }
    match g.publish_key_package(&q.user, &body, crate::http::now_unix()) {
        Ok(()) => axum::http::StatusCode::NO_CONTENT.into_response(),
        Err(_) => crate::problem::MATERIAL_NOT_ACCEPTED.response(),
    }
}

/// A Welcome the operator takes, as JSON: its bytes, and the room and `RatchetTreeOption` it was queued with (each left
/// out when the row has none), base64 as on the client lane's inbox.
#[derive(serde::Serialize)]
struct TakenWelcome {
    bytes: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    room: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ratchet_tree_option: Option<String>,
}

/// Whether the request asks for JSON.
fn wants_json(headers: &axum::http::HeaderMap) -> bool {
    headers
        .get_all(axum::http::header::ACCEPT)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|media| media.split(';').next().unwrap_or("").trim() == "application/json")
}

/// Take one queued Welcome for a user of this provider: 200 + its bytes, or, asked for `application/json`, 200 + the
/// Welcome with the room and tree option it was queued with (a joiner whose GroupInfo carries no tree needs the
/// option); 404 when none. The row goes either way.
async fn take_welcome(
    State(p): State<SharedProvider>,
    Query(q): Query<crate::http::UserQuery>,
    headers: axum::http::HeaderMap,
) -> Response {
    use base64::Engine;
    let g = crate::http::lock(&p);
    if !g.is_local_user(&q.user) {
        return crate::problem::NOT_PERMITTED.response();
    }
    if !wants_json(&headers) {
        return taken(g.take_local_welcome(&q.user));
    }
    let base64 = base64::engine::general_purpose::STANDARD;
    match g.take_local_welcome_item(&q.user) {
        Ok(Some(item)) => Json(TakenWelcome {
            bytes: base64.encode(&item.bytes),
            room: item.room,
            ratchet_tree_option: item.ratchet_tree_option.map(|tree| base64.encode(tree)),
        })
        .into_response(),
        Ok(None) => crate::problem::NOT_FOUND.response(),
        Err(_) => crate::problem::INTERNAL_ERROR.response(),
    }
}

#[derive(Deserialize)]
struct ConsentRequestsQuery {
    user: String,
    #[serde(default)]
    after: i64,
}

/// The consent requests made of a test user of this provider and still pending, oldest first, after `after`, as the
/// client lane's `consentRequests` lists them to the user: what the operator answers with `operator/consent`. Only for
/// users the policy lists in `operator_consent_test_users`, as that route is; 403 for anyone else.
async fn consent_requests_for_local_user(
    State(p): State<SharedProvider>,
    Query(q): Query<ConsentRequestsQuery>,
) -> Response {
    let g = crate::http::lock(&p);
    if !g.is_local_user(&q.user) || !g.is_operator_consent_test_user(&q.user) {
        return crate::problem::NOT_PERMITTED.response();
    }
    let user = if q.user.contains("://") {
        q.user.clone()
    } else {
        format!("mimi://{}/u/{}", g.domain(), q.user)
    };
    match g.lane_consent_requests(
        &user,
        q.after,
        mimihubd_api::wire::ConsentRequestsQuery::MAX_LIMIT,
        crate::http::now_unix(),
    ) {
        Ok(requests) => Json(mimihubd_api::wire::ConsentRequests {
            requests: requests
                .into_iter()
                .map(|request| mimihubd_api::wire::ConsentRequestItem {
                    seq: request.seq,
                    requester: request.requester,
                    room: request.room,
                    at: request.at,
                })
                .collect(),
        })
        .into_response(),
        Err(_) => crate::problem::INTERNAL_ERROR.response(),
    }
}

/// Take one queued message for a user of this provider: 200 + bytes, 404 when none.
async fn take_message(
    State(p): State<SharedProvider>,
    Query(q): Query<crate::http::UserQuery>,
) -> Response {
    let g = crate::http::lock(&p);
    if !g.is_local_user(&q.user) {
        return crate::problem::NOT_PERMITTED.response();
    }
    taken(g.fetch_message(&q.user))
}

/// Record a grant or a revoke made by a test user of this provider (the entry's target), as that user's own decision: what
/// gates the KeyPackages a peer may claim for it, for seeding a test table. Only users the hub's policy lists in
/// `operator_consent_test_users` (none by default): an operator decides no real user's consent, which each user makes
/// through its client. 204 when recorded, logged with its target; 403 for another provider's user, or a user the policy
/// does not list (`operator-consent-not-a-test-user`, logged); 400 for a request, a cancel, or an entry that does not
/// validate.
///
/// A grant for a requester of another provider (and a revoke, with `consent_revoke_notifies`) is queued in the outbox as
/// an `updateConsent` to the requester's provider, as a lane decision is. `updateConsent` on the peer listener is the
/// other direction: it carries a decision from the target's provider to the requester's, and records only for a
/// requester of this provider.
async fn decide_for_local_user(
    State(p): State<SharedProvider>,
    Json(entry): Json<mimi_core::consent::ConsentEntry>,
) -> Response {
    use mimi_core::consent::ConsentOperation;
    let g = crate::http::lock(&p);
    if !g.is_local_user(&entry.target_uri) {
        return crate::problem::NOT_PERMITTED.response();
    }
    if !g.is_operator_consent_test_user(&entry.target_uri) {
        eprintln!(
            "[mimihubd] operator consent: refused for {}, who is not a test user this hub's policy lists",
            entry.target_uri
        );
        return crate::problem::OPERATOR_CONSENT_NOT_A_TEST_USER.response();
    }
    if !matches!(
        entry.operation,
        ConsentOperation::Grant | ConsentOperation::Revoke
    ) {
        return axum::http::StatusCode::BAD_REQUEST.into_response();
    }
    match g.record_consent_decision(&entry, crate::http::now_unix()) {
        Ok(()) => {
            eprintln!(
                "[mimihubd] operator consent: recorded {:?} by test user {} for {}",
                entry.operation, entry.target_uri, entry.requester_uri
            );
            // The requester's provider learns of the decision as it would from the lane: an updateConsent, through the
            // outbox. The decision stands whether or not it is queued.
            match g.update_consent_message(&entry) {
                Ok(Some(message)) => match g.queue_consent_message(&message) {
                    Ok(()) => eprintln!(
                        "[mimihubd] operator consent: updateConsent queued for {}",
                        message.domain
                    ),
                    Err(error) => eprintln!(
                        "[mimihubd] operator consent: updateConsent for {} not queued: {error}",
                        message.domain
                    ),
                },
                Ok(None) => {}
                Err(error) => {
                    eprintln!("[mimihubd] operator consent: no updateConsent built: {error}");
                }
            }
            axum::http::StatusCode::NO_CONTENT.into_response()
        }
        Err(_) => axum::http::StatusCode::BAD_REQUEST.into_response(),
    }
}

fn taken(item: anyhow::Result<Option<Vec<u8>>>) -> Response {
    match item {
        Ok(Some(bytes)) => (axum::http::StatusCode::OK, bytes).into_response(),
        Ok(None) => crate::problem::NOT_FOUND.response(),
        Err(_) => crate::problem::INTERNAL_ERROR.response(),
    }
}
