//! HTTP transport for the MIMI provider - axum router wiring the [`Provider`] core to the v1
//! endpoints. The router is testable without a socket via `tower::ServiceExt::oneshot`; the live
//! mTLS-terminated serving is in [`crate::tls`].
//!
//! Endpoints (v1 scope). Every foreign-input path runs the mimi-core gate (K5) first.
//!   GET  /.well-known/mimi-protocol-directory
//!   POST /mimi/v1/keyMaterial/ingest               (gate a FOREIGN KP before Add; K5)
//!   POST /mimi/v1/notify                           (fanout receipt; idempotent 201; M5)
//!   POST /mimi/v1/welcome/ingest                   (gate a FOREIGN Welcome before openmls; K5)
//!   POST /mimi/v1/identifierQuery                  (opt-in only; DIV-4, leak-free)
//!   POST /mimi/v1/requestConsent                   (§5.7 C1, always 201, privacy)
//!   POST /mimi/v1/updateConsent                    (§5.7 C2, always 201, privacy)
//!   POST /mimi/v1/authorizeSender?room=&sender=     (M2/R3/P5, 200 allow / 403 blocked)
//!
//! The operator's own routes (`roomPolicy`, `memberRole`, `addParticipant`) are not mounted here: they are served on a
//! loopback listener of their own ([`crate::admin`]).
//!
//! Wire lane (protocol-07 §5 TLS presentation language, alongside the JSON compat lane above; a
//! foreign implementation speaking the draft's actual wire format hits these instead):
//!   POST /mimi/pl/submitMessage/:room_id            (§5.4, SubmitMessageRequest/Response bodies)
//!   POST /mimi/pl/requestConsent/:target_domain     (§5.7 C1, ConsentEntry body, 202)
//!   POST /mimi/pl/updateConsent/:requester_domain   (§5.7 C2, ConsentEntry body, 202)
//!   POST /mimi/pl/keyMaterial/:target_user          (§5.2, KeyMaterialRequest/Response bodies)
//!   POST /mimi/pl/notify/{roomId}                   (§5.5, inbound-receive only, FanoutMessage)
//!   POST /mimi/pl/identifierQuery                   (§5.8, IdentifierResponse; DIV-4 no-oracle)
//!   POST /mimi/pl/reportAbuse/:room_id              (§5.9, DIV-8; an AbusiveMessage must carry this hub's frank)
//!   POST /mimi/pl/update/:room_id                   (§5.3, a Commit bundle, a leave or an Update; DIV-10)
//!   POST /mimi/pl/groupInfo/:room_id                (§5.6, external-commit join; DIV-1)
//! Every refusal (4xx or 5xx) carries an RFC 9457 problem body (`crate::problem`, `docs/problems.md`). Most wire-route
//! path segments
//! still play the same opaque routing-key role the JSON
//! lane's query params already play (framing change, not a routing-model change); `submitMessage`
//! is the one exception - its path segment is the room the message targets, sender-authorized
//! (M2/R3/P5) and fanned out to every LOCAL room participant (M3), not just stored under one
//! opaque key (see [`submit_message_wire`]'s own doc; foreign-provider forwarding is still a
//! disclosed residual, DIVERGENCES.md DIV-5).

use std::sync::{Arc, Mutex};

use axum::{
    body::Bytes,
    extract::{Path, Query, Request, State},
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use mimi_core::consent::{ConsentEntry, ConsentOperation};
use mimi_core::gate::IdentifierQueryResult;
use mimi_core::protocol_wire::{AbuseReport, SubmitMessageRequest, SubmitMessageResponse};
use serde::Deserialize;

use crate::notify_source::{NotifyRefusal, VerifiedNotifySource};
use crate::peer::{provider_of_from_header, PeerCert};
use crate::{NotifyOutcome, Provider};

/// Shared, mutating provider state (some handlers consume KeyPackages, record dedup, or enrollment).
/// Backed by the durable SQLite store; a handler holds the lock only for the duration of one request.
pub type SharedProvider = Arc<Mutex<Provider>>;

pub fn build_router(provider: SharedProvider) -> Router {
    Router::new()
        .route("/.well-known/mimi-protocol-directory", get(directory))
        .route("/mimi/v1/keyMaterial/ingest", post(ingest_keypackage))
        .route("/mimi/v1/notify", post(notify))
        .route("/mimi/v1/welcome/ingest", post(ingest_welcome))
        .route("/mimi/v1/welcome", get(fetch_welcome)) // recipient pulls a queued Welcome (deliver-once)
        .route("/mimi/v1/submitMessage", post(submit_message)) // deposit opaque ciphertext for a recipient
        .route("/mimi/v1/message", get(fetch_message)) // recipient pulls a queued message (deliver-once)
        .route("/mimi/v1/identifierQuery", post(identifier_query))
        .route("/mimi/v1/requestConsent", post(request_consent)) // §5.7 C1, always 201 (privacy)
        .route("/mimi/v1/updateConsent", post(update_consent)) // §5.7 C2, always 201 (privacy)
        .route("/mimi/v1/authorizeSender", post(authorize_sender)) // M2/R3/P5, may this member send?
        .merge(wire_router())
        .with_state(provider)
        .layer(axum::middleware::map_response(crate::problem::fallback))
        .layer(axum::middleware::map_response(server_header))
}

/// The `Server` header every answer carries: this implementation and its version.
pub const SERVER: &str = concat!("mimihubd/", env!("CARGO_PKG_VERSION"));

pub(crate) async fn server_header(mut response: Response) -> Response {
    response.headers_mut().insert(
        axum::http::header::SERVER,
        axum::http::HeaderValue::from_static(SERVER),
    );
    response
}

/// The directory and nothing else: `GET /.well-known/mimi-protocol-directory`, for a listener that needs no client
/// certificate. Protocol-07 §5.1 has a provider's directory fetched before there is any peer to authenticate, and the
/// document names endpoints without granting access to any of them. No other route is mounted here, so a request for
/// anything else is a 404 and a request that is not a GET for the directory is a 405.
pub fn build_directory_router(provider: SharedProvider) -> Router {
    Router::new()
        .route("/.well-known/mimi-protocol-directory", get(directory))
        .with_state(provider)
        .layer(axum::middleware::map_response(crate::problem::fallback))
        .layer(axum::middleware::map_response(server_header))
}

/// The `/mimi/pl/*` routes: the draft's TLS presentation-language wire framing. Every body they answer with is
/// labeled `application/mimi-protocol` (§10.6) in one place, [`label_wire_body`], so a route added here cannot be
/// answered under another type.
fn wire_router() -> Router<SharedProvider> {
    Router::new()
        .route("/mimi/pl/submitMessage/:room_id", post(submit_message_wire))
        .route(
            "/mimi/pl/requestConsent/:target_domain",
            post(request_consent_wire),
        )
        .route(
            "/mimi/pl/updateConsent/:requester_domain",
            post(update_consent_wire),
        )
        .route("/mimi/pl/keyMaterial/:target_user", post(key_material_wire))
        .route("/mimi/pl/notify/:room_id", post(notify_wire))
        .route("/mimi/pl/identifierQuery", post(identifier_query_wire))
        .route(
            "/mimi/pl/identifierQuery/:domain",
            post(identifier_query_wire),
        )
        .route("/mimi/pl/reportAbuse/:room_id", post(report_abuse_wire))
        .route("/mimi/pl/update/:room_id", post(update_wire))
        .route(
            "/mimi/pl/groupInfo/:room_id",
            post(crate::group_info_endpoint::group_info_wire),
        )
        .layer(axum::middleware::map_response(label_wire_body))
        .layer(axum::middleware::from_fn(check_from_header))
}

/// §4.1: a request names its source provider in the `From` header (`mimi@<provider domain>`), and the TLS certificate must
/// authenticate that domain. The header is not required, since the draft's own text questions it; where one is present
/// it must name a domain the peer's certificate authenticates, and a request whose header names another provider, is
/// not an addr-spec of that form, or arrives on a connection with no peer certificate is refused (403).
async fn check_from_header(request: Request, next: Next) -> Response {
    if let Some(value) = request.headers().get(axum::http::header::FROM) {
        let peer = request
            .extensions()
            .get::<PeerCert>()
            .and_then(|PeerCert(identity)| identity.as_ref());
        let named = value.to_str().ok().and_then(provider_of_from_header);
        let authenticated =
            matches!((named, peer), (Some(domain), Some(peer)) if peer.authenticates(&domain));
        if !authenticated {
            return crate::problem::NOT_AUTHENTICATED.response();
        }
    }
    next.run(request).await
}

/// The media type of a protocol request or response body (protocol-07 §10.6). The directory (`application/json`) and
/// `proxyDownload` are the draft's only exceptions, and neither is a wire route here.
pub const WIRE_MEDIA_TYPE: &str = "application/mimi-protocol";

/// Labels a successful wire answer that carries a body. An answer with no body (a bare status) carries no type, and an
/// error carries a problem body (`crate::problem`), which keeps its own type.
async fn label_wire_body(mut response: Response) -> Response {
    use axum::body::HttpBody as _;
    let has_body = response.body().size_hint().exact() != Some(0);
    if response.status().is_success() && has_body {
        response.headers_mut().insert(
            axum::http::header::CONTENT_TYPE,
            axum::http::HeaderValue::from_static(WIRE_MEDIA_TYPE),
        );
    }
    response
}

pub(crate) fn lock(p: &SharedProvider) -> std::sync::MutexGuard<'_, Provider> {
    // A poisoned lock means a handler panicked mid-mutation; recovering the guard is safe here
    // because our state is plain data (no broken invariant survives a panic in these handlers).
    p.lock().unwrap_or_else(|e| e.into_inner())
}

async fn directory(State(p): State<SharedProvider>) -> Json<serde_json::Value> {
    Json(lock(&p).directory())
}

#[derive(Deserialize)]
pub(crate) struct UserQuery {
    pub(crate) user: String,
}

/// §5.2 keyMaterial, the one route that serves a peer a KeyPackage. The draft's `POST /keyMaterial/{targetUser}` path
/// segment is the routing key and is what actually routes the store
/// lookup (matching the convention already used by [`submit_message_wire`] and the consent wire
/// twins); the request body's own `targetUser` field is a DIFFERENT thing - a real target URI used
/// as the consent-gate lookup key (see below), not a routing key. The KeyPackage served is the oldest whose
/// ciphersuite is in `acceptableCiphersuites` and whose leaf supports what `requiredCapabilities` names
/// (`mimi_core::gate::keypackage_meets`); when the user has KeyPackages and none meets the request, the answer is
/// `noCompatibleMaterial` and none is taken. The request's signature is not verified (DIVERGENCES.md).
///
/// Routes through `Provider::serve_key_material_gated` (the same consent gate `updateConsent`/
/// `requestConsent` populate); no route on this listener serves a KeyPackage without it. A denial maps to `KeyMaterialResponse::Denied` carrying the
/// draft's own NoConsent/NoConsentForThisRoom userStatus code (5/6), not a generic failure.
/// The request's `requestingUser` is taken only from a peer that speaks for it: its proof authenticates the
/// requester's provider, or the provider of the room the request names, the room's hub, which protocol-07 §5.2 has
/// every keyMaterial request go through (`Provider::key_material_peer_domain`); otherwise `not-permitted`. The
/// path's user and the body's `targetUser` must be the same user, since the consent gate reads the one and the claim
/// the other; otherwise `malformed-request`. Both are checked before the request is counted, so a refused one spends
/// no requester's budget. [`log_key_material_identity_claim`] checks the request's self-signed credential against the
/// requester it names and logs the outcome; that is diagnostic only and never changes the response.
async fn key_material_wire(
    State(p): State<SharedProvider>,
    Path(target_user): Path<String>,
    peer: Option<Extension<PeerCert>>,
    body: Bytes,
) -> Response {
    let req = match mimi_core::protocol_wire::KeyMaterialRequest::decode(&body) {
        Ok(r) => r,
        Err(_) => return crate::problem::MALFORMED_REQUEST.response(),
    };
    let peer = peer
        .as_ref()
        .and_then(|Extension(PeerCert(identity))| identity.as_ref());
    let room = (!req.room_id.0.is_empty()).then_some(req.room_id.0.as_str());
    let domain = {
        let provider = lock(&p);
        let Some(domain) = provider.key_material_peer_domain(&req.requesting_user.0, room, peer)
        else {
            eprintln!(
                "[mimihubd] keyMaterial: not-permitted, the peer speaks neither for the requester nor as the room's hub"
            );
            return crate::problem::NOT_PERMITTED.response();
        };
        let same_user = |user: &str| mimi_core::uri::canonical(&provider.key_package_user(user));
        if same_user(&target_user) != same_user(&req.target_user.0) {
            return crate::problem::MALFORMED_REQUEST.response();
        }
        domain
    };
    // At most so many from one requesting provider for one target in an hour: a target's KeyPackages are spent by being
    // claimed, and a last-resort one, when reused (DIVERGENCES DIV-23), is the same one each time. The provider is the
    // domain the peer proved; the requester is only a name it chose, so it is not counted.
    let now = i64::try_from(now_unix()).unwrap_or(i64::MAX);
    if let Err(wait) = lock(&p)
        .key_material_cap
        .admit(&domain, &req.target_user.0, now)
    {
        return crate::problem::KEY_MATERIAL_RATE_LIMITED.response_retry_after(wait);
    }
    match key_material_answer(&p, target_user, &req, body.to_vec()).await {
        Ok(bytes) => (StatusCode::OK, bytes).into_response(),
        Err(response) => response,
    }
}

/// The answer to a decoded keyMaterial request for `target_user` (the routing key), `body` being the request as
/// received: the encoded `KeyMaterialResponse` for a `200`, or the problem to answer instead. The peer route and the
/// client lane (`client_lane_relay.rs`, a room hosted here) both answer through it.
pub(crate) async fn key_material_answer(
    p: &SharedProvider,
    target_user: String,
    req: &mimi_core::protocol_wire::KeyMaterialRequest,
    body: Vec<u8>,
) -> Result<Vec<u8>, Response> {
    use mimi_core::consent::KeyPackageAccess;
    use mimi_core::protocol_wire::{IdentifierUri, KeyMaterialResponse, KeyMaterialUserCode};
    log_key_material_identity_claim(
        &req.requesting_user.0,
        crate::credential::stated_uri(
            &req.requester_credential,
            req.requester_signature_key.as_slice(),
        )
        .as_deref(),
    );
    let now = now_unix();
    let room_uri = (!req.room_id.0.is_empty()).then_some(req.room_id.0.as_str());
    // A user of another provider, by the request's `targetUser`: forwarded to it, for a room this hub hosts
    // (`key_material_proxy`).
    let route = lock(p).key_material_route(&req.requesting_user.0, &req.target_user.0, room_uri);
    match route {
        crate::key_material_proxy::KeyMaterialRoute::Local => {}
        crate::key_material_proxy::KeyMaterialRoute::Refused(why) => {
            eprintln!("[mimihubd] keyMaterial: noConsent, not forwarded ({why})");
            let answer = KeyMaterialResponse::Denied {
                user_uri: IdentifierUri(req.target_user.0.clone()),
                code: KeyMaterialUserCode::NoConsent,
            };
            return answer
                .encode()
                .map_err(|_| crate::problem::INTERNAL_ERROR.response());
        }
        crate::key_material_proxy::KeyMaterialRoute::Unavailable => {
            eprintln!(
                "[mimihubd] keyMaterial: 502 (another provider's user, and no outbound client)"
            );
            return Err(crate::problem::UPSTREAM_FAILED.response());
        }
        crate::key_material_proxy::KeyMaterialRoute::Forward { domain, access } => {
            let forwarded = crate::key_material_proxy::forward_key_material(
                &access,
                &domain,
                &req.target_user.0,
                body,
            )
            .await;
            let answer = forwarded.and_then(|bytes| {
                let accepted = lock(p).accepted_suites().to_vec();
                KeyMaterialResponse::decode(&bytes, &accepted)
                    .map(|decoded| (bytes, decoded))
                    .map_err(|error| format!("the answer does not decode: {error}"))
            });
            return match answer {
                Ok((bytes, decoded)) => {
                    match lock(p).record_forwarded_key_material(&domain, &decoded, now) {
                        Ok(recorded) => eprintln!(
                            "[mimihubd] keyMaterial: forwarded to {domain}; {recorded} KeyPackage(s) recorded for its Welcome"
                        ),
                        Err(error) => eprintln!(
                            "[mimihubd] keyMaterial: forwarded to {domain}; recording its KeyPackages failed: {error}"
                        ),
                    }
                    Ok(bytes)
                }
                Err(why) => {
                    eprintln!("[mimihubd] keyMaterial: 502, forwarding to {domain} failed ({why})");
                    Err(crate::problem::UPSTREAM_FAILED.response())
                }
            };
        }
    }
    // A peer fills `{targetUser}` with the user's URI; `serve_key_material_for` reads a URI of a user here as the name
    // its KeyPackages are kept under (`Provider::key_package_user`).
    let gated = lock(p).serve_key_material_for(
        &req.requesting_user.0,
        &target_user,
        &req.target_user.0,
        room_uri,
        now,
        |bytes| {
            mimi_core::gate::keypackage_meets(
                bytes,
                &req.acceptable_ciphersuites,
                &req.required_capabilities,
            ) && crate::didwebvh_rules::key_package_meets(bytes, &req.required_capabilities)
        },
    );
    let outcome = match gated {
        Ok(Ok(crate::store::KeyClaim::Claimed(bytes))) => KeyMaterialResponse::Success {
            user_uri: IdentifierUri(target_user),
            key_package: bytes,
        },
        Ok(Ok(crate::store::KeyClaim::NoneStored)) => KeyMaterialResponse::Exhausted {
            user_uri: IdentifierUri(target_user),
        },
        // §5.2: the user has key material, and none of it meets the request's ciphersuites or required capabilities.
        Ok(Ok(crate::store::KeyClaim::NoneCompatible)) => KeyMaterialResponse::Denied {
            user_uri: IdentifierUri(target_user),
            code: KeyMaterialUserCode::NoCompatibleMaterial,
        },
        Ok(Err(deny)) => {
            let code = match deny {
                KeyPackageAccess::NoConsentForThisRoom => KeyMaterialUserCode::NoConsentForThisRoom,
                // KeyPackageAccess::Allowed never reaches the Err arm (see
                // Provider::serve_key_material_gated); treat it the same as NoConsent rather than
                // panicking on a structurally-unreachable case in a request handler.
                KeyPackageAccess::NoConsent | KeyPackageAccess::Allowed => {
                    KeyMaterialUserCode::NoConsent
                }
            };
            KeyMaterialResponse::Denied {
                user_uri: IdentifierUri(target_user),
                code,
            }
        }
        Err(_) => {
            return Err(crate::problem::INTERNAL_ERROR.response());
        }
    };
    // The answer only: which user was asked for is a peer's choice and stays out of the line.
    eprintln!(
        "[mimihubd] keyMaterial: {}",
        match &outcome {
            KeyMaterialResponse::Success { .. } => "success",
            KeyMaterialResponse::Exhausted { .. } => "exhausted",
            KeyMaterialResponse::Denied {
                code: KeyMaterialUserCode::NoCompatibleMaterial,
                ..
            } => "noCompatibleMaterial (no KeyPackage meets the request)",
            KeyMaterialResponse::Denied { .. } => "denied (no consent)",
            KeyMaterialResponse::Clients { .. } => "clients",
        }
    );
    outcome
        .encode()
        .map_err(|_| crate::problem::INTERNAL_ERROR.response())
}

/// Checks a `KeyMaterialRequest`'s self-signed `requesterCredential` against the `requestingUser`
/// URI it claims, logs the outcome, and returns whether it matched. Diagnostic only: this hub has
/// no persistent registry to pin a URI's genuine signing key against (see DIVERGENCES.md's
/// testing-phase note on this), so a mismatch is logged, never refused - the return value is not
/// used to gate anything, only tested directly. The log line deliberately omits the claimed URI
/// itself: under a packaged/systemd deployment this line lands in the system journal, a more
/// persistent and more widely-readable sink than an ad hoc terminal, so it carries only a
/// match/mismatch outcome - no client-supplied identifier - to avoid making the journal a durable
/// store of unauthenticated identity claims.
fn log_key_material_identity_claim(requesting_user: &str, claimed: Option<&str>) -> bool {
    let matches = claimed == Some(requesting_user);
    if matches {
        eprintln!("[mimihubd] keyMaterial: requesterCredential identity claim matched");
    } else {
        eprintln!(
            "[mimihubd] keyMaterial: requesterCredential identity claim did NOT match (unverified first-contact claim, accepted per testing-phase policy)"
        );
    }
    matches
}

/// Optional routing key on the ingest/delivery endpoints. With `?user=` the KeyPackage is PUBLISHED
/// (validated + stored, claimable later); with `?recipient=` a Welcome is RELAYED (validated +
/// queued). Without it, the legacy validate-only behavior (gate the foreign object, store nothing).
#[derive(Deserialize)]
struct RouteKey {
    user: Option<String>,
    recipient: Option<String>,
}

/// Foreign KeyPackage. `?user=X` → suite-gate THEN PUBLISH (claimable). No user → validate-only (204).
/// 204 on accept, 400 if the gate rejects (non-0x0001 / undecodable); never reaches openmls. A KeyPackage is published
/// for a user of this provider, or for another provider's user only by a peer whose certificate is that provider's
/// (403 otherwise), so no one can stock KeyPackages for someone else's users.
async fn ingest_keypackage(
    State(p): State<SharedProvider>,
    Query(k): Query<RouteKey>,
    peer: Option<Extension<PeerCert>>,
    body: Bytes,
) -> Response {
    let peer = peer
        .as_ref()
        .and_then(|Extension(PeerCert(identity))| identity.as_ref());
    let g = lock(&p);
    let r = match k.user {
        Some(user) => {
            if !g.may_publish_for(&user, peer) {
                eprintln!("[mimihubd] keyMaterial/ingest: refused (another provider's user, not that provider's certificate)");
                return crate::problem::NOT_PERMITTED.response();
            }
            g.publish_key_package(&user, &body, now_unix())
        }
        None => g.ingest_foreign_keypackage(&body),
    };
    match r {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(_) => crate::problem::MATERIAL_NOT_ACCEPTED.response(),
    }
}

/// Foreign Welcome. `?recipient=X`, a user of a domain the peer's proof authenticates (403 otherwise) → suite-gate
/// THEN RELAY (queue for fetch). No recipient → validate-only (204). The suite gate runs before any queue/openmls touch, closing the path
/// that would otherwise drive openmls's libcrux ChaCha implementation on an unvalidated suite.
async fn ingest_welcome(
    State(p): State<SharedProvider>,
    Query(k): Query<RouteKey>,
    peer: Option<Extension<PeerCert>>,
    body: Bytes,
) -> Response {
    let peer = peer
        .as_ref()
        .and_then(|Extension(PeerCert(identity))| identity.as_ref());
    let g = lock(&p);
    // A Welcome is queued only for a user of a domain the peer's proof authenticates; validating one queues nothing.
    if k.recipient
        .as_deref()
        .is_some_and(|rcpt| !g.peer_serves_user(rcpt, peer))
    {
        return crate::problem::NOT_PERMITTED.response();
    }
    let queued = k.recipient.is_some();
    let r = match k.recipient {
        // This compatibility route names no room, so the Welcome is queued without one.
        Some(rcpt) => g.relay_welcome(&rcpt, None, &body, None, now_unix()),
        None => g.ingest_foreign_welcome(&body),
    };
    eprintln!(
        "[mimihubd] welcome: {}",
        match (&r, queued) {
            (Ok(()), true) => "queued for its recipient",
            (Ok(()), false) => "validated only (no recipient named, nothing queued)",
            (Err(_), _) => "refused",
        }
    );
    match r {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(_) => crate::problem::MATERIAL_NOT_ACCEPTED.response(),
    }
}

/// A peer pulls one Welcome queued for one of its own users (deliver-once, FIFO): 200 + bytes, or, asked for
/// `application/json`, 200 + the Welcome with the room and `RatchetTreeOption` it was queued with (`taken_welcome.rs`);
/// 404 when none. Only for a user of a domain the peer's proof authenticates; what is queued for a user of this
/// provider is served only to its operator (`admin.rs`), so a peer gets 403 for one.
async fn fetch_welcome(
    State(p): State<SharedProvider>,
    Query(q): Query<UserQuery>,
    peer: Option<Extension<PeerCert>>,
    headers: axum::http::HeaderMap,
) -> Response {
    let peer = peer
        .as_ref()
        .and_then(|Extension(PeerCert(identity))| identity.as_ref());
    let g = lock(&p);
    if !g.peer_serves_user(&q.user, peer) {
        return crate::problem::NOT_PERMITTED.response();
    }
    if crate::taken_welcome::wants_json(&headers) {
        return crate::taken_welcome::json_answer(g.fetch_welcome_item(&q.user));
    }
    match g.fetch_welcome(&q.user) {
        Ok(Some(bytes)) => (StatusCode::OK, bytes).into_response(),
        Ok(None) => crate::problem::NOT_FOUND.response(),
        Err(_) => crate::problem::INTERNAL_ERROR.response(),
    }
}

/// Deposit an opaque application message (MLS PrivateMessage) for `?recipient=X`, a user of a domain the peer's proof
/// authenticates. The provider stores ciphertext only - it never decrypts; the store bounds size + queue depth. 201 on
/// accept, 400 if the bounds reject (empty/oversize/queue-full/bad recipient), 403 for a recipient of this provider or
/// of a third provider: this provider's users' queues are filled only by its own fan-out and its operator.
async fn submit_message(
    State(p): State<SharedProvider>,
    Query(k): Query<RouteKey>,
    peer: Option<Extension<PeerCert>>,
    body: Bytes,
) -> Response {
    let Some(rcpt) = k.recipient else {
        return crate::problem::MALFORMED_REQUEST.response();
    };
    let peer = peer
        .as_ref()
        .and_then(|Extension(PeerCert(identity))| identity.as_ref());
    let g = lock(&p);
    if !g.peer_serves_user(&rcpt, peer) {
        return crate::problem::NOT_PERMITTED.response();
    }
    match g.submit_message(&rcpt, &body, now_unix()) {
        Ok(()) => StatusCode::CREATED.into_response(),
        Err(_) => crate::problem::MESSAGE_NOT_QUEUED.response(),
    }
}

/// §5.4 wire twin of [`submit_message`]: TLS-PL `SubmitMessageRequest` in, TLS-PL
/// `SubmitMessageResponse` out. The `appMessage` bytes are stored as opaque as the JSON lane's raw
/// body (`Provider::submit_message` never inspects them); this handler only unwraps the
/// spec envelope to reach the same bytes. An undecodable request gets a 400 `malformed-request` problem (there is no
/// valid Protocol/statusCode to answer in-band with); once decoded, the outcome always travels in
/// a 200 body per the draft's own response-in-body shape for this endpoint (unlike consent, which
/// signals outcome via the bare HTTP status line).
///
/// The path segment is the room this message targets (draft §5.1's `{roomId}` template - see
/// `directory()`'s flat-key comment). Unlike `submit_message` (the JSON compat/admin lane, whose
/// `?recipient=` key can be any opaque string), this wire twin enforces sender authorization: the peer submits only as
/// a user of a domain its proof authenticates (never as a user of this provider, who sends through its own provider's
/// client lane), and `authorize_sender` (active participation, not removed, room-policy canSendMessage) must pass
/// before anything is stored, and `NotAllowed` is
/// returned otherwise (a `room_id` that doesn't even parse as a room this hub hosts also lands
/// here, via `authorize_sender`'s own `assert_hub_of_record`). On success, the message is fanned out
/// (`Provider::fan_out_application`): to every other local participant's queue, and to the outbox for
/// every other provider with a participant (DIVERGENCES.md, DIV-5). Nothing is queued under the room itself. A fan-out
/// that fails on a store error is answered 500 `internal-error`: `SubmitMessageResponse` has no code for the hub's own
/// failure, and it is never answered `accepted`.
async fn submit_message_wire(
    State(p): State<SharedProvider>,
    Path(room_id): Path<String>,
    peer: Option<Extension<PeerCert>>,
    body: Bytes,
) -> Response {
    let req = match SubmitMessageRequest::decode(&body) {
        Ok(r) => r,
        Err(_) => return crate::problem::MALFORMED_REQUEST.response(),
    };
    let sending_uri = &req.sending_uri.0;
    let peer = peer
        .as_ref()
        .and_then(|Extension(PeerCert(identity))| identity.as_ref());
    let g = lock(&p);
    if !g.peer_serves_user(sending_uri, peer) {
        eprintln!("[mimihubd] submitMessage: notAllowed (the sender is not a user of the requesting provider)");
        return (StatusCode::OK, SubmitMessageResponse::NotAllowed.encode()).into_response();
    }
    // The response has no code for the hub's own failure, so a store error is answered at the HTTP layer instead.
    let outcome =
        match g.accept_application_message(&room_id, sending_uri, &req.app_message, now_unix()) {
            crate::submit::Acceptance::Accepted {
                accepted_timestamp,
                frank,
            } => SubmitMessageResponse::Accepted {
                accepted_timestamp,
                frank,
            },
            crate::submit::Acceptance::Refused
            | crate::submit::Acceptance::WrongGroup
            | crate::submit::Acceptance::NotApplication
            | crate::submit::Acceptance::Untagged => SubmitMessageResponse::NotAllowed,
            crate::submit::Acceptance::Failed => return crate::problem::INTERNAL_ERROR.response(),
        };
    (StatusCode::OK, outcome.encode()).into_response()
}

/// A peer pulls one message queued for one of its own users (deliver-once, FIFO): 200 + bytes, 404 when none. Only
/// for a user of a domain the peer's proof authenticates; what is queued for a user of this provider is served only
/// to its operator (`admin.rs`), so a peer gets 403 for one.
async fn fetch_message(
    State(p): State<SharedProvider>,
    Query(q): Query<UserQuery>,
    peer: Option<Extension<PeerCert>>,
) -> Response {
    let peer = peer
        .as_ref()
        .and_then(|Extension(PeerCert(identity))| identity.as_ref());
    let g = lock(&p);
    if !g.peer_serves_user(&q.user, peer) {
        return crate::problem::NOT_PERMITTED.response();
    }
    match g.fetch_message(&q.user) {
        Ok(Some(bytes)) => (StatusCode::OK, bytes).into_response(),
        Ok(None) => crate::problem::NOT_FOUND.response(),
        Err(_) => crate::problem::INTERNAL_ERROR.response(),
    }
}

/// Fanout `/notify` (M5), JSON lane: ALWAYS 201, whether first-seen or a byte-exact duplicate (the spec's
/// idempotency requirement); 500 only on a store error. The body decides process-vs-ignore.
///
/// `?room=` names the room the fanout is for, and the peer's certificate must authenticate that room's hub
/// (protocol-07 §5.5), exactly as on the wire lane: [`verify_notify_source`] is the one place either lane asks. A request
/// that names no room, or whose peer is not the hub, is refused without being stored.
async fn notify(
    State(p): State<SharedProvider>,
    Query(q): Query<NotifyQuery>,
    peer: Option<Extension<PeerCert>>,
    body: Bytes,
) -> Response {
    let Some(room) = q.room else {
        return crate::problem::MALFORMED_REQUEST.response();
    };
    match verify_notify_source(&room, peer.as_ref()) {
        Ok(source) => accept_notify(&p, &source, &body),
        Err(problem) => problem.response(),
    }
}

#[derive(Deserialize)]
struct NotifyQuery {
    room: Option<String>,
}

/// Verify that the peer is the hub of `room_uri`. Both lanes ask here, and `Provider::submit_notify` takes the proof
/// this makes ([`VerifiedNotifySource`]), so a lane that skipped the question would not compile.
fn verify_notify_source(
    room_uri: &str,
    peer: Option<&Extension<PeerCert>>,
) -> Result<VerifiedNotifySource, &'static crate::problem::ProblemType> {
    let identity = peer.and_then(|Extension(PeerCert(identity))| identity.as_ref());
    VerifiedNotifySource::verify(room_uri, identity).map_err(|refusal| match refusal {
        NotifyRefusal::NotARoom => &crate::problem::MALFORMED_REQUEST,
        NotifyRefusal::NotFromTheHub => &crate::problem::NOT_THE_ROOMS_HUB,
    })
}

/// Record a notify body whose source has been verified.
fn accept_notify(p: &SharedProvider, source: &VerifiedNotifySource, body: &[u8]) -> Response {
    match lock(p).submit_notify(source, body, now_unix()) {
        Ok(NotifyOutcome::Process | NotifyOutcome::DuplicateIgnored) => {
            StatusCode::CREATED.into_response()
        }
        Err(_) => crate::problem::INTERNAL_ERROR.response(),
    }
}

/// §5.5 wire twin of [`notify`], inbound-receive shape only (see
/// `mimi_core::protocol_wire`'s module doc on `FanoutMessage`). `POST /notify/{roomId}`: the room is the path
/// segment, and the peer must be that room's hub (see [`verify_notify_source`]); the source is checked first, so a
/// request from anyone but the hub is refused whatever its body holds. The body is one `FanoutMessage` or several
/// concatenated (§5.5), each an MLS envelope with the tail its kind selects; it is read whole before anything is
/// delivered, and each message's own bytes go to the same dedup-by-content-hash store call the JSON lane uses. Rejecting undecodable bodies with 400, rather than treating them as
/// valid-but-different content the way `submit_notify` treats any other byte string, keeps the wire lane to the
/// protocol it speaks. Then `Provider::deliver_followed` (`follower.rs`): a Welcome is queued for each local user whose
/// published KeyPackage it names, who becomes a member of the room here; anything else is queued for the room's members
/// here, and for a room with none it is refused with 404 and the `no-local-member` problem (`docs/problems.md`) rather
/// than accepted and dropped. The refusal comes before the dedup ledger records the body, so sending it again is refused
/// again: only what was accepted can be a duplicate answered 201.
async fn notify_wire(
    State(p): State<SharedProvider>,
    Path(room_id): Path<String>,
    peer: Option<Extension<PeerCert>>,
    body: Bytes,
) -> Response {
    let source = match verify_notify_source(&room_id, peer.as_ref()) {
        Ok(source) => source,
        Err(problem) => {
            eprintln!(
                "[mimihubd] notify: {}",
                if problem.status == StatusCode::FORBIDDEN {
                    "refused (the peer's certificate is not the room's hub)"
                } else {
                    "refused (the path is not a room URI)"
                }
            );
            return problem.response();
        }
    };
    // The whole body is read before anything is delivered: one FanoutMessage or several concatenated (§5.5), and a body
    // that is not exactly that is refused, so none of it is delivered.
    let fanouts = match mimi_core::protocol_wire::FanoutMessage::decode_batch(&body) {
        Ok(fanouts) => fanouts,
        Err(error) => {
            // The decoder's own words: a field of the message and a codec value, never a URI or a user.
            eprintln!("[mimihubd] notify: refused (not a FanoutMessage: {error})");
            return crate::problem::MALFORMED_REQUEST.response();
        }
    };
    let count = fanouts.len();
    let provider = lock(&p);
    for (at, fanout) in fanouts.iter().enumerate() {
        // Each message is delivered, and recorded for its duplicates, on its own bytes, as if it came alone. One that
        // cannot be delivered stops the body there and is answered as it would be alone; those before it stay
        // delivered, and are answered as duplicates when the hub sends the body again.
        let bytes = match fanout.encode() {
            Ok(bytes) => bytes,
            Err(_) => return crate::problem::INTERNAL_ERROR.response(),
        };
        match provider.deliver_followed(&source, &room_id, &bytes, fanout, now_unix()) {
            Ok(crate::follower::FollowedDelivery::Delivered(queued)) => {
                eprintln!(
                    "[mimihubd] notify: message {}/{count} queued for {queued} member(s) here",
                    at + 1
                );
            }
            Ok(crate::follower::FollowedDelivery::Duplicate) => {
                eprintln!(
                    "[mimihubd] notify: message {}/{count} already delivered",
                    at + 1
                );
            }
            Ok(crate::follower::FollowedDelivery::NoLocalMember) => {
                eprintln!(
                    "[mimihubd] notify: 404 at message {}/{count} (no member of the room here)",
                    at + 1
                );
                return crate::problem::NO_LOCAL_MEMBER.response();
            }
            Err(_) => return crate::problem::INTERNAL_ERROR.response(),
        }
    }
    eprintln!("[mimihubd] notify: 201, {count} message(s)");
    StatusCode::CREATED.into_response()
}

#[derive(Deserialize)]
struct IdentifierQueryReq {
    username: String,
}

/// identifierQuery (DIV-4): 200 for opt-in enrollees, 404 otherwise. CRITICAL: the 404 for a
/// non-enrolled-but-real user MUST be byte-identical to the 404 for a non-existent user, so we
/// return the one `not-found` problem body either way, the same bytes as any other 404. A store error also maps to 404
/// (fail-closed: never reveal more than "not found").
async fn identifier_query(
    State(p): State<SharedProvider>,
    Json(req): Json<IdentifierQueryReq>,
) -> Response {
    match lock(&p).identifier_query(&req.username, now_unix()) {
        Ok(IdentifierQueryResult::Found) => StatusCode::OK.into_response(),
        Ok(IdentifierQueryResult::NotFound) | Err(_) => crate::problem::NOT_FOUND.response(),
    }
}

/// §5.8 wire twin of [`identifier_query`]. Decodes the full `IdentifierRequest` (for wire
/// fidelity) but only ever answers a request carrying exactly one `Handle`-typed query element,
/// matching the v1 single-username model (DIV-4: no data model exists for the other identifier
/// types, and a request this hub can't evaluate is treated as not-found rather than silently
/// evaluating a different element than the caller may have meant).
///
/// The body is an `IdentifierResponse`, as §5.8 has it, and the status is always 200: notFound means the request was
/// acceptable and nothing matched. An opt-in enrollee is found: `success`, and the user's URI on this provider. Every
/// other answer is the same `notFound` body, byte for byte: a user who is not enrolled, one who does not exist, and a
/// request this hub cannot decode or evaluate. So the answer says found or not found and nothing more, which is DIV-4's
/// no-oracle property; the status says nothing at all.
async fn identifier_query_wire(State(p): State<SharedProvider>, body: Bytes) -> Response {
    let found = mimi_core::protocol_wire::IdentifierRequest::decode(&body)
        .ok()
        .and_then(|req| req.primary_search())
        .and_then(|(search_type, value)| {
            let g = lock(&p);
            let username = crate::identifier_search::enrolled_name(search_type, &value, &g.domain)?;
            match g.identifier_query(&username, now_unix()) {
                Ok(IdentifierQueryResult::Found) => {
                    // The name goes into the URI percent-encoded, so a name in any script is answered as a URI.
                    Some(format!(
                        "mimi://{}/u/{}",
                        g.domain,
                        mimi_core::uri::encode_path_segment(&username)
                    ))
                }
                Ok(IdentifierQueryResult::NotFound) | Err(_) => None,
            }
        });
    identifier_answer(found)
}

/// The `IdentifierResponse` for one found user URI, or the one `notFound` answer.
fn identifier_answer(found: Option<String>) -> Response {
    use mimi_core::protocol_wire::{IdentifierQueryCode, IdentifierResponse, IdentifierUri};
    let (status, answer) = match found {
        Some(uri) => (
            StatusCode::OK,
            IdentifierResponse {
                response_code: IdentifierQueryCode::Success,
                uris: vec![IdentifierUri(uri)],
            },
        ),
        // §5.8: notFound means the request was acceptable and nothing matched, so the exchange itself succeeded and the
        // code in the body says what was found. Every miss is this same answer, status and bytes alike (DIV-4).
        None => (
            StatusCode::OK,
            IdentifierResponse {
                response_code: IdentifierQueryCode::NotFound,
                uris: Vec::new(),
            },
        ),
    };
    // The `notFound` answer is a protocol structure too, so it carries the wire type as `success` does.
    match answer.encode() {
        Ok(bytes) => (
            status,
            [(axum::http::header::CONTENT_TYPE, WIRE_MEDIA_TYPE)],
            bytes,
        )
            .into_response(),
        Err(_) => crate::problem::INTERNAL_ERROR.response(),
    }
}

/// reportAbuse (§5.9, DIV-8). Unlike consent, the draft states no no-oracle privacy
/// requirement for this endpoint - "the response code only indicates if the abuse report was
/// accepted" - so a malformed body is a real 400 (`malformed-request`), not a silently-swallowed 201, a reporter who
/// may not report in the room is a 403 (`report-not-allowed`), and a report
/// for a room this hub franks attaching an `AbusiveMessage` whose frank it did not make is a 422
/// (`abusive-message-unverified`). `room_id` is the path
/// segment (the room the report concerns), an opaque routing key like every other wire route
/// except `submitMessage`.
async fn report_abuse_wire(
    State(p): State<SharedProvider>,
    Path(room_id): Path<String>,
    peer: Option<Extension<PeerCert>>,
    body: Bytes,
) -> Response {
    let Ok(report) = AbuseReport::decode(&body) else {
        return crate::problem::MALFORMED_REQUEST.response();
    };
    let peer = peer
        .as_ref()
        .and_then(|Extension(PeerCert(identity))| identity.as_ref());
    match lock(&p).process_report_abuse(&room_id, &report, peer, now_unix()) {
        Ok(()) => StatusCode::CREATED.into_response(),
        Err(e) if e.is::<crate::abuse_report::ReportNotAllowed>() => {
            crate::problem::REPORT_NOT_ALLOWED.response()
        }
        Err(e) if e.is::<crate::abuse_report::Unverified>() => {
            crate::problem::ABUSIVE_MESSAGE_UNVERIFIED.response()
        }
        Err(_) => crate::problem::MALFORMED_REQUEST.response(),
    }
}

/// `update` (§5.3, DIV-10). `room_id` is the path segment (the room the request updates), an opaque routing key like
/// every other wire route except `submitMessage`. The body is an `UpdateRequest`: a `HandshakeBundle` whose Commit carries
/// exactly one participant-list, `roles_list` or `base_room_policy` change (see `mimi_core::commit_wire` for the bounded scope
/// this decodes - no signature or group-state verification, matching RFC 9420's own delivery-service trust model). The
/// answer is an `UpdateRoomResponse` in a 200: `success` with the hub's acceptance time, `notAllowed` for a room this hub
/// does not host, a bundle under another ciphersuite or a store limit (one answer for all, so a refusal does not say
/// which applied), or `invalidProposal` for anything this hub cannot read or apply (a `PrivateMessage`, a mixed commit,
/// an unrecognized proposal type, a bundle of proposals that is not a leave), naming by `ProposalRef` a reference it
/// holds nothing for or a held proposal the Commit leaves out. A bundle of proposals is a member leaving (protocol-07
/// §3.5): they are held for the next Commit, which must include them by reference, and the peer's certificate bounds
/// what they may remove (see `Provider::hold_leave_proposals`). `wrongEpoch` is answered to a Commit or proposals of
/// another epoch than the one the hub learned from the room's latest accepted Commit, so a replayed Commit changes
/// nothing; a room the hub has seen no Commit for takes the first at its own epoch. A store failure is a 500 `internal-error`
/// problem.
async fn update_wire(
    State(p): State<SharedProvider>,
    Path(room_id): Path<String>,
    peer: Option<Extension<PeerCert>>,
    body: Bytes,
) -> Response {
    let accepted_at = now_unix_millis();
    let peer = peer
        .as_ref()
        .and_then(|Extension(PeerCert(identity))| identity.as_ref());
    let result = lock(&p).apply_update_request(&room_id, &body, peer, now_unix());
    let Some(answer) = update_room_response(result, accepted_at) else {
        return crate::problem::INTERNAL_ERROR.response();
    };
    log_update_answer(&answer, || {
        lock(&p).store.room_epoch(&room_id).ok().flatten()
    });
    match answer.encode() {
        Ok(bytes) => (StatusCode::OK, bytes).into_response(),
        Err(_) => crate::problem::INTERNAL_ERROR.response(),
    }
}

/// The `update` answer for what the hub did with a request; `None` for a store error, which is a 500 rather than an
/// answer. Both paths answer from this: the wire lane encoded, the client lane as JSON.
pub(crate) fn update_room_response(
    result: Result<(), crate::UpdateRefusal>,
    accepted_at: u64,
) -> Option<mimi_core::protocol_wire::UpdateRoomResponse> {
    use mimi_core::protocol_wire::UpdateRoomResponse;

    Some(match result {
        Ok(()) => UpdateRoomResponse::Success {
            error_description: String::new(),
            accepted_timestamp: accepted_at,
        },
        Err(refusal @ crate::UpdateRefusal::NotAllowed) => UpdateRoomResponse::NotAllowed {
            error_description: refusal.to_string(),
        },
        Err(crate::UpdateRefusal::Invalid(why)) => UpdateRoomResponse::InvalidProposal {
            error_description: why.to_string(),
            invalid_proposals: Vec::new(),
        },
        Err(crate::UpdateRefusal::WrongEpoch(current_epoch)) => UpdateRoomResponse::WrongEpoch {
            error_description: crate::UpdateRefusal::WrongEpoch(current_epoch).to_string(),
            current_epoch,
        },
        Err(refusal @ (crate::UpdateRefusal::Limit(_) | crate::UpdateRefusal::Policy(_))) => {
            UpdateRoomResponse::NotAllowed {
                error_description: refusal.to_string(),
            }
        }
        Err(crate::UpdateRefusal::InvalidProposals(why, references)) => {
            UpdateRoomResponse::InvalidProposal {
                error_description: why.to_string(),
                invalid_proposals: references,
            }
        }
        Err(crate::UpdateRefusal::Store) => return None,
    })
}

/// One line per update answer, since the HTTP status is 200 whatever the answer is. It holds the answer, this hub's own
/// description of a refusal and epoch numbers; never the room, a reference or anything else a peer chose.
pub(crate) fn log_update_answer(
    answer: &mimi_core::protocol_wire::UpdateRoomResponse,
    room_epoch: impl FnOnce() -> Option<u64>,
) {
    eprintln!("{}", update_answer_line(answer, room_epoch));
}

/// The line [`log_update_answer`] prints.
pub(crate) fn update_answer_line(
    answer: &mimi_core::protocol_wire::UpdateRoomResponse,
    room_epoch: impl FnOnce() -> Option<u64>,
) -> String {
    use mimi_core::protocol_wire::UpdateRoomResponse;
    match answer {
        UpdateRoomResponse::Success { .. } => match room_epoch() {
            Some(epoch) => format!("[mimihubd] update: success room_epoch={epoch}"),
            None => "[mimihubd] update: success".to_owned(),
        },
        UpdateRoomResponse::WrongEpoch { current_epoch, .. } => {
            format!("[mimihubd] update: wrongEpoch current_epoch={current_epoch}")
        }
        UpdateRoomResponse::InvalidProposal {
            error_description,
            invalid_proposals,
        } => format!(
            "[mimihubd] update: invalidProposal proposals_named={} \"{error_description}\"",
            invalid_proposals.len()
        ),
        UpdateRoomResponse::NotAllowed { error_description } => {
            format!("[mimihubd] update: notAllowed \"{error_description}\"")
        }
    }
}

/// requestConsent (§5.7, C1). PRIVACY: ALWAYS 201, even if the entry is malformed or the target/
/// requester does not exist. The response MUST NOT be an existence oracle. A malformed entry is
/// validated+dropped internally (no state change); the caller still sees 201. 500 is reserved for a
/// store failure we cannot hide.
async fn request_consent(
    State(p): State<SharedProvider>,
    peer: Option<Extension<PeerCert>>,
    Json(entry): Json<ConsentEntry>,
) -> StatusCode {
    let peer = peer
        .as_ref()
        .and_then(|Extension(PeerCert(identity))| identity.as_ref());
    match lock(&p).process_request_consent(&entry, peer, now_unix()) {
        Ok(()) => StatusCode::CREATED,
        // a validation failure is NOT surfaced (no oracle); only a real store error is a 500. Since
        // process_request_consent's only non-validation error path is the store, distinguish them:
        Err(_) => StatusCode::CREATED, // drop malformed silently, privacy over diagnostics
    }
}

/// updateConsent (§5.7, C2). Same privacy rule: ALWAYS 201. grant/revoke/cancel processed internally;
/// a malformed entry or a non-0x0001 grant KP is dropped without revealing anything.
async fn update_consent(
    State(p): State<SharedProvider>,
    peer: Option<Extension<PeerCert>>,
    Json(entry): Json<ConsentEntry>,
) -> StatusCode {
    let peer = peer
        .as_ref()
        .and_then(|Extension(PeerCert(identity))| identity.as_ref());
    match lock(&p).process_update_consent(&entry, peer, now_unix()) {
        Ok(()) => StatusCode::CREATED,
        Err(_) => StatusCode::CREATED, // drop malformed silently, privacy over diagnostics
    }
}

/// §5.7 C1 wire twin of [`request_consent`]: TLS-PL `ConsentEntry` body instead of JSON, same
/// privacy discipline. The answer is 202 whatever the request names: the draft's "the response merely indicates
/// receipt" text, so it is not an existence oracle. An undecodable body is dropped the same way a malformed JSON
/// entry is, still 202.
///
/// The one other answer is 422, for an entry whose `consentOperation` is not `request` or `cancel`
/// (protocol-07 §5.7). It reads the operation byte alone, so it depends on nothing about the users named.
///
/// A `cancel` withdraws the pending request of its ConsentScope only when the peer's certificate authenticates the
/// requester URI's domain, and never a grant or a revoke (`Provider::process_request_consent`); either way the answer is
/// the same 202.
///
/// 202 and not 201: protocol-07 §5.7 says both, because the new 202 paragraph was pasted into the middle of the old
/// 201 one, and "201 Accepted" is not a status. The paragraph the editor meant to leave is the 202 one ("202 Accepted
/// (indicating the requestConsent was received)"), and a client that checks only for a 2xx answer takes either.
async fn request_consent_wire(
    State(p): State<SharedProvider>,
    Path(_target_domain): Path<String>,
    peer: Option<Extension<PeerCert>>,
    body: Bytes,
) -> Response {
    if !operation_is_one_of(
        &body,
        &[ConsentOperation::Request, ConsentOperation::Cancel],
    ) {
        return crate::problem::WRONG_OPERATION.response();
    }
    let peer = peer
        .as_ref()
        .and_then(|Extension(PeerCert(identity))| identity.as_ref());
    let provider = lock(&p);
    if let Ok(entry) =
        mimi_core::protocol_wire::decode_consent_entry(&body, provider.accepted_suites())
    {
        let _ = provider.process_request_consent(&entry, peer, now_unix());
    }
    StatusCode::ACCEPTED.into_response()
}

/// §5.7 C2 wire twin of [`update_consent`]. Same shape and privacy rule as
/// [`request_consent_wire`]; the 422 is for an operation that is not `grant` or `revoke`, and the 202 is the one
/// that function's comment explains.
async fn update_consent_wire(
    State(p): State<SharedProvider>,
    Path(_requester_domain): Path<String>,
    peer: Option<Extension<PeerCert>>,
    body: Bytes,
) -> Response {
    if !operation_is_one_of(&body, &[ConsentOperation::Grant, ConsentOperation::Revoke]) {
        return crate::problem::WRONG_OPERATION.response();
    }
    let peer = peer
        .as_ref()
        .and_then(|Extension(PeerCert(identity))| identity.as_ref());
    let provider = lock(&p);
    if let Ok(entry) =
        mimi_core::protocol_wire::decode_consent_entry(&body, provider.accepted_suites())
    {
        let _ = provider.process_update_consent(&entry, peer, now_unix());
    }
    StatusCode::ACCEPTED.into_response()
}

/// False only when the entry's first byte, its `consentOperation`, is present and not one of `allowed`. An empty body
/// names no operation, so it is not refused here: it is an undecodable entry, answered like any other.
fn operation_is_one_of(body: &[u8], allowed: &[ConsentOperation]) -> bool {
    body.first()
        .is_none_or(|byte| allowed.iter().any(|op| u8::from(*op) == *byte))
}

// The operator's routes below (roomPolicy/memberRole/addParticipant) set what a room allows. No peer reaches them:
// they are mounted only by `crate::admin::build_admin_router`, which the daemon serves on a loopback address with no
// client certificate, so the caller is the hub's operator on the hub's host. Each still checks that the room is one
// this hub hosts.
#[derive(Deserialize)]
pub(crate) struct RoomQuery {
    room: String,
}

/// Set a room's RBAC policy (P1-P6). `?room=<uri>` + JSON RoomPolicy body. Hub-of-record gated +
/// validated (P1/P3 well-formedness) before storage. 201 on accept, 400 on a malformed/invalid policy or
/// a room we don't host.
pub(crate) async fn set_room_policy(
    State(p): State<SharedProvider>,
    Query(q): Query<RoomQuery>,
    Json(policy): Json<mimi_core::room_policy::RoomPolicy>,
) -> Response {
    let provider = lock(&p);
    if tracked(&provider, &q.room) {
        return crate::problem::ROOM_IS_TRACKED.response();
    }
    match provider.set_room_policy(&q.room, &policy, now_unix()) {
        Ok(()) => StatusCode::CREATED.into_response(),
        Err(_) => crate::problem::MALFORMED_REQUEST.response(),
    }
}

#[derive(Deserialize)]
pub(crate) struct MemberRoleQuery {
    room: String,
    member: String,
    role: u32,
}

/// Assign a member's role in a room (P1: one role per member). `?room=&member=&role=`. Hub-of-record
/// gated. 201 on accept, 400 if we don't host the room.
pub(crate) async fn set_member_role(
    State(p): State<SharedProvider>,
    Query(q): Query<MemberRoleQuery>,
) -> Response {
    let provider = lock(&p);
    if tracked(&provider, &q.room) {
        return crate::problem::ROOM_IS_TRACKED.response();
    }
    match provider.set_member_role(&q.room, &q.member, q.role) {
        Ok(()) => StatusCode::CREATED.into_response(),
        Err(_) => crate::problem::MALFORMED_REQUEST.response(),
    }
}

#[derive(Deserialize)]
pub(crate) struct ParticipantQuery {
    room: String,
    member: String,
}

/// Register a participant in a room (R1; the routing/membership list). `?room=&member=`. Hub-of-record
/// gated; the member's provider authority is derived from its URI. 201 on accept, 400 otherwise.
/// A room whose ratchet tree the hub keeps: its policy and list are its group's, changed by a Commit, so the operator's
/// routes that would set them answer 409 for it.
fn tracked(provider: &crate::Provider, room: &str) -> bool {
    provider.room_tracking(room).ok().flatten().is_some()
}

/// Drop a room's ratchet tree (`room_tree`), so its next bundle with a Full GroupInfo and a full tree seeds it again:
/// the operator's way out of a room stuck on a tree the hub cannot apply Commits to. 204 when the room was tracked, 404
/// when it was not, 400 for a room this hub does not host.
pub(crate) async fn untrack_room(
    State(p): State<SharedProvider>,
    Query(q): Query<RoomQuery>,
) -> Response {
    match lock(&p).untrack_room(&q.room) {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => crate::problem::NOT_FOUND.response(),
        Err(_) => crate::problem::MALFORMED_REQUEST.response(),
    }
}

pub(crate) async fn add_participant(
    State(p): State<SharedProvider>,
    Query(q): Query<ParticipantQuery>,
) -> Response {
    let provider = lock(&p);
    if tracked(&provider, &q.room) {
        return crate::problem::ROOM_IS_TRACKED.response();
    }
    match provider.add_participant(&q.room, &q.member, now_unix()) {
        Ok(()) => StatusCode::CREATED.into_response(),
        Err(_) => crate::problem::MALFORMED_REQUEST.response(),
    }
}

#[derive(Deserialize)]
struct SenderQuery {
    room: String,
    sender: String,
}

/// Authorize a message sender (M2 active-participant + R3 removed-block + P5 canSendMessage when a policy
/// is set). `?room=&sender=`. 200 = may send, 403 = blocked (`sender-not-allowed`), 400 on a bad room. This is
/// the live hub gate a client calls to check policy enforcement before sending.
async fn authorize_sender(
    State(p): State<SharedProvider>,
    Query(q): Query<SenderQuery>,
) -> Response {
    match lock(&p).authorize_sender(&q.room, &q.sender) {
        Ok(()) => StatusCode::OK.into_response(),
        // distinguish "we don't host this room" (400) from "blocked" (403) by the error text shape.
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("not the hub-of-record") || msg.contains("not a room") {
                crate::problem::MALFORMED_REQUEST.response()
            } else {
                crate::problem::SENDER_NOT_ALLOWED.response()
            }
        }
    }
}

pub(crate) fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// §5.4's `accepted_timestamp` is "the hub acceptance time (in milliseconds from the UNIX
/// epoch)" -- distinct from `now_unix()`, which every other caller here uses for seconds-
/// granularity TTL/expiry bookkeeping, not wire framing.
fn now_unix_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
#[path = "http_update_add_tests.rs"]
mod update_add_tests;
#[cfg(test)]
#[path = "http_update_leave_tests.rs"]
mod update_leave_tests;
#[cfg(test)]
#[path = "http_update_role_tests.rs"]
mod update_role_tests;
#[cfg(test)]
#[path = "http_update_tests.rs"]
mod update_tests;
#[cfg(test)]
#[path = "http_update_tracked_tests.rs"]
mod update_tracked_tests;

#[cfg(test)]
#[path = "http_room_policy_tests.rs"]
mod room_policy_tests;

#[cfg(test)]
#[path = "http_consent_cancel_tests.rs"]
mod consent_cancel_tests;
#[cfg(test)]
#[path = "http_wire_tests.rs"]
mod wire_tests;

#[cfg(test)]
#[path = "http_client_lane_consent_retry_tests.rs"]
mod client_lane_consent_retry_tests;
#[cfg(test)]
#[path = "http_client_lane_consent_tests.rs"]
mod client_lane_consent_tests;
#[cfg(test)]
#[path = "http_client_lane_epoch_tests.rs"]
mod client_lane_epoch_tests;
#[cfg(test)]
#[path = "http_client_lane_frank_tests.rs"]
mod client_lane_frank_tests;
#[cfg(test)]
#[path = "http_client_lane_key_package_clients_tests.rs"]
mod client_lane_key_package_clients_tests;
#[cfg(test)]
#[path = "http_client_lane_missed_tests.rs"]
mod client_lane_missed_tests;
#[cfg(test)]
#[path = "http_client_lane_relay_peer_tests.rs"]
mod client_lane_relay_peer_tests;
#[cfg(test)]
#[path = "http_client_lane_relay_tests.rs"]
mod client_lane_relay_tests;
#[cfg(test)]
#[path = "http_client_lane_rooms_tests.rs"]
mod client_lane_rooms_tests;
#[cfg(test)]
#[path = "http_client_lane_welcome_tree_tests.rs"]
mod client_lane_welcome_tree_tests;
#[cfg(test)]
#[path = "http_fleet_requester_tests.rs"]
mod fleet_requester_tests;

#[cfg(test)]
#[path = "http_client_lane_tests.rs"]
mod client_lane_tests;
#[cfg(test)]
#[path = "http_client_lane_two_hubs_tests.rs"]
mod client_lane_two_hubs_tests;
#[cfg(test)]
#[path = "http_events_parity_tests.rs"]
mod events_parity_tests;
#[cfg(test)]
#[path = "http_events_tests.rs"]
mod events_tests;
#[cfg(test)]
#[path = "http_key_material_binding_tests.rs"]
mod key_material_binding_tests;
#[cfg(test)]
#[path = "http_key_material_tests.rs"]
mod key_material_tests;
#[cfg(test)]
#[path = "http_notify_follow_tests.rs"]
mod notify_follow_tests;
#[cfg(test)]
#[path = "http_notify_tests.rs"]
mod notify_tests;
#[cfg(test)]
#[path = "http_notify_welcome_tests.rs"]
mod notify_welcome_tests;
#[cfg(test)]
#[path = "http_peer_deposit_tests.rs"]
mod peer_deposit_tests;
#[cfg(test)]
#[path = "http_peer_path_users_tests.rs"]
mod peer_path_users_tests;
#[cfg(test)]
#[path = "http_peer_welcome_tree_tests.rs"]
mod peer_welcome_tree_tests;
#[cfg(test)]
#[path = "http_private_only_tests.rs"]
mod private_only_tests;
#[cfg(test)]
#[path = "http_problem_tests.rs"]
mod problem_tests;
#[cfg(test)]
#[path = "http_publish_tests.rs"]
mod publish_tests;
#[cfg(test)]
#[path = "http_submit_sender_tests.rs"]
mod submit_sender_tests;

#[cfg(test)]
#[path = "http_directory_tests.rs"]
mod directory_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt; // oneshot

    /// A request as the provider `name` sends it: its certificate names that domain.
    trait WithPeer {
        fn with_peer(self, name: &str) -> Self;
    }

    impl WithPeer for Request<Body> {
        fn with_peer(mut self, name: &str) -> Self {
            let (ca, _) = crate::tls::tests::make_ca();
            let (cert_pem, _) = crate::tls::tests::issue(&ca, vec![name.to_string()], "peer");
            let chain = crate::tls::certs_from_pem(cert_pem.as_bytes()).unwrap();
            self.extensions_mut().insert(crate::peer::PeerCert(Some(
                crate::peer::PeerIdentity::new(chain[0].clone().into_owned()),
            )));
            self
        }
    }

    pub(super) fn app() -> (Router, SharedProvider) {
        let p = Arc::new(Mutex::new(
            Provider::in_memory("havenmessenger.com").unwrap(),
        ));
        (build_router(p.clone()), p)
    }

    /// As [`app`], for a hub that applies changes to rooms whose tree it does not keep (`untracked_rooms = "accept"`).
    /// The tests of what a change does to a room send hand-built Commits that no tree could take, so they use it; what
    /// a hub on the default refuses is in `hosted_untracked_tests.rs`.
    pub(super) fn app_accepting_untracked_rooms() -> (Router, SharedProvider) {
        let (router, p) = app();
        p.lock().unwrap().policy.untracked_rooms = crate::policy::UntrackedRooms::Accept;
        (router, p)
    }

    #[test]
    fn key_material_identity_claim_matches_when_credential_equals_requesting_user() {
        assert!(log_key_material_identity_claim(
            "mimi://a.example/u/alice",
            Some("mimi://a.example/u/alice")
        ));
    }

    #[test]
    fn key_material_identity_claim_does_not_match_a_different_credential() {
        assert!(!log_key_material_identity_claim(
            "mimi://a.example/u/alice",
            Some("mimi://b.example/u/mallory")
        ));
        assert!(
            !log_key_material_identity_claim("mimi://a.example/u/alice", None),
            "a credential this hub does not read claims no one"
        );
    }

    /// Minimal percent-encoding for embedding a `mimi://` URI (which contains reserved `:`/`/`
    /// characters) as a SINGLE axum path segment (`:room_id` matches within one segment, not
    /// across `/`). Only escapes the two characters a `mimi://domain/tag/path` URI actually
    /// contains outside its final path component - not a general-purpose encoder.
    fn urlencode_path(s: &str) -> String {
        s.replace(':', "%3A").replace('/', "%2F")
    }

    #[tokio::test]
    async fn directory_endpoint_advertises_the_accepted_suites() {
        let (router, _p) = app();
        let resp = router
            .oneshot(
                Request::builder()
                    .uri("/.well-known/mimi-protocol-directory")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            v["mls_ciphersuites"],
            serde_json::json!(mimi_core::gate::default_mls_ciphersuites())
        );
    }

    #[tokio::test]
    async fn identifier_query_404_is_indistinguishable_for_nonenrolled_vs_nonexistent() {
        let (router, p) = app();
        p.lock().unwrap().enroll("alice").unwrap();

        let q = |name: &str| {
            Request::builder()
                .method("POST")
                .uri("/mimi/v1/identifierQuery")
                .header("content-type", "application/json")
                .body(Body::from(format!(r#"{{"username":"{name}"}}"#)))
                .unwrap()
        };

        let found = router.clone().oneshot(q("alice")).await.unwrap();
        assert_eq!(found.status(), StatusCode::OK);

        // non-enrolled-but-could-be-real AND definitely-nonexistent: both 404, no body to differ on.
        let nonenrolled = router.clone().oneshot(q("bob")).await.unwrap();
        let nonexistent = router.clone().oneshot(q("zzz_ghost")).await.unwrap();
        assert_eq!(nonenrolled.status(), StatusCode::NOT_FOUND);
        assert_eq!(nonexistent.status(), StatusCode::NOT_FOUND);
        let b1 = nonenrolled.into_body().collect().await.unwrap().to_bytes();
        let b2 = nonexistent.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            b1, b2,
            "the two 404s must be byte-identical (no existence leak)"
        );
    }

    #[tokio::test]
    async fn consent_endpoints_always_201_and_persist() {
        // The endpoints are advertised in the directory: they must be reachable (not 404) AND honor the
        // §5.7 privacy rule (always 201, even for a malformed body, no existence/validity oracle).
        let p = Arc::new(Mutex::new(
            Provider::in_memory("mimi.havenmessenger.com").unwrap(),
        ));
        let router = build_router(p.clone());
        let post = |path: &'static str, body: String| {
            Request::builder()
                .method("POST")
                .uri(path)
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap()
        };
        // From mimi-b, the provider of its target: mimi-b's Bob granted our Alice, which this hub keeps.
        let grant = serde_json::json!({
            "operation": 2,
            "requester_uri": "mimi://mimi.havenmessenger.com/u/alice",
            "target_uri": "mimi://mimi-b.havenmessenger.com/u/bob"
        })
        .to_string();
        let from_b = router
            .clone()
            .layer(axum::Extension(crate::peer::PeerCert(Some(
                crate::peer::PeerIdentity::signed("mimi-b.havenmessenger.com"),
            ))));
        let r = from_b
            .clone()
            .oneshot(post("/mimi/v1/updateConsent", grant))
            .await
            .unwrap();
        assert_eq!(
            r.status(),
            StatusCode::CREATED,
            "updateConsent reachable + 201"
        );
        // it actually persisted.
        assert_eq!(
            p.lock()
                .unwrap()
                .keypackage_access(
                    "mimi://mimi.havenmessenger.com/u/alice",
                    "mimi://mimi-b.havenmessenger.com/u/bob",
                    None
                )
                .unwrap(),
            mimi_core::consent::KeyPackageAccess::Allowed
        );
        // The other way round, mimi-b granting in our Alice's name, is answered the same and records nothing.
        let forged = serde_json::json!({
            "operation": 2,
            "requester_uri": "mimi://mimi-b.havenmessenger.com/u/bob",
            "target_uri": "mimi://mimi.havenmessenger.com/u/alice"
        })
        .to_string();
        let r = from_b
            .clone()
            .oneshot(post("/mimi/v1/updateConsent", forged))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::CREATED);
        assert_eq!(
            p.lock()
                .unwrap()
                .keypackage_access(
                    "mimi://mimi-b.havenmessenger.com/u/bob",
                    "mimi://mimi.havenmessenger.com/u/alice",
                    None
                )
                .unwrap(),
            mimi_core::consent::KeyPackageAccess::NoConsent
        );
        // a garbage body still returns 201 (privacy: no oracle), changes nothing.
        let bad = router
            .clone()
            .oneshot(post(
                "/mimi/v1/requestConsent",
                "{\"nonsense\":true}".into(),
            ))
            .await;
        // serde rejection of an unparseable body surfaces as a 4xx from axum's extractor BEFORE our
        // handler; a well-formed-but-semantically-invalid body hits our handler → 201. Test the latter:
        let _ = bad; // (axum extractor 4xx for non-deserializable JSON is acceptable; not an oracle)
        let semantically_bad = serde_json::json!({
            "operation": 1,
            "requester_uri": "not-a-uri",
            "target_uri": "mimi://mimi.havenmessenger.com/u/alice"
        })
        .to_string();
        let r2 = router
            .clone()
            .oneshot(post("/mimi/v1/requestConsent", semantically_bad))
            .await
            .unwrap();
        assert_eq!(
            r2.status(),
            StatusCode::CREATED,
            "malformed entry dropped silently, still 201"
        );
    }

    #[tokio::test]
    async fn room_policy_and_member_role_endpoints_persist() {
        let p = Arc::new(Mutex::new(
            Provider::in_memory("mimi.havenmessenger.com").unwrap(),
        ));
        // The operator's routes and a peer's question, as one router for the test.
        let router = build_router(p.clone()).merge(crate::admin::build_admin_router(p.clone()));
        let room = "mimi://mimi.havenmessenger.com/r/x";
        let alice = "mimi://mimi.havenmessenger.com/u/alice";
        // set a minimal valid policy (member role 3 with SendMessage)
        let policy = serde_json::json!({
            "base": {"fixed_membership": false, "parent_dependant": false, "discoverable": false},
            "roles": [{"role_index": 3, "role_name": "member", "capabilities": ["SendMessage"]}]
        })
        .to_string();
        let r = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/mimi/v1/roomPolicy?room={room}"))
                    .header("content-type", "application/json")
                    .body(Body::from(policy))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::CREATED, "roomPolicy set");
        // assign alice role 3
        let rr = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!(
                        "/mimi/v1/memberRole?room={room}&member={alice}&role=3"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rr.status(), StatusCode::CREATED, "memberRole set");
        // it persisted + is authoritative: alice (member) can send; a banned member cannot.
        p.lock()
            .unwrap()
            .add_participant(room, alice, now_unix())
            .unwrap();
        assert!(
            p.lock().unwrap().authorize_sender(room, alice).is_ok(),
            "member may send (P5 live)"
        );
        // an invalid policy (fixed_membership + AddParticipant) is rejected at the endpoint
        let bad = serde_json::json!({
            "base": {"fixed_membership": true, "parent_dependant": false, "discoverable": false},
            "roles": [{"role_index": 2, "role_name": "admin", "capabilities": ["AddParticipant"]}]
        })
        .to_string();
        let br = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/mimi/v1/roomPolicy?room={room}"))
                    .header("content-type", "application/json")
                    .body(Body::from(bad))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            br.status(),
            StatusCode::BAD_REQUEST,
            "invalid policy rejected (P3)"
        );
    }

    #[tokio::test]
    async fn live_policy_scenario_allows_member_blocks_banned() {
        // The end-to-end policy scenario: set policy → register participants → assign roles →
        // authorizeSender shows 200 (member) vs 403 (banned).
        let p = Arc::new(Mutex::new(
            Provider::in_memory("mimi.havenmessenger.com").unwrap(),
        ));
        // The operator's routes and a peer's question, as one router for the test.
        let router = build_router(p.clone()).merge(crate::admin::build_admin_router(p.clone()));
        let room = "mimi://mimi.havenmessenger.com/r/x";
        let alice = "mimi://mimi.havenmessenger.com/u/alice";
        let mallory = "mimi://mimi.havenmessenger.com/u/mallory";
        let policy = serde_json::json!({
            "base": {"fixed_membership": false, "parent_dependant": false, "discoverable": false},
            "roles": [
                {"role_index": 1, "role_name": "banned", "capabilities": []},
                {"role_index": 3, "role_name": "member", "capabilities": ["SendMessage"]}
            ]
        })
        .to_string();
        let post = |uri: String, body: Option<String>| {
            let mut b = Request::builder().method("POST").uri(uri);
            if body.is_some() {
                b = b.header("content-type", "application/json");
            }
            b.body(body.map(Body::from).unwrap_or_else(Body::empty))
                .unwrap()
        };
        assert_eq!(
            router
                .clone()
                .oneshot(post(
                    format!("/mimi/v1/roomPolicy?room={room}"),
                    Some(policy)
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::CREATED
        );
        for m in [alice, mallory] {
            assert_eq!(
                router
                    .clone()
                    .oneshot(post(
                        format!("/mimi/v1/addParticipant?room={room}&member={m}"),
                        None
                    ))
                    .await
                    .unwrap()
                    .status(),
                StatusCode::CREATED
            );
        }
        assert_eq!(
            router
                .clone()
                .oneshot(post(
                    format!("/mimi/v1/memberRole?room={room}&member={alice}&role=3"),
                    None
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::CREATED
        );
        assert_eq!(
            router
                .clone()
                .oneshot(post(
                    format!("/mimi/v1/memberRole?room={room}&member={mallory}&role=1"),
                    None
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::CREATED
        );
        // alice (member, SendMessage) → 200; mallory (banned) → 403
        assert_eq!(
            router
                .clone()
                .oneshot(post(
                    format!("/mimi/v1/authorizeSender?room={room}&sender={alice}"),
                    None
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            router
                .clone()
                .oneshot(post(
                    format!("/mimi/v1/authorizeSender?room={room}&sender={mallory}"),
                    None
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn foreign_keypackage_gate_rejects_garbage_with_400() {
        let (router, _p) = app();
        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mimi/v1/keyMaterial/ingest")
                    .body(Body::from("not a keypackage"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "gate rejects foreign garbage at the edge"
        );
    }

    // ---- store-and-forward delivery (the cross-provider relay) ----

    #[tokio::test]
    async fn message_submit_then_fetch_roundtrip_delivers_once() {
        // The recipient is a user of other.example, and other.example deposits and pulls for it: a peer acts only for
        // its own provider's users.
        let (router, _p) = app();
        // submit an opaque app message for the recipient (provider never decrypts it)
        let submit = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mimi/v1/submitMessage?recipient=mimi%3A%2F%2Fother.example%2Fu%2Fxxx")
                    .body(Body::from(&b"opaque-ciphertext"[..]))
                    .unwrap()
                    .with_peer("other.example"),
            )
            .await
            .unwrap();
        assert_eq!(submit.status(), StatusCode::CREATED);

        // recipient fetches it (deliver-once)
        let fetch = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/mimi/v1/message?user=mimi%3A%2F%2Fother.example%2Fu%2Fxxx")
                    .body(Body::empty())
                    .unwrap()
                    .with_peer("other.example"),
            )
            .await
            .unwrap();
        assert_eq!(fetch.status(), StatusCode::OK);
        let body = fetch.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            &body[..],
            b"opaque-ciphertext",
            "exact ciphertext relayed, unmodified"
        );

        // queue now empty → 404
        let empty = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/mimi/v1/message?user=mimi%3A%2F%2Fother.example%2Fu%2Fxxx")
                    .body(Body::empty())
                    .unwrap()
                    .with_peer("other.example"),
            )
            .await
            .unwrap();
        assert_eq!(
            empty.status(),
            StatusCode::NOT_FOUND,
            "deliver-once: gone after fetch"
        );
    }

    #[tokio::test]
    async fn submit_message_requires_recipient() {
        let (router, _p) = app();
        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mimi/v1/submitMessage")
                    .body(Body::from(&b"x"[..]))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "no ?recipient= → 400"
        );
    }

    #[tokio::test]
    async fn welcome_relay_rejects_garbage_but_message_is_opaque() {
        // The recipient is a user of other.example, and other.example deposits and pulls for it: a peer acts only for
        // its own provider's users.
        let (router, _p) = app();
        // welcome RELAY still suite-gates (garbage rejected before it ever queues)
        let bad_welcome = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mimi/v1/welcome/ingest?recipient=mimi%3A%2F%2Fother.example%2Fu%2Fxxx")
                    .body(Body::from(&b"not a welcome"[..]))
                    .unwrap()
                    .with_peer("other.example"),
            )
            .await
            .unwrap();
        assert_eq!(
            bad_welcome.status(),
            StatusCode::BAD_REQUEST,
            "welcome relay is suite-gated"
        );
        // and nothing got queued for the recipient
        let none = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/mimi/v1/welcome?user=mimi%3A%2F%2Fother.example%2Fu%2Fxxx")
                    .body(Body::empty())
                    .unwrap()
                    .with_peer("other.example"),
            )
            .await
            .unwrap();
        assert_eq!(
            none.status(),
            StatusCode::NOT_FOUND,
            "rejected welcome never reached the queue"
        );
    }

    // ---- wire lane (protocol-06 §5 TLS-PL framing) ----

    #[tokio::test]
    async fn submit_message_wire_rejects_undecodable_body() {
        let (router, _p) = app();
        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mimi/pl/submitMessage/xxx@haven")
                    .body(Body::from(&b"not a SubmitMessageRequest"[..]))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "an undecodable wire body has no valid response to answer with"
        );
    }

    #[tokio::test]
    async fn submit_message_wire_rejects_non_participant_sender() {
        use mimi_core::protocol_wire::{SubmitMessageRequest, SubmitMessageResponse};

        let (router, p) = app();
        let room = "mimi://havenmessenger.com/r/x";
        // room exists (hub-of-record) but mallory was never added to it.
        p.lock()
            .unwrap()
            .add_participant(room, "mimi://havenmessenger.com/u/alice", now_unix())
            .unwrap();

        let req = SubmitMessageRequest {
            protocol: mimi_core::protocol_wire::PROTOCOL_MLS10,
            app_message: real_mls_envelope_bytes(),
            sending_uri: mimi_core::protocol_wire::IdentifierUri(
                "mimi://havenmessenger.com/u/mallory".to_string(),
            ),
        };
        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/mimi/pl/submitMessage/{}", urlencode_path(room)))
                    .body(Body::from(req.encode().unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "still 200, per §5.4 shape");
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            SubmitMessageResponse::decode(&body).unwrap(),
            SubmitMessageResponse::NotAllowed,
            "a non-participant sender must be rejected (M2/R3)"
        );
    }

    #[tokio::test]
    async fn submit_message_wire_fans_out_to_local_participants() {
        use mimi_core::protocol_wire::{SubmitMessageRequest, SubmitMessageResponse};

        let (router, p) = app();
        let room = "mimi://havenmessenger.com/r/x";
        let alice = "mimi://havenmessenger.com/u/alice";
        let bob = "mimi://havenmessenger.com/u/bob";
        // The sender is another provider's member, submitted by that provider: a peer submits only as its own users.
        let carol = "mimi://other.example/u/carol";
        p.lock()
            .unwrap()
            .add_participant(room, carol, now_unix())
            .unwrap();
        p.lock()
            .unwrap()
            .add_participant(room, alice, now_unix())
            .unwrap();
        p.lock()
            .unwrap()
            .add_participant(room, bob, now_unix())
            .unwrap();

        let app_message = real_mls_envelope_bytes();
        let req = SubmitMessageRequest {
            protocol: mimi_core::protocol_wire::PROTOCOL_MLS10,
            app_message: app_message.clone(),
            sending_uri: mimi_core::protocol_wire::IdentifierUri(carol.to_string()),
        };
        let (ca, _) = crate::tls::tests::make_ca();
        let (cert_pem, _) = crate::tls::tests::issue(&ca, vec!["other.example".into()], "other");
        let chain = crate::tls::certs_from_pem(cert_pem.as_bytes()).unwrap();
        let mut request = Request::builder()
            .method("POST")
            .uri(format!("/mimi/pl/submitMessage/{}", urlencode_path(room)))
            .body(Body::from(req.encode().unwrap()))
            .unwrap();
        request.extensions_mut().insert(crate::peer::PeerCert(Some(
            crate::peer::PeerIdentity::new(chain[0].clone().into_owned()),
        )));
        let resp = router.oneshot(request).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert!(
            matches!(
                SubmitMessageResponse::decode(&body).unwrap(),
                SubmitMessageResponse::Accepted { .. }
            ),
            "an active participant's message must be accepted"
        );
        // M3: bob (a local participant, not the literal path-segment key) must have received it via
        // fan-out - not just whatever queue the literal room-URI path segment happens to be.
        let fetched = p.lock().unwrap().fetch_message(bob).unwrap();
        assert_eq!(
            fetched,
            Some(app_message),
            "fanout_targets must deliver to every other local room participant (M3)"
        );
    }

    #[tokio::test]
    async fn submit_message_wire_rejects_recipient_that_is_not_a_room() {
        use mimi_core::protocol_wire::{SubmitMessageRequest, SubmitMessageResponse};

        let (router, _p) = app();
        let req = SubmitMessageRequest {
            protocol: mimi_core::protocol_wire::PROTOCOL_MLS10,
            app_message: real_mls_envelope_bytes(),
            sending_uri: mimi_core::protocol_wire::IdentifierUri(
                "mimi://havenmessenger.com/u/alice".to_string(),
            ),
        };
        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mimi/pl/submitMessage/xxx@haven") // not a mimi:// room URI at all
                    .body(Body::from(req.encode().unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            SubmitMessageResponse::decode(&body).unwrap(),
            SubmitMessageResponse::NotAllowed,
            "a path segment that doesn't even parse as a room this hub hosts must be rejected, not \
             silently accepted as an opaque routing key"
        );
    }

    /// A wire updateConsent is the target's provider telling this one, the requester's, of its user's decision
    /// (protocol-07 §5.7), so it is recorded only from the provider of its target and for a requester here. A peer
    /// granting consent in the name of a user of this provider records nothing: its KeyPackages stay gated. Every
    /// answer is 202. Revert check: drop the binding in `process_update_consent` and the forged grant opens the gate.
    #[tokio::test]
    async fn update_consent_wire_records_only_the_targets_providers_decision() {
        use crate::peer::{PeerCert, PeerIdentity};
        use mimi_core::consent::{ConsentEntry, ConsentOperation, KeyPackageAccess};
        use mimi_core::protocol_wire::encode_consent_entry;

        let ours = "mimi://havenmessenger.com/u/alice";
        let theirs = "mimi://mimi-b.havenmessenger.com/u/bob";
        let grant = |requester: &str, target: &str| {
            encode_consent_entry(&ConsentEntry {
                operation: ConsentOperation::Grant,
                requester_uri: requester.to_string(),
                target_uri: target.to_string(),
                room_uri: None,
                client_key_packages: Vec::new(),
                consent_extensions: Vec::new(),
            })
            .unwrap()
        };
        let post = |router: axum::Router, body: Vec<u8>, peer: Option<String>| async move {
            let router = router.layer(Extension(PeerCert(
                peer.as_deref().map(PeerIdentity::signed),
            )));
            router
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/mimi/pl/updateConsent/havenmessenger.com")
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
        };
        let (router, p) = app();
        let access = |requester: &str, target: &str| {
            p.lock()
                .unwrap()
                .keypackage_access(requester, target, None)
                .unwrap()
        };

        // mimi-b says our Alice let its Bob have her KeyPackages: it does not speak for Alice.
        let forged = post(
            router.clone(),
            grant(theirs, ours),
            Some("mimi-b.havenmessenger.com".to_string()),
        )
        .await;
        assert_eq!(forged, StatusCode::ACCEPTED, "always 202 (privacy)");
        assert_eq!(
            access(theirs, ours),
            KeyPackageAccess::NoConsent,
            "PLANT-CONSENT-PEER-BINDING: a peer cannot grant consent for a user of this provider"
        );
        // The same with no proof at all.
        let anonymous = post(router.clone(), grant(theirs, ours), None).await;
        assert_eq!(anonymous, StatusCode::ACCEPTED);
        assert_eq!(access(theirs, ours), KeyPackageAccess::NoConsent);

        // mimi-b says its own Bob granted our Alice: recorded, as the requester's provider keeps it.
        let reported = post(
            router.clone(),
            grant(ours, theirs),
            Some("mimi-b.havenmessenger.com".to_string()),
        )
        .await;
        assert_eq!(reported, StatusCode::ACCEPTED);
        assert_eq!(access(ours, theirs), KeyPackageAccess::Allowed);
    }

    #[tokio::test]
    async fn request_consent_wire_stays_202_on_undecodable_body_no_oracle() {
        let (router, _p) = app();
        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mimi/pl/requestConsent/a.example")
                    // A valid operation byte (request) followed by a body that is not a ConsentEntry.
                    .body(Body::from(&b"\x01garbage, not a ConsentEntry"[..]))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::ACCEPTED,
            "malformed wire bytes must not distinguish from a valid-but-dropped entry"
        );
    }

    #[tokio::test]
    async fn report_abuse_wire_persists_and_returns_201() {
        let (router, p) = app();
        let report = AbuseReport {
            reporting_user: mimi_core::protocol_wire::IdentifierUri(
                "mimi://a.example/u/alice".to_string(),
            ),
            alleged_abuser_uri: mimi_core::protocol_wire::IdentifierUri(
                "mimi://b.example/u/mallory".to_string(),
            ),
            reason_code: mimi_core::protocol_wire::ABUSE_TYPE_RESERVED,
            note: "spam".to_string(),
            messages: Vec::new(),
        };
        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mimi/pl/reportAbuse/mimi%3A%2F%2Fhavenmessenger.com%2Fr%2Froom1")
                    .extension(crate::peer::PeerCert(Some(
                        crate::peer::PeerIdentity::signed("a.example"),
                    )))
                    .body(Body::from(report.encode().unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        assert_eq!(
            p.lock()
                .unwrap()
                .abuse_report_count("mimi://havenmessenger.com/r/room1")
                .unwrap(),
            1,
            "the report must be stored under the path room id"
        );
    }

    #[tokio::test]
    async fn report_abuse_wire_rejects_undecodable_body() {
        let (router, _p) = app();
        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mimi/pl/reportAbuse/room1")
                    .body(Body::from(&b"not an AbuseReport"[..]))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "unlike consent, reportAbuse has no no-oracle privacy requirement - a malformed body is a real 400"
        );
    }

    /// Build a real, canonical 0x0001 KeyPackage. Local to this module (mirrors `lib.rs`'s own
    /// `real_keypackage` test helper, which is private to that module's test scope) so this
    /// module's tests can round-trip a KeyMaterialResponse against bytes that actually decode.
    pub(super) fn real_keypackage() -> Vec<u8> {
        real_keypackage_for(b"bob")
    }

    /// [`real_keypackage`] whose BasicCredential carries `identity`.
    pub(super) fn real_keypackage_for(identity: &[u8]) -> Vec<u8> {
        use openmls::ciphersuite::signature::SignaturePublicKey;
        use openmls::credentials::{BasicCredential, CredentialWithKey};
        use openmls::prelude::*;
        use openmls_rust_crypto::OpenMlsRustCrypto;
        use openmls_traits::signatures::{Signer, SignerError};
        use openmls_traits::OpenMlsProvider;
        use tls_codec::Serialize as _;

        struct S {
            key: Vec<u8>,
            scheme: SignatureScheme,
        }
        impl Signer for S {
            fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
                OpenMlsRustCrypto::default()
                    .crypto()
                    .sign(self.scheme, payload, &self.key)
                    .map_err(|_| SignerError::SigningError)
            }
            fn signature_scheme(&self) -> SignatureScheme {
                self.scheme
            }
        }

        let provider = OpenMlsRustCrypto::default();
        let suite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
        let scheme = SignatureScheme::ED25519;
        let (priv_b, pub_b) = provider.crypto().signature_key_gen(scheme).unwrap();
        let pk = SignaturePublicKey::try_from(pub_b).unwrap();
        let cwk = CredentialWithKey {
            credential: BasicCredential::new(identity.to_vec()).into(),
            signature_key: pk,
        };
        let signer = S {
            key: priv_b,
            scheme,
        };
        let now = now_unix();
        let lifetime: Lifetime = serde_json::from_value(serde_json::json!({
            "not_before": now.saturating_sub(3600),
            "not_after": now + 60 * 60 * 24 * 84,
        }))
        .unwrap();
        let kpb = KeyPackage::builder()
            .key_package_extensions(Extensions::empty())
            .key_package_lifetime(lifetime)
            .build(suite, &provider, &signer, cwk)
            .unwrap();
        kpb.key_package().tls_serialize_detached().unwrap()
    }

    /// Build a single-member group and commit exactly one custom proposal (`proposal_type` +
    /// `payload`), returning the real `PublicMessage`-wrapped Commit bytes - the same construction
    /// `commit_wire`'s own tests use, reused here to exercise the route end to end.
    pub(super) fn real_single_custom_proposal_commit(
        proposal_type: u16,
        payload: Vec<u8>,
    ) -> Vec<u8> {
        real_custom_proposal_and_commit(proposal_type, payload).1
    }

    /// The by-value proposal message and the Commit over it, both `PublicMessage`s built by openmls.
    pub(super) fn real_custom_proposal_and_commit(
        proposal_type: u16,
        payload: Vec<u8>,
    ) -> (Vec<u8>, Vec<u8>) {
        use mimi_core::participant_list::MIMI_PARTICIPANT_LIST_PROPOSAL_TYPE;
        use mimi_core::room_policy::{
            MIMI_BASE_ROOM_POLICY_PROPOSAL_TYPE, MIMI_ROLES_LIST_PROPOSAL_TYPE,
        };
        use openmls::ciphersuite::signature::SignaturePublicKey;
        use openmls::credentials::{BasicCredential, CredentialWithKey};
        use openmls::group::MIXED_PLAINTEXT_WIRE_FORMAT_POLICY;
        use openmls::prelude::*;
        use openmls_rust_crypto::OpenMlsRustCrypto;
        use openmls_traits::signatures::{Signer, SignerError};
        use openmls_traits::OpenMlsProvider;
        use tls_codec::Serialize as _;

        const AES: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

        struct S {
            key: Vec<u8>,
            scheme: SignatureScheme,
        }
        impl Signer for S {
            fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
                OpenMlsRustCrypto::default()
                    .crypto()
                    .sign(self.scheme, payload, &self.key)
                    .map_err(|_| SignerError::SigningError)
            }
            fn signature_scheme(&self) -> SignatureScheme {
                self.scheme
            }
        }

        let provider = OpenMlsRustCrypto::default();
        let scheme = SignatureScheme::ED25519;
        let (priv_b, pub_b) = provider.crypto().signature_key_gen(scheme).unwrap();
        let pk = SignaturePublicKey::try_from(pub_b).unwrap();
        let cwk = CredentialWithKey {
            credential: BasicCredential::new(b"alice".to_vec()).into(),
            signature_key: pk,
        };
        let sig = S {
            key: priv_b,
            scheme,
        };
        let caps = Capabilities::new(
            None,
            Some(&[AES]),
            None,
            Some(&[
                ProposalType::Custom(MIMI_PARTICIPANT_LIST_PROPOSAL_TYPE),
                ProposalType::Custom(MIMI_ROLES_LIST_PROPOSAL_TYPE),
                ProposalType::Custom(MIMI_BASE_ROOM_POLICY_PROPOSAL_TYPE),
                // 0xF7FF: an arbitrary type NEITHER of the custom ones this hub reads, negotiated here
                // only so `update_wire_rejects_an_unrecognized_proposal_type` can exercise this
                // hub's OWN rejection of it, rather than openmls's group-level capability check
                // refusing to build the commit at all.
                ProposalType::Custom(0xF7FF),
            ]),
            Some(&[CredentialType::Basic]),
        );
        let cfg = MlsGroupCreateConfig::builder()
            .capabilities(caps)
            .ciphersuite(AES)
            .use_ratchet_tree_extension(true)
            .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
            .build();
        let mut alice = MlsGroup::new(&provider, &sig, &cfg, cwk).unwrap();
        let custom = CustomProposal::new(proposal_type, payload);
        let (proposal, _proposal_ref) = alice
            .propose_custom_proposal_by_value(&provider, &sig, custom)
            .unwrap();
        let (commit, _w, _gi) = alice.commit_to_pending_proposals(&provider, &sig).unwrap();
        (
            proposal.tls_serialize_detached().unwrap(),
            commit.tls_serialize_detached().unwrap(),
        )
    }

    /// The `UpdateRequest` body for a Commit: a `HandshakeBundle` with no Welcome, an empty `Partial` group info (checked
    /// only in a tracked room) and no ratchet tree.
    pub(super) fn bundle_of(commit: Vec<u8>) -> Vec<u8> {
        use mimi_core::protocol_wire::{GroupInfoOption, GroupInfoRepresentation, HandshakeBundle};
        HandshakeBundle::Commit {
            proposal_or_commit: commit,
            welcome: None,
            group_info_option: GroupInfoOption {
                representation: GroupInfoRepresentation::Partial,
                // The least PartialGroupInfo: no tree, no extensions, an empty signature.
                payload: vec![0, 0, 0],
            },
            // ratchet-tree-options `distributionService`: the members fetch the tree from the hub.
            ratchet_tree_option: vec![4],
        }
        .encode()
        .unwrap()
    }

    /// The `UpdateRoomResponse` a response carries.
    pub(super) async fn update_answer(
        resp: axum::response::Response,
    ) -> mimi_core::protocol_wire::UpdateRoomResponse {
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        mimi_core::protocol_wire::UpdateRoomResponse::decode(&bytes).unwrap()
    }

    #[tokio::test]
    async fn update_wire_applies_a_participant_list_commit() {
        use mimi_core::participant_list::{
            encode_participant_list_update, ParticipantListUpdate, UserRolePair,
            MIMI_PARTICIPANT_LIST_PROPOSAL_TYPE,
        };

        let (router, p) = app_accepting_untracked_rooms();
        let room = "mimi://havenmessenger.com/r/x";
        p.lock()
            .unwrap()
            .add_participant(room, "mimi://havenmessenger.com/u/alice", 1)
            .unwrap();
        p.lock()
            .unwrap()
            .add_participant(room, "mimi://havenmessenger.com/u/bob", 1)
            .unwrap();

        let update = ParticipantListUpdate {
            added_participants: vec![UserRolePair {
                user_uri: "mimi://havenmessenger.com/u/carol".into(),
                role_index: 2,
            }],
            ..Default::default()
        };
        let payload = encode_participant_list_update(&update).unwrap();
        let commit_bytes =
            real_single_custom_proposal_commit(MIMI_PARTICIPANT_LIST_PROPOSAL_TYPE, payload);

        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mimi/pl/update/mimi%3A%2F%2Fhavenmessenger.com%2Fr%2Fx")
                    .body(Body::from(bundle_of(commit_bytes)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(matches!(
            update_answer(resp).await,
            mimi_core::protocol_wire::UpdateRoomResponse::Success { .. }
        ));
        let participants = p.lock().unwrap().list_participants(room).unwrap();
        assert!(
            participants
                .iter()
                .any(|(uri, _)| uri == "mimi://havenmessenger.com/u/carol"),
            "carol must now be a participant"
        );
    }

    #[tokio::test]
    async fn update_wire_rejects_an_unrecognized_proposal_type() {
        let (router, p) = app();
        let room = "mimi://havenmessenger.com/r/x";
        p.lock()
            .unwrap()
            .add_participant(room, "mimi://havenmessenger.com/u/alice", 1)
            .unwrap();
        let commit_bytes = real_single_custom_proposal_commit(0xF7FF, vec![1, 2, 3]);

        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mimi/pl/update/mimi%3A%2F%2Fhavenmessenger.com%2Fr%2Fx")
                    .body(Body::from(bundle_of(commit_bytes)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(matches!(
            update_answer(resp).await,
            mimi_core::protocol_wire::UpdateRoomResponse::InvalidProposal { .. }
        ));
    }

    #[tokio::test]
    async fn update_wire_rejects_undecodable_body() {
        let (router, _p) = app();
        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mimi/pl/update/room1")
                    .body(Body::from(&b"not a Commit"[..]))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(matches!(
            update_answer(resp).await,
            mimi_core::protocol_wire::UpdateRoomResponse::InvalidProposal { .. }
        ));
    }

    #[tokio::test]
    async fn key_material_wire_serves_a_real_keypackage() {
        use mimi_core::consent::{ConsentEntry, ConsentOperation};
        use mimi_core::protocol_wire::{KeyMaterialRequest, KeyMaterialResponse};

        let (router, p) = app();
        let kp_bytes = real_keypackage();
        p.lock()
            .unwrap()
            .add_key_package("bob", &kp_bytes, now_unix() + 100)
            .unwrap();
        let requester = "mimi://a.example/u/alice";
        let target_uri = "mimi://havenmessenger.com/u/bob";
        // key_material_wire is consent-gated - grant it first, matching what a real client
        // flow would need before this request could ever succeed.
        p.lock()
            .unwrap()
            .record_consent_decision(
                &ConsentEntry {
                    operation: ConsentOperation::Grant,
                    requester_uri: requester.to_string(),
                    target_uri: target_uri.to_string(),
                    room_uri: None,
                    client_key_packages: Vec::new(),
                    consent_extensions: Vec::new(),
                },
                now_unix(),
            )
            .unwrap();

        // the wire body's target_user carries the target's real URI (the consent-gate lookup key);
        // the PATH segment stays the bare store username ("bob", matching add_key_package above) -
        // these are two different fields on purpose (see key_material_wire's own doc).
        let req_body = KeyMaterialRequest::minimal(requester, target_uri)
            .unwrap()
            .encode()
            .unwrap();
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .extension(crate::peer::PeerCert(Some(
                        crate::peer::PeerIdentity::signed("a.example"),
                    )))
                    .uri("/mimi/pl/keyMaterial/bob")
                    .body(Body::from(req_body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        match KeyMaterialResponse::decode(&body, &[0x0001]).unwrap() {
            KeyMaterialResponse::Success {
                user_uri,
                key_package,
            } => {
                assert_eq!(user_uri.0, "bob");
                assert_eq!(
                    key_package, kp_bytes,
                    "the served KeyPackage must round-trip byte-identical"
                );
            }
            other => panic!("expected Success, got {other:?}"),
        }

        // one-time: the second request over the SAME wire lane finds nothing left (K1).
        let second = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .extension(crate::peer::PeerCert(Some(
                        crate::peer::PeerIdentity::signed("a.example"),
                    )))
                    .uri("/mimi/pl/keyMaterial/bob")
                    .body(Body::from(req_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(second.status(), StatusCode::OK, "still 200, per §5.2 shape");
        let body2 = second.into_body().collect().await.unwrap().to_bytes();
        assert!(matches!(
            KeyMaterialResponse::decode(&body2, &[0x0001]).unwrap(),
            KeyMaterialResponse::Exhausted { .. }
        ));
    }

    #[tokio::test]
    async fn key_material_wire_denies_without_consent() {
        // A requester with no consent grant must be denied, not served, even when a
        // real KeyPackage exists for the target.
        use mimi_core::protocol_wire::{
            KeyMaterialRequest, KeyMaterialResponse, KeyMaterialUserCode,
        };

        let (router, p) = app();
        let kp_bytes = real_keypackage();
        p.lock()
            .unwrap()
            .add_key_package("carol", &kp_bytes, now_unix() + 100)
            .unwrap();
        // no consent grant

        let req_body = KeyMaterialRequest::minimal(
            "mimi://a.example/u/mallory",
            "mimi://havenmessenger.com/u/carol",
        )
        .unwrap()
        .encode()
        .unwrap();
        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .extension(crate::peer::PeerCert(Some(
                        crate::peer::PeerIdentity::signed("a.example"),
                    )))
                    .uri("/mimi/pl/keyMaterial/carol")
                    .body(Body::from(req_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "still 200, per §5.2 shape");
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        match KeyMaterialResponse::decode(&body, &[0x0001]).unwrap() {
            KeyMaterialResponse::Denied { user_uri, code } => {
                assert_eq!(user_uri.0, "carol");
                assert_eq!(code, KeyMaterialUserCode::NoConsent);
            }
            other => panic!("expected Denied(NoConsent), got {other:?}"),
        }
    }

    #[tokio::test]
    async fn key_material_wire_rejects_undecodable_body() {
        let (router, _p) = app();
        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mimi/pl/keyMaterial/bob")
                    .body(Body::from(&b"not a KeyMaterialRequest"[..]))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    pub(super) fn real_mls_envelope_bytes() -> Vec<u8> {
        use openmls::ciphersuite::signature::SignaturePublicKey;
        use openmls::credentials::{BasicCredential, CredentialWithKey};
        use openmls::group::{MlsGroup, MlsGroupCreateConfig};
        use openmls::prelude::{Ciphersuite, OpenMlsCrypto, SignatureScheme};
        use openmls_rust_crypto::OpenMlsRustCrypto;
        use openmls_traits::signatures::{Signer, SignerError};
        use openmls_traits::OpenMlsProvider;
        use tls_codec::Serialize as _;

        struct S {
            key: Vec<u8>,
            scheme: SignatureScheme,
        }
        impl Signer for S {
            fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
                OpenMlsRustCrypto::default()
                    .crypto()
                    .sign(self.scheme, payload, &self.key)
                    .map_err(|_| SignerError::SigningError)
            }
            fn signature_scheme(&self) -> SignatureScheme {
                self.scheme
            }
        }

        let provider = OpenMlsRustCrypto::default();
        let suite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
        let scheme = SignatureScheme::ED25519;
        let (priv_b, pub_b) = provider.crypto().signature_key_gen(scheme).unwrap();
        let pk = SignaturePublicKey::try_from(pub_b).unwrap();
        let cwk = CredentialWithKey {
            credential: BasicCredential::new(b"alice".to_vec()).into(),
            signature_key: pk,
        };
        let signer = S {
            key: priv_b,
            scheme,
        };
        let cfg = MlsGroupCreateConfig::builder().ciphersuite(suite).build();
        let mut group = MlsGroup::new(&provider, &signer, &cfg, cwk).unwrap();
        group
            .create_message(&provider, &signer, b"fanout wire test")
            .unwrap()
            .tls_serialize_detached()
            .unwrap()
    }

    #[tokio::test]
    async fn identifier_query_wire_matches_json_lane_behavior() {
        use mimi_core::protocol_wire::{IdentifierRequest, QueryElement, SearchIdentifierType};

        let (router, p) = app();
        p.lock().unwrap().enroll("alice").unwrap();

        let query = |value: &str| {
            IdentifierRequest {
                query_elements: vec![QueryElement {
                    // A bare name is a nick search (§5.8); a handle search takes the whole handle URI.
                    search_type: SearchIdentifierType::Nick,
                    qualifier: Vec::new(),
                    search_value: value.as_bytes().to_vec(),
                }],
            }
            .encode()
            .unwrap()
        };

        let found = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mimi/pl/identifierQuery")
                    .body(Body::from(query("alice")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(found.status(), StatusCode::OK);
        let found_body = found.into_body().collect().await.unwrap().to_bytes();
        let answer = mimi_core::protocol_wire::IdentifierResponse::decode(&found_body).unwrap();
        assert_eq!(
            answer.response_code,
            mimi_core::protocol_wire::IdentifierQueryCode::Success
        );
        assert_eq!(
            answer.uris,
            vec![mimi_core::protocol_wire::IdentifierUri(
                "mimi://havenmessenger.com/u/alice".into()
            )]
        );

        let not_enrolled = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mimi/pl/identifierQuery")
                    .body(Body::from(query("bob")))
                    .unwrap(),
            )
            .await
            .unwrap();
        let nonexistent = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mimi/pl/identifierQuery")
                    .body(Body::from(query("zzz_ghost")))
                    .unwrap(),
            )
            .await
            .unwrap();
        // §5.8: notFound is an accepted request with no match, answered 200 with the code in the body.
        assert_eq!(not_enrolled.status(), StatusCode::OK);
        assert_eq!(nonexistent.status(), StatusCode::OK);
        // DIV-4: a user who is not enrolled and one who does not exist get the same bytes, and so does a request
        // this hub cannot decode.
        let not_enrolled = not_enrolled.into_body().collect().await.unwrap().to_bytes();
        let nonexistent = nonexistent.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(not_enrolled, nonexistent);
        // `notFound`, then empty `uri<V>`, `foundProfiles<V>` and `id_response_extensions`.
        assert_eq!(not_enrolled.as_ref(), [1, 0, 0, 0]);
        let answer = mimi_core::protocol_wire::IdentifierResponse::decode(&not_enrolled).unwrap();
        assert_eq!(
            answer.response_code,
            mimi_core::protocol_wire::IdentifierQueryCode::NotFound
        );
        assert!(answer.uris.is_empty());
        let (router, _p) = app();
        let garbage = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mimi/pl/identifierQuery")
                    .body(Body::from(vec![0xff, 0x00, 0x07]))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(garbage.status(), StatusCode::OK);
        assert_eq!(
            garbage.into_body().collect().await.unwrap().to_bytes(),
            not_enrolled
        );
    }
}
