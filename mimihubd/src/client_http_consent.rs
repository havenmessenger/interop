//! The client lane's consent routes (`client_lane_consent.rs` has what each decides). Every one acts for the lane user
//! alone.

use axum::body::Bytes;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use mimihubd_api::wire::{
    ConsentGrantItem, ConsentGrants, ConsentRequestItem, ConsentRequests, ConsentRequestsQuery,
    DecideConsentRequest, Delivered, EmptyRequest, Notified, OptedOut, RequestConsentRequest,
};

use super::{internal, now_unix, parse, LaneState};
use crate::client_lane::LaneUser;
use crate::client_lane_consent::{ConsentMessage, ConsentRequester, LaneConsentRefusal};

fn refused(refusal: LaneConsentRefusal) -> Response {
    match refusal {
        LaneConsentRefusal::Malformed(why) => {
            eprintln!("[mimihubd] client lane consent: {why}");
            crate::problem::MALFORMED_REQUEST.response()
        }
        LaneConsentRefusal::NotPermitted(why) => {
            eprintln!("[mimihubd] client lane consent: {why}");
            crate::problem::NOT_PERMITTED.response()
        }
    }
}

/// Send `message` to its provider as this provider (`consent_delivery.rs`): whether it took it, and why not. The message
/// is queued before it is sent, so what a retry can fix goes on without the caller.
async fn send(
    state: &LaneState,
    message: ConsentMessage,
) -> anyhow::Result<(bool, Option<String>)> {
    let Some(access) = state.peer_access() else {
        eprintln!(
            "[mimihubd] client lane consent: no outbound client, so {} was not sent to {}",
            message.endpoint, message.domain
        );
        return Ok((false, None));
    };
    let not_taken = crate::consent_delivery::send(&state.provider, &access, &message).await?;
    Ok((not_taken.is_none(), not_taken.map(str::to_owned)))
}

/// `consent`: the user grants or revokes a requester's access to their KeyPackages.
pub(super) async fn consent(
    State(state): State<LaneState>,
    Extension(user): Extension<LaneUser>,
    body: Bytes,
) -> Response {
    let Some(request) = parse::<DecideConsentRequest>(&body) else {
        return crate::problem::MALFORMED_REQUEST.response();
    };
    let grant = match request.decision.as_str() {
        "grant" => true,
        "revoke" => false,
        _ => return crate::problem::MALFORMED_REQUEST.response(),
    };
    let requester = match (request.requester, request.provider) {
        (Some(user), None) => ConsentRequester::User(user),
        (None, Some(domain)) => ConsentRequester::Provider(domain),
        _ => return crate::problem::MALFORMED_REQUEST.response(),
    };
    let decided = crate::http::lock(&state.provider).lane_decide_consent(
        &user.user,
        &requester,
        request.room.as_deref(),
        grant,
        now_unix(),
    );
    let message = match decided {
        Ok(Ok(message)) => message,
        Ok(Err(refusal)) => return refused(refusal),
        Err(error) => return internal("consent", error),
    };
    let (notified, reason) = match message {
        Some(message) => match send(&state, message).await {
            Ok(sent) => sent,
            Err(error) => return internal("consent", error),
        },
        None => (false, None),
    };
    Json(Notified { notified, reason }).into_response()
}

/// `requestConsent`: the user asks a user for consent, or cancels that request.
pub(super) async fn request_consent(
    State(state): State<LaneState>,
    Extension(user): Extension<LaneUser>,
    body: Bytes,
) -> Response {
    let Some(request) = parse::<RequestConsentRequest>(&body) else {
        return crate::problem::MALFORMED_REQUEST.response();
    };
    let asked = crate::http::lock(&state.provider).lane_request_consent(
        &user.user,
        &request.target,
        request.room.as_deref(),
        request.cancel,
        now_unix(),
    );
    let (delivered, reason) = match asked {
        Ok(Ok(None)) => (true, None),
        Ok(Ok(Some(message))) => match send(&state, message).await {
            Ok(sent) => sent,
            Err(error) => return internal("requestConsent", error),
        },
        Ok(Err(refusal)) => return refused(refusal),
        Err(error) => return internal("requestConsent", error),
    };
    Json(Delivered { delivered, reason }).into_response()
}

/// `consentRequests`: the requests made of the user and still pending, oldest first.
pub(super) async fn consent_requests(
    State(state): State<LaneState>,
    Extension(user): Extension<LaneUser>,
    body: Bytes,
) -> Response {
    let Some(query) = parse::<ConsentRequestsQuery>(&body) else {
        return crate::problem::MALFORMED_REQUEST.response();
    };
    let listed = crate::http::lock(&state.provider).lane_consent_requests(
        &user.user,
        query.after,
        query.limit.min(ConsentRequestsQuery::MAX_LIMIT),
        now_unix(),
    );
    match listed {
        Ok(requests) => Json(ConsentRequests {
            requests: requests
                .into_iter()
                .map(|request| ConsentRequestItem {
                    seq: request.seq,
                    requester: request.requester,
                    room: request.room,
                    at: request.at,
                })
                .collect(),
        })
        .into_response(),
        Err(error) => internal("consentRequests", error),
    }
}

/// `consentReceived`: the grants the user holds from other users.
pub(super) async fn consent_received(
    State(state): State<LaneState>,
    Extension(user): Extension<LaneUser>,
    body: Bytes,
) -> Response {
    if parse::<EmptyRequest>(&body).is_none() {
        return crate::problem::MALFORMED_REQUEST.response();
    }
    match crate::http::lock(&state.provider).lane_consent_received(&user.user) {
        Ok(grants) => Json(ConsentGrants {
            grants: grants
                .into_iter()
                .map(|grant| ConsentGrantItem {
                    target: grant.target,
                    room: grant.room,
                    at: grant.at,
                })
                .collect(),
        })
        .into_response(),
        Err(error) => internal("consentReceived", error),
    }
}

/// `optOut`: the user leaves MIMI here: their KeyPackages are withdrawn and their consent cleared, as the policy says.
pub(super) async fn opt_out(
    State(state): State<LaneState>,
    Extension(user): Extension<LaneUser>,
    body: Bytes,
) -> Response {
    if parse::<EmptyRequest>(&body).is_none() {
        return crate::problem::MALFORMED_REQUEST.response();
    }
    match crate::http::lock(&state.provider).lane_opt_out(&user.user) {
        Ok((count, cleared)) => Json(OptedOut { count, cleared }).into_response(),
        Err(error) => internal("optOut", error),
    }
}
