//! The client lane's `roomEpoch`: a client whose `update` was not answered asks whether the room has moved on, in place of
//! sending the Commit again to find out.

use axum::body::Bytes;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use mimihubd_api::wire::{RoomEpochAnswer, RoomEpochRequest};

use super::{internal, parse, LaneState};
use crate::client_lane::LaneUser;

/// The epoch the room's next Commit must be sent in, for a participant of the room. A user who is not one gets the answer
/// a room that does not exist gets, so the route does not say which rooms there are. A room on another hub is not asked
/// about there: this hub does not know its epoch.
pub(super) async fn room_epoch(
    State(state): State<LaneState>,
    Extension(user): Extension<LaneUser>,
    body: Bytes,
) -> Response {
    let Some(request) = parse::<RoomEpochRequest>(&body) else {
        return crate::problem::MALFORMED_REQUEST.response();
    };
    if state.other_hub(&request.room).is_some() {
        return crate::problem::ROOM_NOT_HOSTED.response();
    }
    let provider = crate::http::lock(&state.provider);
    let user = mimi_core::uri::canonical(&user.user);
    let participants = match provider.store.list_participants(&request.room) {
        Ok(participants) => participants,
        Err(error) => return internal("roomEpoch", error),
    };
    if !participants.iter().any(|(member, _)| *member == user) {
        return crate::problem::NOT_PERMITTED.response();
    }
    match provider.store.room_epoch(&request.room) {
        Ok(epoch) => Json(RoomEpochAnswer { epoch }).into_response(),
        Err(error) => internal("roomEpoch", error),
    }
}
