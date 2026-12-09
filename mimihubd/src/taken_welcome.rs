//! How a deliver-once Welcome pull answers, on the operator's `operator/welcome` and a peer's `welcome`: the Welcome's
//! bytes, as both always have, or, when the request asks for `application/json`, the Welcome with the room and the
//! `RatchetTreeOption` it was queued with. A joiner whose GroupInfo carries no tree needs the option, and the pull
//! removes the row it was kept in.

use axum::http::{header, HeaderMap};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;

use crate::store::QueuedItem;

/// A taken Welcome as JSON: its bytes, and the room and `RatchetTreeOption` it was queued with (each left out when the
/// row has none), base64 as on the client lane's inbox.
#[derive(serde::Serialize)]
struct TakenWelcome {
    bytes: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    room: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ratchet_tree_option: Option<String>,
}

/// Whether the request asks for JSON.
pub fn wants_json(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|media| media.split(';').next().unwrap_or("").trim() == "application/json")
}

/// The answer to a JSON pull: 200 + the Welcome with its room and tree option, 404 when none was queued, 500 when the
/// store failed.
pub fn json_answer(taken: anyhow::Result<Option<QueuedItem>>) -> Response {
    match taken {
        Ok(Some(item)) => Json(TakenWelcome {
            bytes: STANDARD.encode(&item.bytes),
            room: item.room,
            ratchet_tree_option: item.ratchet_tree_option.map(|tree| STANDARD.encode(tree)),
        })
        .into_response(),
        Ok(None) => crate::problem::NOT_FOUND.response(),
        Err(_) => crate::problem::INTERNAL_ERROR.response(),
    }
}
