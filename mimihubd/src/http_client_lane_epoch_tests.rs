//! The client lane's `roomEpoch`: what a participant is told, and what anyone else is not.

use axum::http::StatusCode;
use serde_json::json;

use super::client_lane_tests::{call, lane, signed};

const ALICE: &str = "mimi://havenmessenger.com/u/alice";
const BOB: &str = "mimi://havenmessenger.com/u/bob";
const ROOM: &str = "mimi://havenmessenger.com/r/room";

fn asks(room: &str) -> String {
    json!({ "room": room }).to_string()
}

/// A participant hears the epoch the room's next Commit must be sent in: none before the hub took a Commit, and one past
/// the epoch of the last one it took after that. Revert check: answer the epoch the last Commit was sent in
/// (PLANT-EPOCH-ONE-BEHIND).
#[tokio::test]
async fn a_participant_hears_the_epoch_of_the_next_commit() {
    let l = lane("room-epoch");
    l.provider
        .lock()
        .unwrap()
        .add_participant(ROOM, ALICE, 1)
        .unwrap();
    let (status, body) = call(&l.router, signed(&l.key, "roomEpoch", ALICE, &asks(ROOM))).await;
    assert_eq!((status, body), (StatusCode::OK, json!({ "epoch": null })));
    for sent_in in [0, 1, 7] {
        l.provider
            .lock()
            .unwrap()
            .store
            .commit_accepted_at(ROOM, sent_in)
            .unwrap();
        let (status, body) = call(&l.router, signed(&l.key, "roomEpoch", ALICE, &asks(ROOM))).await;
        assert_eq!(
            (status, body),
            (StatusCode::OK, json!({ "epoch": sent_in + 1 })),
            "PLANT-EPOCH-ONE-BEHIND"
        );
    }
}

/// A user who is not in the room is answered as for a room that does not exist, to the byte, and a room on another hub is
/// said to be one. Revert check: answer anyone who asks (PLANT-EPOCH-FOR-ANYONE).
#[tokio::test]
async fn an_outsider_cannot_tell_a_room_from_none() {
    let l = lane("room-epoch-outsider");
    {
        let p = l.provider.lock().unwrap();
        p.add_participant(ROOM, ALICE, 1).unwrap();
        p.store.commit_accepted_at(ROOM, 3).unwrap();
    }
    let outsider = call(&l.router, signed(&l.key, "roomEpoch", BOB, &asks(ROOM))).await;
    let nowhere = asks("mimi://havenmessenger.com/r/none");
    let no_room = call(&l.router, signed(&l.key, "roomEpoch", BOB, &nowhere)).await;
    let no_uri = call(&l.router, signed(&l.key, "roomEpoch", BOB, &asks("room"))).await;
    assert_eq!(
        outsider.0,
        StatusCode::FORBIDDEN,
        "PLANT-EPOCH-FOR-ANYONE: {}",
        outsider.1
    );
    assert_eq!(outsider, no_room, "PLANT-EPOCH-FOR-ANYONE");
    assert_eq!(outsider, no_uri);

    let elsewhere = asks("mimi://other.example/r/room");
    let (status, body) = call(&l.router, signed(&l.key, "roomEpoch", ALICE, &elsewhere)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(body.to_string().contains("room-not-hosted"), "{body}");

    for malformed in ["{}", r#"{"room":"r","epoch":1}"#, "not json"] {
        let (status, _) = call(&l.router, signed(&l.key, "roomEpoch", ALICE, malformed)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{malformed}");
    }
}
