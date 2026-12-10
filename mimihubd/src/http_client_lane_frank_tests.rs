//! What the room's hub said of a message when it accepted it reaches the lane user beside the message: its acceptance
//! time (the FanoutMessage `timestamp`) and, for an application message, its `Frank`, the bytes the hub sent, on the
//! inbox page and on the event stream alike. The hub carries the Frank and never reads it.

use axum::http::StatusCode;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use mimi_core::protocol_wire::{FanoutMessage, PROTOCOL_MLS10};

use super::client_lane_tests::{call, lane, lane_over, signed, Lane};
use super::events_tests::provider_signed;
use super::now_unix;
use super::tests::real_mls_envelope_bytes;
use crate::client_lane_events::EventBatch;
use crate::client_lane_rooms::LaneRoomProfile;
use crate::notify_source::VerifiedNotifySource;
use crate::store::{QueueKind, SqliteStore};
use crate::Provider;

const BOB: &str = "mimi://havenmessenger.com/u/bob";
const ROOM: &str = "mimi://other.example/r/lounge";
const ACCEPTED_AT: u64 = 1_767_225_600_456;

/// A Frank as a hub encodes one: `server_frank[32]`, the suite, and the signature as a `<V>` vector.
fn frank() -> Vec<u8> {
    [&[0x5A; 32][..], &[0x00, 0x01], &[9], b"signature"].concat()
}

/// An application message whose tail carries `frank`, accepted by the room's hub at `ACCEPTED_AT`.
fn franked(message: &[u8], frank: &[u8]) -> FanoutMessage {
    FanoutMessage {
        protocol: PROTOCOL_MLS10,
        timestamp: ACCEPTED_AT,
        message_and_tail: [message, &[1], frank].concat(),
    }
}

/// Bob is a member here of the room on the other hub, and the room's hub notifies `fanout`.
fn notified(l: &Lane, fanout: &FanoutMessage) {
    let p = l.provider.lock().unwrap();
    p.store.add_followed_member(ROOM, BOB, now_unix()).unwrap();
    let delivered = p
        .deliver_followed(
            &VerifiedNotifySource::for_tests(),
            ROOM,
            &fanout.encode().unwrap(),
            fanout,
            now_unix(),
        )
        .unwrap();
    assert_eq!(delivered, crate::follower::FollowedDelivery::Delivered(1));
}

async fn inbox_messages(l: &Lane) -> serde_json::Value {
    let (status, page) = call(
        &l.router,
        signed(
            &l.key,
            "inboxFetch",
            BOB,
            r#"{"after_welcome":0,"after_message":0,"limit":10}"#,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    page["messages"].clone()
}

/// A notified application message with a Frank is on Bob's inbox page as its MLSMessage, with the room hub's
/// acceptance time and the Frank beside it: the base64 decodes to the bytes the notify carried, byte for byte. Revert check:
/// queue the message without its tail's Frank, or change one byte of it on the way, and this fails.
#[tokio::test]
async fn a_notified_frank_reaches_the_inbox_byte_for_byte() {
    let l = lane("frank-inbox");
    let message = real_mls_envelope_bytes();
    notified(&l, &franked(&message, &frank()));
    let messages = inbox_messages(&l).await;
    let item = &messages[0];
    assert_eq!(
        STANDARD.decode(item["bytes"].as_str().unwrap()).unwrap(),
        message,
        "the MLSMessage, its tail left off"
    );
    assert_eq!(
        item["accepted_timestamp"].as_u64(),
        Some(ACCEPTED_AT),
        "PLANT-FRANK-ACCEPTED-AT: the room hub's acceptance time is not beside the message"
    );
    assert_eq!(
        item["frank"]
            .as_str()
            .map(|frank| STANDARD.decode(frank).unwrap()),
        Some(frank()),
        "PLANT-FRANK-INBOX: the Frank is not the bytes the room's hub sent"
    );
}

/// A notified application message with no Frank has its acceptance time and no `frank` field.
#[tokio::test]
async fn a_notified_message_without_a_frank_has_none() {
    let l = lane("frank-none");
    let message = real_mls_envelope_bytes();
    notified(&l, &FanoutMessage::application(ACCEPTED_AT, &message));
    let messages = inbox_messages(&l).await;
    assert_eq!(
        messages[0]["accepted_timestamp"].as_u64(),
        Some(ACCEPTED_AT)
    );
    assert!(
        messages[0].get("frank").is_none(),
        "no frank came: {messages}"
    );
}

/// On the event stream the message event carries the same two fields with the same values as the inbox item. Revert
/// check: leave the event path unwired, and the event has neither.
#[tokio::test]
async fn a_notified_frank_reaches_the_event_stream_byte_for_byte() {
    let l = lane_over(
        "frank-events",
        Provider::in_memory("havenmessenger.com")
            .unwrap()
            .with_event_delivery(),
        LaneRoomProfile::neutral(),
    );
    let message = real_mls_envelope_bytes();
    notified(&l, &franked(&message, &frank()));
    let (status, body) = call(
        &l.router,
        provider_signed(&l.key, "events/fetch", r#"{"after_seq":0}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let batch: EventBatch = serde_json::from_value(body).unwrap();
    let event = &batch.events[0];
    assert_eq!(event.mls_bytes(), Some(message));
    assert_eq!(
        event.accepted_timestamp,
        Some(ACCEPTED_AT),
        "PLANT-FRANK-EVENTS-ACCEPTED-AT"
    );
    assert_eq!(
        event
            .frank
            .as_deref()
            .map(|frank| STANDARD.decode(frank).unwrap()),
        Some(frank()),
        "PLANT-FRANK-EVENTS: the event's Frank is not the bytes the room's hub sent"
    );
}

/// A store made before the two columns opens, and a message queued then reads with neither. Revert check: drop the
/// migration, and reading the queue fails on the missing column.
#[test]
fn a_store_made_before_the_columns_opens_and_reads_its_old_rows_unfranked() {
    let dir = std::env::temp_dir().join(format!(
        "mimihubd-frank-old-store-{}-{}",
        std::process::id(),
        now_unix()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("hub.sqlite");
    let path = path.to_str().unwrap();
    {
        let store = SqliteStore::open(path).unwrap();
        store
            .enqueue_messages(BOB, Some(ROOM), &[b"old"], 1)
            .unwrap();
    }
    {
        // The store as a hub before the columns left it.
        let conn = rusqlite::Connection::open(path).unwrap();
        for table in ["messages", "events"] {
            conn.execute_batch(&format!(
                "ALTER TABLE {table} DROP COLUMN frank; ALTER TABLE {table} DROP COLUMN accepted_ms;"
            ))
            .unwrap();
        }
    }
    let store = SqliteStore::open(path).expect("PLANT-FRANK-MIGRATION: the old store did not open");
    let items = store
        .peek_queue(QueueKind::Messages, &[BOB], 0, 10)
        .expect("PLANT-FRANK-MIGRATION: the old store's queue did not read");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].bytes, b"old");
    assert_eq!(
        (items[0].accepted_ms, items[0].frank.as_ref()),
        (None, None)
    );
    drop(store);
    std::fs::remove_dir_all(&dir).unwrap();
}
