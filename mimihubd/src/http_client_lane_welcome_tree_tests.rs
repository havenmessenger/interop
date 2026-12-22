//! A Welcome another hub fans out with its tree beside it (a `full` RatchetTreeOption, as mimid sends it) reaches the
//! lane user with that tree, on the inbox page and on the event stream; the compatibility route still hands out the
//! Welcome alone.

use axum::http::StatusCode;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use mimihubd_api::wire::{Event, EventKind};

use super::client_lane_tests::{call, lane, signed};
use super::notify_welcome_tests::welcome_adding;
use super::now_unix;
use super::tests::real_keypackage_for;
use crate::store::EventRow;

const BOB: &str = "mimi://havenmessenger.com/u/bob";
const ROOM: &str = "mimi://other.example/r/lounge";

fn tree_option() -> Vec<u8> {
    [&[1u8][..], &[3], b"abc"].concat()
}

/// A notified Welcome with a full tree beside it is on Bob's inbox page as the Welcome, with the tree beside it; the
/// compatibility route's fetch gives the Welcome alone. Revert check: queue the Welcome without its tree, and the page
/// has no tree.
#[tokio::test]
async fn a_notified_welcome_reaches_the_lane_user_with_its_tree() {
    let lane = lane("welcome-tree");
    let bobs = real_keypackage_for(BOB.as_bytes());
    let welcome = welcome_adding(&bobs);
    {
        let p = lane.provider.lock().unwrap();
        p.publish_key_package("bob", &bobs, now_unix()).unwrap();
        p.serve_with_consent(
            "mimi://other.example/u/alice",
            "bob",
            Some(ROOM),
            now_unix(),
        )
        .unwrap();
        let users = p
            .deliver_notified_welcome_to(
                ROOM,
                &[welcome.clone(), tree_option()].concat(),
                now_unix(),
            )
            .unwrap();
        assert_eq!(users.len(), 1, "the Welcome names Bob's KeyPackage");
    }
    let (status, page) = call(
        &lane.router,
        signed(
            &lane.key,
            "inboxFetch",
            BOB,
            r#"{"after_welcome":0,"after_message":0,"limit":10}"#,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let item = &page["welcomes"][0];
    assert_eq!(
        STANDARD.decode(item["bytes"].as_str().unwrap()).unwrap(),
        welcome,
        "the Welcome alone, as before"
    );
    assert_eq!(
        item["ratchet_tree_option"]
            .as_str()
            .map(|tree| STANDARD.decode(tree).unwrap()),
        Some(tree_option()),
        "PLANT-LANE-WELCOME-TREE: the tree that came with the Welcome is not beside it"
    );
}

/// The compatibility route hands out the Welcome alone, whatever was queued after it.
#[tokio::test]
async fn the_compatibility_fetch_hands_out_the_welcome_alone() {
    let lane = lane("welcome-tree-compat");
    let bobs = real_keypackage_for(BOB.as_bytes());
    let welcome = welcome_adding(&bobs);
    let p = lane.provider.lock().unwrap();
    p.publish_key_package("bob", &bobs, now_unix()).unwrap();
    p.serve_with_consent(
        "mimi://other.example/u/alice",
        "bob",
        Some(ROOM),
        now_unix(),
    )
    .unwrap();
    p.deliver_notified_welcome_to(ROOM, &[welcome.clone(), tree_option()].concat(), now_unix())
        .unwrap();
    assert_eq!(p.take_local_welcome("bob").unwrap(), Some(welcome));
}

/// On the event stream a Welcome event carries the Welcome as its bytes and the tree beside it; a Welcome queued alone
/// carries none.
#[test]
fn a_welcome_event_carries_its_tree_beside_it() {
    let welcome = welcome_adding(&real_keypackage_for(BOB.as_bytes()));
    let row = |tree: Option<Vec<u8>>| EventRow {
        seq: 1,
        kind: EventKind::Welcome,
        user: BOB.into(),
        room: Some(ROOM.into()),
        bytes: Some(welcome.clone()),
        ratchet_tree_option: tree,
        accepted_ms: None,
        frank: None,
        consent: None,
        missed: None,
        missed_elsewhere: None,
        received_at: 1,
    };
    let event = Event::from(row(Some(tree_option())));
    assert_eq!(event.bytes, Some(STANDARD.encode(&welcome)));
    assert_eq!(
        event.ratchet_tree_option,
        Some(STANDARD.encode(tree_option())),
        "PLANT-EVENT-WELCOME-TREE"
    );
    assert_eq!(Event::from(row(None)).ratchet_tree_option, None);
}
