//! What another provider refused is said to a room's participants here as another thing than what they miss themselves: a
//! participant who reads it goes on in the room, with every Commit the hub took.

use axum::http::StatusCode;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use mimihubd_api::wire::{Event, EventKind, Missed, MissedCommits};
use openmls::group::MlsGroup;
use openmls::prelude::tls_codec::Deserialize as _;
use openmls::prelude::{MlsMessageBodyIn, MlsMessageIn, ProtocolMessage};
use serde_json::{json, Value};

use super::client_lane_tests::{call, lane_over, signed};
use crate::client_lane_rooms::LaneRoomProfile;
use crate::didwebvh_fixtures::group_with;
use crate::mls_fixtures::Member;
use crate::room_tree::PARTICIPANT_LIST_COMPONENT;
use crate::update_fixtures::{adds, list, taken, ALICE, BOB, CAROL, DOMAIN, NOW, ROOM};
use crate::Provider;

const DAVE: &str = "mimi://hub.example/u/dave";
const ERIN: &str = "mimi://hub.example/u/erin";
/// Carol's provider, which refuses what it is sent.
const REFUSING: &str = "c.example";

/// Alice's next Commit in the room, which adds `user`.
fn adding(alice: &Member, group: &mut MlsGroup, listed: &[&str], user: &str) -> Vec<u8> {
    let package = Member::new(user).key_package();
    adds(alice, group, vec![package], listed, &[user])
}

/// Carol's provider refuses, for good, all that waits for it.
fn refuses_all(hub: &Provider) -> usize {
    let mut refused = 0;
    loop {
        let heads = hub.store.due_outbox_heads(u64::MAX, &[]).unwrap();
        let Some(row) = heads.into_iter().find(|row| row.domain == REFUSING) else {
            return refused;
        };
        hub.drop_refused_fanout(&row, NOW).unwrap();
        refused += 1;
    }
}

/// The epoch the Commit `bytes`, base64, was sent in.
fn epoch_of(bytes: &str) -> u64 {
    let bytes = STANDARD.decode(bytes).unwrap();
    let message = MlsMessageIn::tls_deserialize(&mut bytes.as_slice()).unwrap();
    let framing: ProtocolMessage = match message.extract() {
        MlsMessageBodyIn::PublicMessage(message) => message.into(),
        MlsMessageBodyIn::PrivateMessage(message) => message.into(),
        _ => panic!("a room message"),
    };
    framing.epoch().as_u64()
}

/// A room Alice made with Bob, a user of `hub`. She adds Carol, whose provider refuses the Commit after that one for good,
/// and goes on. Returns the epoch of the Commit refused; Bob is due the one before it, itself, and the two after it.
fn a_room_another_provider_drops_out_of(hub: &Provider) -> u64 {
    let alice = Member::new(ALICE);
    let mut group = group_with(
        &alice,
        ROOM.as_bytes(),
        &[(PARTICIPANT_LIST_COMPONENT, list(&[ALICE]))],
    );
    let (alices, room) = (&alice, &mut group);
    assert!(taken(hub, &adding(alices, room, &[ALICE], BOB)));
    assert!(taken(hub, &adding(alices, room, &[ALICE, BOB], CAROL)));
    // Her Welcome is handed over: what is refused is a Commit of a room she is in.
    let heads = hub.store.due_outbox_heads(u64::MAX, &[]).unwrap();
    for row in heads.iter().filter(|row| row.domain == REFUSING) {
        hub.store.remove_outbox_row(row.id).unwrap();
    }
    let epoch = room.epoch().as_u64();
    let next = adding(alices, room, &[ALICE, BOB, CAROL], DAVE);
    assert!(taken(hub, &next));
    assert_eq!(refuses_all(hub), 1, "the Commit, and nothing else");
    let last = adding(alices, room, &[ALICE, BOB, CAROL, DAVE], ERIN);
    assert!(taken(hub, &last));
    epoch
}

/// The epochs of the Commits Bob is due: Carol's, the one her provider refused, and the one after it.
fn due(refused: u64) -> Vec<u64> {
    vec![refused - 1, refused, refused + 1]
}

/// Another provider refuses a Commit for good. A participant here reads that in a list of its own, naming the provider,
/// while `missed` stays empty and their messages hold every Commit, with no break in the epochs. Acknowledging one list
/// leaves the other. Revert check: say it as the user's own miss (PLANT-ELSEWHERE-AS-OWN).
#[tokio::test]
async fn what_another_provider_refused_stops_no_one_here() {
    let hub = Provider::in_memory(DOMAIN).unwrap();
    let refused = a_room_another_provider_drops_out_of(&hub);
    let l = lane_over("missed-elsewhere", hub, LaneRoomProfile::neutral());
    let fetch = |body: Value| {
        let request = signed(&l.key, "inboxFetch", BOB, &body.to_string());
        call(&l.router, request)
    };
    let (status, page) = fetch(json!({})).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["missed"], json!([]), "PLANT-ELSEWHERE-AS-OWN");
    let marks = page["missed_elsewhere"].as_array().unwrap();
    assert_eq!(marks.len(), 1, "{page}");
    assert_eq!(marks[0]["provider"], REFUSING);
    assert_eq!(marks[0]["room"], ROOM);
    let commits = &marks[0]["missed"]["commits"];
    assert_eq!(commits["first_epoch"], refused);
    assert_eq!(commits["last_epoch"], refused);
    let epochs: Vec<u64> = page["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| epoch_of(item["bytes"].as_str().unwrap()))
        .collect();
    assert_eq!(epochs, due(refused), "Bob has every Commit");

    // A mark of his own beside it: each list has its own place and its own acknowledgement.
    {
        let hub = l.provider.lock().unwrap();
        hub.note_missed(BOB, ROOM, Missed::default(), NOW).unwrap();
    }
    let ack = |body: Value| {
        let request = signed(&l.key, "inboxAck", BOB, &body.to_string());
        call(&l.router, request)
    };
    let nothing = json!({"welcomes": 0, "messages": 0, "missed": 0, "missed_elsewhere": 0});
    let answers = |list: &str| {
        let mut answer = nothing.clone();
        answer[list] = json!(1);
        (StatusCode::OK, answer)
    };
    assert_eq!(
        ack(json!({"missed_up_to": i64::MAX})).await,
        answers("missed"),
        "PLANT-ACK-TAKES-BOTH"
    );
    let (_, page) = fetch(json!({})).await;
    assert_eq!(page["missed"], json!([]));
    assert_eq!(page["missed_elsewhere"].as_array().unwrap().len(), 1);
    assert_eq!(
        ack(json!({"missed_elsewhere_up_to": i64::MAX})).await,
        answers("missed_elsewhere"),
    );
    let (_, page) = fetch(json!({})).await;
    assert_eq!(page["missed_elsewhere"], json!([]));
    assert_eq!(page["messages"].as_array().unwrap().len(), 3);
}

/// The same on the event stream: an event of a kind of its own, whose words are in a field of its own, so a reader that
/// knows only its user's own marks finds none in it. Revert check: PLANT-ELSEWHERE-AS-OWN.
#[test]
fn the_stream_says_it_in_a_kind_of_its_own() {
    let hub = Provider::in_memory(DOMAIN).unwrap().with_event_delivery();
    let refused = a_room_another_provider_drops_out_of(&hub);
    let (events, _) = hub.store.fetch_events(0, 5_000, usize::MAX).unwrap();
    let bobs: Vec<Event> = events
        .into_iter()
        .map(Event::from)
        .filter(|event| event.user == BOB)
        .collect();
    let kind = |kind: EventKind| bobs.iter().filter(move |event| event.kind == kind);
    assert_eq!(kind(EventKind::Missed).count(), 0, "PLANT-ELSEWHERE-AS-OWN");
    let marks: Vec<Value> = kind(EventKind::MissedElsewhere)
        .map(|event| serde_json::to_value(event).unwrap())
        .collect();
    assert_eq!(marks.len(), 1);
    assert_eq!(marks[0]["kind"], "missed_elsewhere");
    assert!(marks[0].get("missed").is_none(), "{}", marks[0]);
    let said = &marks[0]["missed_elsewhere"];
    assert_eq!(said["provider"], REFUSING);
    let commits: MissedCommits = serde_json::from_value(said["missed"]["commits"].clone()).unwrap();
    assert_eq!(
        (commits.first_epoch, commits.last_epoch),
        (refused, refused)
    );
    let epochs: Vec<u64> = kind(EventKind::Message)
        .map(|event| epoch_of(event.bytes.as_deref().unwrap()))
        .collect();
    assert_eq!(epochs, due(refused), "Bob has every Commit");
}
