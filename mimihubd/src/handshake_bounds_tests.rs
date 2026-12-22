//! What the hub takes at the door it hands out: one size for a Commit, a Welcome and a proposal at the door and in every
//! queue, and a count of their own, per user and room, that no application message uses up. A Commit the room took and a
//! member's queue refused leaves that member unable to read the room from then on. Each rule runs in both ways of
//! delivery, the per-user queues and the event stream.

use mimi_core::protocol_wire::HandshakeBundle;

use crate::didwebvh_fixtures::{group_with, Change};
use crate::mls_fixtures::Member;
use crate::room_tree::PARTICIPANT_LIST_COMPONENT;
use crate::store::{
    Carried, HubAcceptance, QueueKind, QueueRefused, MAX_HANDSHAKE_BYTES, MAX_ITEM_BYTES,
    MAX_QUEUE_HANDSHAKES, MAX_QUEUE_HANDSHAKE_BYTES, MAX_QUEUE_MESSAGES,
};
use crate::update_fixtures::{adds, answer, list, request, taken, ALICE, BOB, DOMAIN, NOW, ROOM};
use crate::{Provider, UpdateRefusal};

const OTHER_ROOM: &str = "mimi://hub.example/r/other";
/// A component no rule of the hub reads, for filling a message to a size.
const FILLER: u16 = 0x8fff;

/// A hub of each way of delivery, with the name a failure calls it by.
fn hubs() -> [(&'static str, Provider); 2] {
    let hub = || Provider::in_memory(DOMAIN).unwrap();
    [
        ("queues", hub()),
        ("event stream", hub().with_event_delivery()),
    ]
}

/// The Commit and the Welcome of an `update` request.
fn opened(request: &[u8], hub: &Provider) -> (Vec<u8>, Option<Vec<u8>>) {
    match HandshakeBundle::decode(request, hub.accepted_suites()).unwrap() {
        HandshakeBundle::Commit {
            proposal_or_commit,
            welcome,
            ..
        } => (proposal_or_commit, welcome),
        _ => panic!("the request is a Commit"),
    }
}

/// The messages that wait for Bob, oldest first.
fn waiting(hub: &Provider) -> Vec<Vec<u8>> {
    if hub.delivers_events() {
        let (events, _) = hub.store.fetch_events(0, 5_000, usize::MAX).unwrap();
        return events
            .into_iter()
            .filter(|event| event.kind == mimihubd_api::wire::EventKind::Message)
            .map(|event| event.bytes.unwrap())
            .collect();
    }
    hub.store
        .peek_queue(QueueKind::Messages, &[BOB], 0, 5_000)
        .unwrap()
        .into_iter()
        .map(|item| item.bytes)
        .collect()
}

/// Queue `messages` of `room` for Bob as `carried`; whether the queue took them.
fn queue(hub: &Provider, room: &str, carried: Carried, messages: &[&[u8]]) -> bool {
    let acceptance = HubAcceptance {
        carried,
        ..HubAcceptance::default()
    };
    match hub
        .store
        .enqueue_accepted_messages(BOB, Some(room), messages, acceptance, NOW)
    {
        Ok(()) => true,
        Err(error) => {
            assert!(
                error.downcast_ref::<QueueRefused>().is_some(),
                "a bound refuses, not the store: {error}"
            );
            false
        }
    }
}

/// A Commit that adds many people is larger than an application message may be, and the member here gets it as it came.
/// Revert check: hold a queued Commit to `MAX_ITEM_BYTES` (PLANT-COMMIT-SKIPPED-FOR-SIZE).
#[test]
fn a_commit_larger_than_a_message_reaches_the_member_here() {
    let alice = Member::new(ALICE);
    let mut group = group_with(
        &alice,
        ROOM.as_bytes(),
        &[(PARTICIPANT_LIST_COMPONENT, list(&[ALICE]))],
    );
    let bobs = Member::new(BOB).key_package();
    let first = adds(&alice, &mut group, vec![bobs], &[ALICE], &[BOB]);
    let names: Vec<String> = (0..250)
        .map(|n| format!("mimi://c.example/u/member-{n}"))
        .collect();
    let added: Vec<&str> = names.iter().map(String::as_str).collect();
    let packages = added
        .iter()
        .map(|user| Member::new(user).key_package())
        .collect();
    let many = adds(&alice, &mut group, packages, &[ALICE, BOB], &added);
    for (name, hub) in hubs() {
        let (commit, _) = opened(&many, &hub);
        assert!(
            commit.len() > MAX_ITEM_BYTES,
            "the Commit is large enough to show it: {}",
            commit.len()
        );
        assert!(
            taken(&hub, &first),
            "{name}: the hub takes the first Commit"
        );
        let before = waiting(&hub).len();
        assert!(taken(&hub, &many), "{name}: the hub takes the large Commit");
        assert!(
            waiting(&hub)[before..] == [commit],
            "{name}: PLANT-COMMIT-SKIPPED-FOR-SIZE: Bob gets the Commit the room took"
        );
    }
}

/// The door and the queues have one bound: a Commit or a Welcome one byte past it is refused at the door, saying so, and
/// nothing of the request stays; one at the bound is not refused for its size. Revert check: ask the door for no size
/// (PLANT-DOOR-WIDER-THAN-QUEUE).
#[test]
fn a_commit_or_a_welcome_no_queue_takes_is_refused_at_the_door() {
    const COMMIT: UpdateRefusal =
        UpdateRefusal::Limit("the commit is larger than this hub hands out");
    const WELCOME: UpdateRefusal =
        UpdateRefusal::Limit("the welcome is larger than this hub hands out");
    let fresh = || Provider::in_memory(DOMAIN).unwrap();
    // A request that carries `update` bytes of filler and leaves `after` in the group, with the length of its Commit and
    // of its Welcome as the hub hands it out.
    let made = |update: usize, after: usize| {
        let alice = Member::new(ALICE);
        let mut group = group_with(
            &alice,
            ROOM.as_bytes(),
            &[(PARTICIPANT_LIST_COMPONENT, list(&[ALICE]))],
        );
        let request = request(
            &alice,
            &mut group,
            Change {
                key_packages: vec![Member::new(BOB).key_package()],
                updates: vec![(FILLER, vec![7; update], vec![7; after])],
                ..Change::default()
            },
        );
        let (commit, welcome) = opened(&request, &fresh());
        let welcome = welcome.unwrap().len() + crate::fanout::WELCOME_ENVELOPE_BYTES;
        (request, commit.len(), welcome)
    };
    // Lengths of this order are all written in four bytes, so what is not filler is the same for each of them.
    let near = MAX_HANDSHAKE_BYTES - 64 * 1024;
    let commit_filler = MAX_HANDSHAKE_BYTES - (made(near, 1).1 - near);
    let welcome_filler = MAX_HANDSHAKE_BYTES - (made(1, near).2 - near);
    let cases = [
        (
            made(commit_filler, 1),
            made(commit_filler + 1, 1),
            Err(COMMIT),
        ),
        (
            made(1, welcome_filler),
            made(1, welcome_filler + 1),
            Err(WELCOME),
        ),
    ];
    for (at_the_bound, one_more, refusal) in cases {
        assert_eq!(at_the_bound.1.max(at_the_bound.2), MAX_HANDSHAKE_BYTES);
        let answered = answer(&fresh(), &at_the_bound.0);
        assert!(
            !matches!(answered, Err(UpdateRefusal::Limit(_))),
            "a request at the bound is not refused for its size: {answered:?}"
        );
        assert_eq!(one_more.1.max(one_more.2), MAX_HANDSHAKE_BYTES + 1);
        let hub = fresh();
        assert_eq!(
            answer(&hub, &one_more.0),
            refusal,
            "PLANT-DOOR-WIDER-THAN-QUEUE"
        );
        assert!(hub.store.list_participant_rows(ROOM).unwrap().is_empty());
        assert!(waiting(&hub).is_empty());
    }
}

/// A queue takes a Commit at the bound and none past it, and holds an application message to its own, smaller one.
#[test]
fn each_kind_of_message_has_its_size() {
    let largest = vec![1u8; MAX_HANDSHAKE_BYTES + 1];
    let commit = &largest[..MAX_HANDSHAKE_BYTES];
    let message = &largest[..MAX_ITEM_BYTES];
    let over = &largest[..=MAX_ITEM_BYTES];
    for (name, hub) in hubs() {
        for (carried, bytes, takes) in [
            (Carried::Handshake, commit, true),
            (Carried::Handshake, &largest[..], false),
            (Carried::Application, message, true),
            (Carried::Application, over, false),
        ] {
            assert_eq!(
                queue(&hub, ROOM, carried, &[bytes]),
                takes,
                "{name}: {carried:?} of {} bytes",
                bytes.len()
            );
        }
        assert!(waiting(&hub) == [commit, message], "{name}");
    }
}

/// A member who is away while a room chats still gets the room's next Commit, and a room's Commits leave the member's
/// messages their own places. Revert check: count the two together (PLANT-CHAT-COSTS-A-COMMIT).
#[test]
fn a_full_message_queue_still_takes_a_commit() {
    let chat = vec![&b"message"[..]; usize::try_from(MAX_QUEUE_MESSAGES).unwrap()];
    for (name, hub) in hubs() {
        assert!(
            queue(&hub, ROOM, Carried::Handshake, &[&b"commit"[..]; 3]),
            "{name}"
        );
        assert!(
            queue(&hub, ROOM, Carried::Application, &chat),
            "{name}: PLANT-CHAT-COSTS-A-COMMIT: Commits take no message's place"
        );
        assert!(
            !queue(&hub, ROOM, Carried::Application, &chat[..1]),
            "{name}: the message queue is full"
        );
        assert!(
            queue(&hub, ROOM, Carried::Handshake, &[b"commit"]),
            "{name}: PLANT-CHAT-COSTS-A-COMMIT: a full message queue takes the Commit"
        );
    }
}

/// Commits are bounded per user and room, in number and in bytes, and a room at its bound costs the member no other
/// room's Commit. Revert check: count a user's Commits of every room together (PLANT-ONE-ROOM-COSTS-ANOTHER).
#[test]
fn a_rooms_waiting_commits_are_bounded_and_cost_no_other_room() {
    let largest = vec![1u8; MAX_HANDSHAKE_BYTES];
    let by_number = vec![&b"commit"[..]; usize::try_from(MAX_QUEUE_HANDSHAKES).unwrap()];
    let fit = usize::try_from(MAX_QUEUE_HANDSHAKE_BYTES).unwrap() / MAX_HANDSHAKE_BYTES;
    let by_bytes = vec![&largest[..]; fit];
    for commits in [by_number, by_bytes] {
        for (name, hub) in hubs() {
            assert!(queue(&hub, ROOM, Carried::Handshake, &commits), "{name}");
            assert!(
                !queue(&hub, ROOM, Carried::Handshake, &[b"one more"]),
                "{name}: the room is at its bound"
            );
            assert!(
                queue(&hub, OTHER_ROOM, Carried::Handshake, &commits),
                "{name}: PLANT-ONE-ROOM-COSTS-ANOTHER"
            );
        }
    }
}

/// An inbox answer stays a few megabytes: it stops at its byte bound and says more wait, and the next read goes on where
/// it stopped. Revert check: bound the page by its items alone (PLANT-INBOX-PAGE-BY-ITEMS).
#[test]
fn an_inbox_page_is_bounded_in_bytes() {
    let [(_, hub), _] = hubs();
    let largest = vec![1u8; MAX_HANDSHAKE_BYTES];
    assert!(queue(&hub, ROOM, Carried::Handshake, &[&largest[..]; 6]));
    let first = hub.lane_inbox(BOB, 0, 0, None, 100).unwrap();
    assert_eq!(
        (first.messages.len(), first.more),
        (4, true),
        "PLANT-INBOX-PAGE-BY-ITEMS"
    );
    let second = hub
        .lane_inbox(BOB, 0, first.messages[3].id, None, 100)
        .unwrap();
    assert_eq!((second.messages.len(), second.more), (2, false));
}
