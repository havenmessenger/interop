//! What a user is told when the hub could not hand them what a room took: that they are told, what the mark says, that no
//! acknowledgement takes one away unread, and that they stay few. Each rule runs in both ways of delivery, the per-user
//! inbox and the event stream.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use mimi_core::protocol_wire::{FanoutMessage, HandshakeBundle};
use mimihubd_api::wire::{EventKind, Missed, MissedCommits, MissedElsewhere};
use openmls::prelude::tls_codec::Serialize as _;
use openmls::prelude::MlsGroup;
use sha2::{Digest as _, Sha256};

use crate::didwebvh_fixtures::group_with;
use crate::mls_fixtures::Member;
use crate::room_tree::PARTICIPANT_LIST_COMPONENT;
use crate::store::{
    Carried, HubAcceptance, MAX_HANDSHAKE_BYTES, MAX_QUEUE_HANDSHAKES, MAX_QUEUE_HANDSHAKE_BYTES,
    MAX_QUEUE_MESSAGES, MAX_QUEUE_WELCOMES,
};
use crate::update_fixtures::{adds, answer, list, taken, ALICE, BOB, CAROL, DOMAIN, NOW, ROOM};
use crate::{Provider, UpdateRefusal};

const DAVE: &str = "mimi://hub.example/u/dave";
const OTHER_ROOM: &str = "mimi://hub.example/r/other";
/// A room another hub hosts.
const FOLLOWED: &str = "mimi://member.example/r/room";

/// A hub of each way of delivery, with the name a failure calls it by.
fn hubs() -> [(&'static str, Provider); 2] {
    let hub = || Provider::in_memory(DOMAIN).unwrap();
    [
        ("inbox", hub()),
        ("event stream", hub().with_event_delivery()),
    ]
}

/// The marks that wait for `user`, oldest first: each one's number, room and words.
fn marks(hub: &Provider, user: &str) -> Vec<(i64, String, Missed)> {
    if hub.delivers_events() {
        let (events, _) = hub.store.fetch_events(0, 5_000, usize::MAX).unwrap();
        return events
            .into_iter()
            .filter(|event| event.kind == EventKind::Missed && event.user == user)
            .map(|event| (event.seq, event.room.unwrap(), event.missed.unwrap()))
            .collect();
    }
    hub.lane_inbox(user, 0, 0, Some(0), 256)
        .unwrap()
        .missed
        .into_iter()
        .map(|mark| (mark.id, mark.room, mark.missed))
        .collect()
}

/// What `user`'s marks say.
fn said(hub: &Provider, user: &str) -> Vec<Missed> {
    marks(hub, user)
        .into_iter()
        .map(|(_, _, said)| said)
        .collect()
}

/// The marks of other providers that wait for `user`, oldest first.
fn elsewhere(hub: &Provider, user: &str) -> Vec<MissedElsewhere> {
    if hub.delivers_events() {
        let (events, _) = hub.store.fetch_events(0, 5_000, usize::MAX).unwrap();
        return events
            .into_iter()
            .filter(|event| event.kind == EventKind::MissedElsewhere && event.user == user)
            .map(|event| event.missed_elsewhere.unwrap())
            .collect();
    }
    let (marks, _) = hub.lane_missed_elsewhere(user, 0, 256).unwrap();
    marks.into_iter().map(|mark| mark.missed).collect()
}

/// Acknowledge the user's own marks up to `up_to`, as a client that read them does.
fn acknowledge(hub: &Provider, user: &str, up_to: i64) {
    if hub.delivers_events() {
        hub.events_ack(up_to).unwrap().unwrap();
    } else {
        hub.lane_ack(user, 0, 0, up_to).unwrap();
    }
}

/// The messages that wait for `user`, by their bytes.
fn messages(hub: &Provider, user: &str) -> Vec<Vec<u8>> {
    if hub.delivers_events() {
        let (events, _) = hub.store.fetch_events(0, 5_000, usize::MAX).unwrap();
        return events
            .into_iter()
            .filter(|event| event.kind == EventKind::Message && event.user == user)
            .map(|event| event.bytes.unwrap())
            .collect();
    }
    hub.store
        .queue_page(
            crate::store::QueueKind::Messages,
            &[user],
            0,
            5_000,
            usize::MAX,
        )
        .unwrap()
        .0
        .into_iter()
        .map(|item| item.bytes)
        .collect()
}

fn fill(hub: &Provider, user: &str, carried: Carried, items: &[&[u8]]) {
    let acceptance = HubAcceptance {
        carried,
        ..HubAcceptance::default()
    };
    hub.store
        .enqueue_accepted_messages(user, Some(ROOM), items, acceptance, NOW)
        .unwrap();
}

/// A missed Commit of `epoch`, as a mark says it, with a digest of its own.
fn commit_at(epoch: u64) -> Missed {
    Missed {
        commits: Some(MissedCommits {
            first_epoch: epoch,
            last_epoch: epoch,
            last_digest: format!("digest-{epoch}"),
        }),
        ..Missed::default()
    }
}

fn commits(first_epoch: u64, last_epoch: u64) -> Missed {
    Missed {
        commits: Some(MissedCommits {
            first_epoch,
            last_epoch,
            last_digest: format!("digest-{last_epoch}"),
        }),
        ..Missed::default()
    }
}

fn miss(hub: &Provider, missed: &Missed) {
    hub.note_missed(BOB, ROOM, missed.clone(), NOW).unwrap();
}

/// The Commit of an `update` request.
fn commit_of(hub: &Provider, request: &[u8]) -> Vec<u8> {
    match HandshakeBundle::decode(request, hub.accepted_suites()).unwrap() {
        HandshakeBundle::Commit {
            proposal_or_commit, ..
        } => proposal_or_commit,
        _ => panic!("the request is a Commit"),
    }
}

/// The mark for having missed exactly `commit`, sent in `epoch`.
fn mark_of(commit: &[u8], epoch: u64) -> Missed {
    Missed {
        commits: Some(MissedCommits {
            first_epoch: epoch,
            last_epoch: epoch,
            last_digest: STANDARD.encode(Sha256::digest(commit)),
        }),
        ..Missed::default()
    }
}

/// Alice's group for the room, with only her in it.
fn alices_group(alice: &Member) -> MlsGroup {
    group_with(
        alice,
        ROOM.as_bytes(),
        &[(PARTICIPANT_LIST_COMPONENT, list(&[ALICE]))],
    )
}

/// `user`'s KeyPackage, published at each of `hubs` and served to Alice for the room.
fn published(hubs: &[(&str, Provider)], user: &str, room: &str) -> openmls::prelude::KeyPackage {
    let package = Member::new(user).key_package();
    let name = user.rsplit_once('/').unwrap().1;
    for (_, hub) in hubs {
        hub.publish_key_package(name, &package.tls_serialize_detached().unwrap(), NOW)
            .unwrap();
        hub.serve_with_consent(ALICE, name, Some(room), NOW)
            .unwrap();
    }
    package
}

fn fill_welcomes(hub: &Provider, user: &str) {
    for n in 0..MAX_QUEUE_WELCOMES {
        hub.store
            .enqueue_welcome(user, format!("old-{n}").as_bytes(), NOW)
            .unwrap();
    }
}

/// A Commit the room took and a member's queue refused is said to that member, by its epoch and its digest, whether the
/// queue is full by number or by bytes alone, and after every copy the others get. Revert check: skip the member without
/// a mark (PLANT-MISSED-SILENTLY); mark before the copies are queued (PLANT-MARK-BEFORE-COPIES).
#[test]
fn a_member_whose_queue_refuses_a_commit_is_told_which_one() {
    let largest = vec![1u8; MAX_HANDSHAKE_BYTES];
    let by_number = vec![&b"commit"[..]; usize::try_from(MAX_QUEUE_HANDSHAKES).unwrap()];
    let by_bytes = vec![
        &largest[..];
        usize::try_from(MAX_QUEUE_HANDSHAKE_BYTES).unwrap() / MAX_HANDSHAKE_BYTES
    ];
    assert!(by_bytes.len() < by_number.len() / 2, "full by bytes alone");
    let alice = Member::new(ALICE);
    let mut group = alices_group(&alice);
    let packages = [BOB, DAVE].map(|user| Member::new(user).key_package());
    let first = adds(&alice, &mut group, packages.into(), &[ALICE], &[BOB, DAVE]);
    let epoch = group.epoch().as_u64();
    let carols = Member::new(CAROL).key_package();
    let second = adds(
        &alice,
        &mut group,
        vec![carols],
        &[ALICE, BOB, DAVE],
        &[CAROL],
    );
    for full in [by_number, by_bytes] {
        for (name, hub) in hubs() {
            assert!(
                taken(&hub, &first),
                "{name}: the hub takes the first Commit"
            );
            fill(&hub, BOB, Carried::Handshake, &full);
            let commit = commit_of(&hub, &second);
            assert!(taken(&hub, &second), "{name}: the hub takes the Commit");
            assert!(!messages(&hub, BOB).contains(&commit), "{name}");
            assert!(messages(&hub, DAVE).contains(&commit), "{name}");
            assert_eq!(
                said(&hub, BOB),
                [mark_of(&commit, epoch)],
                "{name}: PLANT-MISSED-SILENTLY: Bob is told which Commit he misses"
            );
            assert!(said(&hub, DAVE).is_empty(), "{name}: Dave misses nothing");
            if hub.delivers_events() {
                let (events, _) = hub.store.fetch_events(0, 5_000, usize::MAX).unwrap();
                let last = events.last().map(|event| event.kind);
                assert_eq!(
                    last,
                    Some(EventKind::Missed),
                    "PLANT-MARK-BEFORE-COPIES: the mark comes after Dave's copy"
                );
            }
        }
    }
}

/// A message missed is said too, and a Commit missed after it is named by the same marks. Revert check: mark only
/// Commits (PLANT-MISSED-SILENTLY).
#[test]
fn a_missed_message_is_said_and_a_later_commit_is_named() {
    for (name, hub) in hubs() {
        hub.add_participant(ROOM, ALICE, NOW).unwrap();
        hub.add_participant(ROOM, BOB, NOW).unwrap();
        let chat = vec![&b"chat"[..]; usize::try_from(MAX_QUEUE_MESSAGES).unwrap()];
        fill(&hub, BOB, Carried::Application, &chat);
        for _ in 0..3 {
            hub.fan_out_application(ROOM, ALICE, b"hello", None, NOW)
                .unwrap();
        }
        assert_eq!(
            said(&hub, BOB),
            [Missed::default(), Missed::default()],
            "{name}: PLANT-MISSED-SILENTLY"
        );
        miss(&hub, &commit_at(7));
        assert_eq!(said(&hub, BOB), [Missed::default(), commit_at(7)], "{name}");
    }
}

/// A page fetched before a miss and acknowledged after it does not take the miss away, however many misses come between.
/// Revert check: fold a miss into the last mark where it stands (PLANT-MARK-FOLDED-IN-PLACE).
#[test]
fn an_acknowledgement_never_takes_a_miss_it_did_not_see() {
    for before in 0..3u64 {
        for between in 1..4u64 {
            for (name, hub) in hubs() {
                for epoch in 0..before {
                    miss(&hub, &commit_at(epoch));
                }
                let page = marks(&hub, BOB);
                for epoch in 10..10 + between {
                    miss(&hub, &commit_at(epoch));
                }
                if let Some((last, ..)) = page.last() {
                    acknowledge(&hub, BOB, *last);
                }
                let left = said(&hub, BOB);
                let highest = left
                    .iter()
                    .filter_map(|mark| mark.commits.as_ref())
                    .map(|commits| commits.last_epoch)
                    .max();
                let lowest = left
                    .iter()
                    .filter_map(|mark| mark.commits.as_ref())
                    .map(|commits| commits.first_epoch)
                    .min();
                let context = format!("{name}, {before} read and {between} missed since: {left:?}");
                assert_eq!(
                    highest,
                    Some(9 + between),
                    "PLANT-MARK-FOLDED-IN-PLACE: {context}"
                );
                assert!(lowest <= Some(10), "{context}");
            }
        }
    }
}

/// However much a user misses of a room, two marks say it: the first miss stays where it was, and the second mark holds
/// the lowest and the highest epoch of the rest, with the highest one's digest. Another room, and another provider's
/// miss, are marks of their own. Revert check: write a mark for each miss (PLANT-A-MARK-EACH).
#[test]
fn two_marks_hold_everything_missed_of_a_room() {
    for (name, hub) in hubs() {
        for epoch in [3, 5, 12, 8] {
            miss(&hub, &commit_at(epoch));
        }
        assert_eq!(
            said(&hub, BOB),
            [commit_at(3), commits(5, 12)],
            "{name}: PLANT-A-MARK-EACH"
        );
        let first = marks(&hub, BOB)[0].0;
        for _ in 0..50 {
            miss(&hub, &Missed::default());
        }
        let held = marks(&hub, BOB);
        assert_eq!(held.len(), 2, "{name}: PLANT-A-MARK-EACH");
        assert_eq!(
            held[0].0, first,
            "{name}: the first mark stays where it was"
        );
        assert_eq!(
            held[1].2,
            commits(5, 12),
            "{name}: a message folded in takes nothing away"
        );

        hub.note_missed(BOB, OTHER_ROOM, commit_at(1), NOW).unwrap();
        let theirs = |provider: &str, missed: Missed| MissedElsewhere {
            provider: provider.into(),
            missed,
        };
        for (provider, epoch) in [
            ("c.example", 4),
            ("d.example", 4),
            ("c.example", 5),
            ("c.example", 9),
        ] {
            let missed = theirs(provider, commit_at(epoch));
            hub.note_missed_elsewhere(BOB, ROOM, missed, NOW).unwrap();
        }
        assert_eq!(
            elsewhere(&hub, BOB),
            [
                theirs("c.example", commit_at(4)),
                theirs("d.example", commit_at(4)),
                theirs("c.example", commits(5, 9)),
            ],
            "{name}: two for each provider"
        );
        let held = marks(&hub, BOB);
        assert_eq!(held.len(), 3, "{name}: none of theirs is among Bob's own");
        assert_eq!(held[1].2, commits(5, 12), "{name}");
        assert_eq!(held[2].1, OTHER_ROOM, "{name}");
        acknowledge(&hub, BOB, held[2].0);
        assert!(marks(&hub, BOB).is_empty(), "{name}: read and acknowledged");
    }
}

/// A client that does not know marks never acknowledges them: they stay at two, its messages go as before, and it is
/// not told that more wait. One that names its place in them is. Revert check: count the marks in `more` for every
/// reader (PLANT-OLD-CLIENT-ASKS-FOR-EVER).
#[test]
fn a_client_that_does_not_know_marks_is_not_held_up_by_them() {
    let [(_, hub), _] = hubs();
    for epoch in 0..20 {
        miss(&hub, &commit_at(epoch));
    }
    fill(&hub, BOB, Carried::Application, &[b"hello"]);
    let page = hub.lane_inbox(BOB, 0, 0, None, 1).unwrap();
    assert_eq!(page.messages.len(), 1);
    assert!(!page.more, "PLANT-OLD-CLIENT-ASKS-FOR-EVER");
    assert_eq!(
        hub.lane_ack(BOB, 0, page.messages[0].id, 0).unwrap(),
        (0, 1, 0)
    );
    let page = hub
        .lane_inbox(BOB, 0, page.messages[0].id, None, 1)
        .unwrap();
    assert!(page.messages.is_empty() && !page.more);
    assert_eq!(marks(&hub, BOB).len(), 2, "bounded, whoever reads them");

    let page = hub.lane_inbox(BOB, 0, 0, Some(0), 1).unwrap();
    assert_eq!((page.missed.len(), page.more), (1, true));
    let page = hub
        .lane_inbox(BOB, 0, 0, Some(page.missed[0].id), 1)
        .unwrap();
    assert_eq!((page.missed.len(), page.more), (1, false));
    assert_eq!(
        hub.lane_ack(BOB, 0, 0, page.missed[0].id).unwrap(),
        (0, 0, 2)
    );
}

/// A Commit that adds a user of this hub whose Welcome queue is full is refused whole, saying why, and the same Commit is
/// taken once there is room. Revert check: skip the Welcome and take the Commit (PLANT-LEAF-WITHOUT-WELCOME).
#[test]
fn a_commit_whose_welcome_has_no_room_is_refused_whole() {
    let hubs = hubs();
    let bobs = published(&hubs, BOB, ROOM);
    let alice = Member::new(ALICE);
    let mut group = alices_group(&alice);
    let first = adds(&alice, &mut group, vec![bobs], &[ALICE], &[BOB]);
    for (name, hub) in hubs {
        fill_welcomes(&hub, "bob");
        assert_eq!(
            answer(&hub, &first),
            Err(UpdateRefusal::Limit(
                "a user this Commit adds has no room for their Welcome"
            )),
            "{name}: PLANT-LEAF-WITHOUT-WELCOME"
        );
        assert!(
            !hub.list_participants(ROOM)
                .unwrap()
                .iter()
                .any(|(user, _)| user == BOB),
            "{name}: the room has not changed"
        );
        assert!(
            messages(&hub, BOB).is_empty() && said(&hub, BOB).is_empty(),
            "{name}"
        );
        if hub.delivers_events() {
            let last = hub.events_cursor().unwrap().last_seq;
            hub.events_ack(last).unwrap().unwrap();
        } else {
            hub.lane_ack(BOB, i64::MAX, 0, 0).unwrap();
        }
        assert!(taken(&hub, &first), "{name}: the same Commit, with room");
    }
}

/// In a room another hub hosts the Commit stands whatever this hub does, so a user whose Welcome queue is full is told
/// they missed it. Revert check: skip them without a mark (PLANT-WELCOME-MISSED-SILENTLY).
#[test]
fn a_user_whose_queue_refuses_a_followed_rooms_welcome_is_told() {
    let hubs = hubs();
    let bobs = published(&hubs, BOB, FOLLOWED);
    let alice = Member::new(ALICE);
    let mut group = alice.create_group(b"room");
    let (_, welcome, _) = group
        .add_members(&alice.provider, &alice.signer, &[bobs])
        .unwrap();
    let welcome = welcome.tls_serialize_detached().unwrap();
    for (name, hub) in hubs {
        fill_welcomes(&hub, "bob");
        let users = hub
            .deliver_notified_welcome_to(FOLLOWED, &welcome, NOW)
            .unwrap();
        assert!(users.is_empty(), "{name}");
        let held = marks(&hub, BOB);
        assert_eq!(held.len(), 1, "{name}: PLANT-WELCOME-MISSED-SILENTLY");
        assert_eq!(held[0].1, FOLLOWED, "{name}");
        assert!(held[0].2.welcome && held[0].2.commits.is_none(), "{name}");
    }
}

/// What another provider refuses for good is said to every participant of the room here, with that provider's name, and
/// to no one elsewhere; an application message is only dropped. Revert check: drop the row and tell no one
/// (PLANT-REFUSED-COMMIT-DROPPED).
#[test]
fn a_commit_another_provider_refuses_is_said_to_the_room_here() {
    let alice = Member::new(ALICE);
    let mut group = alices_group(&alice);
    let epoch = group.epoch().as_u64();
    let carols = Member::new(CAROL).key_package();
    let request = adds(&alice, &mut group, vec![carols], &[ALICE], &[CAROL]);
    let chat = alice
        .create_group(b"room")
        .create_message(&alice.provider, &alice.signer, b"hello")
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    for (name, hub) in hubs() {
        for user in [ALICE, BOB, DAVE, CAROL] {
            hub.add_participant(ROOM, user, NOW).unwrap();
        }
        let commit = commit_of(&hub, &request);
        for (fanout, told) in [
            (FanoutMessage::application(NOW, &chat), false),
            (FanoutMessage::commit(NOW, &commit), true),
        ] {
            hub.store
                .enqueue_fanout(ROOM, "c.example", &fanout.encode().unwrap(), NOW)
                .unwrap();
            let row = hub.store.due_outbox_heads(u64::MAX, &[]).unwrap().remove(0);
            hub.drop_refused_fanout(&row, NOW).unwrap();
            assert!(hub
                .store
                .due_outbox_heads(u64::MAX, &[])
                .unwrap()
                .is_empty());
            let expected = if told {
                vec![MissedElsewhere {
                    provider: "c.example".into(),
                    missed: mark_of(&commit, epoch),
                }]
            } else {
                Vec::new()
            };
            for user in [BOB, DAVE] {
                assert_eq!(
                    elsewhere(&hub, user),
                    expected,
                    "{name}: PLANT-REFUSED-COMMIT-DROPPED"
                );
                assert!(said(&hub, user).is_empty(), "{name}: they miss nothing");
            }
            assert_eq!(hub.store.pending_events_for(CAROL).unwrap(), 0, "{name}");
            let (carols, _) = hub.store.missed_elsewhere_page(CAROL, 0, 10).unwrap();
            assert!(carols.is_empty(), "{name}: she is not a user of this hub");
        }
    }
}

/// A queue the operator drops is said to every participant of the room here as one mark, with all its Commits, however
/// the operator writes the provider's name; a queue of application messages is only dropped. Revert check: drop the rows
/// and tell no one (PLANT-OPERATOR-DROPS-SILENTLY).
#[test]
fn a_queue_the_operator_drops_is_said_to_the_room_here() {
    let alice = Member::new(ALICE);
    let mut group = alices_group(&alice);
    let epoch = group.epoch().as_u64();
    let [bobs, daves] = [BOB, DAVE].map(|user| Member::new(user).key_package());
    let first = adds(&alice, &mut group, vec![bobs], &[ALICE], &[BOB]);
    let second = adds(&alice, &mut group, vec![daves], &[ALICE, BOB], &[DAVE]);
    let chat = alice
        .create_group(b"room")
        .create_message(&alice.provider, &alice.signer, b"hello")
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    for (name, hub) in hubs() {
        for user in [ALICE, BOB, DAVE, CAROL] {
            hub.add_participant(ROOM, user, NOW).unwrap();
        }
        let queue = |fanout: FanoutMessage| {
            hub.store
                .enqueue_fanout(ROOM, "c.example", &fanout.encode().unwrap(), NOW)
                .unwrap();
        };
        queue(FanoutMessage::application(NOW, &chat));
        assert_eq!(hub.drop_outbox(ROOM, "c.example", NOW).unwrap(), 1);
        assert!(elsewhere(&hub, BOB).is_empty(), "{name}: only dropped");

        let [first, second] = [&first, &second].map(|request| commit_of(&hub, request));
        queue(FanoutMessage::commit(NOW, &first));
        queue(FanoutMessage::commit(NOW, &second));
        queue(FanoutMessage::application(NOW, &chat));
        assert_eq!(hub.drop_outbox(ROOM, "C.example.", NOW).unwrap(), 3);
        assert!(hub.store.outbox_queues().unwrap().is_empty(), "{name}");
        let expected = [MissedElsewhere {
            provider: "c.example".into(),
            missed: mark_of(&first, epoch).and(mark_of(&second, epoch + 1)),
        }];
        for user in [BOB, DAVE] {
            assert_eq!(
                elsewhere(&hub, user),
                expected,
                "{name}: PLANT-OPERATOR-DROPS-SILENTLY"
            );
            assert!(said(&hub, user).is_empty(), "{name}: they miss nothing");
        }
    }
}

/// What waits for a user waits until they acknowledge it: a sweep years later leaves their Commit and their Welcome in
/// place. Revert check: sweep the queues by age (PLANT-SWEEP-TAKES-A-COMMIT).
#[test]
fn a_sweep_leaves_what_waits_for_a_user() {
    let hubs = hubs();
    let bobs = published(&hubs, BOB, ROOM);
    let daves = published(&hubs, DAVE, ROOM);
    let alice = Member::new(ALICE);
    let mut group = alices_group(&alice);
    let first = adds(&alice, &mut group, vec![bobs], &[ALICE], &[BOB]);
    let second = adds(&alice, &mut group, vec![daves], &[ALICE, BOB], &[DAVE]);
    for (name, hub) in hubs {
        assert!(taken(&hub, &first) && taken(&hub, &second), "{name}");
        let commit = commit_of(&hub, &second);
        let waiting = |user| hub.store.pending_events_for(user).unwrap();
        let (bobs, daves) = (waiting(BOB), waiting(DAVE));
        hub.sweep_expired(NOW + 10 * 365 * 24 * 3600).unwrap();
        assert!(
            messages(&hub, BOB).contains(&commit),
            "{name}: PLANT-SWEEP-TAKES-A-COMMIT"
        );
        assert_eq!((waiting(BOB), waiting(DAVE)), (bobs, daves), "{name}");
        if !hub.delivers_events() {
            let page = hub.lane_inbox(DAVE, 0, 0, None, 10).unwrap();
            assert_eq!(page.welcomes.len(), 1, "{name}: Dave's Welcome waits");
        }
    }
}
