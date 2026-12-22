//! An accepted request and what is handed out of it are one write. Each kind of request runs once for every table of the
//! store, with that table refusing every write. Either the request needs the table: it is refused, the store holds
//! exactly what it held before, and the same request is taken once the table takes writes again. Or it does not: it is
//! accepted, and the store holds what the request leaves behind when no table refuses. A failure that is only logged is
//! neither, so a write added later without the rule is found here, whichever table it is in.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use mimi_core::participant_list::{
    encode_participant_list_data, encode_participant_list_update, ParticipantListData,
    ParticipantListUpdate, UserRolePair,
};
use mimi_core::protocol_wire::{
    FanoutMessage, GroupInfoOption, GroupInfoRepresentation, HandshakeBundle, PROTOCOL_MLS10,
};
use openmls::prelude::tls_codec::Serialize as _;
use openmls::prelude::{KeyPackage, LeafNodeParameters, MlsGroup};
use rusqlite::types::Value;

use crate::didwebvh_fixtures::{commit_welcoming, group_with, Change};
use crate::follower::FollowedDelivery;
use crate::mls_fixtures::Member;
use crate::notify_source::VerifiedNotifySource;
use crate::peer::PeerIdentity;
use crate::room_tree::PARTICIPANT_LIST_COMPONENT;
use crate::submit::Acceptance;
use crate::Provider;

const DOMAIN: &str = "hub.example";
const NOW: u64 = 1_700_000_000;
const ROOM: &str = "mimi://hub.example/r/room";
/// The committer, a user of another provider.
const ALICE: &str = "mimi://member.example/u/alice";
/// A user of this hub.
const BOB: &str = "mimi://hub.example/u/bob";
/// A user of a third provider.
const CAROL: &str = "mimi://c.example/u/carol";

/// Columns that hold the time of the write, which differs between two runs of one request.
const TIMES: [&str; 7] = [
    "ts",
    "seen_at",
    "since",
    "served_at",
    "enqueued_at_ms",
    "next_attempt_ms",
    "accepted_ms",
];
/// Columns that hold such a time inside their bytes, or a map written in any order: compared by their length.
const BY_LENGTH: [&str; 2] = ["body", "value"];

/// The rows of every table, sorted.
type Contents = BTreeMap<String, Vec<String>>;

fn tables(db: &rusqlite::Connection) -> Vec<String> {
    db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

/// What the store holds, each row with its columns as `shown` shows them.
fn contents(db: &rusqlite::Connection, shown: impl Fn(&str, Value) -> Option<String>) -> Contents {
    tables(db)
        .into_iter()
        .map(|table| {
            let mut statement = db.prepare(&format!("SELECT * FROM \"{table}\"")).unwrap();
            let columns: Vec<String> = statement
                .column_names()
                .into_iter()
                .map(str::to_string)
                .collect();
            let mut rows: Vec<String> = statement
                .query_map([], |row| {
                    let mut cells = Vec::new();
                    for (index, column) in columns.iter().enumerate() {
                        if let Some(cell) = shown(column, row.get(index)?) {
                            cells.push(format!("{column}={cell}"));
                        }
                    }
                    Ok(cells.join(" "))
                })
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            rows.sort();
            (table, rows)
        })
        .collect()
}

/// Everything, for two looks at one store.
fn exactly(db: &rusqlite::Connection) -> Contents {
    contents(db, |_, value| Some(format!("{value:?}")))
}

/// What two stores that took the same request share.
fn apart_from_times(db: &rusqlite::Connection) -> Contents {
    contents(db, |column, value| match value {
        _ if TIMES.contains(&column) => None,
        Value::Blob(bytes) if BY_LENGTH.contains(&column) => Some(bytes.len().to_string()),
        value => Some(format!("{value:?}")),
    })
}

/// Which tables differ, for a failure's message.
fn differing(left: &Contents, right: &Contents) -> Vec<String> {
    left.keys()
        .filter(|table| left.get(*table) != right.get(*table))
        .cloned()
        .collect()
}

/// A store on disk that a test prepares once and copies for each run, removed with its copies.
struct Prepared {
    dir: PathBuf,
}

impl Prepared {
    fn new(tag: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("mimihubd-one-write-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self { dir }
    }

    fn base(&self) -> PathBuf {
        self.dir.join("base.sqlite")
    }

    /// The prepared store, opened to prepare it further.
    fn hub(&self) -> Provider {
        hub_at(&self.base())
    }

    /// A fresh copy of the prepared store: the hub on it, and a second connection to look at it with.
    fn copy(&self, tag: &str) -> (Provider, rusqlite::Connection) {
        let path = self.dir.join(format!("{tag}.sqlite"));
        std::fs::copy(self.base(), &path).unwrap();
        (hub_at(&path), rusqlite::Connection::open(&path).unwrap())
    }
}

impl Drop for Prepared {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn hub_at(path: &Path) -> Provider {
    Provider::open(DOMAIN, path.to_str().unwrap()).unwrap()
}

const WRITES: [&str; 3] = ["INSERT", "UPDATE", "DELETE"];

/// Run `request` (whether the hub took it) against `prepared` once per table, that table refusing every write, and
/// return the tables the request needs. `plant` names the rule in a failure.
fn needed_tables(
    prepared: &Prepared,
    plant: &str,
    request: impl Fn(&Provider) -> bool,
) -> BTreeSet<String> {
    let (hub, db) = prepared.copy("whole");
    assert!(request(&hub), "the request is one the hub takes");
    let whole = apart_from_times(&db);
    let mut needed = BTreeSet::new();
    for table in tables(&db) {
        let (hub, db) = prepared.copy(&table);
        for write in WRITES {
            db.execute_batch(&format!(
                "CREATE TRIGGER refuse_{write} BEFORE {write} ON \"{table}\"
                 BEGIN SELECT RAISE(ABORT, 'the disk is full'); END;"
            ))
            .unwrap();
        }
        let before = exactly(&db);
        if request(&hub) {
            let after = apart_from_times(&db);
            assert_eq!(
                after,
                whole,
                "{plant}: taken although {table} refused a write; short in {:?}",
                differing(&after, &whole)
            );
            continue;
        }
        let after = exactly(&db);
        assert_eq!(
            after,
            before,
            "{plant}: {table} refused a write, and part of the request stayed in {:?}",
            differing(&after, &before)
        );
        for write in WRITES {
            db.execute_batch(&format!("DROP TRIGGER refuse_{write};"))
                .unwrap();
        }
        assert!(
            request(&hub),
            "{plant}: the same request is not taken once {table} takes writes again"
        );
        assert_eq!(
            apart_from_times(&db),
            whole,
            "{plant}: taken again, the request leaves something else behind ({table})"
        );
        needed.insert(table);
    }
    needed
}

/// `needed` holds each of `expected`: the runs reached the writes the test is about.
fn assert_needs(needed: &BTreeSet<String>, expected: &[&str]) {
    let missing: Vec<_> = expected
        .iter()
        .filter(|table| !needed.contains(**table))
        .collect();
    assert!(
        missing.is_empty(),
        "the request wrote no {missing:?}; it needs {needed:?}"
    );
}

fn list(users: &[&str]) -> Vec<u8> {
    encode_participant_list_data(&ParticipantListData {
        participants: users.iter().map(|user| pair(user)).collect(),
    })
    .unwrap()
}

fn pair(user: &str) -> UserRolePair {
    UserRolePair {
        user_uri: user.to_string(),
        role_index: 1,
    }
}

/// Alice's Commit adding `key_package`, listing `added` beside `listed`, as its `update` request.
fn adds(
    alice: &Member,
    group: &mut MlsGroup,
    key_package: KeyPackage,
    listed: &[&str],
    added: &str,
) -> Vec<u8> {
    let update = ParticipantListUpdate {
        added_participants: vec![pair(added)],
        ..ParticipantListUpdate::default()
    };
    let after: Vec<&str> = listed.iter().copied().chain([added]).collect();
    let (commit, group_info, tree, welcome) = commit_welcoming(
        group,
        alice,
        Change {
            key_packages: vec![key_package],
            updates: vec![(
                PARTICIPANT_LIST_COMPONENT,
                encode_participant_list_update(&update).unwrap(),
                list(&after),
            )],
            ..Change::default()
        },
    );
    HandshakeBundle::Commit {
        proposal_or_commit: commit,
        welcome: welcome.map(|welcome| welcome.tls_serialize_detached().unwrap()),
        group_info_option: GroupInfoOption {
            representation: GroupInfoRepresentation::Full,
            payload: group_info,
        },
        ratchet_tree_option: [&[1u8][..], &tree].concat(),
    }
    .encode()
    .unwrap()
}

/// Whether the hub took `request` from Alice's provider.
fn taken(hub: &Provider, request: &[u8]) -> bool {
    hub.apply_update_request(
        ROOM,
        request,
        Some(&PeerIdentity::signed("member.example")),
        NOW,
    )
    .is_ok()
}

/// A hub Bob published a KeyPackage at and let Alice add him to the room, Alice's group, and her first Commit, which
/// adds him.
fn before_the_first_commit(tag: &str) -> (Prepared, Member, MlsGroup, Vec<u8>) {
    let prepared = Prepared::new(tag);
    let hub = prepared.hub();
    let bobs = Member::new(BOB).key_package();
    hub.publish_key_package("bob", &bobs.tls_serialize_detached().unwrap(), NOW)
        .unwrap();
    hub.serve_with_consent(ALICE, "bob", Some(ROOM), NOW)
        .expect("Bob's KeyPackage is served to Alice");
    let alice = Member::new(ALICE);
    let mut group = group_with(
        &alice,
        ROOM.as_bytes(),
        &[(PARTICIPANT_LIST_COMPONENT, list(&[ALICE]))],
    );
    let first = adds(&alice, &mut group, bobs, &[ALICE], BOB);
    (prepared, alice, group, first)
}

/// The room after Alice's first Commit, tracked, with Alice and Bob in it.
fn a_tracked_room(tag: &str) -> (Prepared, Member, MlsGroup) {
    let (prepared, alice, group, first) = before_the_first_commit(tag);
    let hub = prepared.hub();
    assert!(taken(&hub, &first), "the hub takes the first Commit");
    assert!(
        hub.room_tracking(ROOM).unwrap().is_some(),
        "the room is tracked"
    );
    (prepared, alice, group)
}

/// A room's first Commit: its list, its epoch, its seeded tree and the new member's Welcome. Revert checks: write the
/// change and its hand-out apart (PLANT-FIRST-COMMIT-IN-PARTS), or let a room whose tree could not be stored stay
/// untracked, its Commit taken.
#[test]
fn a_rooms_first_commit_is_one_write() {
    let (prepared, _alice, _group, first) = before_the_first_commit("first");
    let needed = needed_tables(&prepared, "PLANT-FIRST-COMMIT-IN-PARTS", |hub| {
        taken(hub, &first)
    });
    assert_needs(
        &needed,
        &[
            "room_participants",
            "room_epoch",
            "room_tree",
            "mls_public_group",
            "welcomes",
        ],
    );
}

/// A Commit to a tracked room: its list, its epoch, its tree, the other providers' outbox rows and the local member's
/// queue. Revert check: write the change and its hand-out apart (PLANT-COMMIT-IN-PARTS), and a hub that stops between
/// them has a member who never hears of the Commit.
#[test]
fn a_commit_and_its_hand_out_are_one_write() {
    let (prepared, alice, mut group) = a_tracked_room("commit");
    let carols = Member::new(CAROL).key_package();
    let commit = adds(&alice, &mut group, carols, &[ALICE, BOB], CAROL);
    let needed = needed_tables(&prepared, "PLANT-COMMIT-IN-PARTS", |hub| {
        taken(hub, &commit)
    });
    assert_needs(
        &needed,
        &[
            "room_participants",
            "room_epoch",
            "mls_public_group",
            "outbox",
            "messages",
        ],
    );
}

/// A member's Update held for the next Commit, and its hand-out: the next Commit must take it in, so a member it did
/// not reach could not follow that Commit. Revert check: write the two apart (PLANT-PROPOSAL-IN-PARTS).
#[test]
fn a_held_proposal_and_its_hand_out_are_one_write() {
    let (prepared, alice, mut group) = a_tracked_room("proposal");
    let (update, _) = group
        .propose_self_update(
            &alice.provider,
            &alice.signer,
            LeafNodeParameters::default(),
        )
        .unwrap();
    let request = HandshakeBundle::Proposal {
        proposal_or_commit: update.tls_serialize_detached().unwrap(),
        more_proposals: Vec::new(),
    }
    .encode()
    .unwrap();
    let needed = needed_tables(&prepared, "PLANT-PROPOSAL-IN-PARTS", |hub| {
        taken(hub, &request)
    });
    assert_needs(&needed, &["pending_proposals", "outbox", "messages"]);
}

/// An application message reaches every queue or none, and only then is its sender told that it was taken. Revert
/// check: queue it for the providers and for the local members apart (PLANT-MESSAGE-IN-PARTS).
#[test]
fn an_application_message_is_one_write() {
    let (prepared, alice, mut group) = a_tracked_room("message");
    let message = group
        .create_message(&alice.provider, &alice.signer, b"hello")
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    let needed = needed_tables(&prepared, "PLANT-MESSAGE-IN-PARTS", |hub| {
        matches!(
            hub.accept_application_message(ROOM, ALICE, &message, NOW),
            Acceptance::Accepted { .. }
        )
    });
    assert_needs(&needed, &["outbox", "messages"]);
}

/// What another provider's hub sends for a room it hosts is marked as delivered in the write that queues it. Revert
/// check: mark it before, apart (PLANT-FOLLOWED-IN-PARTS), and what a failure kept out of the queue is answered as a
/// duplicate when the hub sends it again.
#[test]
fn a_followed_rooms_message_and_its_marks_are_one_write() {
    const FOLLOWED: &str = "mimi://member.example/r/room";
    let prepared = Prepared::new("followed");
    prepared
        .hub()
        .store
        .add_followed_member(FOLLOWED, BOB, NOW)
        .unwrap();
    let alice = Member::new(ALICE);
    let message = alice
        .create_group(b"room")
        .create_message(&alice.provider, &alice.signer, b"hello")
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    let fanout = FanoutMessage {
        protocol: PROTOCOL_MLS10,
        timestamp: NOW * 1000,
        message_and_tail: [&message[..], &[0]].concat(),
    };
    let body = fanout.encode().unwrap();
    let needed = needed_tables(&prepared, "PLANT-FOLLOWED-IN-PARTS", |hub| {
        matches!(
            hub.deliver_followed(
                &VerifiedNotifySource::for_tests(),
                FOLLOWED,
                &body,
                &fanout,
                NOW
            ),
            Ok(FollowedDelivery::Delivered(1))
        )
    });
    assert_needs(&needed, &["notify_seen", "followed_seen", "messages"]);
}
