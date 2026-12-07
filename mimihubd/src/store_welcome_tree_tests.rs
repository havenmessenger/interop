//! A store whose Welcomes keep the tree option they came with, read by the hub release before the column: that release's
//! own statements, copied as it ran them, still serve the Welcome alone from a migrated store, and still write to it.

use rusqlite::{params, Connection};

use super::SqliteStore;

const TREE: &[u8] = &[1, 3, b'a', b'b', b'c'];

/// The welcomes and events tables as the release before the column created them.
const OLD_TABLES: &str = "
CREATE TABLE IF NOT EXISTS welcomes (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    recipient TEXT NOT NULL,
    bytes     BLOB NOT NULL,
    ts        INTEGER NOT NULL,
    room      TEXT
);
CREATE TABLE IF NOT EXISTS events (
    seq          INTEGER PRIMARY KEY,
    kind         TEXT NOT NULL,
    user_uri     TEXT NOT NULL,
    room         TEXT,
    bytes        BLOB,
    consent_json TEXT,
    ts           INTEGER NOT NULL
);";

fn path(test: &str) -> String {
    let path = std::env::temp_dir().join(format!(
        "mimihubd-welcome-tree-{}-{test}.db",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    path.to_str().unwrap().to_string()
}

/// A store the old release made and queued a Welcome in is migrated on open: the old row reads with no tree, a new one
/// keeps its tree beside its bytes, and the old release's statements read, take and queue Welcomes in the migrated store,
/// its bytes the Welcome alone. Revert check: queue the tree after the Welcome in `bytes`, and the old read hands out
/// Welcome-and-tree.
#[test]
fn the_release_before_the_column_still_serves_and_queues_welcomes() {
    let path = path("welcomes");
    {
        let old = Connection::open(&path).unwrap();
        old.execute_batch(OLD_TABLES).unwrap();
        old.execute(
            "INSERT INTO welcomes (recipient, bytes, ts, room) VALUES (?1, ?2, ?3, ?4)",
            params![
                "bob",
                b"old-welcome".to_vec(),
                1,
                "mimi://hub.example/r/room"
            ],
        )
        .unwrap();
    }
    let store = SqliteStore::open(&path).unwrap();
    store
        .enqueue_room_welcome(
            "bob",
            Some("mimi://hub.example/r/room"),
            b"new-welcome",
            Some(TREE),
            2,
        )
        .unwrap();
    let read = store
        .peek_queue(super::QueueKind::Welcomes, &["bob", "bob"], 0, 10)
        .unwrap();
    assert_eq!(
        read.iter()
            .map(|item| (item.bytes.clone(), item.ratchet_tree_option.clone()))
            .collect::<Vec<_>>(),
        [
            (b"old-welcome".to_vec(), None),
            (b"new-welcome".to_vec(), Some(TREE.to_vec()))
        ],
        "PLANT-WELCOME-TREE-ROLLBACK: a Welcome's bytes are not the Welcome alone"
    );
    drop(store);

    // The old release's own statements, against the migrated file.
    let old = Connection::open(&path).unwrap();
    let mut peek = old
        .prepare(
            "SELECT id, bytes, ts, room FROM welcomes WHERE recipient IN (?1, ?2) AND id > ?3 ORDER BY id LIMIT ?4",
        )
        .unwrap();
    let bytes: Vec<Vec<u8>> = peek
        .query_map(params!["bob", "bob", 0, 10], |r| r.get(1))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(
        bytes,
        [b"old-welcome".to_vec(), b"new-welcome".to_vec()],
        "PLANT-WELCOME-TREE-ROLLBACK: the old read hands out more than the Welcome"
    );
    old.execute(
        "INSERT INTO welcomes (recipient, bytes, ts, room) VALUES (?1, ?2, ?3, ?4)",
        params![
            "bob",
            b"queued-by-old".to_vec(),
            3,
            "mimi://hub.example/r/room"
        ],
    )
    .unwrap();
    let taken: Vec<u8> = old
        .query_row(
            "DELETE FROM welcomes \
             WHERE id = (SELECT id FROM welcomes WHERE recipient = ?1 ORDER BY id LIMIT 1) \
             RETURNING bytes",
            params!["bob"],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(taken, b"old-welcome");
    drop(peek);
    drop(old);
    let _ = std::fs::remove_file(&path);
}

/// The same for the event stream: a Welcome event keeps its tree beside its bytes, and the old release's statements read
/// the Welcome alone from the migrated store and still write events to it.
#[test]
fn the_release_before_the_column_still_reads_and_writes_events() {
    let path = path("events");
    {
        let old = Connection::open(&path).unwrap();
        old.execute_batch(OLD_TABLES).unwrap();
    }
    let mut store = SqliteStore::open(&path).unwrap();
    store.deliver_as_events(
        "havenmessenger.com",
        std::sync::Arc::new(tokio::sync::Notify::new()),
    );
    store
        .enqueue_room_welcome(
            "mimi://havenmessenger.com/u/bob",
            Some("mimi://hub.example/r/room"),
            b"new-welcome",
            Some(TREE),
            2,
        )
        .unwrap();
    let (events, _) = store.fetch_events(0, 10, usize::MAX).unwrap();
    assert_eq!(events[0].bytes.as_deref(), Some(&b"new-welcome"[..]));
    assert_eq!(events[0].ratchet_tree_option.as_deref(), Some(TREE));
    drop(store);

    let old = Connection::open(&path).unwrap();
    let bytes: Vec<u8> = old
        .query_row(
            "SELECT seq, kind, user_uri, room, bytes, consent_json, ts FROM events \
             WHERE seq > ?1 ORDER BY seq LIMIT ?2",
            params![0, 10],
            |r| r.get(4),
        )
        .unwrap();
    assert_eq!(bytes, b"new-welcome");
    old.execute(
        "INSERT INTO events (seq, kind, user_uri, room, bytes, consent_json, ts) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            99,
            "message",
            "mimi://havenmessenger.com/u/bob",
            Option::<String>::None,
            b"m".to_vec(),
            Option::<String>::None,
            3
        ],
    )
    .unwrap();
    drop(old);
    let _ = std::fs::remove_file(&path);
}
