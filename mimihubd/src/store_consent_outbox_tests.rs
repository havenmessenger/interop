//! The consent outbox: its rows, its queues, what the operator sees and drops, and a store made before it.

use super::super::{OutboxKind, SqliteStore};

/// A consent row keeps the endpoint, variable and value it was queued with, unaltered, under its domain made canonical;
/// a domain's messages are one queue in order, whatever their endpoint, and each domain is its own queue; a busy
/// domain is left out; and no row reaches the fan-out outbox. Revert check: read every row back as `notify`, and the
/// consent row goes to a peer's `notify`.
#[test]
fn a_consent_row_keeps_its_endpoint_in_its_domains_queue() {
    let store = SqliteStore::in_memory().unwrap();
    let ask = store
        .enqueue_consent(
            "requestConsent",
            "targetDomain",
            "a.example",
            "A.example.",
            b"ask",
            10,
        )
        .unwrap();
    let _decide = store
        .enqueue_consent(
            "updateConsent",
            "requesterDomain",
            "a.example",
            "a.example",
            b"decide",
            11,
        )
        .unwrap();
    let other = store
        .enqueue_consent(
            "updateConsent",
            "requesterDomain",
            "b.example",
            "b.example",
            b"b",
            12,
        )
        .unwrap();

    let heads = store.due_consent_heads(100, &[]).unwrap();
    assert_eq!(
        heads.iter().map(|row| row.id).collect::<Vec<_>>(),
        [ask, other],
        "not one head per domain, in order"
    );
    assert_eq!(
        (
            heads[0].endpoint(),
            heads[0].variable(),
            heads[0].room_uri.as_str(),
            heads[0].domain.as_str(),
            heads[0].body.as_slice()
        ),
        (
            "requestConsent",
            "targetDomain",
            "a.example",
            "a.example",
            &b"ask"[..]
        ),
        "PLANT-CONSENT-OUTBOX-ROW: the consent row lost its endpoint"
    );
    assert!(matches!(heads[0].kind, OutboxKind::Consent { .. }));
    assert!(
        store.due_outbox_heads(u64::MAX, &[]).unwrap().is_empty(),
        "a consent message reached the fan-out outbox"
    );

    let busy = ["a.example".to_string()];
    let heads = store.due_consent_heads(100, &busy).unwrap();
    assert_eq!(heads.iter().map(|row| row.id).collect::<Vec<_>>(), [other]);

    store
        .record_consent_outbox_attempt(ask, 500, "answered 503")
        .unwrap();
    assert_eq!(
        store
            .due_consent_heads(100, &[])
            .unwrap()
            .iter()
            .map(|row| row.id)
            .collect::<Vec<_>>(),
        [other],
        "the decision overtook the request waiting to be retried"
    );
    let head = &store.due_consent_heads(500, &[]).unwrap()[0];
    assert_eq!((head.id, head.attempts), (ask, 1));

    store.remove_consent_outbox_row(ask).unwrap();
    let head = &store.due_consent_heads(500, &[]).unwrap()[0];
    assert_eq!(
        (head.endpoint(), head.body.as_slice()),
        ("updateConsent", &b"decide"[..])
    );
}

/// The operator sees each consent queue's depth, oldest row and head, and can drop one domain's queue.
#[test]
fn the_operator_sees_and_drops_a_consent_queue() {
    let store = SqliteStore::in_memory().unwrap();
    let first = store
        .enqueue_consent(
            "updateConsent",
            "requesterDomain",
            "a.example",
            "a.example",
            b"1",
            10,
        )
        .unwrap();
    store
        .enqueue_consent(
            "requestConsent",
            "targetDomain",
            "a.example",
            "a.example",
            b"2",
            20,
        )
        .unwrap();
    store
        .enqueue_consent(
            "updateConsent",
            "requesterDomain",
            "b.example",
            "b.example",
            b"3",
            30,
        )
        .unwrap();
    store
        .record_consent_outbox_attempt(first, 99, "answered 503")
        .unwrap();
    let queues = store.consent_outbox_queues().unwrap();
    assert_eq!(queues.len(), 2);
    assert_eq!(
        (
            queues[0].domain.as_str(),
            queues[0].depth,
            queues[0].oldest_enqueued_at_ms,
            queues[0].head_endpoint.as_str(),
            queues[0].head_attempts,
            queues[0].head_last_outcome.as_deref()
        ),
        ("a.example", 2, 10, "updateConsent", 1, Some("answered 503"))
    );
    assert_eq!(store.drop_consent_queue("A.example.").unwrap(), 2);
    assert_eq!(store.consent_outbox_queues().unwrap().len(), 1);
}

/// The outbox table as the release before the consent outbox created it.
const OLD_OUTBOX: &str = "
CREATE TABLE IF NOT EXISTS outbox (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    room_uri        TEXT NOT NULL,
    domain          TEXT NOT NULL,
    body            BLOB NOT NULL,
    enqueued_at_ms  INTEGER NOT NULL,
    attempts        INTEGER NOT NULL DEFAULT 0,
    next_attempt_ms INTEGER NOT NULL,
    last_outcome    TEXT
);
CREATE INDEX IF NOT EXISTS outbox_queue ON outbox (room_uri, domain, id);";

/// A store the release before the consent outbox made, with a fan-out queued, opens with the consent outbox beside it:
/// the fan-out row reads as it was, and a consent message can be queued; and that release's own read of the outbox,
/// run on the store afterwards, still sees only the fan-out. Revert check: leave the consent outbox out of the schema,
/// and queueing a consent message fails.
#[test]
fn a_store_made_before_the_consent_outbox_opens_with_it() {
    const ROOM: &str = "mimi://hub.example/r/room";
    let path =
        std::env::temp_dir().join(format!("mimihubd-consent-outbox-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let path = path.to_str().unwrap().to_string();
    {
        let old = rusqlite::Connection::open(&path).unwrap();
        old.execute_batch(OLD_OUTBOX).unwrap();
        old.execute(
            "INSERT INTO outbox (room_uri, domain, body, enqueued_at_ms, attempts, next_attempt_ms) \
             VALUES (?1, 'a.example', x'6f6c64', 5, 2, 7)",
            [ROOM],
        )
        .unwrap();
    }
    let store = SqliteStore::open(&path).unwrap();
    let heads = store.due_outbox_heads(100, &[]).unwrap();
    assert_eq!(
        (
            heads.len(),
            heads[0].room_uri.as_str(),
            heads[0].body.as_slice(),
            heads[0].attempts,
            &heads[0].kind
        ),
        (1, ROOM, &b"old"[..], 2, &OutboxKind::Fanout)
    );
    store
        .enqueue_consent(
            "updateConsent",
            "requesterDomain",
            "b.example",
            "b.example",
            b"c",
            8,
        )
        .expect("PLANT-CONSENT-OUTBOX-TABLE: no consent outbox in a store made before it");
    drop(store);

    // The earlier release's statement, as it ran it, reads only its own rows.
    let old = rusqlite::Connection::open(&path).unwrap();
    let seen: Vec<String> = old
        .prepare(
            "SELECT id, room_uri, domain, body, attempts, next_attempt_ms FROM outbox \
             WHERE id IN (SELECT MIN(id) FROM outbox GROUP BY room_uri, domain) AND next_attempt_ms <= ?1 \
             ORDER BY id",
        )
        .unwrap()
        .query_map([i64::MAX], |row| row.get(1))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        seen,
        [ROOM],
        "an earlier release would post a consent message"
    );
    drop(old);
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{path}{suffix}"));
    }
}
