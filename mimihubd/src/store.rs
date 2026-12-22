//! Durable provider state - the ONE store (SQLite). No in-memory residue: prod opens a file, tests
//! open `:memory:`, same code path. Holds the three pieces of provider state:
//!   - one-time KeyPackages per local user (K1 once-only + K2 expiry),
//!   - the `/notify` byte-exact dedup ledger (M5),
//!   - enrollment for `identifierQuery` (`mimihubd enroll`; who it finds is the policy's `identifier_discovery`).
//!
//! K1 atomicity is load-bearing: a race that serves one KeyPackage twice breaks the one-time
//! guarantee. `claim_one` is therefore a SINGLE `DELETE ... RETURNING` statement (atomic in SQLite),
//! never a read-then-write.

use rusqlite::{params, Connection, OptionalExtension};

/// One time this provider served a KeyPackage through keyMaterial.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KprefServed {
    /// The user who asked, as the request named it.
    pub requester: String,
    /// The user whose KeyPackage it was, as the request named them.
    pub target: String,
    /// The room the request named, if any.
    pub room: Option<String>,
}

/// What claiming a KeyPackage for a request found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyClaim {
    /// One that meets the request, now taken.
    Claimed(Vec<u8>),
    /// The user has none.
    NoneStored,
    /// The user has some, and none meets the request; none was taken.
    NoneCompatible,
}

#[path = "store_atomic.rs"]
mod atomic;
#[path = "store_external.rs"]
mod external;
#[path = "store_follow.rs"]
mod follow;
#[path = "store_outbox.rs"]
mod outbox;
pub use outbox::{OutboxKind, OutboxQueue, OutboxRow};
#[path = "store_consent_outbox.rs"]
mod consent_outbox;
pub use consent_outbox::ConsentQueue;
#[path = "store_events.rs"]
mod events;
pub use events::{ConsentChange, EventAck, EventCursor, EventKind, EventRow};

pub struct SqliteStore {
    conn: Connection,
    /// Set when the operator chose `events` delivery: what would be queued per user is written to the provider event
    /// stream instead (`store_events.rs`).
    events: Option<EventDelivery>,
}

/// The provider event stream's settings: the provider's domain, which turns a stored name into the user's URI, and what
/// to notify when an event is written.
struct EventDelivery {
    domain: String,
    wake: std::sync::Arc<tokio::sync::Notify>,
    /// When the hub pushes the stream to the provider's server (`event_push.rs`), how the push stands.
    push: Option<std::sync::Arc<std::sync::Mutex<crate::event_push::PushStatus>>>,
}

impl SqliteStore {
    /// The store's public MLS group state, as openmls reads and writes it.
    pub fn groups(&self) -> crate::group_store::GroupStore<'_> {
        crate::group_store::GroupStore::new(&self.conn)
    }

    /// The room's tracking record, when the hub keeps its tree.
    pub fn room_tree(
        &self,
        room_uri: &str,
    ) -> anyhow::Result<Option<crate::room_tree::RoomTracking>> {
        let room_uri = mimi_core::uri::canonical(room_uri);
        Ok(self
            .conn
            .query_row(
                "SELECT group_id, seeded_by FROM room_tree WHERE room_uri = ?1",
                params![room_uri.as_str()],
                |row| {
                    Ok(crate::room_tree::RoomTracking {
                        group_id: row.get(0)?,
                        seeded_by: row.get(1)?,
                    })
                },
            )
            .optional()?)
    }

    /// Record that the hub keeps the room's tree, seeded by `seeded_by` at `epoch`.
    pub fn set_room_tree(
        &self,
        room_uri: &str,
        group_id: &[u8],
        seeded_by: &str,
        epoch: u64,
    ) -> anyhow::Result<()> {
        let room_uri = mimi_core::uri::canonical(room_uri);
        self.conn.execute(
            "INSERT INTO room_tree (room_uri, group_id, seeded_by, seeded_epoch) VALUES (?1, ?2, ?3, ?4)",
            params![room_uri.as_str(), group_id, seeded_by, epoch as i64],
        )?;
        Ok(())
    }

    /// Forget that the hub keeps the room's tree.
    pub fn drop_room_tree(&self, room_uri: &str) -> anyhow::Result<()> {
        let room_uri = mimi_core::uri::canonical(room_uri);
        self.conn.execute(
            "DELETE FROM room_tree WHERE room_uri = ?1",
            params![room_uri.as_str()],
        )?;
        Ok(())
    }
}

const SCHEMA: &str = r"
CREATE TABLE IF NOT EXISTS keypackages (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    username    TEXT NOT NULL,
    kp_bytes    BLOB NOT NULL,
    not_after   INTEGER NOT NULL,
    last_resort INTEGER NOT NULL DEFAULT 0,
    client      TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_kp_user ON keypackages(username, not_after);

CREATE TABLE IF NOT EXISTS notify_seen (
    hash    BLOB PRIMARY KEY,
    seen_at INTEGER NOT NULL DEFAULT 0
);

-- KeyPackageRef routing associations (protocol §5.2 para 16; conformance K3/K4). Keyed by the canonical
-- MLS KeyPackageRef (the same ref a Welcome's secrets[].new_member carries). K4: the TARGET provider maps
-- a served KeyPackageRef -> its local client (so an inbound Welcome can be delivered to the right user).
-- K3: the HUB maps a claimed KeyPackageRef -> the target provider (so it forwards the Welcome there).
-- `not_after` lets the sweep drop stale associations (spec: deletable after the Welcome is forwarded OR
-- not_after passes). Pure routing METADATA: a ref is a hash, not plaintext.
CREATE TABLE IF NOT EXISTS kpref_client (
    kpref     BLOB PRIMARY KEY,
    username  TEXT NOT NULL,
    not_after INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS kpref_provider (
    kpref     BLOB PRIMARY KEY,
    provider  TEXT NOT NULL,
    not_after INTEGER NOT NULL
);
-- Each time this provider served one of its users' KeyPackages through keyMaterial: who asked, for which user and
-- which room (NULL when the request named none). A Welcome that names the KeyPackage is delivered only into a room the
-- user's consent to one of these requesters covers at delivery (`keypackage_consent.rs`). A table, not columns of
-- `kpref_client`: that row is written at publish, and a last-resort KeyPackage may be served more than once.
CREATE TABLE IF NOT EXISTS kpref_served (
    kpref     BLOB NOT NULL,
    requester TEXT NOT NULL,
    target    TEXT NOT NULL,
    room      TEXT,
    served_at INTEGER NOT NULL,
    not_after INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS kpref_served_by_kpref ON kpref_served (kpref);

CREATE TABLE IF NOT EXISTS enrolled (
    username TEXT PRIMARY KEY
);

-- Cross-provider consent (protocol §5.7; conformance C1/C2/C3). A directional (requester -> target)
-- authorization the TARGET's provider holds, scoping whether the requester may reach the target. `room_key`
-- is the room URI for a room-scoped record or '' for a global one (room-specific overrides global). `state`
-- is requested|granted|revoked. Pure authz METADATA (URIs), no plaintext.
CREATE TABLE IF NOT EXISTS consent (
    requester TEXT NOT NULL,
    target    TEXT NOT NULL,
    room_key  TEXT NOT NULL,          -- '' = global scope
    state     TEXT NOT NULL,          -- 'requested' | 'granted' | 'revoked'
    ts        INTEGER NOT NULL,
    PRIMARY KEY (requester, target, room_key)
);
CREATE INDEX IF NOT EXISTS idx_consent_pair ON consent(requester, target);

-- Per-room policy (room-policy-04). The RoomPolicy (roles + base policy) as a JSON
-- blob keyed by the room URI, plus each member's assigned role_index. Absent policy = default-permissive
-- (backward-compatible: rooms without a policy enforce only active-participant, as before). The hub
-- enforces ONLY canSendMessage (P5); the role assignment is the per-member role for that check.
-- A room's metadata (protocol-07 §10, room_metadata 0x0023), as the last accepted update sent it. Display data:
-- kept for the room, enforced on nothing.
CREATE TABLE IF NOT EXISTS room_metadata (
    room_uri TEXT PRIMARY KEY,
    metadata BLOB NOT NULL,
    ts       INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS room_policy (
    room_uri    TEXT PRIMARY KEY,
    policy_json TEXT NOT NULL,
    ts          INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS member_role (
    room_uri   TEXT NOT NULL,
    member_uri TEXT NOT NULL,
    role_index INTEGER NOT NULL,
    PRIMARY KEY (room_uri, member_uri)
);

-- Store-and-forward delivery (the cross-provider relay). The provider stores OPAQUE ciphertext keyed
-- by a caller-supplied RECIPIENT string (routing METADATA only; it never decrypts).
CREATE TABLE IF NOT EXISTS welcomes (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    recipient TEXT NOT NULL,
    bytes     BLOB NOT NULL,
    ts        INTEGER NOT NULL,
    room      TEXT
);
CREATE INDEX IF NOT EXISTS idx_welcome_rcpt ON welcomes(recipient, id);

CREATE TABLE IF NOT EXISTS messages (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    recipient TEXT NOT NULL,
    bytes     BLOB NOT NULL,
    ts        INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_msg_rcpt ON messages(recipient, id);

-- Room participant list (the HUB's per-room membership; protocol §5.3, conformance R1-R3). The hub for a
-- room is the provider whose authority owns the room URI. `authority` is each member's provider - the
-- routing key that decides, on fan-out (M3), whether a member is LOCAL (enqueue here) or FOREIGN (forward
-- to that provider). This is metadata routing only; the provider never sees plaintext.
CREATE TABLE IF NOT EXISTS room_participants (
    room_uri   TEXT NOT NULL,
    member_uri TEXT NOT NULL,
    authority  TEXT NOT NULL,
    ts         INTEGER NOT NULL,
    -- Position in the room's participants vector (protocol §7.5): the order participants joined in. A
    -- ParticipantListUpdate names participants by this position, so it is stored, never derived from the URI.
    seq        INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (room_uri, member_uri)
);
CREATE INDEX IF NOT EXISTS idx_room ON room_participants(room_uri);

-- Abuse reports (protocol §5.9; DIV-8). In a room this hub franks, a report's attached AbusiveMessages are validated
-- against its franks before it is stored; in any other room they are counted as unverified. Their content is never
-- kept: a row is the report's metadata and the two counts (verified_messages, unverified_messages). reason_code is the raw AbuseType wire value (the draft defines only
-- reserved(0) - no taxonomy is registered yet). note is a UTF8 human-readable string, may be empty.
-- The schema has no message-body field; this hub takes no automated action on a report.
CREATE TABLE IF NOT EXISTS abuse_reports (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    room_uri            TEXT NOT NULL,
    reporting_user      TEXT NOT NULL,
    alleged_abuser_uri  TEXT NOT NULL,
    reason_code         INTEGER NOT NULL,
    note                TEXT NOT NULL,
    ts                  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_abuse_room ON abuse_reports(room_uri);

-- Proposals a member sent through `update` for the room's next Commit to include by reference (protocol-07 §3.5: a
-- leaving client's Remove and participant-list proposals). Each is kept with the epoch it was sent in, named by its
-- ProposalRef (RFC 9420 §5.2), as the bytes that were sent. A Commit accepted at an epoch clears that epoch and every
-- earlier one.
CREATE TABLE IF NOT EXISTS pending_proposals (
    room_uri  TEXT NOT NULL,
    epoch     INTEGER NOT NULL,
    reference BLOB NOT NULL,
    message   BLOB NOT NULL,
    ts        INTEGER NOT NULL,
    PRIMARY KEY (room_uri, reference)
);

-- The epoch a room's next Commit is sent in, as the hub last learned it: one past the epoch of the latest Commit it
-- accepted for the room. A held proposal must be of this epoch.
CREATE TABLE IF NOT EXISTS room_epoch (
    room_uri TEXT PRIMARY KEY,
    epoch    INTEGER NOT NULL
);

-- The rooms whose ratchet tree the hub keeps (room_tree.rs): the MLS group id each was seeded with, the provider that
-- seeded it, and the epoch it was seeded at.
CREATE TABLE IF NOT EXISTS room_tree (
    room_uri     TEXT PRIMARY KEY,
    group_id     BLOB NOT NULL,
    seeded_by    TEXT NOT NULL,
    seeded_epoch INTEGER NOT NULL
);

-- A room's public MLS group state, as openmls's PublicGroup writes it (group_store.rs): the ratchet tree, the
-- GroupContext, the interim transcript hash and the confirmation tag, one row each, keyed by the group's id as openmls
-- serializes it. Public state only: nothing here opens a message.
CREATE TABLE IF NOT EXISTS mls_public_group (
    group_id BLOB NOT NULL,
    label    TEXT NOT NULL,
    value    BLOB NOT NULL,
    PRIMARY KEY (group_id, label)
);

-- Proposals a room's PublicGroup holds for its next Commit, in the order they were queued.
CREATE TABLE IF NOT EXISTS mls_public_proposal (
    group_id     BLOB NOT NULL,
    proposal_ref BLOB NOT NULL,
    proposal     BLOB NOT NULL,
    seq          INTEGER NOT NULL,
    PRIMARY KEY (group_id, proposal_ref)
);
";

/// The `ts` below which a held proposal has expired at `now_unix`.
fn expired_before(now_unix: u64) -> i64 {
    i64::try_from(now_unix.saturating_sub(PROPOSAL_TTL_SECS)).unwrap_or(i64::MAX)
}

/// The refusal of a Commit or a proposal past what one user may have waiting from one room.
pub(crate) fn handshakes_full() -> QueueRefused {
    QueueRefused(format!(
        "as many Commits and proposals wait for this recipient from this room as it may have ({MAX_QUEUE_HANDSHAKES}, {MAX_QUEUE_HANDSHAKE_BYTES} bytes)"
    ))
}

/// The store refused to queue an item for a recipient: the queue is full, or the item or recipient is out of bounds.
/// A fan-out skips that recipient and goes on; any other store error is not this.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct QueueRefused(pub String);

// Store-and-forward bounds (anti-DoS; ephemeral relay state). A recipient cannot queue more than
// these, and items expire - the provider is a delivery service, not durable storage.
/// The largest application message: at the submit door and in a queue.
pub const MAX_ITEM_BYTES: usize = 64 * 1024;
/// The largest handshake message, a Commit, a Welcome or a proposal: at the update door and in every local queue. It is
/// one bound, so that what the door takes no queue refuses for its size: a Commit the room took and a member never gets
/// leaves that member behind for good.
// LIMIT-REASON: input: a peer sends these; a room's largest Commit and Welcome are a few hundred kilobytes
pub const MAX_HANDSHAKE_BYTES: usize = 1024 * 1024;

/// What a room message is to a member who misses it: an application message is one message less, a handshake message (a
/// Commit or a proposal) leaves the member unable to follow the room. They are bounded and counted apart.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Carried {
    #[default]
    Application,
    Handshake,
}

impl Carried {
    /// The largest message of this kind a queue takes.
    pub(crate) fn max_bytes(self) -> usize {
        match self {
            Self::Application => MAX_ITEM_BYTES,
            Self::Handshake => MAX_HANDSHAKE_BYTES,
        }
    }

    pub(crate) fn is_handshake(self) -> bool {
        self == Self::Handshake
    }
}

/// What already waits for a user, as the bound for one more reads it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Waiting {
    pub(crate) items: i64,
    pub(crate) bytes: i64,
}

impl Waiting {
    /// `SELECT` columns that fill it, over a table with a `bytes` column.
    pub(crate) const COLUMNS: &'static str = "COUNT(*), COALESCE(SUM(LENGTH(bytes)), 0)";

    pub(crate) fn read(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            items: row.get(0)?,
            bytes: row.get(1)?,
        })
    }

    /// Whether handshake messages `items` still fit beside what waits for one user from one room.
    pub(crate) fn takes_handshakes(self, items: &[&[u8]]) -> bool {
        let bytes: usize = items.iter().map(|bytes| bytes.len()).sum();
        let count = i64::try_from(items.len()).unwrap_or(i64::MAX);
        let bytes = i64::try_from(bytes).unwrap_or(i64::MAX);
        self.items.saturating_add(count) <= MAX_QUEUE_HANDSHAKES
            && self.bytes.saturating_add(bytes) <= MAX_QUEUE_HANDSHAKE_BYTES
    }
}

/// `items` are each within `max` bytes and not empty, or the refusal.
pub(crate) fn within_bounds(items: &[&[u8]], max: usize) -> Result<(), QueueRefused> {
    if items
        .iter()
        .any(|bytes| bytes.is_empty() || bytes.len() > max)
    {
        return Err(QueueRefused(format!("item must be 1..={max} bytes")));
    }
    Ok(())
}

/// The two per-recipient queues.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueKind {
    Welcomes,
    Messages,
}

impl QueueKind {
    fn table(self) -> &'static str {
        match self {
            Self::Welcomes => "welcomes",
            Self::Messages => "messages",
        }
    }
}

/// One queued item as a reader sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedItem {
    pub id: i64,
    pub bytes: Vec<u8>,
    pub received_at: i64,
    /// For a Welcome, the room it joins when the hub knew it as it queued it (a room it hosts, or the room a hub's
    /// notify named); a Welcome alone does not say. None for a message.
    pub room: Option<String>,
    /// For a Welcome, the `RatchetTreeOption` it came with (`queued_welcome.rs`). None for a message.
    pub ratchet_tree_option: Option<Vec<u8>>,
    /// For a room message, when the room's hub accepted it, in milliseconds from the UNIX epoch (its FanoutMessage
    /// `timestamp`). None for a Welcome, and for a message queued before the hub kept it.
    pub accepted_ms: Option<u64>,
    /// For an application message, the encoded `Frank` the room's hub sent with it, as sent. None when it sent none.
    pub frank: Option<Vec<u8>>,
}

/// What the hub that accepted a room message said of it, kept beside the message and handed to the client as it came.
/// The hub never reads the frank: the client verifies it (protocol-07 §5.4).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HubAcceptance<'a> {
    /// The accepting hub's time, in milliseconds from the UNIX epoch.
    pub accepted_ms: Option<u64>,
    /// The encoded `Frank` the accepting hub sent with an application message.
    pub frank: Option<&'a [u8]>,
    /// Which bounds the message is held to.
    pub carried: Carried,
}

/// `accepted_ms` as stored. A FanoutMessage timestamp is any u64; SQLite keeps an i64, so the bits are kept as they
/// are and read back the same way.
#[allow(clippy::cast_possible_wrap)]
pub(crate) fn accepted_ms_to_sql(ms: Option<u64>) -> Option<i64> {
    ms.map(|ms| ms as i64)
}

/// `accepted_ms` as read back (see [`accepted_ms_to_sql`]).
#[allow(clippy::cast_sign_loss)]
pub(crate) fn accepted_ms_from_sql(ms: Option<i64>) -> Option<u64> {
    ms.map(|ms| ms as u64)
}

pub const MAX_QUEUE_WELCOMES: i64 = 32; // pending welcomes per recipient
pub const MAX_QUEUE_MESSAGES: i64 = 256; // pending application messages per recipient
/// Commits and proposals waiting for one user from one room. They are counted apart from application messages, so a room
/// that chats never costs a member a Commit, and per room, so one room never costs a member another room's.
// LIMIT-REASON: input: a room's hub sends these for a user who is away; past it the user is told what was missed
pub const MAX_QUEUE_HANDSHAKES: i64 = 1024;
/// The bytes of those, which bound what one room can make this hub keep for one user.
// LIMIT-REASON: input: 1,024 Commits at their largest would be a gigabyte for each user and room
pub const MAX_QUEUE_HANDSHAKE_BYTES: i64 = 16 * 1024 * 1024;
pub const RECIPIENT_MAX_LEN: usize = 256; // routing-key length bound
                                          // Room/participant bounds (the hub's membership state; anti-DoS, bounded like the queues).
pub const MAX_ROOMS: i64 = 1024;
pub const MAX_PARTICIPANTS_PER_ROOM: i64 = 256;
// Consent records (anti-flood; a hostile peer must not be able to grow the table without bound).
pub const MAX_CONSENT_RECORDS: i64 = 65536;
// KeyPackages (anti-flood; L1). A never-claimed backlog for one user must not grow unbounded -
// oldest are evicted past this cap on every insert.
pub const MAX_KEYPACKAGES_PER_USER: i64 = 64;
// Abuse reports (anti-flood; a hostile or malfunctioning peer must not be able to grow the table
// without bound). note<V> is bounded independently at decode time (MAX_RUN_AGGREGATE_BYTES).
pub const MAX_ABUSE_REPORTS: i64 = 65536;
// Proposals held for a room's next Commit (anti-flood). A leave takes one Remove per device of the leaving user plus one
// participant-list change, so the count bound is a room's participant bound with room to spare for the change. A Remove
// is a few dozen bytes beside its signature and a list change that only removes is a few indices, so one message past
// 4 KiB is not a leave, and 64 KiB holds the room's count bound of such messages several times over.
pub const MAX_PENDING_PROPOSALS_PER_ROOM: i64 = MAX_PARTICIPANTS_PER_ROOM + 1;
pub const MAX_PROPOSAL_BYTES: usize = 4 * 1024;
pub const MAX_HELD_PROPOSAL_BYTES_PER_ROOM: i64 = 64 * 1024;
// How long a held proposal binds the room's next Commit. A leave is committed by the next member to commit; one not
// committed within this is dropped, so a proposal no member can commit holds the room's Commits for at most this long.
pub const PROPOSAL_TTL_SECS: u64 = 15 * 60;

/// One entry of a room's participants vector as the hub stores it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParticipantRow {
    pub member_uri: String,
    /// The member's own provider, derived from their URI; the fan-out routing key.
    pub authority: String,
    /// The role the hub holds for the member, or `None` where none was assigned.
    pub role_index: Option<u32>,
}

/// Adds `column` to `table` when the table does not have it: a store made before the column. Returns whether it did.
fn add_column(
    conn: &Connection,
    table: &str,
    column: &str,
    definition: &str,
) -> anyhow::Result<bool> {
    let present: i64 = conn.query_row(
        "SELECT COUNT(*) FROM pragma_table_info(?1) WHERE name = ?2",
        params![table, column],
        |r| r.get(0),
    )?;
    if present > 0 {
        return Ok(false);
    }
    conn.execute(
        &format!("ALTER TABLE {table} ADD COLUMN {column} {definition}"),
        [],
    )?;
    Ok(true)
}

/// Put the store in write-ahead logging, unless it is already. Switching needs the file to itself, and SQLite answers a
/// connection that asks while another holds it with "database is locked" at once rather than waiting, so the switch is
/// tried again for as long as the busy timeout would wait. A file store that still cannot switch stops the open.
fn switch_to_wal(conn: &Connection) -> anyhow::Result<()> {
    let current: String = conn.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
    if current == "wal" || current == "memory" {
        return Ok(());
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        match conn.query_row("PRAGMA journal_mode = WAL", [], |row| {
            row.get::<_, String>(0)
        }) {
            Ok(mode) if mode == "wal" || mode == "memory" => return Ok(()),
            Ok(mode) => anyhow::bail!(
                "the store did not switch to write-ahead logging (its journal mode is {mode})"
            ),
            Err(rusqlite::Error::SqliteFailure(error, _))
                if error.code == rusqlite::ErrorCode::DatabaseBusy
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(error) => return Err(error.into()),
        }
    }
}

impl SqliteStore {
    /// Open (or create) the store at `path`, running migrations. Use for production.
    pub fn open(path: &str) -> anyhow::Result<Self> {
        let conn = Connection::open(path)?;
        Self::init(conn)
    }

    /// In-memory store (tests). Same schema + code path as `open`.
    pub fn in_memory() -> anyhow::Result<Self> {
        let conn = Connection::open_in_memory()?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> anyhow::Result<Self> {
        // A busy_timeout lets concurrent writers (e.g. parallel KeyPackage claims from separate
        // connections to a file-backed db) WAIT for the write lock instead of failing SQLITE_BUSY.
        // The atomic single-statement claim (K1) is still the correctness primitive; this just makes
        // contention graceful rather than erroring.
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        // Write-ahead logging: a reader never holds up the writer, so a copy of the store or an operator's read does not
        // stall requests. The mode is kept in the file: a store made in rollback-journal mode converts on its first open
        // here, with its data as it was. The store is then hub.db with hub.db-wal and hub.db-shm beside it, and hub.db
        // alone is no longer a whole copy. An in-memory store keeps the mode SQLite gives it.
        switch_to_wal(&conn)?;
        // The schema and its migrations run in one IMMEDIATE transaction, which takes the write lock before it reads. A
        // deferred one that read and then wrote could be refused at once ("database is locked", without the busy handler,
        // since waiting there could deadlock) while another connection opens the same file, as `mimihubd enroll` does
        // beside a running hub. The schema is idempotent (IF NOT EXISTS), and a column is added only to a store made
        // before it, so opening a migrated store changes nothing.
        let tx =
            rusqlite::Transaction::new_unchecked(&conn, rusqlite::TransactionBehavior::Immediate)?;
        tx.execute_batch(SCHEMA)?;
        tx.execute_batch(outbox::SCHEMA)?;
        tx.execute_batch(consent_outbox::SCHEMA)?;
        tx.execute_batch(follow::SCHEMA)?;
        tx.execute_batch(external::SCHEMA)?;
        tx.execute_batch(events::SCHEMA)?;
        // notify_seen gained `seen_at` after its initial release, to sweep an otherwise permanently-growing dedup ledger.
        add_column(&tx, "notify_seen", "seen_at", "INTEGER NOT NULL DEFAULT 0")?;
        // room_participants gained `seq`, the position in the room's participants vector. Rows written before it hold 0;
        // they take their insertion order (rowid) as their position.
        if add_column(
            &tx,
            "room_participants",
            "seq",
            "INTEGER NOT NULL DEFAULT 0",
        )? {
            tx.execute("UPDATE room_participants SET seq = rowid WHERE seq = 0", [])?;
        }
        // keypackages gained `last_resort`. Rows written before it are one-time KeyPackages, as every KeyPackage was then.
        add_column(
            &tx,
            "keypackages",
            "last_resort",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        // keypackages gained `client`, the tag of the client a package was published for. Rows written before it are
        // untagged (''), as every package was then.
        add_column(&tx, "keypackages", "client", "TEXT NOT NULL DEFAULT ''")?;
        // welcomes gained `room`, the room a Welcome joins. Rows queued before it name none.
        add_column(&tx, "welcomes", "room", "TEXT")?;
        // abuse_reports gained the counts of the messages a report attached. Rows written before them came from reports
        // that could attach none.
        add_column(
            &tx,
            "abuse_reports",
            "verified_messages",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        add_column(
            &tx,
            "abuse_reports",
            "unverified_messages",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        // welcomes and events gained `ratchet_tree_option`, the tree option a Welcome came with, beside its bytes so a
        // binary that does not read it still serves the Welcome alone. Rows queued before it have none.
        add_column(&tx, "welcomes", "ratchet_tree_option", "BLOB")?;
        add_column(&tx, "events", "ratchet_tree_option", "BLOB")?;
        // messages and events gained `accepted_ms` and `frank`, what the room's hub said of a message when it accepted
        // it. Rows queued before them have neither, and read as a message with no frank.
        for table in ["messages", "events"] {
            add_column(&tx, table, "accepted_ms", "INTEGER")?;
            add_column(&tx, table, "frank", "BLOB")?;
            // Whether the row is a Commit or a proposal, which are bounded per room. Rows queued before it count as
            // application messages, as every message did then.
            add_column(&tx, table, "handshake", "INTEGER NOT NULL DEFAULT 0")?;
        }
        // messages gained `room`, which its Commits and proposals are counted by.
        add_column(&tx, "messages", "room", "TEXT")?;
        tx.commit()?;
        let report = crate::store_canonical::canonicalize_stored_uris(&conn)?;
        if report.rewritten > 0 || !report.left.is_empty() {
            eprintln!(
                "[mimihubd] store: {} stored URI(s) rewritten to their canonical form; {} left as they were (already stored canonically): {:?}",
                report.rewritten,
                report.left.len(),
                report.left
            );
        }
        Ok(Self { conn, events: None })
    }

    /// Write what would be queued per user to the provider event stream from now on: Welcomes, room messages and
    /// consent changes for `domain`'s users. `wake` is notified after each event is written.
    pub fn deliver_as_events(&mut self, domain: &str, wake: std::sync::Arc<tokio::sync::Notify>) {
        self.events = Some(EventDelivery {
            domain: domain.to_ascii_lowercase(),
            wake,
            push: None,
        });
    }

    /// Record that the stream is pushed to the provider's server. Refused when the stream is off.
    pub fn set_event_push(&mut self) -> anyhow::Result<()> {
        let events = self.events.as_mut().ok_or_else(|| {
            anyhow::anyhow!("event push needs event delivery (lane_delivery = \"events\")")
        })?;
        events.push = Some(std::sync::Arc::default());
        Ok(())
    }

    /// Whether the stream is pushed to the provider's server.
    pub fn pushes_events(&self) -> bool {
        self.push_status().is_some()
    }

    /// How the push stands, when the stream is pushed.
    pub fn push_status(
        &self,
    ) -> Option<std::sync::Arc<std::sync::Mutex<crate::event_push::PushStatus>>> {
        self.events.as_ref().and_then(|events| events.push.clone())
    }

    /// Whether this store writes the provider event stream instead of per-user queues.
    pub fn delivers_events(&self) -> bool {
        self.events.is_some()
    }

    /// What is notified after each event is written, when the stream is on.
    pub fn event_waker(&self) -> Option<std::sync::Arc<tokio::sync::Notify>> {
        self.events.as_ref().map(|events| events.wake.clone())
    }

    fn wake_event_readers(&self) {
        if let Some(events) = &self.events {
            events.wake.notify_waiters();
        }
    }

    /// The URI of a local user named by URI or by stored name, when the stream is on and the name is one of ours.
    fn event_user(&self, recipient: &str) -> Option<String> {
        let events = self.events.as_ref()?;
        if recipient.contains("://") {
            let uri = mimi_core::uri::MimiUri::parse(recipient).ok()?;
            (uri.kind == Some(mimi_core::uri::MimiKind::User) && uri.is_local_to(&events.domain))
                .then(|| mimi_core::uri::canonical(recipient))
        } else {
            (!recipient.is_empty() && !recipient.contains('/'))
                .then(|| format!("mimi://{}/u/{recipient}", events.domain))
        }
    }

    /// Who a consent change concerns, among this provider's users, when the stream is on: the target of a request (to
    /// decide it, or to see it withdrawn), and the requester of a decision.
    fn consent_event_users(&self, requester: &str, target: &str, state: &str) -> Vec<String> {
        let party = match state {
            "requested" | "withdrawn" => target,
            _ => requester,
        };
        self.event_user(party).into_iter().collect()
    }

    // ---- KeyPackages (K1/K2) ----

    /// Move KeyPackages, and their ref → client associations, kept under a URI of a user of `domain` to that user's name,
    /// so a user published for both ways has one pool, keeping only the newest of its last-resort KeyPackages. Returns
    /// how many rows moved.
    pub fn fold_local_user_keys(&self, domain: &str) -> anyhow::Result<usize> {
        let prefix = format!("mimi://{}/u/", domain.to_ascii_lowercase());
        let mut moved = 0;
        for table in ["keypackages", "kpref_client"] {
            moved += self.conn.execute(
                &format!(
                    "UPDATE {table} SET username = substr(username, length(?1) + 1) \
                     WHERE substr(username, 1, length(?1)) = ?1 \
                       AND length(username) > length(?1) \
                       AND instr(substr(username, length(?1) + 1), '/') = 0"
                ),
                params![prefix],
            )?;
        }
        // A user has one last-resort KeyPackage, the newest: joining two pools may have brought two together.
        self.conn.execute(
            "DELETE FROM keypackages WHERE last_resort = 1 AND id NOT IN \
             (SELECT MAX(id) FROM keypackages WHERE last_resort = 1 GROUP BY username)",
            [],
        )?;
        Ok(moved)
    }

    pub fn add_key_package(
        &self,
        username: &str,
        kp_bytes: &[u8],
        not_after: u64,
    ) -> anyhow::Result<()> {
        self.add_key_package_marked(username, kp_bytes, not_after, false)
    }

    /// Store a KeyPackage for `username`, `last_resort` when it may be handed out more than once. A user has one
    /// last-resort KeyPackage at most: a new one replaces the one before.
    pub fn add_key_package_marked(
        &self,
        username: &str,
        kp_bytes: &[u8],
        not_after: u64,
        last_resort: bool,
    ) -> anyhow::Result<()> {
        self.add_client_key_package(username, None, kp_bytes, not_after, last_resort)
    }

    /// [`Self::add_key_package_marked`] for the client `client` of `username` names: a tag the user's client chose, so it
    /// can count and withdraw its own packages apart from those of the user's other clients. `None` stores the package
    /// untagged. The per-user cap counts every client's packages together.
    pub fn add_client_key_package(
        &self,
        username: &str,
        client: Option<&str>,
        kp_bytes: &[u8],
        not_after: u64,
        last_resort: bool,
    ) -> anyhow::Result<()> {
        let username = mimi_core::uri::canonical(username);
        let username = username.as_str();
        self.atomically(|| -> anyhow::Result<()> {
            let tx = &self.conn;
            if last_resort {
                tx.execute(
                    "DELETE FROM keypackages WHERE username = ?1 AND last_resort = 1",
                    params![username],
                )?;
            }
            tx.execute(
                "INSERT INTO keypackages (username, kp_bytes, not_after, last_resort, client) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    username,
                    kp_bytes,
                    not_after as i64,
                    i64::from(last_resort),
                    client.unwrap_or("")
                ],
            )?;
            // L1: cap the per-user backlog - a user who publishes KeyPackages that are never claimed
            // (or a hostile caller flooding one username) must not grow this table without bound. Evict
            // the oldest one-time rows past MAX_KEYPACKAGES_PER_USER, counting the last-resort one, which is never
            // evicted (claim order is oldest-first via claim_key_package's own ORDER BY id, so this doesn't starve
            // live claims).
            tx.execute(
                "DELETE FROM keypackages WHERE username = ?1 AND last_resort = 0 AND id NOT IN (
                     SELECT id FROM keypackages WHERE username = ?1 AND last_resort = 0 ORDER BY id DESC
                     LIMIT ?2 - (SELECT COUNT(*) FROM keypackages WHERE username = ?1 AND last_resort = 1)
                 )",
                params![username, MAX_KEYPACKAGES_PER_USER],
            )?;
            Ok(())
        })?
    }

    /// How many unexpired one-time KeyPackages `username` has, and whether it has a last-resort one.
    pub fn key_package_count(&self, username: &str, now_unix: u64) -> anyhow::Result<(u64, bool)> {
        self.client_key_package_count(username, None, now_unix)
    }

    /// [`Self::key_package_count`] of the packages published for `client` alone; `None` counts every client's.
    pub fn client_key_package_count(
        &self,
        username: &str,
        client: Option<&str>,
        now_unix: u64,
    ) -> anyhow::Result<(u64, bool)> {
        let username = mimi_core::uri::canonical(username);
        let (one_time, last_resort): (i64, i64) = self.conn.query_row(
            "SELECT COALESCE(SUM(last_resort = 0), 0), COALESCE(SUM(last_resort = 1), 0)
             FROM keypackages WHERE username = ?1 AND not_after > ?2 AND (?3 IS NULL OR client = ?3)",
            params![username.as_str(), now_unix as i64, client],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok((u64::try_from(one_time).unwrap_or(0), last_resort > 0))
    }

    /// Drop KeyPackages whose `not_after` has passed without ever being claimed (K2 cleanup, L1).
    /// `claim_key_package`'s own `not_after` filter already refuses to SERVE an expired row, but
    /// never claiming it left the row in place forever; this reclaims it. Keyed on the KeyPackage's
    /// own expiry (an absolute timestamp set at publish time), not the delivery TTL.
    pub fn sweep_expired_keypackages(&self, now_unix: u64) -> anyhow::Result<usize> {
        let n = self.conn.execute(
            "DELETE FROM keypackages WHERE not_after < ?1",
            params![now_unix as i64],
        )?;
        Ok(n)
    }

    /// Claim ONE unexpired KeyPackage for `username` (K1 once-only + K2 expiry): the oldest one-time KeyPackage,
    /// which is deleted, or when none is left the last-resort one, which is deleted too unless `keep_last_resort`, when
    /// it stays to be handed out again (DIVERGENCES DIV-23). One transaction, so two concurrent callers cannot get the
    /// same row.
    pub fn claim_key_package(
        &self,
        username: &str,
        now_unix: u64,
        keep_last_resort: bool,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        match self.claim_key_package_meeting(username, now_unix, keep_last_resort, |_| true)? {
            KeyClaim::Claimed(bytes) => Ok(Some(bytes)),
            KeyClaim::NoneStored | KeyClaim::NoneCompatible => Ok(None),
        }
    }

    /// Claim the oldest unexpired one-time KeyPackage of `username` that `meets` accepts, or when none does the
    /// last-resort one, and delete it, unless it is the last-resort one and `keep_last_resort`; the others stay. Says
    /// whether the user had none at all, or only ones `meets` refused.
    pub fn claim_key_package_meeting(
        &self,
        username: &str,
        now_unix: u64,
        keep_last_resort: bool,
        meets: impl Fn(&[u8]) -> bool,
    ) -> anyhow::Result<KeyClaim> {
        let username = mimi_core::uri::canonical(username);
        let username = username.as_str();
        // IMMEDIATE: the claim reads, then deletes, so it takes the write lock first, or two concurrent claims on separate
        // connections would both read and then deadlock upgrading to write.
        let tx = rusqlite::Transaction::new_unchecked(
            &self.conn,
            rusqlite::TransactionBehavior::Immediate,
        )?;
        // One-time KeyPackages first, oldest first; the last-resort one only when no one-time one meets.
        let rows: Vec<(i64, Vec<u8>, bool)> = {
            let mut stmt = tx.prepare(
                "SELECT id, kp_bytes, last_resort FROM keypackages WHERE username = ?1 AND not_after > ?2 \
                 ORDER BY last_resort, id",
            )?;
            let rows = stmt
                .query_map(params![username, now_unix as i64], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, i64>(2)? != 0,
                    ))
                })?
                .collect::<Result<_, _>>()?;
            rows
        };
        if rows.is_empty() {
            return Ok(KeyClaim::NoneStored);
        }
        let Some((id, bytes, last_resort)) = rows.into_iter().find(|(_, bytes, _)| meets(bytes))
        else {
            return Ok(KeyClaim::NoneCompatible);
        };
        if !(last_resort && keep_last_resort) {
            tx.execute("DELETE FROM keypackages WHERE id = ?1", params![id])?;
        }
        tx.commit()?;
        Ok(KeyClaim::Claimed(bytes))
    }

    // ---- /notify dedup (M5) ----

    /// Record a `/notify` body by its SHA-256. Returns true if it was ALREADY seen (duplicate →
    /// caller returns 201, does not re-process), false if first time. `INSERT OR IGNORE` + the
    /// rows-affected count is the atomic dedup primitive.
    pub fn notify_seen(&self, body: &[u8], now_unix: u64) -> anyhow::Result<bool> {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(body);
        let digest: [u8; 32] = h.finalize().into();
        let inserted = self.conn.execute(
            "INSERT OR IGNORE INTO notify_seen (hash, seen_at) VALUES (?1, ?2)",
            params![&digest[..], now_unix as i64],
        )?;
        Ok(inserted == 0) // 0 rows inserted = the hash was already present = duplicate
    }

    /// L1: drop dedup entries older than `older_than_unix` - without this the ledger grows forever
    /// (every distinct `/notify` body seen, ever). Ephemeral relay state, not durable storage, same
    /// as `sweep_expired`'s welcomes/messages.
    pub fn sweep_expired_notify_seen(&self, older_than_unix: u64) -> anyhow::Result<usize> {
        let n = self.conn.execute(
            "DELETE FROM notify_seen WHERE seen_at < ?1",
            params![older_than_unix as i64],
        )?;
        Ok(n)
    }

    // ---- KeyPackageRef routing associations (K3/K4) ----
    // Two index tables keyed by the canonical MLS KeyPackageRef. Associate is INSERT-OR-REPLACE
    // (idempotent; refreshes not_after). Lookup returns None for an unknown ref. `forget_*` deletes a
    // consumed association (after the Welcome is forwarded). The sweep drops expired rows.

    /// K4 (target/follower side): associate a served KeyPackageRef -> the local client it belongs to.
    pub fn associate_kpref_client(
        &self,
        kpref: &[u8],
        username: &str,
        not_after: u64,
    ) -> anyhow::Result<()> {
        let username = mimi_core::uri::canonical(username);
        let username = username.as_str();
        self.conn.execute(
            "INSERT OR REPLACE INTO kpref_client (kpref, username, not_after) VALUES (?1, ?2, ?3)",
            params![kpref, username, not_after as i64],
        )?;
        Ok(())
    }

    /// Resolve a KeyPackageRef to the local client it was served for (K4). None if unknown.
    pub fn client_for_kpref(&self, kpref: &[u8]) -> anyhow::Result<Option<String>> {
        Ok(self
            .conn
            .query_row(
                "SELECT username FROM kpref_client WHERE kpref = ?1",
                params![kpref],
                |r| r.get::<_, String>(0),
            )
            .optional()?)
    }

    /// K3 (hub side): associate a claimed KeyPackageRef -> the target provider that owns it.
    pub fn associate_kpref_provider(
        &self,
        kpref: &[u8],
        provider: &str,
        not_after: u64,
    ) -> anyhow::Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO kpref_provider (kpref, provider, not_after) VALUES (?1, ?2, ?3)",
            params![kpref, provider, not_after as i64],
        )?;
        Ok(())
    }

    /// Resolve a KeyPackageRef to the provider that owns it (K3). None if unknown.
    pub fn provider_for_kpref(&self, kpref: &[u8]) -> anyhow::Result<Option<String>> {
        Ok(self
            .conn
            .query_row(
                "SELECT provider FROM kpref_provider WHERE kpref = ?1",
                params![kpref],
                |r| r.get::<_, String>(0),
            )
            .optional()?)
    }

    /// Record that this provider served the KeyPackage `kpref` names to `requester`, for `target`, for `room` (`None`
    /// when the request named no room).
    pub fn record_kpref_served(
        &self,
        kpref: &[u8],
        requester: &str,
        target: &str,
        room: Option<&str>,
        served_at: u64,
        not_after: u64,
    ) -> anyhow::Result<()> {
        self.conn.execute(
            "INSERT INTO kpref_served (kpref, requester, target, room, served_at, not_after)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                kpref,
                requester,
                target,
                room,
                served_at as i64,
                not_after as i64
            ],
        )?;
        Ok(())
    }

    /// Every time the KeyPackage `kpref` names was served, oldest first.
    pub fn kpref_served(&self, kpref: &[u8]) -> anyhow::Result<Vec<KprefServed>> {
        let mut statement = self.conn.prepare(
            "SELECT requester, target, room FROM kpref_served WHERE kpref = ?1 ORDER BY rowid",
        )?;
        let rows = statement.query_map(params![kpref], |row| {
            Ok(KprefServed {
                requester: row.get(0)?,
                target: row.get(1)?,
                room: row.get(2)?,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Forget both associations for a consumed KeyPackageRef (after its Welcome is forwarded/delivered).
    pub fn forget_kpref(&self, kpref: &[u8]) -> anyhow::Result<()> {
        self.conn
            .execute("DELETE FROM kpref_client WHERE kpref = ?1", params![kpref])?;
        self.conn
            .execute("DELETE FROM kpref_served WHERE kpref = ?1", params![kpref])?;
        self.conn.execute(
            "DELETE FROM kpref_provider WHERE kpref = ?1",
            params![kpref],
        )?;
        Ok(())
    }

    // ---- consent (C1/C2/C3; protocol §5.7) ----
    // Directional (requester -> target) authz the target's provider holds. room_key '' = global.

    /// Set (or replace) a consent record's state. Idempotent on (requester, target, room_key). Bounded
    /// against unbounded growth from a hostile peer flooding requests.
    pub fn set_consent(
        &self,
        requester: &str,
        target: &str,
        room_key: &str,
        state: &str,
        now_unix: u64,
    ) -> anyhow::Result<()> {
        let requester = mimi_core::uri::canonical(requester);
        let requester = requester.as_str();
        let target = mimi_core::uri::canonical(target);
        let target = target.as_str();
        let room_key = mimi_core::uri::canonical(room_key);
        let room_key = room_key.as_str();
        // Only bound on a NEW (requester,target,room_key) row; updates to existing rows are free.
        let exists: bool = self
            .conn
            .query_row(
                "SELECT 1 FROM consent WHERE requester=?1 AND target=?2 AND room_key=?3",
                params![requester, target, room_key],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if !exists {
            let n: i64 = self
                .conn
                .query_row("SELECT COUNT(*) FROM consent", [], |r| r.get(0))?;
            if n >= MAX_CONSENT_RECORDS {
                anyhow::bail!("consent table cap reached ({MAX_CONSENT_RECORDS})");
            }
        }
        let users = self.consent_event_users(requester, target, state);
        self.atomically(|| -> anyhow::Result<()> {
            self.conn.execute(
                "INSERT INTO consent (requester, target, room_key, state, ts) VALUES (?1,?2,?3,?4,?5) \
                 ON CONFLICT(requester, target, room_key) DO UPDATE SET state=excluded.state, ts=excluded.ts",
                params![requester, target, room_key, state, now_unix as i64],
            )?;
            self.consent_events_in(&users, requester, target, room_key, state, now_unix)
        })??;
        if !users.is_empty() {
            self.wake_event_readers();
        }
        Ok(())
    }

    /// Add a consent change to the stream for each of `users` (none when the stream is off).
    fn consent_events_in(
        &self,
        users: &[String],
        requester: &str,
        target: &str,
        room_key: &str,
        state: &str,
        now_unix: u64,
    ) -> anyhow::Result<()> {
        let change = ConsentChange {
            requester: requester.to_string(),
            target: target.to_string(),
            room: (!room_key.is_empty()).then(|| room_key.to_string()),
            state: state.to_string(),
            message: None,
            reason: None,
        };
        for user in users {
            Self::append_consent_event_in(&self.conn, user, &change, now_unix)?;
        }
        Ok(())
    }

    /// Add `change` to the stream for `user`, when the stream is on and the user is one of ours.
    fn consent_event_for(
        &self,
        user: &str,
        change: &ConsentChange,
        now_unix: u64,
    ) -> anyhow::Result<()> {
        if let Some(user) = self.event_user(user) {
            Self::append_consent_event_in(&self.conn, &user, change, now_unix)?;
            self.wake_event_readers();
        }
        Ok(())
    }

    /// Delete a consent record (used by `cancel` of a pending request). True if a row was removed.
    pub fn delete_consent(
        &self,
        requester: &str,
        target: &str,
        room_key: &str,
    ) -> anyhow::Result<bool> {
        let requester = mimi_core::uri::canonical(requester);
        let requester = requester.as_str();
        let target = mimi_core::uri::canonical(target);
        let target = target.as_str();
        let room_key = mimi_core::uri::canonical(room_key);
        let room_key = room_key.as_str();
        self.remove_consent_row(
            "DELETE FROM consent WHERE requester=?1 AND target=?2 AND room_key=?3 AND state='requested'",
            "DELETE FROM consent WHERE requester=?1 AND target=?2 AND room_key=?3",
            requester,
            target,
            room_key,
        )
    }

    /// Run `delete` on one consent record; when it removed a pending request (`pending` names one) and the stream is on,
    /// the target is told the request was withdrawn. True when a row was removed.
    fn remove_consent_row(
        &self,
        pending: &str,
        delete: &str,
        requester: &str,
        target: &str,
        room_key: &str,
    ) -> anyhow::Result<bool> {
        if self.events.is_none() {
            let n = self
                .conn
                .execute(delete, params![requester, target, room_key])?;
            return Ok(n > 0);
        }
        let users = self.consent_event_users(requester, target, "withdrawn");
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        let removed = self.atomically(|| -> anyhow::Result<bool> {
            let was_pending = self
                .conn
                .query_row(
                    &pending.replacen("DELETE FROM consent", "SELECT 1 FROM consent", 1),
                    params![requester, target, room_key],
                    |_| Ok(()),
                )
                .optional()?
                .is_some();
            let n = self
                .conn
                .execute(delete, params![requester, target, room_key])?;
            if n > 0 && was_pending {
                self.consent_events_in(&users, requester, target, room_key, "withdrawn", now_unix)?;
            }
            Ok(n > 0)
        })??;
        if removed && !users.is_empty() {
            self.wake_event_readers();
        }
        Ok(removed)
    }

    /// Withdraw a pending request for an EXACT scope, and nothing else: a grant, a revoke or a preemptive denial the
    /// target made stays. True when a request was withdrawn.
    pub fn withdraw_consent_request(
        &self,
        requester: &str,
        target: &str,
        room_key: &str,
    ) -> anyhow::Result<bool> {
        let requester = mimi_core::uri::canonical(requester);
        let requester = requester.as_str();
        let target = mimi_core::uri::canonical(target);
        let target = target.as_str();
        let room_key = mimi_core::uri::canonical(room_key);
        let room_key = room_key.as_str();
        let pending =
            "DELETE FROM consent WHERE requester=?1 AND target=?2 AND room_key=?3 AND state='requested'";
        self.remove_consent_row(pending, pending, requester, target, room_key)
    }

    /// The raw consent state for an EXACT scope (requester, target, room_key). None if no record.
    pub fn consent_state(
        &self,
        requester: &str,
        target: &str,
        room_key: &str,
    ) -> anyhow::Result<Option<String>> {
        let requester = mimi_core::uri::canonical(requester);
        let requester = requester.as_str();
        let target = mimi_core::uri::canonical(target);
        let target = target.as_str();
        let room_key = mimi_core::uri::canonical(room_key);
        let room_key = room_key.as_str();
        Ok(self
            .conn
            .query_row(
                "SELECT state FROM consent WHERE requester=?1 AND target=?2 AND room_key=?3",
                params![requester, target, room_key],
                |r| r.get::<_, String>(0),
            )
            .optional()?)
    }

    /// The pending requests made of `target` since `cutoff` (unix seconds), after the row `after`, oldest first, at most
    /// `limit`: (row id, requester, room key, when). A room key of '' is a request for any room.
    pub fn consent_requests_for(
        &self,
        target: &str,
        after: i64,
        cutoff: u64,
        limit: usize,
    ) -> anyhow::Result<Vec<(i64, String, String, u64)>> {
        let target = mimi_core::uri::canonical(target);
        let mut statement = self.conn.prepare(
            "SELECT rowid, requester, room_key, ts FROM consent \
             WHERE target = ?1 AND state = 'requested' AND rowid > ?2 AND ts >= ?3 \
             ORDER BY rowid LIMIT ?4",
        )?;
        let rows = statement
            .query_map(
                params![
                    target,
                    after,
                    i64::try_from(cutoff).unwrap_or(i64::MAX),
                    i64::try_from(limit).unwrap_or(i64::MAX)
                ],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        u64::try_from(row.get::<_, i64>(3)?).unwrap_or(0),
                    ))
                },
            )?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Drop the pending requests made before `cutoff` (unix seconds). A decision is never dropped. Returns how many.
    pub fn expire_consent_requests(&self, cutoff: u64) -> anyhow::Result<usize> {
        Ok(self.conn.execute(
            "DELETE FROM consent WHERE state = 'requested' AND ts < ?1",
            params![i64::try_from(cutoff).unwrap_or(i64::MAX)],
        )?)
    }

    /// The grants `requester` holds from others: (target, room key, when), oldest first.
    pub fn consent_grants_held_by(
        &self,
        requester: &str,
    ) -> anyhow::Result<Vec<(String, String, u64)>> {
        let requester = mimi_core::uri::canonical(requester);
        let mut statement = self.conn.prepare(
            "SELECT target, room_key, ts FROM consent WHERE requester = ?1 AND state = 'granted' \
             ORDER BY ts, rowid",
        )?;
        let rows = statement
            .query_map(params![requester], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    u64::try_from(row.get::<_, i64>(2)?).unwrap_or(0),
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Delete every consent row whose target is `target`: its decisions and the requests made of it. Returns how many.
    pub fn clear_consent_as_target(&self, target: &str) -> anyhow::Result<usize> {
        let target = mimi_core::uri::canonical(target);
        Ok(self
            .conn
            .execute("DELETE FROM consent WHERE target = ?1", params![target])?)
    }

    // ---- abuse reports (§5.9; DIV-8) ----

    /// Persist a metadata-only abuse report. Bounded by [`MAX_ABUSE_REPORTS`] (anti-flood) -
    /// there is no eviction policy for this table (unlike the KeyPackage/queue tables): a report is
    /// an incident record, not ephemeral relay state, so once the cap is reached new reports are
    /// refused (fail-closed) rather than silently dropping the oldest one.
    /// The row holds `report`'s metadata and `messages`, the counts of what it attached; never the messages.
    pub fn record_abuse_report(
        &self,
        room_uri: &str,
        report: &mimi_core::protocol_wire::AbuseReport,
        messages: crate::abuse_report::Counts,
        now_unix: u64,
    ) -> anyhow::Result<()> {
        let room_uri = mimi_core::uri::canonical(room_uri);
        let room_uri = room_uri.as_str();
        let reporting_user = mimi_core::uri::canonical(&report.reporting_user.0);
        let reporting_user = reporting_user.as_str();
        let alleged_abuser_uri = mimi_core::uri::canonical(&report.alleged_abuser_uri.0);
        let alleged_abuser_uri = alleged_abuser_uri.as_str();
        let (reason_code, note) = (report.reason_code, report.note.as_str());
        let n: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM abuse_reports", [], |r| r.get(0))?;
        if n >= MAX_ABUSE_REPORTS {
            anyhow::bail!("abuse_reports table cap reached ({MAX_ABUSE_REPORTS})");
        }
        self.conn.execute(
            "INSERT INTO abuse_reports (room_uri, reporting_user, alleged_abuser_uri, reason_code, note, ts, \
             verified_messages, unverified_messages) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                room_uri,
                reporting_user,
                alleged_abuser_uri,
                reason_code as i64,
                note,
                now_unix as i64,
                i64::try_from(messages.verified)?,
                i64::try_from(messages.unverified)?
            ],
        )?;
        Ok(())
    }

    /// The (verified, unverified) message counts of a room's persisted abuse reports, oldest first (test/inspection
    /// helper).
    pub fn abuse_report_message_counts(&self, room_uri: &str) -> anyhow::Result<Vec<(i64, i64)>> {
        let room_uri = mimi_core::uri::canonical(room_uri);
        let mut statement = self.conn.prepare(
            "SELECT verified_messages, unverified_messages FROM abuse_reports WHERE room_uri=?1 ORDER BY id",
        )?;
        let rows = statement.query_map(params![room_uri], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Count of persisted abuse reports for a room (test/inspection helper).
    pub fn abuse_report_count(&self, room_uri: &str) -> anyhow::Result<i64> {
        let room_uri = mimi_core::uri::canonical(room_uri);
        let room_uri = room_uri.as_str();
        Ok(self.conn.query_row(
            "SELECT COUNT(*) FROM abuse_reports WHERE room_uri=?1",
            params![room_uri],
            |r| r.get(0),
        )?)
    }

    // ---- room metadata (protocol-07 §10) ----

    /// Keep a room's metadata, replacing what it had.
    pub fn set_room_metadata(
        &self,
        room_uri: &str,
        metadata: &[u8],
        now_unix: u64,
    ) -> anyhow::Result<()> {
        let room_uri = mimi_core::uri::canonical(room_uri);
        self.conn.execute(
            "INSERT INTO room_metadata (room_uri, metadata, ts) VALUES (?1,?2,?3) \
             ON CONFLICT(room_uri) DO UPDATE SET metadata=excluded.metadata, ts=excluded.ts",
            params![room_uri, metadata, now_unix as i64],
        )?;
        Ok(())
    }

    /// Forget a room's metadata.
    pub fn clear_room_metadata(&self, room_uri: &str) -> anyhow::Result<()> {
        let room_uri = mimi_core::uri::canonical(room_uri);
        self.conn.execute(
            "DELETE FROM room_metadata WHERE room_uri = ?1",
            params![room_uri.as_str()],
        )?;
        Ok(())
    }

    /// A room's metadata, or None when it has none.
    pub fn room_metadata(&self, room_uri: &str) -> anyhow::Result<Option<Vec<u8>>> {
        let room_uri = mimi_core::uri::canonical(room_uri);
        Ok(self
            .conn
            .query_row(
                "SELECT metadata FROM room_metadata WHERE room_uri = ?1",
                params![room_uri],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .optional()?)
    }

    // ---- room policy + member roles (P1-P6; room-policy-04) ----

    /// Store a room's policy (JSON-encoded RoomPolicy). Idempotent on room_uri.
    pub fn set_room_policy(
        &self,
        room_uri: &str,
        policy_json: &str,
        now_unix: u64,
    ) -> anyhow::Result<()> {
        let room_uri = mimi_core::uri::canonical(room_uri);
        let room_uri = room_uri.as_str();
        self.conn.execute(
            "INSERT INTO room_policy (room_uri, policy_json, ts) VALUES (?1,?2,?3) \
             ON CONFLICT(room_uri) DO UPDATE SET policy_json=excluded.policy_json, ts=excluded.ts",
            params![room_uri, policy_json, now_unix as i64],
        )?;
        Ok(())
    }

    /// Forget the room's policy: a room with none is not checked by role.
    pub fn clear_room_policy(&self, room_uri: &str) -> anyhow::Result<()> {
        let room_uri = mimi_core::uri::canonical(room_uri);
        self.conn.execute(
            "DELETE FROM room_policy WHERE room_uri = ?1",
            params![room_uri.as_str()],
        )?;
        Ok(())
    }

    /// The room's policy JSON, or None (default-permissive, no policy set).
    pub fn room_policy_json(&self, room_uri: &str) -> anyhow::Result<Option<String>> {
        let room_uri = mimi_core::uri::canonical(room_uri);
        let room_uri = room_uri.as_str();
        Ok(self
            .conn
            .query_row(
                "SELECT policy_json FROM room_policy WHERE room_uri = ?1",
                params![room_uri],
                |r| r.get::<_, String>(0),
            )
            .optional()?)
    }

    /// Assign a member's role within a room (P1: exactly one role per member, PK enforces it).
    pub fn set_member_role(
        &self,
        room_uri: &str,
        member_uri: &str,
        role_index: u32,
    ) -> anyhow::Result<()> {
        let room_uri = mimi_core::uri::canonical(room_uri);
        let room_uri = room_uri.as_str();
        let member_uri = mimi_core::uri::canonical(member_uri);
        let member_uri = member_uri.as_str();
        Self::set_member_role_on(&self.conn, room_uri, member_uri, role_index)
    }

    /// Shared body for `set_member_role`, parameterized over the connection so
    /// `apply_participant_list_update` can run it inside a transaction (a `rusqlite::Transaction`
    /// derefs to `Connection`, so a `&Transaction` coerces at the call site with no extra code).
    fn set_member_role_on(
        conn: &Connection,
        room_uri: &str,
        member_uri: &str,
        role_index: u32,
    ) -> anyhow::Result<()> {
        let room_uri = mimi_core::uri::canonical(room_uri);
        let room_uri = room_uri.as_str();
        let member_uri = mimi_core::uri::canonical(member_uri);
        let member_uri = member_uri.as_str();
        conn.execute(
            "INSERT INTO member_role (room_uri, member_uri, role_index) VALUES (?1,?2,?3) \
             ON CONFLICT(room_uri, member_uri) DO UPDATE SET role_index=excluded.role_index",
            params![room_uri, member_uri, role_index as i64],
        )?;
        Ok(())
    }

    /// A member's role_index in a room, or None if unassigned.
    pub fn member_role(&self, room_uri: &str, member_uri: &str) -> anyhow::Result<Option<u32>> {
        let room_uri = mimi_core::uri::canonical(room_uri);
        let room_uri = room_uri.as_str();
        let member_uri = mimi_core::uri::canonical(member_uri);
        let member_uri = member_uri.as_str();
        Ok(self
            .conn
            .query_row(
                "SELECT role_index FROM member_role WHERE room_uri = ?1 AND member_uri = ?2",
                params![room_uri, member_uri],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .map(|n| n as u32))
    }

    // ---- enrollment (the opt-in) ----

    pub fn enroll(&self, username: &str) -> anyhow::Result<()> {
        let username = mimi_core::uri::canonical(username);
        let username = username.as_str();
        self.conn.execute(
            "INSERT OR IGNORE INTO enrolled (username) VALUES (?1)",
            params![username],
        )?;
        Ok(())
    }

    /// Whether an unexpired KeyPackage is kept under `username` (a name, or a URI in any form that canonicalizes to the
    /// one it was published under).
    pub fn holds_key_material(&self, username: &str, now_unix: u64) -> anyhow::Result<bool> {
        let username = mimi_core::uri::canonical(username);
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM keypackages WHERE username = ?1 AND not_after > ?2 LIMIT 1",
                params![username.as_str(), now_unix as i64],
                |row| row.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    pub fn is_enrolled(&self, username: &str) -> anyhow::Result<bool> {
        let username = mimi_core::uri::canonical(username);
        let username = username.as_str();
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM enrolled WHERE username = ?1",
                params![username],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    // ---- store-and-forward delivery (welcomes + messages) ----
    // Both store OPAQUE bytes keyed by `recipient` (routing metadata; never decrypted). Enqueue enforces
    // the per-recipient queue cap; fetch is FIFO and DELETES what it returns (deliver-once).

    fn enqueue(
        &self,
        table: &str,
        recipient: &str,
        bytes: &[u8],
        cap: i64,
        now_unix: u64,
    ) -> anyhow::Result<()> {
        self.enqueue_all(
            table,
            recipient,
            &[bytes],
            cap,
            now_unix,
            None,
            None,
            HubAcceptance::default(),
        )
    }

    /// Queue `items` for `recipient`, all or none: when the queue has no room for every one of them, or one is out of
    /// bounds, nothing is queued and the refusal is a [`QueueRefused`]. Any other error is the store's own.
    /// `acceptance` is written only to the messages table; what it says of a message being a Commit or a proposal
    /// ([`Carried`]) decides its bounds and what it is counted with.
    #[allow(clippy::too_many_arguments)]
    fn enqueue_all(
        &self,
        table: &str,
        recipient: &str,
        items: &[&[u8]],
        cap: i64,
        now_unix: u64,
        room: Option<&str>,
        ratchet_tree_option: Option<&[u8]>,
        acceptance: HubAcceptance<'_>,
    ) -> anyhow::Result<()> {
        if self.events.is_some() {
            let kind = if table == "welcomes" {
                EventKind::Welcome
            } else {
                EventKind::Message
            };
            let Some(user) = self.event_user(recipient) else {
                return Err(QueueRefused("recipient is not a user of this provider".into()).into());
            };
            return self.append_events(
                kind,
                &user,
                room,
                items,
                ratchet_tree_option,
                acceptance,
                now_unix,
            );
        }
        let recipient = mimi_core::uri::canonical(recipient);
        let recipient = recipient.as_str();
        if recipient.is_empty() || recipient.len() > RECIPIENT_MAX_LEN {
            return Err(
                QueueRefused(format!("recipient must be 1..={RECIPIENT_MAX_LEN} bytes")).into(),
            );
        }
        let handshake = table == "messages" && acceptance.carried.is_handshake();
        let max = if table == "welcomes" {
            MAX_HANDSHAKE_BYTES
        } else {
            acceptance.carried.max_bytes()
        };
        within_bounds(items, max)?;
        self.atomically(|| -> anyhow::Result<()> {
            let tx = &self.conn;
            if handshake {
                let waiting = tx.query_row(
                    &format!(
                        "SELECT {} FROM messages WHERE recipient = ?1 AND handshake = 1 AND room IS ?2",
                        Waiting::COLUMNS
                    ),
                    params![recipient, room],
                    Waiting::read,
                )?;
                if !waiting.takes_handshakes(items) {
                    return Err(handshakes_full().into());
                }
            } else {
                let counted = if table == "messages" {
                    " AND handshake = 0"
                } else {
                    ""
                };
                let depth: i64 = tx.query_row(
                    &format!("SELECT COUNT(*) FROM {table} WHERE recipient = ?1{counted}"),
                    params![recipient],
                    |r| r.get(0),
                )?;
                let wanted = i64::try_from(items.len()).unwrap_or(i64::MAX);
                if depth.saturating_add(wanted) > cap {
                    return Err(
                        QueueRefused(format!("queue full for recipient (cap {cap})")).into(),
                    );
                }
            }
            for bytes in items {
                if table == "welcomes" {
                    tx.execute(
                        "INSERT INTO welcomes (recipient, bytes, ts, room, ratchet_tree_option) \
                         VALUES (?1, ?2, ?3, ?4, ?5)",
                        params![recipient, bytes, now_unix as i64, room, ratchet_tree_option],
                    )?;
                } else {
                    tx.execute(
                        &format!(
                            "INSERT INTO {table} (recipient, bytes, ts, accepted_ms, frank, handshake, room) \
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)"
                        ),
                        params![
                            recipient,
                            bytes,
                            now_unix as i64,
                            accepted_ms_to_sql(acceptance.accepted_ms),
                            acceptance.frank,
                            i64::from(handshake),
                            room
                        ],
                    )?;
                }
            }
            Ok(())
        })?
    }

    /// Fetch+delete the oldest queued item for `recipient` (deliver-once, FIFO). None when empty.
    fn dequeue(&self, table: &str, recipient: &str) -> anyhow::Result<Option<Vec<u8>>> {
        let recipient = mimi_core::uri::canonical(recipient);
        let recipient = recipient.as_str();
        let row = self
            .conn
            .query_row(
                &format!(
                    "DELETE FROM {table} \
                     WHERE id = (SELECT id FROM {table} WHERE recipient = ?1 ORDER BY id LIMIT 1) \
                     RETURNING bytes"
                ),
                params![recipient],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .optional()?;
        Ok(row)
    }

    /// The first items of [`Self::queue_page`], however large.
    #[cfg(test)]
    pub fn peek_queue(
        &self,
        kind: QueueKind,
        recipients: &[&str],
        after: i64,
        limit: usize,
    ) -> anyhow::Result<Vec<QueuedItem>> {
        Ok(self
            .queue_page(kind, recipients, after, limit, usize::MAX)?
            .0)
    }

    /// The oldest items queued for any of `recipients` after `after` (by id), without removing them, and whether more
    /// wait behind them: at most `limit` items, and none past `max_bytes` of them together but the first. The client lane
    /// reads this way and removes what it has handled with [`Self::ack_queue`].
    pub fn queue_page(
        &self,
        kind: QueueKind,
        recipients: &[&str],
        after: i64,
        limit: usize,
        max_bytes: usize,
    ) -> anyhow::Result<(Vec<QueuedItem>, bool)> {
        let table = kind.table();
        let names: Vec<String> = recipients
            .iter()
            .map(|r| mimi_core::uri::canonical(r))
            .collect();
        let mut out: Vec<QueuedItem> = Vec::new();
        let mut held = 0usize;
        let mut more = false;
        // Only the welcomes table has a room and a tree option, and only the messages table what the room's hub said.
        let (room, tree, accepted, frank) = match kind {
            QueueKind::Welcomes => ("room", "ratchet_tree_option", "NULL", "NULL"),
            QueueKind::Messages => ("NULL", "NULL", "accepted_ms", "frank"),
        };
        let mut statement = self.conn.prepare(&format!(
            "SELECT id, bytes, ts, {room}, {tree}, {accepted}, {frank} FROM {table} \
             WHERE recipient IN (?1, ?2) AND id > ?3 ORDER BY id LIMIT ?4"
        ))?;
        let first = names.first().map(String::as_str).unwrap_or("");
        let second = names.get(1).map(String::as_str).unwrap_or(first);
        let rows = statement.query_map(
            params![
                first,
                second,
                after,
                i64::try_from(limit.saturating_add(1)).unwrap_or(i64::MAX)
            ],
            |r| {
                Ok(QueuedItem {
                    id: r.get(0)?,
                    bytes: r.get(1)?,
                    received_at: r.get(2)?,
                    room: r.get(3)?,
                    ratchet_tree_option: r.get(4)?,
                    accepted_ms: accepted_ms_from_sql(r.get(5)?),
                    frank: r.get(6)?,
                })
            },
        )?;
        for row in rows {
            let item = row?;
            let bytes = item.bytes.len() + item.ratchet_tree_option.as_ref().map_or(0, Vec::len);
            held = held.saturating_add(bytes);
            if out.len() == limit || (!out.is_empty() && held > max_bytes) {
                more = true;
                break;
            }
            out.push(item);
        }
        Ok((out, more))
    }

    /// Remove the items queued for any of `recipients` with an id up to `up_to`; returns how many went.
    pub fn ack_queue(
        &self,
        kind: QueueKind,
        recipients: &[&str],
        up_to: i64,
    ) -> anyhow::Result<usize> {
        let table = kind.table();
        let names: Vec<String> = recipients
            .iter()
            .map(|r| mimi_core::uri::canonical(r))
            .collect();
        let first = names.first().map(String::as_str).unwrap_or("");
        let second = names.get(1).map(String::as_str).unwrap_or(first);
        Ok(self.conn.execute(
            &format!("DELETE FROM {table} WHERE recipient IN (?1, ?2) AND id <= ?3"),
            params![first, second, up_to],
        )?)
    }

    /// Remove every KeyPackage published for `username`; returns how many went.
    pub fn remove_key_packages(&self, username: &str) -> anyhow::Result<usize> {
        self.remove_client_key_packages(username, None)
    }

    /// Remove the packages published for `client` of `username`, leaving those of the user's other clients; `None`
    /// removes every one of the user's.
    pub fn remove_client_key_packages(
        &self,
        username: &str,
        client: Option<&str>,
    ) -> anyhow::Result<usize> {
        let username = mimi_core::uri::canonical(username);
        Ok(self.conn.execute(
            "DELETE FROM keypackages WHERE username = ?1 AND (?2 IS NULL OR client = ?2)",
            params![username, client],
        )?)
    }

    pub fn enqueue_welcome(
        &self,
        recipient: &str,
        bytes: &[u8],
        now_unix: u64,
    ) -> anyhow::Result<()> {
        self.enqueue_room_welcome(recipient, None, bytes, None, now_unix)
    }

    /// Queue a Welcome for `recipient`, naming the room it joins when the caller knows it: the room this hub fanned it
    /// out for, or the room a hub's `notify` named. A Welcome alone does not say which room it is for, and the client
    /// lane passes the room on to its user.
    pub fn enqueue_room_welcome(
        &self,
        recipient: &str,
        room: Option<&str>,
        bytes: &[u8],
        ratchet_tree_option: Option<&[u8]>,
        now_unix: u64,
    ) -> anyhow::Result<()> {
        let room = room.map(mimi_core::uri::canonical);
        self.enqueue_all(
            "welcomes",
            recipient,
            &[bytes],
            MAX_QUEUE_WELCOMES,
            now_unix,
            room.as_deref(),
            ratchet_tree_option,
            HubAcceptance::default(),
        )
    }
    pub fn fetch_welcome(&self, recipient: &str) -> anyhow::Result<Option<Vec<u8>>> {
        Ok(self.take_welcome_item(recipient)?.map(|item| item.bytes))
    }

    /// Take the oldest Welcome queued for `recipient`, with the room and the `RatchetTreeOption` its row was queued
    /// with. One statement removes the row and returns all of it, so the tree handed out is always the row's own and
    /// is never left behind or lost between a read and a delete.
    pub fn take_welcome_item(&self, recipient: &str) -> anyhow::Result<Option<QueuedItem>> {
        let recipient = mimi_core::uri::canonical(recipient);
        Ok(self
            .conn
            .query_row(
                "DELETE FROM welcomes \
                 WHERE id = (SELECT id FROM welcomes WHERE recipient = ?1 ORDER BY id LIMIT 1) \
                 RETURNING id, bytes, ts, room, ratchet_tree_option",
                params![recipient],
                |r| {
                    Ok(QueuedItem {
                        id: r.get(0)?,
                        bytes: r.get(1)?,
                        received_at: r.get(2)?,
                        room: r.get(3)?,
                        ratchet_tree_option: r.get(4)?,
                        accepted_ms: None,
                        frank: None,
                    })
                },
            )
            .optional()?)
    }
    /// Make every later message enqueue fail as a store error (not a refusal), for tests of what a fan-out does then.
    #[cfg(test)]
    pub(crate) fn break_message_queue_for_test(&self) {
        self.conn.execute_batch("DROP TABLE messages").unwrap();
    }

    /// Queue several messages of `room` for `recipient` in order, all or none (see [`Self::enqueue_all`]). The room
    /// reaches the event stream; a per-user message queue counts by it and does not hand it out.
    pub fn enqueue_messages(
        &self,
        recipient: &str,
        room: Option<&str>,
        messages: &[&[u8]],
        now_unix: u64,
    ) -> anyhow::Result<()> {
        self.enqueue_accepted_messages(
            recipient,
            room,
            messages,
            HubAcceptance::default(),
            now_unix,
        )
    }

    /// [`Self::enqueue_messages`], keeping with each message what the room's hub said when it accepted them: its time
    /// and, for an application message, its frank, which the client lane passes on as they came.
    pub fn enqueue_accepted_messages(
        &self,
        recipient: &str,
        room: Option<&str>,
        messages: &[&[u8]],
        acceptance: HubAcceptance<'_>,
        now_unix: u64,
    ) -> anyhow::Result<()> {
        let room = room.map(mimi_core::uri::canonical);
        self.enqueue_all(
            "messages",
            recipient,
            messages,
            MAX_QUEUE_MESSAGES,
            now_unix,
            room.as_deref(),
            None,
            acceptance,
        )
    }

    pub fn enqueue_message(
        &self,
        recipient: &str,
        bytes: &[u8],
        now_unix: u64,
    ) -> anyhow::Result<()> {
        let recipient = mimi_core::uri::canonical(recipient);
        let recipient = recipient.as_str();
        self.enqueue("messages", recipient, bytes, MAX_QUEUE_MESSAGES, now_unix)
    }
    pub fn fetch_message(&self, recipient: &str) -> anyhow::Result<Option<Vec<u8>>> {
        let recipient = mimi_core::uri::canonical(recipient);
        let recipient = recipient.as_str();
        self.dequeue("messages", recipient)
    }

    // ---- room participant list (R1-R3; the hub's membership state) ----

    /// Add (or refresh) a participant in a room, recording their provider authority (the fan-out routing
    /// key). Idempotent on (room, member). Bounded: rejects new rooms past MAX_ROOMS and new members past
    /// MAX_PARTICIPANTS_PER_ROOM (existing members refresh freely).
    pub fn add_participant(
        &self,
        room_uri: &str,
        member_uri: &str,
        authority: &str,
        now_unix: u64,
    ) -> anyhow::Result<()> {
        let room_uri = mimi_core::uri::canonical(room_uri);
        let room_uri = room_uri.as_str();
        let member_uri = mimi_core::uri::canonical(member_uri);
        let member_uri = member_uri.as_str();
        Self::add_participant_on(&self.conn, room_uri, member_uri, authority, now_unix)
    }

    /// Shared body for `add_participant` - see `set_member_role_on`'s doc for why this is
    /// parameterized over the connection.
    fn add_participant_on(
        conn: &Connection,
        room_uri: &str,
        member_uri: &str,
        authority: &str,
        now_unix: u64,
    ) -> anyhow::Result<()> {
        let room_uri = mimi_core::uri::canonical(room_uri);
        let room_uri = room_uri.as_str();
        let member_uri = mimi_core::uri::canonical(member_uri);
        let member_uri = member_uri.as_str();
        let exists: bool = conn
            .query_row(
                "SELECT 1 FROM room_participants WHERE room_uri = ?1 AND member_uri = ?2",
                params![room_uri, member_uri],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if !exists {
            let room_known: bool = conn
                .query_row(
                    "SELECT 1 FROM room_participants WHERE room_uri = ?1 LIMIT 1",
                    params![room_uri],
                    |_| Ok(()),
                )
                .optional()?
                .is_some();
            if !room_known {
                let rooms: i64 = conn.query_row(
                    "SELECT COUNT(DISTINCT room_uri) FROM room_participants",
                    [],
                    |r| r.get(0),
                )?;
                if rooms >= MAX_ROOMS {
                    anyhow::bail!("room cap reached ({MAX_ROOMS})");
                }
            }
            let members: i64 = conn.query_row(
                "SELECT COUNT(*) FROM room_participants WHERE room_uri = ?1",
                params![room_uri],
                |r| r.get(0),
            )?;
            if members >= MAX_PARTICIPANTS_PER_ROOM {
                anyhow::bail!("participant cap reached for room ({MAX_PARTICIPANTS_PER_ROOM})");
            }
        }
        // SECURITY: a re-add may refresh `ts` but MUST NOT silently flip `authority` (the routing key).
        // The WHERE guard makes the UPDATE a no-op if the authority differs; we then detect that and
        // reject, so a member's provider can only change via an explicit remove + fresh add.
        let changed = conn.execute(
            "INSERT INTO room_participants (room_uri, member_uri, authority, ts, seq) \
             VALUES (?1,?2,?3,?4, (SELECT COALESCE(MAX(seq), 0) + 1 FROM room_participants WHERE room_uri = ?1)) \
             ON CONFLICT(room_uri, member_uri) DO UPDATE SET ts=excluded.ts \
             WHERE room_participants.authority = excluded.authority",
            params![room_uri, member_uri, authority, now_unix as i64],
        )?;
        if changed == 0 && exists {
            anyhow::bail!(
                "refusing to change a participant's authority on re-add (remove + re-add to move providers)"
            );
        }
        Ok(())
    }

    /// Remove a participant (R2/R3: a removed member no longer receives fan-out). Returns true if a row
    /// was removed.
    pub fn remove_participant(&self, room_uri: &str, member_uri: &str) -> anyhow::Result<bool> {
        let room_uri = mimi_core::uri::canonical(room_uri);
        let room_uri = room_uri.as_str();
        let member_uri = mimi_core::uri::canonical(member_uri);
        let member_uri = member_uri.as_str();
        Self::remove_participant_on(&self.conn, room_uri, member_uri)
    }

    /// Shared body for `remove_participant` - see `set_member_role_on`'s doc for why this is
    /// parameterized over the connection.
    fn remove_participant_on(
        conn: &Connection,
        room_uri: &str,
        member_uri: &str,
    ) -> anyhow::Result<bool> {
        let room_uri = mimi_core::uri::canonical(room_uri);
        let room_uri = room_uri.as_str();
        let member_uri = mimi_core::uri::canonical(member_uri);
        let member_uri = member_uri.as_str();
        let n = conn.execute(
            "DELETE FROM room_participants WHERE room_uri = ?1 AND member_uri = ?2",
            params![room_uri, member_uri],
        )?;
        Ok(n > 0)
    }

    /// All participants of a room as (member_uri, authority), in the order of the room's participants
    /// vector (protocol §7.5): the order they joined in, with a removal closing the gap.
    pub fn list_participants(&self, room_uri: &str) -> anyhow::Result<Vec<(String, String)>> {
        let room_uri = mimi_core::uri::canonical(room_uri);
        let room_uri = room_uri.as_str();
        Ok(self
            .list_participant_rows(room_uri)?
            .into_iter()
            .map(|row| (row.member_uri, row.authority))
            .collect())
    }

    /// The same list with each participant's assigned role (None where the hub holds none).
    pub fn list_participant_rows(&self, room_uri: &str) -> anyhow::Result<Vec<ParticipantRow>> {
        let room_uri = mimi_core::uri::canonical(room_uri);
        let room_uri = room_uri.as_str();
        let mut stmt = self.conn.prepare(
            "SELECT p.member_uri, p.authority, r.role_index \
             FROM room_participants p \
             LEFT JOIN member_role r ON r.room_uri = p.room_uri AND r.member_uri = p.member_uri \
             WHERE p.room_uri = ?1 ORDER BY p.seq",
        )?;
        let rows = stmt
            .query_map(params![room_uri], |r| {
                Ok(ParticipantRow {
                    member_uri: r.get(0)?,
                    authority: r.get(1)?,
                    role_index: r.get::<_, Option<i64>>(2)?.map(|n| n as u32),
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Hold `proposals` (each its `ProposalRef` and the message as sent) for the room's next Commit at `epoch`, as one
    /// transaction. What the room held for another epoch, or for longer than [`PROPOSAL_TTL_SECS`], is dropped first; a
    /// proposal already held is kept as it was. Past the per-room count or byte bound nothing is held, and the error says
    /// which bound.
    pub fn hold_proposals(
        &self,
        room_uri: &str,
        epoch: u64,
        proposals: &[(Vec<u8>, Vec<u8>)],
        now_unix: u64,
    ) -> anyhow::Result<()> {
        let room_uri = mimi_core::uri::canonical(room_uri);
        let room_uri = room_uri.as_str();
        self.atomically(|| -> anyhow::Result<()> {
            let tx = &self.conn;
            tx.execute(
                "DELETE FROM pending_proposals WHERE room_uri = ?1 AND (epoch <> ?2 OR ts < ?3)",
                params![room_uri, epoch as i64, expired_before(now_unix)],
            )?;
            for (reference, message) in proposals {
                tx.execute(
                    "INSERT OR IGNORE INTO pending_proposals (room_uri, epoch, reference, message, ts) \
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![room_uri, epoch as i64, reference, message, now_unix as i64],
                )?;
            }
            let (held, bytes): (i64, i64) = tx.query_row(
                "SELECT COUNT(*), COALESCE(SUM(LENGTH(message)), 0) FROM pending_proposals WHERE room_uri = ?1",
                params![room_uri],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            if held > MAX_PENDING_PROPOSALS_PER_ROOM {
                anyhow::bail!(
                    "pending proposal cap reached for room ({MAX_PENDING_PROPOSALS_PER_ROOM})"
                );
            }
            if bytes > MAX_HELD_PROPOSAL_BYTES_PER_ROOM {
                anyhow::bail!(
                    "pending proposal byte cap reached for room ({MAX_HELD_PROPOSAL_BYTES_PER_ROOM})"
                );
            }
            Ok(())
        })?
    }

    /// The proposals held for the room's next Commit at `epoch` and not expired at `now_unix`, each its `ProposalRef` and
    /// the message as sent, in the order they arrived.
    pub fn held_proposals(
        &self,
        room_uri: &str,
        epoch: u64,
        now_unix: u64,
    ) -> anyhow::Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let room_uri = mimi_core::uri::canonical(room_uri);
        let room_uri = room_uri.as_str();
        let mut stmt = self.conn.prepare(
            "SELECT reference, message FROM pending_proposals \
             WHERE room_uri = ?1 AND epoch = ?2 AND ts >= ?3 ORDER BY ts, rowid",
        )?;
        let rows = stmt
            .query_map(
                params![room_uri, epoch as i64, expired_before(now_unix)],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Once a Commit at `epoch` is accepted: drop what the room holds for that epoch and every earlier one, and record
    /// that the room's next Commit is at `epoch + 1`, unless the hub already knows a later one.
    pub fn commit_accepted_at(&self, room_uri: &str, epoch: u64) -> anyhow::Result<()> {
        let room_uri = mimi_core::uri::canonical(room_uri);
        let room_uri = room_uri.as_str();
        self.atomically(|| -> anyhow::Result<()> {
            let tx = &self.conn;
            tx.execute(
                "DELETE FROM pending_proposals WHERE room_uri = ?1 AND epoch <= ?2",
                params![room_uri, epoch as i64],
            )?;
            let next = i64::try_from(epoch.saturating_add(1)).unwrap_or(i64::MAX);
            tx.execute(
                "INSERT INTO room_epoch (room_uri, epoch) VALUES (?1, ?2) \
                 ON CONFLICT(room_uri) DO UPDATE SET epoch = MAX(epoch, excluded.epoch)",
                params![room_uri, next],
            )?;
            Ok(())
        })?
    }

    /// The epoch the room's next Commit is sent in, as the hub last learned it from a Commit it accepted; `None` before
    /// the hub has accepted one for the room.
    pub fn room_epoch(&self, room_uri: &str) -> anyhow::Result<Option<u64>> {
        let room_uri = mimi_core::uri::canonical(room_uri);
        let room_uri = room_uri.as_str();
        Ok(self
            .conn
            .query_row(
                "SELECT epoch FROM room_epoch WHERE room_uri = ?1",
                params![room_uri],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .map(|epoch| epoch as u64))
    }

    /// Write a room's whole participants vector as ONE SQLite transaction: `rows` become the room's list, in
    /// that order, so a failure (the participant or room cap) leaves the room exactly as it was. A member who was
    /// already listed keeps the time they were last seen; one who is no longer listed loses their role.
    ///
    /// The caller computes `rows` from the draft's own rules (`mimi_core::participant_list::apply_update`); this
    /// method only stores the result, so there is a single place that decides what an update does to a list.
    ///
    /// The writes run as one group ([`SqliteStore::atomically`]): atomic alone, and nestable inside a larger group (a
    /// room's seed) where a `BEGIN` would be refused. Safe on `&self`: this connection is only reached through a single
    /// `Provider`, held behind one mutex at the request-handling layer.
    pub fn replace_participants(
        &self,
        room_uri: &str,
        rows: &[ParticipantRow],
        now_unix: u64,
    ) -> anyhow::Result<()> {
        let room_uri = mimi_core::uri::canonical(room_uri);
        let room_uri = room_uri.as_str();
        let rows: Vec<ParticipantRow> = rows
            .iter()
            .map(|row| ParticipantRow {
                member_uri: mimi_core::uri::canonical(&row.member_uri),
                ..row.clone()
            })
            .collect();
        let rows = rows.as_slice();
        if rows.len() as i64 > MAX_PARTICIPANTS_PER_ROOM {
            anyhow::bail!("participant cap reached for room ({MAX_PARTICIPANTS_PER_ROOM})");
        }
        self.atomically(|| self.replace_participants_in(room_uri, rows, now_unix))?
    }

    /// The writes of [`SqliteStore::replace_participants`], which runs them as one group: `room_uri` and `rows` are
    /// already canonical and within the participant cap.
    fn replace_participants_in(
        &self,
        room_uri: &str,
        rows: &[ParticipantRow],
        now_unix: u64,
    ) -> anyhow::Result<()> {
        let tx = &self.conn;
        let before: Vec<(String, i64)> = {
            let mut stmt =
                tx.prepare("SELECT member_uri, ts FROM room_participants WHERE room_uri = ?1")?;
            let found = stmt
                .query_map(params![room_uri], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            found
        };
        if before.is_empty() && !rows.is_empty() {
            let rooms: i64 = tx.query_row(
                "SELECT COUNT(DISTINCT room_uri) FROM room_participants",
                [],
                |r| r.get(0),
            )?;
            if rooms >= MAX_ROOMS {
                anyhow::bail!("room cap reached ({MAX_ROOMS})");
            }
        }
        for (member_uri, _) in &before {
            if !rows.iter().any(|row| &row.member_uri == member_uri) {
                tx.execute(
                    "DELETE FROM member_role WHERE room_uri = ?1 AND member_uri = ?2",
                    params![room_uri, member_uri],
                )?;
            }
        }
        tx.execute(
            "DELETE FROM room_participants WHERE room_uri = ?1",
            params![room_uri],
        )?;
        for (position, row) in rows.iter().enumerate() {
            let ts = before
                .iter()
                .find(|(member_uri, _)| member_uri == &row.member_uri)
                .map_or(now_unix as i64, |(_, ts)| *ts);
            tx.execute(
                "INSERT INTO room_participants (room_uri, member_uri, authority, ts, seq) VALUES (?1,?2,?3,?4,?5)",
                params![room_uri, row.member_uri, row.authority, ts, position as i64 + 1],
            )?;
            if let Some(role_index) = row.role_index {
                Self::set_member_role_on(tx, room_uri, &row.member_uri, role_index)?;
            }
        }
        Ok(())
    }

    /// TTL sweep: drop welcomes/messages older than `older_than_unix`. Returns rows removed. Called
    /// opportunistically (the queues are ephemeral delivery state, not durable storage).
    pub fn sweep_expired(&self, older_than_unix: u64) -> anyhow::Result<usize> {
        let w = self.conn.execute(
            "DELETE FROM welcomes WHERE ts < ?1",
            params![older_than_unix as i64],
        )?;
        let m = self.conn.execute(
            "DELETE FROM messages WHERE ts < ?1",
            params![older_than_unix as i64],
        )?;
        Ok(w + m)
    }

    /// How many fanout bodies the dedup ledger holds (tests read it to prove a refused request stored nothing).
    #[cfg(test)]
    pub(crate) fn notify_seen_count(&self) -> i64 {
        self.conn
            .query_row("SELECT COUNT(*) FROM notify_seen", [], |r| r.get(0))
            .unwrap()
    }

    /// Drop KeyPackageRef associations whose `not_after` has passed (K3/K4 cleanup). Returns rows
    /// removed. Keyed on the association's own expiry, NOT the delivery TTL: these track the KeyPackage
    /// lifetime, so the caller passes `now` (not `now - DELIVERY_TTL`).
    pub fn sweep_expired_kprefs(&self, now_unix: u64) -> anyhow::Result<usize> {
        let c = self.conn.execute(
            "DELETE FROM kpref_client WHERE not_after < ?1",
            params![now_unix as i64],
        )?;
        let p = self.conn.execute(
            "DELETE FROM kpref_provider WHERE not_after < ?1",
            params![now_unix as i64],
        )?;
        self.conn.execute(
            "DELETE FROM kpref_served WHERE not_after < ?1",
            params![now_unix as i64],
        )?;
        Ok(c + p)
    }
}

#[cfg(test)]
#[path = "store_key_package_tests.rs"]
mod key_package_tests;
#[cfg(test)]
#[path = "store_wal_tests.rs"]
mod wal_tests;

#[cfg(test)]
#[path = "store_key_package_client_tests.rs"]
mod key_package_client_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keypackage_served_once_and_skips_expired() {
        let s = SqliteStore::in_memory().unwrap();
        let now = 1_000u64;
        s.add_key_package("alice", b"kp1", now + 100).unwrap();
        s.add_key_package("alice", b"kp2", now + 100).unwrap();
        s.add_key_package("alice", b"expired", now - 1).unwrap();

        let a = s.claim_key_package("alice", now, false).unwrap().unwrap();
        let b = s.claim_key_package("alice", now, false).unwrap().unwrap();
        assert_ne!(
            a, b,
            "two claims return two DIFFERENT KeyPackages (K1 once-only)"
        );
        assert!([b"kp1".to_vec(), b"kp2".to_vec()].contains(&a));
        assert!([b"kp1".to_vec(), b"kp2".to_vec()].contains(&b));
        // expired (K2) never served; live ones now exhausted.
        assert!(
            s.claim_key_package("alice", now, false).unwrap().is_none(),
            "expired KP must not be served"
        );
        assert!(s.claim_key_package("nobody", now, false).unwrap().is_none());
    }

    #[test]
    fn notify_dedup_byte_exact() {
        let s = SqliteStore::in_memory().unwrap();
        assert!(
            !s.notify_seen(b"body-1", 1_000).unwrap(),
            "first sight = not a duplicate"
        );
        assert!(
            s.notify_seen(b"body-1", 1_000).unwrap(),
            "exact same body = duplicate"
        );
        assert!(!s.notify_seen(b"body-2", 1_000).unwrap());
        assert!(
            !s.notify_seen(b"body-1X", 1_000).unwrap(),
            "one byte different = not a duplicate"
        );
    }

    #[test]
    fn notify_seen_sweep_drops_old_only() {
        let s = SqliteStore::in_memory().unwrap();
        s.notify_seen(b"old", 100).unwrap();
        s.notify_seen(b"new", 1_000).unwrap();
        let removed = s.sweep_expired_notify_seen(500).unwrap();
        assert_eq!(removed, 1, "only the old entry swept");
        // the surviving ("new") hash is still recognized as seen; the swept one is forgotten (would
        // be treated as first-sight again if resubmitted).
        assert!(s.notify_seen(b"new", 1_000).unwrap(), "new still deduped");
        assert!(
            !s.notify_seen(b"old", 1_000).unwrap(),
            "swept entry is forgotten, so it reads as first-sight again"
        );
    }

    #[test]
    fn keypackage_backlog_capped_per_user_evicts_oldest() {
        let s = SqliteStore::in_memory().unwrap();
        let now = 1_000u64;
        for i in 0..MAX_KEYPACKAGES_PER_USER + 5 {
            s.add_key_package("alice", format!("kp{i}").as_bytes(), now + 100)
                .unwrap();
        }
        // exactly the cap survives, and it's the NEWEST ones (oldest 5 evicted).
        let mut served = Vec::new();
        while let Some(kp) = s.claim_key_package("alice", now, false).unwrap() {
            served.push(kp);
        }
        assert_eq!(
            served.len(),
            MAX_KEYPACKAGES_PER_USER as usize,
            "backlog capped at MAX_KEYPACKAGES_PER_USER, not unbounded"
        );
        assert!(
            !served.contains(&b"kp0".to_vec()),
            "the oldest (first-published) entries were evicted, not the newest"
        );
    }

    #[test]
    fn enrollment_roundtrip() {
        let s = SqliteStore::in_memory().unwrap();
        assert!(!s.is_enrolled("alice").unwrap());
        s.enroll("alice").unwrap();
        assert!(s.is_enrolled("alice").unwrap());
        assert!(!s.is_enrolled("bob").unwrap());
        s.enroll("alice").unwrap(); // idempotent
        assert!(s.is_enrolled("alice").unwrap());
    }

    #[test]
    fn delivery_queue_fifo_deliver_once() {
        let s = SqliteStore::in_memory().unwrap();
        s.enqueue_message("xxx@haven", b"m1", 100).unwrap();
        s.enqueue_message("xxx@haven", b"m2", 101).unwrap();
        assert_eq!(
            s.fetch_message("xxx@haven").unwrap(),
            Some(b"m1".to_vec()),
            "FIFO"
        );
        assert_eq!(s.fetch_message("xxx@haven").unwrap(), Some(b"m2".to_vec()));
        assert_eq!(
            s.fetch_message("xxx@haven").unwrap(),
            None,
            "deliver-once: queue now empty"
        );
        assert_eq!(
            s.fetch_message("other").unwrap(),
            None,
            "isolated per recipient"
        );
    }

    #[test]
    fn welcome_queue_roundtrip() {
        let s = SqliteStore::in_memory().unwrap();
        s.enqueue_welcome("rcpt", b"welcome-bytes", 5).unwrap();
        assert_eq!(
            s.fetch_welcome("rcpt").unwrap(),
            Some(b"welcome-bytes".to_vec())
        );
        assert_eq!(s.fetch_welcome("rcpt").unwrap(), None);
    }

    #[test]
    fn enqueue_enforces_bounds() {
        let s = SqliteStore::in_memory().unwrap();
        assert!(
            s.enqueue_message("", b"x", 1).is_err(),
            "empty recipient rejected"
        );
        assert!(
            s.enqueue_message("r", b"", 1).is_err(),
            "empty item rejected"
        );
        assert!(
            s.enqueue_message("r", &vec![0u8; MAX_ITEM_BYTES + 1], 1)
                .is_err(),
            "oversize rejected"
        );
        assert!(s.enqueue_message("r", &vec![0u8; 8], 1).is_ok());
        // queue cap
        for _ in 0..MAX_QUEUE_WELCOMES {
            s.enqueue_welcome("cap", b"w", 1).unwrap();
        }
        assert!(
            s.enqueue_welcome("cap", b"w", 1).is_err(),
            "welcome queue cap enforced"
        );
    }

    #[test]
    fn sweep_drops_old_only() {
        let s = SqliteStore::in_memory().unwrap();
        s.enqueue_message("r", b"old", 100).unwrap();
        s.enqueue_message("r", b"new", 1_000).unwrap();
        let removed = s.sweep_expired(500).unwrap();
        assert_eq!(removed, 1, "only the old item swept");
        assert_eq!(
            s.fetch_message("r").unwrap(),
            Some(b"new".to_vec()),
            "new survives"
        );
    }

    #[test]
    fn sweep_expired_keypackages_drops_unclaimed_past_not_after() {
        let s = SqliteStore::in_memory().unwrap();
        let now = 1_000u64;
        s.add_key_package("alice", b"live", now + 100).unwrap();
        s.add_key_package("alice", b"stale", now - 1).unwrap();
        let removed = s.sweep_expired_keypackages(now).unwrap();
        assert_eq!(removed, 1, "only the past-expiry, never-claimed row swept");
        assert_eq!(
            s.claim_key_package("alice", now, false).unwrap(),
            Some(b"live".to_vec()),
            "the live one is still claimable"
        );
    }

    #[test]
    fn kpref_associations_roundtrip_consume_and_sweep() {
        let s = SqliteStore::in_memory().unwrap();
        let ref1 = b"\x01\x02\x03\x04".as_slice();
        let ref2 = b"\xaa\xbb\xcc\xdd".as_slice();
        // K4: ref -> local client; K3: ref -> provider.
        s.associate_kpref_client(ref1, "alice", 9_999).unwrap();
        s.associate_kpref_provider(ref1, "mimi-b.havenmessenger.com", 9_999)
            .unwrap();
        assert_eq!(s.client_for_kpref(ref1).unwrap(), Some("alice".into()));
        assert_eq!(
            s.provider_for_kpref(ref1).unwrap(),
            Some("mimi-b.havenmessenger.com".into())
        );
        assert_eq!(
            s.client_for_kpref(ref2).unwrap(),
            None,
            "unknown ref -> None"
        );
        assert_eq!(s.provider_for_kpref(ref2).unwrap(), None);
        // associate is idempotent / refreshes (no duplicate-key error).
        s.associate_kpref_client(ref1, "alice", 12_345).unwrap();
        assert_eq!(s.client_for_kpref(ref1).unwrap(), Some("alice".into()));
        // forget on consume drops both sides.
        s.forget_kpref(ref1).unwrap();
        assert_eq!(
            s.client_for_kpref(ref1).unwrap(),
            None,
            "consumed -> forgotten"
        );
        assert_eq!(s.provider_for_kpref(ref1).unwrap(), None);
        // sweep drops expired-only.
        s.associate_kpref_client(ref1, "old", 100).unwrap();
        s.associate_kpref_provider(ref2, "p", 1_000).unwrap();
        let removed = s.sweep_expired_kprefs(500).unwrap();
        assert_eq!(
            removed, 1,
            "only the expired (not_after<500) association swept"
        );
        assert_eq!(
            s.provider_for_kpref(ref2).unwrap(),
            Some("p".into()),
            "unexpired survives"
        );
    }

    /// A store file nobody has opened yet, opened by several connections at the same moment: each runs the schema, the
    /// migrations and the URI pass, and every open succeeds. Revert check: run the migrations outside the IMMEDIATE
    /// transaction.
    #[test]
    fn a_new_store_opened_by_several_connections_at_once_opens_for_each() {
        use std::sync::{Arc, Barrier};
        use std::thread;

        const THREADS: usize = 8;
        let dir = std::env::temp_dir().join(format!("mimi_open_race_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for round in 0..20 {
            let path = dir.join(format!("open-{round}.db"));
            let _ = std::fs::remove_file(&path);
            let p = Arc::new(path.to_str().unwrap().to_string());
            let start = Arc::new(Barrier::new(THREADS));
            let opened: Vec<Result<(), String>> = (0..THREADS)
                .map(|_| {
                    let p = Arc::clone(&p);
                    let start = Arc::clone(&start);
                    thread::spawn(move || {
                        start.wait();
                        SqliteStore::open(&p)
                            .map(drop)
                            .map_err(|e| format!("{e:#}"))
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect();
            let refused: Vec<&String> = opened.iter().filter_map(|r| r.as_ref().err()).collect();
            assert!(
                refused.is_empty(),
                "PLANT-STORE-OPEN-RACE: concurrent opens of a new store were refused: {refused:?}"
            );
            let _ = std::fs::remove_file(&path);
        }
    }

    /// A store from before a column was added, opened by several connections at the same moment (a hub just upgraded,
    /// and `mimihubd enroll` beside it): each reads the table's columns and one adds the missing one, and every open
    /// succeeds. Revert check: run the migrations in a deferred transaction.
    #[test]
    fn an_older_store_opened_by_several_connections_at_once_migrates_once() {
        use std::sync::{Arc, Barrier};
        use std::thread;

        const THREADS: usize = 8;
        let dir = std::env::temp_dir().join(format!("mimi_migrate_race_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for round in 0..20 {
            let path = dir.join(format!("older-{round}.db"));
            let _ = std::fs::remove_file(&path);
            Connection::open(&path)
                .unwrap()
                .execute_batch(include_str!(
                    "../tests/fixtures/hub_before_welcome_room.sql"
                ))
                .unwrap();
            let p = Arc::new(path.to_str().unwrap().to_string());
            let start = Arc::new(Barrier::new(THREADS));
            let opened: Vec<Result<(), String>> = (0..THREADS)
                .map(|_| {
                    let p = Arc::clone(&p);
                    let start = Arc::clone(&start);
                    thread::spawn(move || {
                        start.wait();
                        SqliteStore::open(&p)
                            .map(drop)
                            .map_err(|e| format!("{e:#}"))
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect();
            let refused: Vec<&String> = opened.iter().filter_map(|r| r.as_ref().err()).collect();
            assert!(
                refused.is_empty(),
                "PLANT-STORE-MIGRATE-RACE: concurrent opens of an older store were refused: {refused:?}"
            );
            let store = SqliteStore::open(&p).unwrap();
            assert_eq!(
                store
                    .peek_queue(QueueKind::Welcomes, &["bob", "bob"], 0, 10)
                    .unwrap()
                    .len(),
                2,
                "the older store's Welcomes read back after the migration"
            );
            drop(store);
            let _ = std::fs::remove_file(&path);
        }
    }

    #[test]
    fn keypackage_claim_is_atomic_under_concurrency() {
        // K1 contention proof: N threads, EACH with its own Connection to a shared file db, all racing
        // to claim from a fixed pool. The atomic DELETE..RETURNING + busy_timeout must guarantee every
        // claimed KeyPackage is served EXACTLY once - no double-serve, no loss.
        use std::collections::HashSet;
        use std::sync::Arc;
        use std::thread;

        let dir = std::env::temp_dir().join(format!("mimi_claim_race_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("race.db");
        let p = Arc::new(path.to_str().unwrap().to_string());

        // Must stay <= MAX_KEYPACKAGES_PER_USER (L1's per-user backlog cap) or the cap's own oldest-
        // eviction would race this test's own inserts and make "every one served exactly once" false
        // for reasons unrelated to what this test is actually proving (K1 claim atomicity).
        const POOL: usize = 60;
        {
            let s = SqliteStore::open(&p).unwrap();
            for i in 0..POOL {
                s.add_key_package("alice", format!("kp-{i:04}").as_bytes(), 9_999_999_999)
                    .unwrap();
            }
        }

        const THREADS: usize = 8;
        // Every thread opens its own connection at the same moment, so the opens race too (as `mimihubd enroll` opens
        // beside a running hub).
        let start = Arc::new(std::sync::Barrier::new(THREADS));
        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                let p = Arc::clone(&p);
                let start = Arc::clone(&start);
                thread::spawn(move || {
                    start.wait();
                    let s = SqliteStore::open(&p).unwrap();
                    let mut got = Vec::new();
                    // each thread claims until the pool is drained
                    while let Some(kp) = s.claim_key_package("alice", 1000, false).unwrap() {
                        got.push(kp);
                    }
                    got
                })
            })
            .collect();

        let mut all = Vec::new();
        for h in handles {
            all.extend(h.join().unwrap());
        }
        let unique: HashSet<_> = all.iter().cloned().collect();
        assert_eq!(
            all.len(),
            POOL,
            "every KeyPackage served exactly once (no loss)"
        );
        assert_eq!(
            unique.len(),
            POOL,
            "no KeyPackage served twice across racing claimers (K1)"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn consent_set_lookup_override_and_delete() {
        let s = SqliteStore::in_memory().unwrap();
        let req = "mimi://b/u/bob";
        let tgt = "mimi://a/u/alice";
        // global grant
        s.set_consent(req, tgt, "", "granted", 1).unwrap();
        assert_eq!(
            s.consent_state(req, tgt, "").unwrap(),
            Some("granted".into())
        );
        // room-specific revoke (override)
        s.set_consent(req, tgt, "mimi://a/r/x", "revoked", 2)
            .unwrap();
        assert_eq!(
            s.consent_state(req, tgt, "mimi://a/r/x").unwrap(),
            Some("revoked".into())
        );
        assert_eq!(
            s.consent_state(req, tgt, "").unwrap(),
            Some("granted".into()),
            "global untouched"
        );
        // unknown scope -> None
        assert_eq!(s.consent_state(req, tgt, "mimi://a/r/other").unwrap(), None);
        // update in place (idempotent key)
        s.set_consent(req, tgt, "", "revoked", 3).unwrap();
        assert_eq!(
            s.consent_state(req, tgt, "").unwrap(),
            Some("revoked".into())
        );
        // delete (cancel)
        assert!(s.delete_consent(req, tgt, "mimi://a/r/x").unwrap());
        assert_eq!(s.consent_state(req, tgt, "mimi://a/r/x").unwrap(), None);
        assert!(!s.delete_consent(req, tgt, "nope").unwrap());
    }

    #[test]
    fn persists_to_file() {
        let dir = std::env::temp_dir().join(format!("mimi_store_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("p.db");
        let p = path.to_str().unwrap();
        {
            let s = SqliteStore::open(p).unwrap();
            s.enroll("alice").unwrap();
            s.add_key_package("alice", b"kp1", 9_999_999_999).unwrap();
        }
        {
            let s = SqliteStore::open(p).unwrap(); // reopen, durability check
            assert!(
                s.is_enrolled("alice").unwrap(),
                "enrollment must survive reopen"
            );
            assert_eq!(
                s.claim_key_package("alice", 1000, false).unwrap(),
                Some(b"kp1".to_vec())
            );
        }
        std::fs::remove_dir_all(&dir).ok();
    }
}

#[cfg(test)]
#[path = "store_welcome_tree_tests.rs"]
mod welcome_tree_tests;
