//! The consent outbox: consent messages for other providers not delivered yet, one FIFO queue per destination domain.
//! A user of this hub's decision on a request (`updateConsent`) or its request of another provider's user
//! (`requestConsent`) is queued here when it cannot be sent at once, or when the operator records it, and the outbox
//! worker (`outbox.rs`) delivers it with the fan-out's backoff and drop rules.
//!
//! It is a table of its own, not rows in `outbox`, so that a hub release that does not know it, as after a rollback,
//! never reads it: its rows stay unsent, rather than posted to a peer's `notify`. Each row names the directory endpoint
//! it goes to and the template variable its value fills. One queue per domain keeps a user's request and a later cancel
//! or decision to the same provider in order.
//!
//! Every message is a row here before it is sent, also one a caller waits on: a caller that goes away, or a hub that
//! stops, leaves the row to the worker. The first row of a queue is held for its caller's own attempt
//! ([`SqliteStore::enqueue_consent_to_try`]); a row behind another waits its turn.

use rusqlite::params;

use super::events::ConsentChange;
use super::outbox::{to_i64, to_u64, OutboxKind, OutboxRow};
use super::SqliteStore;

pub(super) const SCHEMA: &str = r"
CREATE TABLE IF NOT EXISTS consent_outbox (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    endpoint        TEXT NOT NULL,
    variable        TEXT NOT NULL,
    value           TEXT NOT NULL,
    domain          TEXT NOT NULL,
    body            BLOB NOT NULL,
    enqueued_at_ms  INTEGER NOT NULL,
    attempts        INTEGER NOT NULL DEFAULT 0,
    next_attempt_ms INTEGER NOT NULL,
    last_outcome    TEXT
);
CREATE INDEX IF NOT EXISTS consent_outbox_queue ON consent_outbox (domain, id);
";

/// One consent queue as the operator sees it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ConsentQueue {
    pub domain: String,
    pub depth: u64,
    pub oldest_enqueued_at_ms: u64,
    /// The head's endpoint: `updateConsent` or `requestConsent`.
    pub head_endpoint: String,
    pub head_attempts: u32,
    pub head_next_attempt_ms: u64,
    pub head_last_outcome: Option<String>,
}

fn canonical_domain(domain: &str) -> String {
    domain.trim_end_matches('.').to_ascii_lowercase()
}

impl SqliteStore {
    /// Append a consent message to `domain`'s queue, due now: `body` posted to `domain`'s `endpoint` with its
    /// `variable` filled with `value`. Returns its id.
    pub fn enqueue_consent(
        &self,
        endpoint: &str,
        variable: &str,
        value: &str,
        domain: &str,
        body: &[u8],
        now_ms: u64,
    ) -> anyhow::Result<i64> {
        self.conn.execute(
            "INSERT INTO consent_outbox (endpoint, variable, value, domain, body, enqueued_at_ms, next_attempt_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
            params![
                endpoint,
                variable,
                value,
                canonical_domain(domain),
                body,
                to_i64(now_ms)
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Append a consent message as [`Self::enqueue_consent`] does, for a caller that attempts it itself. `Some` is the
    /// row, first in its queue and not due to the worker before `held_until_ms`; `None` when others for the domain
    /// wait before it, and it is left to the worker in its turn.
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_consent_to_try(
        &self,
        endpoint: &str,
        variable: &str,
        value: &str,
        domain: &str,
        body: &[u8],
        now_ms: u64,
        held_until_ms: u64,
    ) -> anyhow::Result<Option<OutboxRow>> {
        self.atomically(|| -> anyhow::Result<Option<OutboxRow>> {
            let id = self.enqueue_consent(endpoint, variable, value, domain, body, now_ms)?;
            let head: i64 = self.conn.query_row(
                "SELECT MIN(id) FROM consent_outbox WHERE domain = ?1",
                params![canonical_domain(domain)],
                |row| row.get(0),
            )?;
            if head != id {
                return Ok(None);
            }
            self.conn.execute(
                "UPDATE consent_outbox SET next_attempt_ms = ?1 WHERE id = ?2",
                params![to_i64(held_until_ms), id],
            )?;
            Ok(Some(OutboxRow {
                id,
                room_uri: value.to_owned(),
                domain: canonical_domain(domain),
                body: body.to_vec(),
                attempts: 0,
                next_attempt_ms: held_until_ms,
                enqueued_at_ms: now_ms,
                kind: OutboxKind::Consent {
                    endpoint: endpoint.to_owned(),
                    variable: variable.to_owned(),
                },
            }))
        })?
    }

    /// Take the messages for `domain` that `is_it` picks by their bytes out of the queue. Returns how many went.
    pub fn withdraw_queued_consent(
        &self,
        domain: &str,
        is_it: impl Fn(&[u8]) -> bool,
    ) -> anyhow::Result<usize> {
        let mut statement = self
            .conn
            .prepare("SELECT id, body FROM consent_outbox WHERE domain = ?1")?;
        let queued = statement
            .query_map(params![canonical_domain(domain)], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut gone = 0;
        for (id, _) in queued.iter().filter(|(_, body)| is_it(body)) {
            self.remove_consent_outbox_row(*id)?;
            gone += 1;
        }
        Ok(gone)
    }

    /// Remove consent row `id` and tell `user` how it ended, both or neither. The event is written only when the
    /// provider stream is on and `user` is a user of this hub.
    pub fn end_consent_outbox_row(
        &self,
        id: i64,
        user: &str,
        change: &ConsentChange,
        now_unix: u64,
    ) -> anyhow::Result<()> {
        self.atomically(|| -> anyhow::Result<()> {
            self.remove_consent_outbox_row(id)?;
            self.consent_event_for(user, change, now_unix)
        })?
    }

    /// The head of every consent queue whose head is due at `now_ms`, oldest first, leaving out the domains in `busy`.
    pub fn due_consent_heads(
        &self,
        now_ms: u64,
        busy: &[String],
    ) -> anyhow::Result<Vec<OutboxRow>> {
        let mut statement = self.conn.prepare(
            "SELECT id, value, domain, body, attempts, next_attempt_ms, endpoint, variable, enqueued_at_ms \
             FROM consent_outbox \
             WHERE id IN (SELECT MIN(id) FROM consent_outbox GROUP BY domain) AND next_attempt_ms <= ?1 \
             ORDER BY id",
        )?;
        let rows = statement
            .query_map(params![to_i64(now_ms)], |row| {
                Ok(OutboxRow {
                    id: row.get(0)?,
                    room_uri: row.get(1)?,
                    domain: row.get(2)?,
                    body: row.get(3)?,
                    attempts: u32::try_from(row.get::<_, i64>(4)?).unwrap_or(u32::MAX),
                    next_attempt_ms: to_u64(row.get(5)?),
                    kind: OutboxKind::Consent {
                        endpoint: row.get(6)?,
                        variable: row.get(7)?,
                    },
                    enqueued_at_ms: to_u64(row.get(8)?),
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows
            .into_iter()
            .filter(|row| !busy.contains(&row.domain))
            .collect())
    }

    /// Remove consent row `id`: delivered, or refused for good. Removing a row that is gone is not an error.
    pub fn remove_consent_outbox_row(&self, id: i64) -> anyhow::Result<()> {
        self.conn
            .execute("DELETE FROM consent_outbox WHERE id = ?1", params![id])?;
        Ok(())
    }

    /// Count a failed attempt on consent row `id`, say what happened, and set when it is next due.
    pub fn record_consent_outbox_attempt(
        &self,
        id: i64,
        next_attempt_ms: u64,
        outcome: &str,
    ) -> anyhow::Result<()> {
        self.conn.execute(
            "UPDATE consent_outbox SET attempts = attempts + 1, next_attempt_ms = ?1, last_outcome = ?2 WHERE id = ?3",
            params![to_i64(next_attempt_ms), outcome, id],
        )?;
        Ok(())
    }

    /// Every consent queue, for the operator: its depth, its oldest row, and its head's endpoint, attempts and last
    /// outcome.
    pub fn consent_outbox_queues(&self) -> anyhow::Result<Vec<ConsentQueue>> {
        let mut statement = self.conn.prepare(
            "SELECT q.domain, q.depth, q.oldest, h.endpoint, h.attempts, h.next_attempt_ms, h.last_outcome FROM \
             (SELECT domain, COUNT(*) AS depth, MIN(enqueued_at_ms) AS oldest, MIN(id) AS head \
              FROM consent_outbox GROUP BY domain) q JOIN consent_outbox h ON h.id = q.head ORDER BY q.head",
        )?;
        let queues = statement
            .query_map([], |row| {
                Ok(ConsentQueue {
                    domain: row.get(0)?,
                    depth: to_u64(row.get(1)?),
                    oldest_enqueued_at_ms: to_u64(row.get(2)?),
                    head_endpoint: row.get(3)?,
                    head_attempts: u32::try_from(row.get::<_, i64>(4)?).unwrap_or(u32::MAX),
                    head_next_attempt_ms: to_u64(row.get(5)?),
                    head_last_outcome: row.get(6)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(queues)
    }

    /// Drop `domain`'s whole consent queue, on the operator's word. Returns how many rows it held.
    pub fn drop_consent_queue(&self, domain: &str) -> anyhow::Result<usize> {
        Ok(self.conn.execute(
            "DELETE FROM consent_outbox WHERE domain = ?1",
            params![canonical_domain(domain)],
        )?)
    }
}

#[cfg(test)]
#[path = "store_consent_outbox_tests.rs"]
mod tests;
