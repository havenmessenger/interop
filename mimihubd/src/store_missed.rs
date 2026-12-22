//! The marks: what a user was not handed of a room ([`Missed`]), and what another provider's users were not
//! ([`MissedElsewhere`]), kept where the user reads what they are handed, an event of the provider stream or, on a hub that
//! delivers per user, a row the inbox answers beside the messages.
//!
//! The two are never one list to a reader. A mark of the user's own is a gap: past it they lack a Commit and have to stop.
//! Another provider's is not: this user has every Commit and goes on. So each has its own kind, field and place.
//!
//! At most two wait per user, room and provider ([`MAX_MARKS`]). The first stays where it is. The second is written again
//! at the end, under a new number and with what it said folded in, for everything missed while both wait. A reader that
//! fetched a page before a miss and acknowledges it afterwards therefore never takes the miss away: the mark that carries
//! it is past the page. One mark alone could not do that, since folding a miss into a mark already fetched loses it, and
//! moving the only mark to the end every time would let a reader that is always a page behind never reach it.
//!
//! A client that does not know marks never acknowledges the inbox's, and they stay at that bound.

use mimihubd_api::wire::{EventKind, Missed, MissedElsewhere};
use rusqlite::params;

use super::events::kind_str;
use super::SqliteStore;

pub(super) const SCHEMA: &str = r"
CREATE TABLE IF NOT EXISTS missed (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    kind        TEXT NOT NULL,
    user_uri    TEXT NOT NULL,
    room        TEXT NOT NULL,
    missed_json TEXT NOT NULL,
    ts          INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_missed_user ON missed(user_uri, id);
";

/// The most marks that wait per user, room and provider, the user's own provider being one.
// LIMIT-REASON: wire-cost: a user who is away learns what a room cost them in two marks, however much it was
const MAX_MARKS: usize = 2;

/// What one mark says, and of whom.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Mark {
    /// The user it is for was not handed it.
    Own(Missed),
    /// Another provider's users were not; the user it is for was.
    Elsewhere(MissedElsewhere),
}

impl Mark {
    fn kind(&self) -> EventKind {
        match self {
            Self::Own(_) => EventKind::Missed,
            Self::Elsewhere(_) => EventKind::MissedElsewhere,
        }
    }

    fn json(&self) -> serde_json::Result<String> {
        match self {
            Self::Own(missed) => serde_json::to_string(missed),
            Self::Elsewhere(missed) => serde_json::to_string(missed),
        }
    }

    /// A stored mark of `kind`, read back.
    pub(super) fn read(kind: EventKind, json: &str) -> anyhow::Result<Self> {
        match kind {
            EventKind::Missed => Ok(Self::Own(serde_json::from_str(json)?)),
            EventKind::MissedElsewhere => Ok(Self::Elsewhere(serde_json::from_str(json)?)),
            _ => anyhow::bail!("not a mark"),
        }
    }

    /// This and what `later` adds, as one mark, when both are the user's own or both are of one provider.
    fn and(&self, later: &Self) -> Option<Self> {
        match (self, later) {
            (Self::Own(first), Self::Own(then)) => Some(Self::Own(first.clone().and(then.clone()))),
            (Self::Elsewhere(first), Self::Elsewhere(then)) if first.provider == then.provider => {
                Some(Self::Elsewhere(MissedElsewhere {
                    provider: first.provider.clone(),
                    missed: first.missed.clone().and(then.missed.clone()),
                }))
            }
            _ => None,
        }
    }
}

/// One mark as the inbox answers it: what a user was not handed, or what another provider's users were not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissedRow<M = Missed> {
    /// Its number in its list, never given out twice.
    pub id: i64,
    pub room: String,
    pub missed: M,
    pub received_at: i64,
}

impl SqliteStore {
    /// Leave `mark` of `room` for `user`, a user of this provider named by their URI.
    pub(crate) fn note_missed(
        &self,
        user: &str,
        room: &str,
        mark: &Mark,
        now_unix: u64,
    ) -> anyhow::Result<()> {
        let user = mimi_core::uri::canonical(user);
        let room = mimi_core::uri::canonical(room);
        let stream = self.events.is_some();
        self.atomically(|| -> anyhow::Result<()> {
            // Each mark that waits and says the same of the same users, with this one folded in.
            let mut waiting: Vec<(i64, Mark)> = self
                .marks_of(stream, mark.kind(), &user, &room)?
                .into_iter()
                .filter_map(|(number, first)| Some((number, first.and(mark)?)))
                .collect();
            let mut said = mark.clone();
            if waiting.len() >= MAX_MARKS {
                if let Some((number, both)) = waiting.pop() {
                    let delete = if stream {
                        "DELETE FROM events WHERE seq = ?1"
                    } else {
                        "DELETE FROM missed WHERE id = ?1"
                    };
                    self.conn.execute(delete, params![number])?;
                    said = both;
                }
            }
            let json = said.json()?;
            let kind = said.kind();
            if stream {
                return super::events::append_mark_in(&self.conn, &user, &room, kind, json, now_unix);
            }
            self.conn.execute(
                "INSERT INTO missed (kind, user_uri, room, missed_json, ts) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    kind_str(kind),
                    user,
                    room,
                    json,
                    i64::try_from(now_unix).unwrap_or(i64::MAX)
                ],
            )?;
            Ok(())
        })??;
        self.wake_event_readers();
        Ok(())
    }

    /// The marks of `kind` that wait for `user` and `room`, oldest first, each with its number.
    fn marks_of(
        &self,
        stream: bool,
        kind: EventKind,
        user: &str,
        room: &str,
    ) -> anyhow::Result<Vec<(i64, Mark)>> {
        let mut statement = self.conn.prepare(if stream {
            "SELECT seq, missed_json FROM events \
             WHERE user_uri = ?1 AND kind = ?2 AND room = ?3 ORDER BY seq"
        } else {
            "SELECT id, missed_json FROM missed \
             WHERE user_uri = ?1 AND kind = ?2 AND room = ?3 ORDER BY id"
        })?;
        let rows = statement.query_map(params![user, kind_str(kind), room], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
        })?;
        let mut marks = Vec::new();
        for row in rows {
            let (number, json) = row?;
            marks.push((number, Mark::read(kind, &json)?));
        }
        Ok(marks)
    }

    /// The inbox's marks of what `user` was not handed, past `after`, oldest first, at most `limit`, and whether more wait
    /// behind them.
    pub fn missed_page(
        &self,
        user: &str,
        after: i64,
        limit: usize,
    ) -> anyhow::Result<(Vec<MissedRow>, bool)> {
        self.marks_page(EventKind::Missed, user, after, limit)
    }

    /// The same for what another provider's users were not handed, a list of its own.
    pub fn missed_elsewhere_page(
        &self,
        user: &str,
        after: i64,
        limit: usize,
    ) -> anyhow::Result<(Vec<MissedRow<MissedElsewhere>>, bool)> {
        self.marks_page(EventKind::MissedElsewhere, user, after, limit)
    }

    fn marks_page<M: serde::de::DeserializeOwned>(
        &self,
        kind: EventKind,
        user: &str,
        after: i64,
        limit: usize,
    ) -> anyhow::Result<(Vec<MissedRow<M>>, bool)> {
        let mut statement = self.conn.prepare(
            "SELECT id, room, missed_json, ts FROM missed \
             WHERE user_uri = ?1 AND kind = ?2 AND id > ?3 ORDER BY id LIMIT ?4",
        )?;
        let wanted = i64::try_from(limit.saturating_add(1)).unwrap_or(i64::MAX);
        let rows = statement.query_map(
            params![
                mimi_core::uri::canonical(user),
                kind_str(kind),
                after,
                wanted
            ],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            },
        )?;
        let mut out = Vec::new();
        for row in rows {
            let (id, room, json, received_at) = row?;
            out.push(MissedRow {
                id,
                room,
                missed: serde_json::from_str(&json)?,
                received_at,
            });
        }
        let more = out.len() > limit;
        out.truncate(limit);
        Ok((out, more))
    }

    /// Remove `user`'s own marks up to `up_to` from the inbox; returns how many went.
    pub fn ack_missed(&self, user: &str, up_to: i64) -> anyhow::Result<usize> {
        self.ack_marks(EventKind::Missed, user, up_to)
    }

    /// The same for the marks of other providers.
    pub fn ack_missed_elsewhere(&self, user: &str, up_to: i64) -> anyhow::Result<usize> {
        self.ack_marks(EventKind::MissedElsewhere, user, up_to)
    }

    fn ack_marks(&self, kind: EventKind, user: &str, up_to: i64) -> anyhow::Result<usize> {
        Ok(self.conn.execute(
            "DELETE FROM missed WHERE user_uri = ?1 AND kind = ?2 AND id <= ?3",
            params![mimi_core::uri::canonical(user), kind_str(kind), up_to],
        )?)
    }
}
