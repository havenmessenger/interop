//! What the hub says when it could not hand out what a room took: a mark for the user who misses it ([`Missed`]), in the
//! same write, so no member waits without end for a Commit that will not come.
//!
//! - A member here whose queue refuses a message, a Commit or a proposal is marked after every other copy is queued
//!   ([`Provider::queue_for_members`]).
//! - In a room another hub hosts, so is a user whose queue refuses their Welcome. In a room this hub hosts, that Welcome
//!   refuses the whole Commit instead: the room does not gain a member who can never read it.
//! - When another provider refuses a Commit, a proposal or a Welcome for good, or this hub's operator drops the queue it
//!   waits in, that provider's users miss it and nothing here can reach them, so every participant of the room here is
//!   told ([`MissedElsewhere`]). They miss nothing themselves, which is why it is another mark than theirs. The hub does
//!   not know who of them runs the room.
//!
//! What was missed is read from the message's framing, which travels in the clear; nothing is decrypted.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use mimihubd_api::wire::{Missed, MissedCommits, MissedElsewhere};
use openmls::prelude::tls_codec::Deserialize as _;
use openmls::prelude::{ContentType, MlsMessageBodyIn, MlsMessageIn, ProtocolMessage};
use sha2::{Digest as _, Sha256};

use crate::store::{outbox_queue_of, Mark, OutboxRow};
use crate::Provider;

/// The bytes of a FanoutMessage before its MLSMessage: the timestamp.
const TIMESTAMP_BYTES: usize = 8;

/// What a user misses who is not handed `messages`, each an MLSMessage. Bytes that do not decode are a message missed.
pub(crate) fn missed_of(messages: &[&[u8]]) -> Missed {
    messages
        .iter()
        .filter_map(|message| read(message))
        .fold(Missed::default(), |missed, (_, next)| missed.and(next))
}

/// What the users of another provider miss when it is not handed the fan-out `body`: `None` for an application message,
/// which is only dropped, and for bytes that do not decode.
fn missed_with(body: &[u8]) -> Option<Missed> {
    match body.get(TIMESTAMP_BYTES..).and_then(read) {
        Some((false, missed)) => Some(missed),
        _ => None,
    }
}

/// Whether the MLSMessage at the start of `bytes` is an application message, and what missing it is. `None` when none
/// decodes there.
fn read(bytes: &[u8]) -> Option<(bool, Missed)> {
    let (message, length) = std::panic::catch_unwind(|| {
        let mut rest = bytes;
        MlsMessageIn::tls_deserialize(&mut rest)
            .ok()
            .map(|message| (message, bytes.len() - rest.len()))
    })
    .ok()
    .flatten()?;
    let framing = match message.extract() {
        MlsMessageBodyIn::Welcome(_) => {
            let missed = Missed {
                welcome: true,
                ..Missed::default()
            };
            return Some((false, missed));
        }
        MlsMessageBodyIn::PublicMessage(message) => ProtocolMessage::from(message),
        MlsMessageBodyIn::PrivateMessage(message) => ProtocolMessage::from(message),
        _ => return None,
    };
    let commits = (framing.content_type() == ContentType::Commit).then(|| {
        let epoch = framing.epoch().as_u64();
        MissedCommits {
            first_epoch: epoch,
            last_epoch: epoch,
            last_digest: STANDARD.encode(Sha256::digest(&bytes[..length])),
        }
    });
    Some((
        framing.content_type() == ContentType::Application,
        Missed {
            commits,
            ..Missed::default()
        },
    ))
}

impl Provider {
    /// Mark for `user`, a user of this provider named by URI or by name, that they were not handed what `missed` says of
    /// `room`.
    pub(crate) fn note_missed(
        &self,
        user: &str,
        room: &str,
        missed: Missed,
        now_unix: u64,
    ) -> anyhow::Result<()> {
        self.leave_mark(user, room, &Mark::Own(missed), now_unix)
    }

    /// Tell `user`, a user of this provider, what the users of another one were not handed of `room`.
    pub(crate) fn note_missed_elsewhere(
        &self,
        user: &str,
        room: &str,
        missed: MissedElsewhere,
        now_unix: u64,
    ) -> anyhow::Result<()> {
        self.leave_mark(user, room, &Mark::Elsewhere(missed), now_unix)
    }

    fn leave_mark(&self, user: &str, room: &str, mark: &Mark, now_unix: u64) -> anyhow::Result<()> {
        // One name for a user, since the two marks are counted by it: fan-out names a member by URI, a Welcome by name.
        let user = if user.contains("://") {
            user.to_string()
        } else {
            format!("mimi://{}/u/{user}", self.domain)
        };
        if !self.is_local_user(&user) {
            return Ok(());
        }
        self.store.note_missed(&user, room, mark, now_unix)
    }

    /// Take the fan-out `row`, which its provider refused for good, out of the outbox, and tell the room's participants
    /// here what that provider's users miss, in one write. An application message is only dropped.
    pub(crate) fn drop_refused_fanout(&self, row: &OutboxRow, now_unix: u64) -> anyhow::Result<()> {
        self.store.atomically(|| -> anyhow::Result<()> {
            self.store.remove_outbox_row(row.id)?;
            self.tell_the_room(&row.room_uri, &row.domain, missed_with(&row.body), now_unix)
        })?
    }

    /// Drop the whole outbox queue of `room` for the provider `domain`, on the operator's word, and tell the room's
    /// participants here what that provider's users miss of it, in one write. Returns how many rows it held.
    pub(crate) fn drop_outbox(
        &self,
        room: &str,
        domain: &str,
        now_unix: u64,
    ) -> anyhow::Result<usize> {
        let (room, domain) = outbox_queue_of(room, domain);
        self.store.atomically(|| -> anyhow::Result<usize> {
            let mut missed: Option<Missed> = None;
            let dropped = self.store.drop_outbox_queue(&room, &domain, |body| {
                if let Some(next) = missed_with(body) {
                    missed = Some(missed.take().unwrap_or_default().and(next));
                }
            })?;
            self.tell_the_room(&room, &domain, missed, now_unix)?;
            Ok(dropped)
        })?
    }

    /// Tell every participant of `room` here what the users of `provider` miss of it, if anything.
    fn tell_the_room(
        &self,
        room: &str,
        provider: &str,
        missed: Option<Missed>,
        now_unix: u64,
    ) -> anyhow::Result<()> {
        let Some(missed) = missed else {
            return Ok(());
        };
        let missed = MissedElsewhere {
            provider: provider.to_string(),
            missed,
        };
        let rows = self.store.list_participant_rows(room)?;
        let (_, local) = self.split_rows(&rows);
        for user in &local {
            self.note_missed_elsewhere(user, room, missed.clone(), now_unix)?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "missed_tests.rs"]
mod tests;
