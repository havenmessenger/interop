//! How a consent message for another provider is sent, and how it ends (protocol-07 §5.7).
//!
//! A message is queued before anything is sent (`store_consent_outbox.rs`), so it outlives the caller that made it and
//! a restart of the hub. When nothing for its provider waits before it, it is attempted at once and the caller hears
//! what came of it; otherwise it takes its turn, so a request and the cancel after it arrive in that order.
//!
//! Every message ends, in one of these ways:
//! - the provider takes it: `delivered`;
//! - the provider refuses it, or its directory lists no endpoint for it: `undelivered`, `refused`;
//! - its directory is not there (`404` or `410`): `undelivered`, `no-provider`. A request ends so at once when the
//!   caller's own attempt finds that, since the address was just given. Every other message, and a request that waited,
//!   ends so after [`NO_PROVIDER_AFTER_MS`]: a grant, a revoke and a cancel go to a provider that has asked or was asked,
//!   so a missing directory there is one that is moving or being deployed;
//! - nothing takes it for `consent_request_days`: `undelivered`, `no-answer`.
//!
//! The caller that is still there reads the ending in its answer. For every other message the user it was sent for is
//! told by an event of the provider stream ([`mimihubd_api::wire::ConsentChange`]).
//!
//! One message leaves the queue without an ending: a grant its user takes back before it went, when the revoke itself is
//! not told (`Provider::decide_consent`). Nobody is told of it, since its user has just decided the other way.
//!
//! Only consent messages end by age. A room's fan-out never does: a Commit left out would shut a provider's members out
//! of the room.

use std::sync::Arc;

use mimi_core::consent::ConsentOperation;
use mimi_core::protocol_wire::decode_consent_entry;
use mimihubd_api::wire::{reason, ConsentChange};
use tokio::sync::{oneshot, Notify};

use crate::client_lane_consent::ConsentMessage;
use crate::http::{lock, SharedProvider};
use crate::outbox::{now_ms, Attempt, OutboxWorker};
use crate::peer_directory::PeerAccess;
use crate::store::OutboxRow;

const DAY_MS: u64 = 86_400_000;
/// How long a message waits for a provider whose directory is not there.
pub const NO_PROVIDER_AFTER_MS: u64 = DAY_MS;
/// How long a message is attempted at the outbox's own pace before the waits grow to [`SLOW_BACKOFF_MS`].
pub const SLOW_AFTER_MS: u64 = DAY_MS;
/// The wait between attempts at a message older than [`SLOW_AFTER_MS`].
pub const SLOW_BACKOFF_MS: u64 = 3_600_000;
/// How long the worker leaves a message to its caller's own attempt. Longer than the outbound client's deadlines for a
/// directory and a post together, so the two never attempt one message at once.
pub const HELD_FOR_CALLER_MS: u64 = 180_000;

/// How a message ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    Delivered,
    /// Given up, for this [`reason`].
    Undelivered(&'static str),
}

/// Whether `row` asks for consent: a `requestConsent` that is a request, not a cancel. The operation is the first byte of
/// a consent message (protocol-07 §5.7).
fn is_request(row: &OutboxRow) -> bool {
    row.body.first() == Some(&u8::from(ConsentOperation::Request))
}

/// Whether `attempt` ends `row` at `now_ms`, and how; `None` when it is attempted again. `callers_own` is the attempt a
/// caller waits on. A message is given up after `lapses_after_ms`.
pub fn ending(
    row: &OutboxRow,
    attempt: &Attempt,
    now_ms: u64,
    callers_own: bool,
    lapses_after_ms: u64,
) -> Option<Ending> {
    let age = now_ms.saturating_sub(row.enqueued_at_ms);
    match attempt {
        Attempt::Delivered => Some(Ending::Delivered),
        Attempt::Refused(_) | Attempt::NoEndpoint(_) => Some(Ending::Undelivered(reason::REFUSED)),
        Attempt::NoProvider(_)
            if (callers_own && is_request(row)) || age >= NO_PROVIDER_AFTER_MS =>
        {
            Some(Ending::Undelivered(reason::NO_PROVIDER))
        }
        Attempt::NoProvider(_) | Attempt::Failed { .. } if age >= lapses_after_ms => {
            Some(Ending::Undelivered(reason::NO_ANSWER))
        }
        Attempt::NoProvider(_) | Attempt::Failed { .. } => None,
    }
}

/// The wait before the next attempt at `row`: `backoff`, and at least [`SLOW_BACKOFF_MS`] once the message is older than
/// [`SLOW_AFTER_MS`].
pub fn wait_ms(row: &OutboxRow, now_ms: u64, backoff: u64) -> u64 {
    if now_ms.saturating_sub(row.enqueued_at_ms) >= SLOW_AFTER_MS {
        backoff.max(SLOW_BACKOFF_MS)
    } else {
        backoff
    }
}

/// Who `row` was sent for, and the change that tells them how it ended: the requester of a request or a cancel, the
/// target of a grant or a revoke. `None` for a row whose bytes do not read as a consent message.
pub fn told(row: &OutboxRow, ending: Ending, accepted: &[u16]) -> Option<(String, ConsentChange)> {
    let entry = decode_consent_entry(&row.body, accepted).ok()?;
    let (message, user) = match entry.operation {
        ConsentOperation::Request => ("request", &entry.requester_uri),
        ConsentOperation::Cancel => ("cancel", &entry.requester_uri),
        ConsentOperation::Grant => ("grant", &entry.target_uri),
        ConsentOperation::Revoke => ("revoke", &entry.target_uri),
    };
    let user = user.clone();
    let (state, reason) = match ending {
        Ending::Delivered => ("delivered", None),
        Ending::Undelivered(reason) => ("undelivered", Some(reason.to_owned())),
    };
    let change = ConsentChange {
        requester: entry.requester_uri,
        target: entry.target_uri,
        room: entry.room_uri,
        state: state.to_owned(),
        message: Some(message.to_owned()),
        reason,
    };
    Some((user, change))
}

/// Send `message` to its provider: `Ok(None)` when it took it, else why not (a value of [`reason`]). The message is
/// queued first, and its attempt runs apart from the caller, so a caller that goes away changes nothing about it.
pub(crate) async fn send(
    provider: &SharedProvider,
    access: &PeerAccess,
    message: &ConsentMessage,
) -> anyhow::Result<Option<&'static str>> {
    let now = now_ms();
    let (row, waker) = {
        let hub = lock(provider);
        let row = hub.store.enqueue_consent_to_try(
            message.endpoint,
            message.variable,
            &message.domain,
            &message.domain,
            &message.body,
            now,
            now.saturating_add(HELD_FOR_CALLER_MS),
        )?;
        (row, hub.outbox_waker.clone())
    };
    let Some(row) = row else {
        if let Some(wake) = waker {
            wake.notify_one();
        }
        return Ok(Some(reason::QUEUED));
    };
    let worker = OutboxWorker::new(
        provider.clone(),
        access.client.clone(),
        access.directories.clone(),
        Arc::new(Notify::new()),
    );
    let (answer, caller) = oneshot::channel();
    tokio::spawn(async move {
        let attempt = worker.attempt(&row).await;
        let caller_left = answer.is_closed();
        let ending = worker.settle_consent(&row, &attempt, now_ms(), true, caller_left);
        // The next message for this provider is due now, not at the worker's next look.
        if let Some(wake) = waker {
            wake.notify_one();
        }
        if answer.send(ending).is_err() && !caller_left {
            // The caller left between the look above and the answer: the user is told the other way.
            if let Some(ending) = ending {
                worker.tell(&row, ending);
            }
        }
    });
    Ok(match caller.await {
        Ok(Some(Ending::Delivered)) => None,
        Ok(Some(Ending::Undelivered(why))) => Some(why),
        // It stays queued; so does the row of an attempt that died, until its hold runs out.
        Ok(None) | Err(_) => Some(reason::QUEUED),
    })
}

#[cfg(test)]
#[path = "consent_delivery_tests.rs"]
mod tests;
