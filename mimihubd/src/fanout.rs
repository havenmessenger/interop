//! Fanning out what the hub accepted for a room it hosts (protocol-07 §5.5).
//!
//! For every provider other than this one with a participant in the room, the accepted message goes into the outbox
//! (`store_outbox.rs`) as one FanoutMessage, which the outbox worker posts to that provider's `notify`. Local members get
//! the message itself in their queue. What goes out:
//!
//! - **A Commit**, to the providers and local members of the room's participants before it, so a member the Commit
//!   removes is told (§5.5 SHOULD), and not to one whose only users in the room are the ones it adds: they get the
//!   Welcome (protocol-07 Figures 3 and 5). Its `externalProposals` is empty.
//! - **A Welcome** in the Commit's bundle, with the bundle's `RatchetTreeOption`: to the provider recorded for each
//!   `KeyPackageRef` in its secrets when the hub served that KeyPackage, and, for a ref with no record, to the providers
//!   of the users the Commit adds. A local new member gets it in its own queue, and one whose queue has no room for it
//!   refuses the Commit. The submitter's provider is not skipped.
//! - **Held leave proposals**, when they are held: the first proposal with the others as `moreProposals`, exactly as
//!   the bundle carried them.
//! - **An application message**, to every other participant's provider, with the frank the hub made for it in a room
//!   that franks (`franking.rs`), and with none in any other.
//!
//! The sender's provider is not left out: §5.5 does not require the hub to send a client its own message back, and asks
//! the client and its provider to be ready for one. What is handed out is in the same write as the change it follows
//! ([`Provider::apply_update_request`], [`Provider::accept_application_message`]): a store that fails on one row takes all
//! of it back, and the sender is told that nothing was taken.

use std::collections::BTreeSet;
use std::sync::Arc;

use mimi_core::protocol_wire::FanoutMessage;
use tokio::sync::Notify;

use crate::missed::missed_of;
use crate::store::{Carried, HubAcceptance, ParticipantRow, QueueRefused};
use crate::Provider;

/// What one fan-out queued: the providers it went to, the local members it was queued for, the local members whose
/// queue refused it (full, or the item out of bounds), who were marked so the others still got it, and the hub time,
/// in milliseconds from the UNIX epoch, its `FanoutMessage` to the providers carries, and, for an application message in
/// a room that franks, the frank every copy carries.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct FanoutReport {
    pub providers: Vec<String>,
    pub local: usize,
    pub skipped: Vec<String>,
    pub timestamp: u64,
    pub frank: Option<mimi_core::protocol_wire::Frank>,
}

/// What wrapping a bundle's bare Welcome as an MLSMessage adds to it: the version and the wire format.
pub(crate) const WELCOME_ENVELOPE_BYTES: usize = 4;

/// Whether the hub can hand out a bundle's Welcome: it reads which KeyPackages the Welcome is for.
pub(crate) fn welcome_is_read(bare_welcome: &[u8], ratchet_tree_option: &[u8]) -> bool {
    let fanout = FanoutMessage::welcome(0, bare_welcome, ratchet_tree_option);
    mimi_core::gate::welcome_new_members(&fanout.message_and_tail).is_ok()
}

impl Provider {
    /// Queue `messages` of `room`, in order, for each of `members`, each member's set all or none, with what the room's
    /// hub said when it accepted them (`acceptance`). A member whose queue refuses it (full, or out of bounds:
    /// [`QueueRefused`]) is skipped, and the others are still queued: one full queue never stops delivery to the rest.
    /// After every copy is queued, each member skipped is told what they miss (`missed.rs`), so a user with several
    /// readers has the copy one of them can go on from before the mark. Any other store error fails the fan-out. Returns
    /// how many members got the messages, and the members skipped.
    pub(crate) fn queue_for_members<'a>(
        &self,
        members: impl IntoIterator<Item = &'a String>,
        room: &str,
        messages: &[&[u8]],
        acceptance: HubAcceptance<'_>,
        now_unix: u64,
    ) -> anyhow::Result<(usize, Vec<String>)> {
        let mut queued = 0;
        let mut skipped = Vec::new();
        for member in members {
            match self.store.enqueue_accepted_messages(
                member,
                Some(room),
                messages,
                acceptance,
                now_unix,
            ) {
                Ok(()) => queued += 1,
                Err(error) if error.downcast_ref::<QueueRefused>().is_some() => {
                    eprintln!("[mimihubd] fan-out: skipped a local member, its queue refused the item: {error}");
                    skipped.push(member.clone());
                }
                Err(error) => return Err(error),
            }
        }
        if !skipped.is_empty() {
            let missed = missed_of(messages);
            for member in &skipped {
                self.note_missed(member, room, missed.clone(), now_unix)?;
            }
        }
        Ok((queued, skipped))
    }

    /// Wake `wake` after queueing fan-out, so the outbox worker does not wait for its next tick.
    pub fn with_outbox_waker(mut self, wake: Arc<Notify>) -> Self {
        self.outbox_waker = Some(wake);
        self
    }

    /// The other providers with a participant among `rows`, and this provider's own participants.
    pub(crate) fn split_rows<'a>(
        &self,
        rows: impl IntoIterator<Item = &'a ParticipantRow>,
    ) -> (BTreeSet<String>, BTreeSet<String>) {
        let mut providers = BTreeSet::new();
        let mut local = BTreeSet::new();
        for row in rows {
            if row.authority.eq_ignore_ascii_case(&self.domain) {
                local.insert(row.member_uri.clone());
            } else {
                providers.insert(row.authority.to_ascii_lowercase());
            }
        }
        (providers, local)
    }

    /// Queue `fanout` for each of `providers` and wake the worker.
    fn enqueue_fanout(
        &self,
        room_uri: &str,
        providers: &BTreeSet<String>,
        fanout: &FanoutMessage,
    ) -> anyhow::Result<()> {
        if providers.is_empty() {
            return Ok(());
        }
        let body = fanout.encode()?;
        let now = crate::outbox::now_ms();
        for provider in providers {
            self.store.enqueue_fanout(room_uri, provider, &body, now)?;
        }
        if let Some(wake) = &self.outbox_waker {
            wake.notify_one();
        }
        Ok(())
    }

    /// A Commit the hub accepted, and the Welcome its bundle carried. `before` is the room's list before the Commit.
    pub(crate) fn fan_out_commit(
        &self,
        room_uri: &str,
        commit: &[u8],
        welcome: Option<(&[u8], &[u8])>,
        before: &[ParticipantRow],
        now_unix: u64,
    ) -> anyhow::Result<FanoutReport> {
        // The room's list before the Commit, so the provider of a member it removes is told (§5.5 SHOULD), and not the
        // list after it: a provider whose only users in the room are the ones this Commit adds gets their Welcome and
        // nothing else, as protocol-07's Figures 3 and 5 have it (the joiner starts at the epoch after this Commit).
        let (providers, local) = self.split_rows(before.iter());
        let timestamp = crate::outbox::now_ms();
        self.enqueue_fanout(
            room_uri,
            &providers,
            &FanoutMessage::commit(timestamp, commit),
        )?;
        let (queued, skipped) = self.queue_for_members(
            &local,
            room_uri,
            &[commit],
            HubAcceptance {
                accepted_ms: Some(timestamp),
                frank: None,
                carried: Carried::Handshake,
            },
            now_unix,
        )?;
        let mut report = FanoutReport {
            providers: providers.into_iter().collect(),
            local: queued,
            skipped,
            timestamp,
            frank: None,
        };
        if let Some((bare_welcome, ratchet_tree_option)) = welcome {
            self.fan_out_welcome(
                room_uri,
                commit,
                bare_welcome,
                ratchet_tree_option,
                timestamp,
                now_unix,
                &mut report,
            )?;
        }
        Ok(report)
    }

    #[allow(clippy::too_many_arguments)]
    fn fan_out_welcome(
        &self,
        room_uri: &str,
        commit: &[u8],
        bare_welcome: &[u8],
        ratchet_tree_option: &[u8],
        timestamp: u64,
        now_unix: u64,
        report: &mut FanoutReport,
    ) -> anyhow::Result<()> {
        let fanout = FanoutMessage::welcome(timestamp, bare_welcome, ratchet_tree_option);
        let Ok((welcome, refs)) = mimi_core::gate::welcome_new_members(&fanout.message_and_tail)
        else {
            anyhow::bail!("the bundle's Welcome does not decode");
        };
        let mut providers = BTreeSet::new();
        let mut unrecorded = false;
        for kpref in &refs {
            if let Some(user) = self.store.client_for_kpref(kpref)? {
                // The Commit was checked against the user's consent when it was taken; read again here, the one check
                // every delivery passes (`keypackage_consent.rs`).
                if !self.deliver_welcome_consented(&user, kpref, room_uri)? {
                    continue;
                }
                // A user whose Welcome queue refuses it could never read the room, and only this Commit can still be
                // refused: the error ends the write, and the Commit with it (`in_one_write`).
                self.relay_welcome(
                    &user,
                    Some(room_uri),
                    &welcome,
                    Some(ratchet_tree_option),
                    now_unix,
                )?;
                report.local += 1;
            } else if let Some(provider) = self.store.provider_for_kpref(kpref)? {
                providers.insert(provider.to_ascii_lowercase());
            } else {
                unrecorded = true;
            }
        }
        if unrecorded {
            let added = mimi_core::commit_wire::decode_commit_proposals(commit)
                .map(|decoded| decoded.adds)
                .unwrap_or_default();
            for client in added {
                let Some(user) = crate::credential::added_user(&client, self.accepted_suites())
                else {
                    continue;
                };
                if let Ok(uri) = mimi_core::uri::MimiUri::parse(&user) {
                    if !uri.is_local_to(&self.domain) {
                        providers.insert(uri.authority.to_ascii_lowercase());
                    }
                }
            }
        }
        self.enqueue_fanout(room_uri, &providers, &fanout)?;
        for provider in providers {
            if !report.providers.contains(&provider) {
                report.providers.push(provider);
            }
        }
        Ok(())
    }

    /// Held leave proposals, as their bundle carried them, to every provider and local member of the room.
    pub(crate) fn fan_out_proposals(
        &self,
        room_uri: &str,
        proposal: &[u8],
        more_proposals: &[Vec<u8>],
        now_unix: u64,
    ) -> anyhow::Result<FanoutReport> {
        let rows = self.store.list_participant_rows(room_uri)?;
        let (providers, local) = self.split_rows(&rows);
        let timestamp = crate::outbox::now_ms();
        let fanout = FanoutMessage::proposal(timestamp, proposal, more_proposals)?;
        self.enqueue_fanout(room_uri, &providers, &fanout)?;
        let messages: Vec<&[u8]> = std::iter::once(proposal)
            .chain(more_proposals.iter().map(Vec::as_slice))
            .collect();
        let (queued, skipped) = self.queue_for_members(
            &local,
            room_uri,
            &messages,
            HubAcceptance {
                accepted_ms: Some(timestamp),
                frank: None,
                carried: Carried::Handshake,
            },
            now_unix,
        )?;
        Ok(FanoutReport {
            providers: providers.into_iter().collect(),
            local: queued,
            skipped,
            timestamp,
            frank: None,
        })
    }

    /// An application message the hub accepted from `sender`: to every other local participant's queue and to the
    /// provider of every participant elsewhere. In a room that franks, `frank_with` is the room's agent and the
    /// message's franking tag: the hub franks it at the acceptance time, and every copy, local and remote, carries that
    /// one time and that one frank, which the sender's answer carries too. In any other room no copy carries a frank.
    pub fn fan_out_application(
        &self,
        room_uri: &str,
        sender: &str,
        message: &[u8],
        frank_with: Option<(crate::franking::RoomAgent, [u8; 32])>,
        now_unix: u64,
    ) -> anyhow::Result<FanoutReport> {
        let sender = mimi_core::uri::canonical(sender);
        let rows: Vec<ParticipantRow> = self
            .store
            .list_participant_rows(room_uri)?
            .into_iter()
            .filter(|row| row.member_uri != sender)
            .collect();
        let (providers, local) = self.split_rows(&rows);
        let timestamp = crate::outbox::now_ms();
        let frank = match frank_with {
            Some((agent, tag)) => {
                let keys = self.franking.as_deref().ok_or_else(|| {
                    anyhow::anyhow!("a room franks and the hub has no franking keys")
                })?;
                Some(keys.frank(
                    agent,
                    &tag,
                    &sender,
                    &mimi_core::uri::canonical(room_uri),
                    timestamp,
                )?)
            }
            None => None,
        };
        let encoded = frank
            .as_ref()
            .map(|frank| {
                let mut out = Vec::new();
                frank.encode(&mut out).map(|()| out)
            })
            .transpose()?;
        let fanout = match &encoded {
            Some(frank) => FanoutMessage::application_franked(timestamp, message, frank),
            None => FanoutMessage::application(timestamp, message),
        };
        self.enqueue_fanout(room_uri, &providers, &fanout)?;
        let (queued, skipped) = self.queue_for_members(
            &local,
            room_uri,
            &[message],
            HubAcceptance {
                accepted_ms: Some(timestamp),
                frank: encoded.as_deref(),
                carried: Carried::Application,
            },
            now_unix,
        )?;
        Ok(FanoutReport {
            providers: providers.into_iter().collect(),
            local: queued,
            skipped,
            timestamp,
            frank,
        })
    }
}

#[cfg(test)]
#[path = "fanout_tests.rs"]
mod tests;
