//! A member's Update proposal, held for the room's next Commit the way a leave's proposals are (protocol-07 §3.5, RFC
//! 9420 §12.1.2).
//!
//! A member renews its own leaf, a new key or a renewed credential, by proposing an Update; another member commits it.
//! The hub holds one by reference, so the next Commit at that epoch can name it, and only when it can check it: in a
//! room whose tree it keeps, the proposal verifies against the sender's leaf, the request comes from a party that speaks
//! for the sender's user, the new leaf is a valid successor of the old one ([`crate::credential::is_successor`]: the
//! same user, and for a `did_webvh` credential the same member log carried forward under the same `mimi:` URI), and a
//! Commit can carry it: its keys are no other leaf's, and it supports what the group requires (RFC 9420 §7.3).
//! A room whose tree the hub does not keep holds no Update: the hub could not tell whose leaf it replaces.
//!
//! The hub does not ask the next Commit to include one. That is what protocol-07 §3.5 has it require of a leave; for any
//! other proposal it is the committer's to include what it has (RFC 9420 §12.4, SHOULD). An Update nobody commits is gone
//! with its epoch, and its sender proposes a new one, or commits the renewal itself.

use mimi_core::commit_wire::{decode_proposal_message, ReadProposal};

use crate::{Provider, UpdateRefusal};

impl Provider {
    /// Hold `message`, one Update proposal from a member of `room_uri`, for the room's next Commit. Refused, in this
    /// order: a message that is not one Update (`invalidProposal`); a room this hub is not the hub of, or a requester
    /// that named no sender (`notAllowed`); another epoch than the room's (`wrongEpoch` naming it); a room whose tree the
    /// hub does not keep (`invalidProposal`); a proposal that does not verify against the tree, or whose sender's user the
    /// requester does not speak for (`notAllowed`); a new leaf that is not a valid successor of the sender's
    /// (`invalidProposal`), or that no Commit can carry (`invalidProposal`); a message or a room's held proposals past
    /// their bounds.
    pub fn hold_update_proposal<'r>(
        &self,
        room_uri: &str,
        requester: impl Into<crate::requester::Requester<'r>>,
        message: &[u8],
        now_unix: u64,
    ) -> Result<(), UpdateRefusal> {
        let requester = requester.into();
        let proposal = decode_proposal_message(message)
            .map_err(|_| UpdateRefusal::Invalid("a proposal is not one this hub can read"))?;
        if !matches!(proposal.proposal, ReadProposal::Update(_)) {
            return Err(UpdateRefusal::Invalid(
                "a lone proposal is taken only as an Update of its sender's own leaf",
            ));
        }
        self.assert_hub_of_record(room_uri)
            .map_err(|_| UpdateRefusal::NotAllowed)?;
        if !requester.is_named() {
            return Err(UpdateRefusal::NotAllowed);
        }
        if let Some(room_epoch) = self
            .store
            .room_epoch(room_uri)
            .map_err(|_| UpdateRefusal::Store)?
        {
            if proposal.epoch != room_epoch {
                return Err(UpdateRefusal::WrongEpoch(room_epoch));
            }
        }
        let tracking = self
            .room_tracking(room_uri)
            .map_err(|_| UpdateRefusal::Store)?
            .ok_or(UpdateRefusal::Invalid(
                "an Update is held only in a room whose tree this hub keeps",
            ))?;
        if message.len() > crate::store::MAX_PROPOSAL_BYTES {
            return Err(UpdateRefusal::Limit(
                "a proposal is larger than an Update needs",
            ));
        }
        let verified = self.verify_tracked_proposals(room_uri, &tracking, &[message])?;
        let sender = verified
            .senders
            .first()
            .cloned()
            .flatten()
            .ok_or(UpdateRefusal::NotAllowed)?;
        let provider = crate::room_tree::provider_of(&sender).ok_or(UpdateRefusal::NotAllowed)?;
        if !requester.may_speak_for(&sender, &provider, &self.domain) {
            return Err(UpdateRefusal::NotAllowed);
        }
        if verified.update_keeps_its_leafs_user() != Some(true) {
            return Err(UpdateRefusal::Invalid(
                "an Update's new leaf is not a valid successor of its sender's leaf",
            ));
        }
        if let Some(why) = verified.update_no_commit_carries(&self.store.groups())? {
            return Err(UpdateRefusal::Invalid(why));
        }
        verified.queue(&self.store.groups())?;
        self.store
            .hold_proposals(
                room_uri,
                proposal.epoch,
                &[(proposal.reference, message.to_vec())],
                now_unix,
            )
            .map_err(|e| match crate::store_refusal(&e) {
                UpdateRefusal::NotAllowed => UpdateRefusal::Limit(
                    "the room holds as many proposals as it can for its next Commit",
                ),
                other => other,
            })
    }
}

#[cfg(test)]
#[path = "held_update_tests.rs"]
mod tests;
