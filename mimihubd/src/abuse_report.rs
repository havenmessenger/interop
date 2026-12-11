//! A report's attached messages (protocol-07 §5.9). In a room this hub franks, each `AbusiveMessage` is checked against
//! the frank this hub made for it: the content names its salt, its sender and its room; the franking tag is the HMAC of
//! the content under the salt; and the frank must be the one the hub computes for that tag, sender, room and acceptance
//! time, signed by one of its franking agents. Such a report is accepted only when every message it attaches passes.
//!
//! In any other room no message was franked here, so none can be checked: the report is accepted and its messages are
//! counted as unverified, the reporter's word rather than proof.
//!
//! The content is read in memory to check it, and is neither kept nor logged. The hub stores the report's metadata
//! only.

use std::fmt;

use mimi_core::content::{extension_uri, from_content08_cbor, ROOM_URI_KEY, SENDER_URI_KEY};
use mimi_core::franking::FRANKING_TAG_BYTES;
use mimi_core::protocol_wire::{AbuseReport, AbusiveMessage};
use mimi_core::uri::canonical;

use crate::franking::FrankingKeys;
use crate::peer::PeerIdentity;
use crate::Provider;

/// Why a reporter may not report in a room: it is not a user of the provider that sent the report, the room is not one
/// this hub hosts, or its role there does not hold `canReportAbuse`. One answer for all, so a refusal does not say which.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReportNotAllowed;

impl fmt::Display for ReportNotAllowed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the reporter may not report abuse in this room")
    }
}

impl std::error::Error for ReportNotAllowed {}

impl Provider {
    /// Whether `peer` may report as `reporting_user` in `room_uri` (protocol-07 §5.9, room-policy-04 §8.3). The room is one
    /// this hub hosts. A named reporter is a user of a provider the peer's proof authenticates; an empty one is unnamed.
    /// The reporter's role is the one the room's participant list gives it, role 0 when unnamed or not listed, and in a
    /// room with a policy that role must hold `canReportAbuse`. A room with no policy has no role checks, as for sending.
    ///
    /// # Errors
    /// [`ReportNotAllowed`] for any of these, and a store error as itself.
    pub fn authorize_reporter(
        &self,
        room_uri: &str,
        reporting_user: &str,
        peer: Option<&PeerIdentity>,
    ) -> anyhow::Result<()> {
        if self.assert_hub_of_record(room_uri).is_err() {
            return Err(ReportNotAllowed.into());
        }
        if !reporting_user.is_empty() && !self.peer_serves_user(reporting_user, peer) {
            return Err(ReportNotAllowed.into());
        }
        let Some(policy) = self.room_policy(room_uri)? else {
            return Ok(());
        };
        let listed = !reporting_user.is_empty()
            && self
                .store
                .list_participants(room_uri)?
                .iter()
                .any(|(member, _)| *member == canonical(reporting_user));
        let role = if listed {
            self.store
                .member_role(room_uri, reporting_user)?
                .unwrap_or(0)
        } else {
            0
        };
        if policy.can_report_abuse(role) {
            Ok(())
        } else {
            Err(ReportNotAllowed.into())
        }
    }
}

/// Why a report's attached message is refused. It names the check, never the content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unverified {
    /// The message is not MIMI content this hub reads (an `ApplicationFraming` ahead of it included).
    Content,
    /// The content names no sender, or no room.
    NoUri,
    /// The content names a room other than the one the report is about.
    OtherRoom,
    /// The content names a sender other than the report's alleged abuser.
    OtherSender,
    /// The frank is not the one this hub made for the message at that time.
    Frank,
}

impl fmt::Display for Unverified {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Content => "an attached message is not MIMI content",
            Self::NoUri => "an attached message names no sender or no room",
            Self::OtherRoom => "an attached message is from another room",
            Self::OtherSender => "an attached message is not from the alleged abuser",
            Self::Frank => "an attached message's frank is not this hub's",
        })
    }
}

impl std::error::Error for Unverified {}

/// What a report's attached messages came to: how many were checked against this hub's frank, and how many were taken
/// unchecked.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub verified: usize,
    pub unverified: usize,
}

/// Check every message `report` attaches, for the room `room_uri`, which this hub franks when `room_franks`. In a room
/// it does not frank, or with no keys, every message counts as unverified.
///
/// # Errors
/// The first check a message fails, in a room this hub franks.
pub fn check_messages(
    keys: Option<&FrankingKeys>,
    room_franks: bool,
    room_uri: &str,
    report: &AbuseReport,
) -> Result<Counts, Unverified> {
    let attached = report.messages.len();
    let Some(keys) = keys.filter(|_| room_franks) else {
        return Ok(Counts {
            verified: 0,
            unverified: attached,
        });
    };
    let room = canonical(room_uri);
    let abuser = canonical(&report.alleged_abuser_uri.0);
    report
        .messages
        .iter()
        .try_for_each(|message| check_message(keys, &room, &abuser, message))?;
    Ok(Counts {
        verified: attached,
        unverified: 0,
    })
}

fn check_message(
    keys: &FrankingKeys,
    room: &str,
    abuser: &str,
    message: &AbusiveMessage,
) -> Result<(), Unverified> {
    let content = from_content08_cbor(&message.message_content).map_err(|_| Unverified::Content)?;
    let uri = |key| {
        extension_uri(&content.mimi_extensions, key)
            .map_err(|_| Unverified::Content)?
            .map(|uri| canonical(&uri))
            .ok_or(Unverified::NoUri)
    };
    let (sender, named_room) = (uri(SENDER_URI_KEY)?, uri(ROOM_URI_KEY)?);
    if named_room != room {
        return Err(Unverified::OtherRoom);
    }
    if sender != abuser {
        return Err(Unverified::OtherSender);
    }
    let tag = franking_tag(&content.salt, &message.message_content);
    if keys.validates(
        &message.frank,
        &tag,
        &sender,
        room,
        message.accepted_timestamp,
    ) {
        Ok(())
    } else {
        Err(Unverified::Frank)
    }
}

/// `franking_tag = HMAC_SHA256(salt, application_data)` (protocol-07 §5.4.1.1).
fn franking_tag(salt: &[u8], application_data: &[u8]) -> [u8; FRANKING_TAG_BYTES] {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, salt);
    let mut tag = [0u8; FRANKING_TAG_BYTES];
    tag.copy_from_slice(ring::hmac::sign(&key, application_data).as_ref());
    tag
}

#[cfg(test)]
#[path = "abuse_report_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "abuse_report_role_tests.rs"]
mod role_tests;
