//! A report's attached messages (protocol-07 §5.9). Each `AbusiveMessage` is checked against the frank this hub made
//! for it: the content names its salt, its sender and its room; the franking tag is the HMAC of the content under the
//! salt; and the frank must be the one the hub computes for that tag, sender, room and acceptance time, signed by one of
//! its franking agents. A report is accepted only when every message it attaches passes.
//!
//! The content is read in memory to check it, and is neither kept nor logged. The hub stores the report's metadata
//! only.

use std::fmt;

use mimi_core::content::{extension_uri, from_content08_cbor, ROOM_URI_KEY, SENDER_URI_KEY};
use mimi_core::franking::FRANKING_TAG_BYTES;
use mimi_core::protocol_wire::{AbuseReport, AbusiveMessage};
use mimi_core::uri::canonical;

use crate::franking::FrankingKeys;

/// Why a report's attached message is refused. It names the check, never the content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unverified {
    /// The hub franks nothing, so no attached message can be one it franked.
    NoKeys,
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
            Self::NoKeys => "this hub franks no messages",
            Self::Content => "an attached message is not MIMI content",
            Self::NoUri => "an attached message names no sender or no room",
            Self::OtherRoom => "an attached message is from another room",
            Self::OtherSender => "an attached message is not from the alleged abuser",
            Self::Frank => "an attached message's frank is not this hub's",
        })
    }
}

impl std::error::Error for Unverified {}

/// Check every message `report` attaches, for the room `room_uri`. A report with none passes.
///
/// # Errors
/// The first check a message fails.
pub fn check_messages(
    keys: Option<&FrankingKeys>,
    room_uri: &str,
    report: &AbuseReport,
) -> Result<(), Unverified> {
    if report.messages.is_empty() {
        return Ok(());
    }
    let keys = keys.ok_or(Unverified::NoKeys)?;
    let room = canonical(room_uri);
    let abuser = canonical(&report.alleged_abuser_uri.0);
    report
        .messages
        .iter()
        .try_for_each(|message| check_message(keys, &room, &abuser, message))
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
