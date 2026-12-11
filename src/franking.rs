//! Message franking (draft-ietf-mimi-protocol §5.4.1): the values a hub that franks reads and builds.
//!
//! A sender in a room whose GroupContext names a `franking_agent` puts a franking tag in its message's Safe AAD, under
//! the `frank_aad` component: `HMAC_SHA256(salt, application_data)`, keyed by the salt inside the encrypted content.
//! The hub reads the tag from the message's cleartext framing ([`franking_tag`]), never decrypting anything, and
//! answers with a `Frank` ([`crate::protocol_wire::Frank`]): `server_frank = HMAC_SHA256(hub_key, franking_tag ||
//! ServerFrankingContext)` and a signature over [`franking_integrity_tbs`] under the agent's key. The keys are the
//! hub's own; this module only encodes what they cover.

use openmls::prelude::{Credential, MlsMessageIn, ProtocolMessage};
use tls_codec::{
    Deserialize as _, DeserializeBytes as _, Serialize as _, TlsDeserialize, TlsDeserializeBytes,
    TlsSerialize, TlsSize, VLBytes,
};

/// The `frank_aad` Safe AAD component (§10.1): the sender's franking tag.
pub const FRANK_AAD: u16 = 0x0020;

/// The `franking_agent` GroupContext component (§10.2): the hub's [`FrankingAgentData`].
pub const FRANKING_AGENT: u16 = 0x0021;

/// The length of a franking tag and of a `server_frank`, an HMAC-SHA256 output.
pub const FRANKING_TAG_BYTES: usize = 32;

/// The label the hub signs [`franking_integrity_tbs`] under; `SignWithLabel` adds its `"MLS 1.0 "` prefix.
pub const INTEGRITY_TBS_LABEL: &str = "FrankingIntegrityTBS";

/// `struct { SignaturePublicKey franking_signature_key; Credential credential; } FrankingAgentData;` (§5.4.1): the
/// key a room's members verify the hub's franks under, and the credential naming the hub.
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct FrankingAgentData {
    pub franking_signature_key: VLBytes,
    pub credential: Credential,
}

impl FrankingAgentData {
    /// The agent's TLS encoding, the value of a GroupContext's `franking_agent` component.
    pub fn encode(&self) -> Result<Vec<u8>, tls_codec::Error> {
        self.tls_serialize_detached()
    }

    /// A `FrankingAgentData` that is the whole of `bytes`.
    pub fn decode(bytes: &[u8]) -> Result<Self, tls_codec::Error> {
        Self::tls_deserialize_exact(bytes)
    }
}

/// `struct { IdentifierUri sender_uri; IdentifierUri room_uri; uint64 accepted_timestamp; } ServerFrankingContext;`
/// (§5.4.1.2), each `IdentifierUri` an `opaque uri<V>`, encoded.
pub fn server_franking_context(
    sender_uri: &str,
    room_uri: &str,
    accepted_timestamp: u64,
) -> Result<Vec<u8>, tls_codec::Error> {
    let mut out = Vec::new();
    VLBytes::new(sender_uri.as_bytes().to_vec()).tls_serialize(&mut out)?;
    VLBytes::new(room_uri.as_bytes().to_vec()).tls_serialize(&mut out)?;
    out.extend_from_slice(&accepted_timestamp.to_be_bytes());
    Ok(out)
}

/// `struct { opaque server_frank[32]; CipherSuite franking_signature_ciphersuite; ServerFrankingContext context; }
/// FrankingIntegrityTBS;` (§5.4.1.2), with `context` as [`server_franking_context`] encodes it.
pub fn franking_integrity_tbs(
    server_frank: &[u8; FRANKING_TAG_BYTES],
    franking_signature_ciphersuite: u16,
    context: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(FRANKING_TAG_BYTES + 2 + context.len());
    out.extend_from_slice(server_frank);
    out.extend_from_slice(&franking_signature_ciphersuite.to_be_bytes());
    out.extend_from_slice(context);
    out
}

/// Why a message's franking tag could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TagError {
    /// The bytes are not an MLSMessage carrying a PrivateMessage.
    #[error("not a PrivateMessage")]
    NotPrivateMessage,
    /// The message's authenticated data does not begin with a Safe AAD.
    #[error("the authenticated data does not begin with a Safe AAD: {0}")]
    SafeAad(String),
    /// The `frank_aad` item is not a 32-byte `FrankAAD`.
    #[error("the frank_aad item is {0} bytes, not {FRANKING_TAG_BYTES}")]
    WrongLength(usize),
}

/// The franking tag `message` carries: the `frank_aad` item of the Safe AAD at the start of its PrivateMessage's
/// authenticated data, which travels in the clear. `Ok(None)` when its Safe AAD has no `frank_aad` item. Only read in a
/// room whose `safe_aad` lists `frank_aad`, where every message's authenticated data begins with a Safe AAD; in any
/// other room the authenticated data is the application's own. Nothing is decrypted, and the tag is not checked: only
/// a member, holding the content's salt, can.
pub fn franking_tag(message: &[u8]) -> Result<Option<[u8; FRANKING_TAG_BYTES]>, TagError> {
    let message =
        MlsMessageIn::tls_deserialize_exact(message).map_err(|_| TagError::NotPrivateMessage)?;
    let Ok(ProtocolMessage::PrivateMessage(private)) = message.try_into_protocol_message() else {
        return Err(TagError::NotPrivateMessage);
    };
    let (items, _) = Vec::<SafeAadItem>::tls_deserialize_bytes(private.aad())
        .map_err(|e| TagError::SafeAad(e.to_string()))?;
    if items
        .windows(2)
        .any(|pair| pair[0].component_id >= pair[1].component_id)
    {
        return Err(TagError::SafeAad(
            "its items are not in strictly increasing component order".into(),
        ));
    }
    items
        .iter()
        .find(|item| item.component_id == FRANK_AAD)
        .map(|item| {
            let data = item.aad_item_data.as_slice();
            <[u8; FRANKING_TAG_BYTES]>::try_from(data)
                .map_err(|_| TagError::WrongLength(data.len()))
        })
        .transpose()
}

/// `struct { ComponentID component_id; opaque aad_item_data<V>; } SafeAADItem;` (draft-ietf-mls-extensions §4.9). A
/// `SafeAAD` is `SafeAADItem aad_items<V>`, its items in strictly increasing component order.
#[derive(Debug, TlsDeserializeBytes, TlsSize)]
struct SafeAadItem {
    component_id: u16,
    aad_item_data: VLBytes,
}

#[cfg(test)]
#[path = "franking_tests.rs"]
mod tests;
