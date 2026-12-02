//! A `KeyMaterialRequest` (protocol-07 §5.2) built from its requester's signature key and credential as bytes, for a
//! client whose MLS key and credential live in another library and reach it encoded.
//!
//! The request is complete apart from its signature: the caller signs [`KeyMaterialRequest::to_be_signed`] with the key
//! the request names and sets `key_material_request_signature`, then checks
//! [`KeyMaterialRequest::signature_verifies`] before sending it.
//!
//! This crate reads the credential only as an MLS `Credential`, of any type: how a credential names its user (a Basic
//! credential's identity, or a `did_webvh` credential's log) is the reading of the hub that receives the request, which
//! refuses one that does not name the requesting user.

use openmls::ciphersuite::signature::SignaturePublicKey;
use openmls::prelude::{Credential, RequiredCapabilitiesExtension};
use tls_codec::DeserializeBytes as _;

use crate::protocol_wire::{IdentifierUri, KeyMaterialRequest, WireError, MAX_RUN_AGGREGATE_BYTES};

impl KeyMaterialRequest {
    /// A request by `requesting_user` for `target_user`'s KeyPackage, to add them to `room`, made under
    /// `signature_key` and `credential` (a TLS-encoded MLS `Credential`). The negotiation fields are as
    /// [`KeyMaterialRequest::minimal`] gives them, and the signature is empty.
    ///
    /// Refused when `room` is empty (§5.2: a request made to add a user names the room), when `signature_key` is
    /// empty, when `signature_key` or `credential` is longer than [`MAX_RUN_AGGREGATE_BYTES`], and when `credential`
    /// does not decode as one `Credential` with nothing after it.
    pub fn for_requester(
        requesting_user: impl Into<String>,
        target_user: impl Into<String>,
        room: impl Into<String>,
        signature_key: Vec<u8>,
        credential: &[u8],
    ) -> Result<Self, WireError> {
        let room = room.into();
        if room.is_empty() {
            return Err(WireError::Codec {
                what: "roomId",
                detail: "a request made to add a user names the room".into(),
            });
        }
        if signature_key.is_empty() {
            return Err(WireError::Codec {
                what: "requesterSignatureKey",
                detail: "empty".into(),
            });
        }
        for (what, len) in [
            ("requesterSignatureKey", signature_key.len()),
            ("requesterCredential", credential.len()),
        ] {
            if len > MAX_RUN_AGGREGATE_BYTES {
                return Err(WireError::RunBudgetExceeded {
                    what,
                    detail: format!("{len} bytes, over the {MAX_RUN_AGGREGATE_BYTES}-byte bound"),
                });
            }
        }
        // As `KeyMaterialRequest::decode` reads it: openmls's `Credential` decoder is not proven not to panic on
        // every malformed length prefix, so a panic is refused as a malformed credential.
        let (requester_credential, rest) =
            std::panic::catch_unwind(|| Credential::tls_deserialize_bytes(credential))
                .map_err(|_| WireError::Codec {
                    what: "requesterCredential",
                    detail: "malformed Credential (decoder panicked)".into(),
                })?
                .map_err(|error| WireError::Codec {
                    what: "requesterCredential",
                    detail: error.to_string(),
                })?;
        if !rest.is_empty() {
            return Err(WireError::Trailing {
                what: "requesterCredential",
                n: rest.len(),
            });
        }
        let mut request = Self::minimal(requesting_user, target_user)?;
        request.room_id = IdentifierUri(room);
        request.requester_signature_key = SignaturePublicKey::from(signature_key);
        request.requester_credential = requester_credential;
        Ok(request)
    }

    /// Sets the capabilities the requester asks the target's KeyPackage to support, from `encoded` (one TLS-encoded
    /// `RequiredCapabilities` extension), as a requester whose MLS library holds them encoded gives them. The field is
    /// part of what the request signs, so it is set before signing: refused with [`WireError::AlreadySigned`] once
    /// `key_material_request_signature` is set, and when `encoded` is not exactly one extension.
    pub fn require_capabilities(&mut self, encoded: &[u8]) -> Result<(), WireError> {
        if !self.key_material_request_signature.is_empty() {
            return Err(WireError::AlreadySigned {
                what: "requiredCapabilities",
            });
        }
        // As `KeyMaterialRequest::decode` reads this field: a panic in openmls's decoder is refused as malformed.
        let (required, rest) = std::panic::catch_unwind(|| {
            RequiredCapabilitiesExtension::tls_deserialize_bytes(encoded)
        })
        .map_err(|_| WireError::Codec {
            what: "requiredCapabilities",
            detail: "malformed RequiredCapabilitiesExtension (decoder panicked)".into(),
        })?
        .map_err(|error| WireError::Codec {
            what: "requiredCapabilities",
            detail: error.to_string(),
        })?;
        if !rest.is_empty() {
            return Err(WireError::Trailing {
                what: "requiredCapabilities",
                n: rest.len(),
            });
        }
        self.required_capabilities = required;
        Ok(())
    }
}

#[cfg(test)]
#[path = "key_material_request_tests.rs"]
mod tests;
