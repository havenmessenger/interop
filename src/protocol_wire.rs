//! MIMI protocol-07 §5 wire framing (TLS presentation language), the spec wire lane, alongside the
//! existing JSON `/mimi/v1/*` compat lane a foreign implementation does not speak.
//!
//! Scope: `submitMessage` (§5.4, routed), consent (§5.7, routed), `keyMaterial` (§5.2, routed),
//! `update` (§5.3, codec only, see its own section doc), `notify` inbound-receive (§5.5, routed),
//! `identifierQuery` (§5.8, routed). `groupInfo` (§5.6) is not built yet (DIV-1): it is the
//! external-commit join endpoint, and framing it without the accept-path behind it would
//! wire-format half of a security-relevant endpoint. `reportAbuse`
//! (§5.9) and asset download (§5.10) are out of scope because this reference hub has no v1 handler
//! for either.
//!
//! The hub's own room-admin endpoints (`roomPolicy`/`memberRole`/`addParticipant`/
//! `authorizeSender`) are NOT framed here: protocol-06 §5 has ten named endpoints (directory,
//! keyMaterial, update, submitMessage, fanout, groupInfo, consent, identifierQuery, reportAbuse,
//! download) and these are not among them. They are the reference hub's operator surface,
//! expressing out of band what the draft models as AppSync proposals carried inside an `update`
//! (§4.3.2), so there is no spec wire form to frame them against; inventing one would be a private
//! encoding wearing the TLS-PL label, not protocol conformance.
//!
//! `<V>` maps to `tls_codec::VLBytes`/`Vec<T>` (QUIC varint length prefix, RFC 9000); `uint32`/`uint64`
//! are big-endian fixed-width. This mirrors `participant_list.rs`'s already-shipped TLS-PL codec, which
//! is the correct reuse target for this draft (`content.rs` is CBOR, not TLS-PL, a separate format for a
//! separate spec).
//!
//! `IdentifierUri` wraps a `String` via `VLBytes` (`opaque uri<V>`, §5 preamble). `MLSMessage` fields
//! delegate to openmls's own `MlsMessageIn`/`MlsMessageOut` (`Deserialize`/`Serialize`, Read-based).
//! Composing an embedded, non-`<V>`-prefixed struct with a following `<V>`-prefixed field works because
//! `&[u8]` implements `Read`, consuming from the front (the same pattern `gate.rs`'s `mimi_gate_welcome`
//! uses); the remaining slice after the MLS read is where the next field starts. Reading the outer MLS
//! envelope (wire_format, group_id, epoch) this way is the same operation `gate.rs`'s suite check already
//! performs on every inbound object. It does not touch `PrivateMessage` ciphertext content, consistent
//! with the store-and-forward opacity `Provider::submit_message` documents (the provider never gains
//! message-decryption capability).

use openmls::ciphersuite::signature::SignaturePublicKey;
use openmls::prelude::{
    Capabilities, Ciphersuite, ContentType, Credential, KeyPackageIn, MlsMessageBodyIn,
    MlsMessageIn, MlsMessageOut, RequiredCapabilitiesExtension, Welcome,
};
use tls_codec::{
    Deserialize as TlsDeserialize, DeserializeBytes, Error as TlsError, Serialize as TlsSerialize,
    VLBytes,
};

use crate::consent::{ConsentEntry, ConsentOperation};

/// protocol-06 §5 preamble `enum { reserved(0), mls10(1), (255) } Protocol;`. Modeled as a raw `u8`
/// (not a Rust enum), so an unknown or future value still round-trips instead of erroring on decode.
/// This is the same GREASE-tolerant choice `role_index`/`user_index` make in `participant_list.rs` for
/// fields with an explicit `(255)` extensible range. This crate emits and accepts `MLS10` only, the one value defined.
pub type Protocol = u8;
pub const PROTOCOL_RESERVED: Protocol = 0;
pub const PROTOCOL_MLS10: Protocol = 1;

/// The unauthenticated routing header carried in an MLS protocol envelope.
///
/// This is deliberately limited to fields exposed before decryption. A delivery service can use the
/// group id and epoch to route or order ciphertext, but cannot learn its sender or plaintext from this
/// value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MlsOuterHeader {
    pub group_id: Vec<u8>,
    pub epoch: u64,
}

/// Wire error for this module. Fail-closed: every decode path either produces a valid value or an
/// error, never a partially-populated struct.
#[derive(Debug, thiserror::Error)]
pub enum WireError {
    #[error("unsupported Protocol value {0} (only mls10 is defined)")]
    UnsupportedProtocol(u8),
    #[error("malformed MLSMessage: {0}")]
    MlsMessage(String),
    #[error("malformed {what}: {detail}")]
    Codec { what: &'static str, detail: String },
    #[error("{what}: {n} trailing byte(s)")]
    Trailing { what: &'static str, n: usize },
    #[error("sendingUri is not valid UTF-8")]
    NonUtf8Uri,
    #[error("invalid SubmitResponseCode {0}")]
    InvalidSubmitResponseCode(u8),
    /// A `KeyMaterialResponse` carried a KeyPackage that failed the ciphersuite
    /// accept-gate (`crate::gate::mimi_gate_keypackage`) - refused before the bytes can reach
    /// any caller that hands them to openmls.
    #[error("KeyPackage rejected by the ciphersuite accept-gate: {0}")]
    CiphersuiteGate(#[from] crate::gate::GateError),
    /// A `ConsentEntry` parsed as valid bytes but failed its semantic well-formedness
    /// check (`crate::consent::validate_consent_entry`) - a non-user requester/target, a room URI
    /// that isn't a room URI, or KeyPackages carried on a non-grant operation.
    #[error("ConsentEntry failed semantic validation: {0}")]
    ConsentValidation(#[from] crate::consent::ConsentError),
    /// A peer-controlled run of sub-objects (KeyPackages, proposals, query elements,
    /// consent extension entries) exceeded the shared element-count or aggregate-byte budget
    /// (`RunBudget`) before this decoder finished parsing it.
    #[error("{what}: {detail}")]
    RunBudgetExceeded { what: &'static str, detail: String },
    #[error("{what} is part of what a request signs, and the request is already signed")]
    AlreadySigned { what: &'static str },
}

/// Read an MLS protocol envelope's outer routing header without a decryption key.
///
/// The MLS envelope parser validates only public framing. This function exposes no content or sender
/// fields, so a delivery service can route a sealed application message without gaining a path to its
/// plaintext.
pub fn inspect_mls_outer_header(bytes: &[u8]) -> Result<MlsOuterHeader, WireError> {
    let message = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        MlsMessageIn::tls_deserialize_exact(bytes)
    }))
    .map_err(|_| WireError::Codec {
        what: "MLSMessage",
        detail: "malformed MLSMessage (decoder panicked)".into(),
    })?
    .map_err(|e| WireError::MlsMessage(format!("{e:?}")))?
    .try_into_protocol_message()
    .map_err(|e| WireError::MlsMessage(format!("{e:?}")))?;

    Ok(MlsOuterHeader {
        group_id: message.group_id().as_slice().to_vec(),
        epoch: message.epoch().as_u64(),
    })
}

fn codec_err(what: &'static str, e: TlsError) -> WireError {
    WireError::Codec {
        what,
        detail: e.to_string(),
    }
}

/// Defensive ceiling on the number of elements a single peer-controlled run decode
/// (KeyPackages, proposals, consent extension entries) will parse into memory. Each element
/// individually parses cleanly - a hostile peer packs the maximum count of minimal-size elements
/// into one length-bounded window to force allocation proportional to the count, not to any
/// single element's size. This is the shared default for runs with no derivable protocol bound
/// (a consent grant's KeyPackage count, an MLS Commit's batched proposal count) - a policy
/// choice, generous above realistic legitimate use, not a spec-derived limit. Sites with an
/// actual per-site bound use `RunBudget::with_limits` instead (see `MAX_QUERY_ELEMENTS` for
/// `IdentifierRequest`, whose wire format is generic but whose real usage here is single-element).
pub const MAX_RUN_ELEMENTS: usize = 1024;

/// Aggregate byte ceiling for the shared-default run class, independent of
/// `MAX_RUN_ELEMENTS` - bounds a run of few-but-huge elements the count cap alone would not
/// catch. 1 MiB is generous above the largest legitimate run in this crate (a KeyPackage is a
/// few hundred bytes to a few KiB; even `MAX_RUN_ELEMENTS` KeyPackages at 1 KiB each is 1 MiB, so
/// the two caps compose rather than one dominating the other).
pub const MAX_RUN_AGGREGATE_BYTES: usize = 1024 * 1024;

/// Per-site budget for `IdentifierRequest::query_elements`. The wire format itself (§5.8)
/// does not restrict a request to one element, but this hub's own `primary_search_value` only
/// ever reads the first - a real request never legitimately carries more than a handful of search
/// criteria. Documented as this site's own bound, not the shared default, since the draft's wire
/// format is more permissive than this hub's usage.
pub const MAX_QUERY_ELEMENTS: usize = 16;
pub const MAX_QUERY_AGGREGATE_BYTES: usize = 16 * 1024;

/// `tls_codec::vlen::read_length` accumulates a declared length into a `usize`
/// (`quic_vec.rs`: `length = (length << 8) + byte`, repeated per length-prefix byte). The QUIC
/// RFC 9000 wire format's largest form encodes a 62-bit value; a 62-bit accumulation into a
/// 32-bit `usize` could wrap before this crate ever sees the (corrupted) result, and no
/// downstream comparison can detect a wrap that already happened.
///
/// `read_declared_length` below closes this from this crate's own code, not by relying on a
/// dependency's feature flag: it rejects the 8-byte/62-bit wire form outright, before calling
/// into `tls_codec` at all, so the largest declared length this crate ever accumulates is the
/// 4-byte form's 30-bit maximum - comfortably inside even a 32-bit `usize`. (`tls_codec`'s own
/// `mls` feature, active in this build because `openmls`'s `Cargo.toml` requests it and Cargo's
/// feature unification applies that crate-wide, already imposes the same 30-bit cap - confirmed
/// by direct probe - but that is a transitive dependency's choice this crate does not control and
/// could silently lose on a future dependency bump; the check below does not depend on it.) The
/// compile-time assertion is additional, independent insurance: it makes it impossible to build
/// this crate at all on a target where a 30-bit value could wrap.
const _: () = assert!(
    usize::BITS >= 32,
    "mimi-core's declared-length arithmetic assumes a usize wide enough for a 30-bit value; see the run-decode bounding note on read_declared_length below"
);

/// Shared first step for every windowed run-decode below: read the QUIC-varint length prefix
/// and reject it against `budget_limit` before any real decode runs. Returns the declared payload
/// length and how many bytes the prefix itself occupied, so a caller can locate where the payload
/// starts without re-parsing the prefix.
fn read_declared_length(
    bytes: &[u8],
    what: &'static str,
    budget_limit: usize,
) -> Result<(usize, usize), WireError> {
    // Reject the 8-byte/62-bit varint length-of-length form ourselves, before
    // `tls_codec::vlen::read_length` ever runs. `tls_codec` 0.4.2's own rejection of this form
    // (`quic_vec.rs`'s `calculate_length`, when `mls` is active) sits behind a
    // `debug_assert_eq!` that fires immediately before the correct `Err` return - the same
    // fail-before-erroring bug class as the short-read panic `bounded_run_input` closes, just on
    // the length-of-length selector byte instead of the payload. Verified directly: a real public
    // decode function (`decode_consent_entry`) panics under `cargo test` on a length-prefix byte
    // selecting this form, through this exact call path. This crate's wire format never needs
    // more than the 4-byte/30-bit form (the largest real budget, `MAX_RUN_AGGREGATE_BYTES`, is
    // 1 MiB), so rejecting the 8-byte form here is not a functional restriction on anything this
    // crate legitimately decodes.
    if let Some(&first_byte) = bytes.first() {
        if first_byte >> 6 == 0b11 {
            return Err(WireError::Codec {
                what,
                detail: "declared length uses the unsupported 8-byte varint form".into(),
            });
        }
    }
    let mut cursor = bytes;
    let (length, _len_len) =
        tls_codec::vlen::read_length(&mut cursor).map_err(|e| codec_err(what, e))?;
    if length > budget_limit {
        return Err(WireError::RunBudgetExceeded {
            what,
            detail: format!(
                "declared length {length} exceeds the {budget_limit}-byte budget (rejected before allocation)"
            ),
        });
    }
    let len_len = bytes.len() - cursor.len();
    Ok((length, len_len))
}

/// The general codec-level chokepoint every peer-controlled variable-length run
/// in this crate routes through. Reads the QUIC-varint length prefix of an upcoming `<V>`-length
/// TLS vector, rejects the declared length against `budget_limit` before the real decode call
/// runs, and returns a self-contained slice covering only the length-prefix bytes plus the
/// declared payload - nothing past the declared window - alongside the correctly-advanced
/// remainder for continued top-level parsing.
///
/// This exists because `VLBytes::tls_deserialize_bytes` and the blanket `Vec<T>:
/// DeserializeBytes` both clone or collect up to the declared length as soon as it parses -
/// `RunBudget::record`, called per element after each one deserializes, only rejects a run after
/// that allocation already happened. Peeking the outer declared length and rejecting it
/// before the outer clone is not sufficient on its own for a run
/// whose element type carries its own nested variable-length field (e.g. `VLBytes` inside a
/// struct decoded via the blanket `Vec<T>` impl): `tls_codec` 0.4.2's blanket impl hands each
/// element the whole remaining slice, not a slice bounded to this window's declared length, and
/// only stops once the running consumed total reaches the declared length - it does not reject
/// an element that overshoots it. Handing the real decode call this function's bounded slice
/// (instead of the raw, unbounded remainder) closes that: an inner element that tries to read
/// past the declared window runs out of bytes inside the bounded slice and the decode fails
/// closed (`EndOfStream`/`DecodingError`) instead of silently reading past the boundary.
///
/// The returned `remainder` is authoritative regardless of what the caller's decode call does
/// inside the bounded slice (whether it returns a non-empty internal tail is the caller's own
/// concern, not this function's).
pub(crate) fn bounded_run_input<'a>(
    bytes: &'a [u8],
    what: &'static str,
    budget_limit: usize,
) -> Result<(&'a [u8], &'a [u8]), WireError> {
    let (length, len_len) = read_declared_length(bytes, what, budget_limit)?;
    let total = len_len
        .checked_add(length)
        .ok_or_else(|| WireError::Codec {
            what,
            detail: format!("declared length {length} overflows"),
        })?;
    let bounded = bytes.get(..total).ok_or_else(|| WireError::Codec {
        what,
        detail: format!(
            "declared length {length} exceeds the {} byte(s) actually available",
            bytes.len().saturating_sub(len_len)
        ),
    })?;
    Ok((bounded, &bytes[total..]))
}

/// Shared accumulator every peer-controlled run-decoder in this module records against, so a
/// new variable-length decoder gets both budgets by construction instead of an ad-hoc check
/// someone has to remember to add. Call `record` once per parsed element, with that element's
/// own consumed byte length, before pushing it into the caller's result collection. Pair with
/// [`bounded_run_input`] on the outer window before the loop starts - `record` alone only
/// bounds work done AFTER the outer clone/collect has already happened.
struct RunBudget {
    max_elements: usize,
    max_aggregate_bytes: usize,
    elements: usize,
    aggregate_bytes: usize,
}

impl RunBudget {
    const fn new() -> Self {
        Self::with_limits(MAX_RUN_ELEMENTS, MAX_RUN_AGGREGATE_BYTES)
    }

    const fn with_limits(max_elements: usize, max_aggregate_bytes: usize) -> Self {
        Self {
            max_elements,
            max_aggregate_bytes,
            elements: 0,
            aggregate_bytes: 0,
        }
    }

    fn record(&mut self, what: &'static str, element_bytes: usize) -> Result<(), WireError> {
        self.elements += 1;
        if self.elements > self.max_elements {
            return Err(WireError::RunBudgetExceeded {
                what,
                detail: format!("run exceeds the {}-element budget", self.max_elements),
            });
        }
        self.aggregate_bytes += element_bytes;
        if self.aggregate_bytes > self.max_aggregate_bytes {
            return Err(WireError::RunBudgetExceeded {
                what,
                detail: format!(
                    "run exceeds the {}-byte aggregate budget",
                    self.max_aggregate_bytes
                ),
            });
        }
        Ok(())
    }
}

/// `opaque uri<V>` (§5 preamble; used as `IdentifierUri` throughout §5). Wraps a UTF-8 `String`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentifierUri(pub String);

impl IdentifierUri {
    fn to_vlbytes(&self) -> VLBytes {
        VLBytes::new(self.0.clone().into_bytes())
    }

    fn from_vlbytes(v: VLBytes) -> Result<Self, WireError> {
        String::from_utf8(v.as_slice().to_vec())
            .map(Self)
            .map_err(|_| WireError::NonUtf8Uri)
    }
}

// ============================ submitMessage (§5.4) ============================

/// §5.4 `SubmitMessageRequest` - `{ Protocol protocol; select(protocol){ case mls10: MLSMessage
/// appMessage; IdentifierUri sendingUri; }; }`. `app_message` carries the raw MLS wire bytes
/// (`MlsMessageOut::tls_serialize_detached()` on encode, kept opaque past the envelope on decode).
#[derive(Debug, Clone)]
pub struct SubmitMessageRequest {
    pub protocol: Protocol,
    pub app_message: Vec<u8>,
    pub sending_uri: IdentifierUri,
}

impl SubmitMessageRequest {
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        if self.protocol != PROTOCOL_MLS10 {
            return Err(WireError::UnsupportedProtocol(self.protocol));
        }
        let mut out = vec![self.protocol];
        // The MLS message is embedded, not <V>-prefixed (RFC 9420 framing is self-delimiting);
        // write it as-is and let the caller have provided already-serialized MLS wire bytes.
        out.extend_from_slice(&self.app_message);
        self.sending_uri
            .to_vlbytes()
            .tls_serialize(&mut out)
            .map_err(|e| codec_err("sendingUri", e))?;
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let (protocol, rest) = bytes
            .split_first()
            .ok_or(WireError::UnsupportedProtocol(0))?;
        if *protocol != PROTOCOL_MLS10 {
            return Err(WireError::UnsupportedProtocol(*protocol));
        }
        // Bound the embedded MLSMessage by actually parsing it (same technique gate.rs uses for the
        // inbound Welcome suite check). This is how a length-implicit TLS-PL field finds its own end;
        // it reads the envelope only, never the PrivateMessage ciphertext body.
        // `MlsMessageIn::tls_deserialize` can PANIC (not just Err) on certain malformed
        // nested-length-prefix input -- the same tls_codec-internal panic risk as the other
        // peer-controlled MLSMessage sites in this file (this is the live submitMessage endpoint,
        // the most peer-exposed of them). catch_unwind turns a hostile/malformed app_message into
        // a decode error instead of an unhandled panic in the request task.
        let before = rest.len();
        let consumed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut c: &[u8] = rest;
            MlsMessageIn::tls_deserialize(&mut c).map(|_| before - c.len())
        }))
        .map_err(|_| WireError::Codec {
            what: "app_message",
            detail: "malformed MLSMessage (decoder panicked)".into(),
        })?
        .map_err(|e| WireError::MlsMessage(format!("{e:?}")))?;
        let cursor: &[u8] = &rest[consumed..];
        // MlsMessageIn (parse-only type) has no serializer; the already-consumed slice is the wire
        // bytes for the envelope, since decoding it already fixed its length.
        let app_message = rest[..consumed].to_vec();
        // Bound before decoding, not just for elements nested inside an outer
        // window - any VLBytes decode call on a slice an attacker can make shorter than its own
        // declared length hits the same tls_codec short-read panic, scalar leaf fields included.
        let (uri_bounded, tail) = bounded_run_input(cursor, "sendingUri", MAX_RUN_AGGREGATE_BYTES)?;
        let (uri_bytes, _uri_tail) =
            VLBytes::tls_deserialize_bytes(uri_bounded).map_err(|e| codec_err("sendingUri", e))?;
        if !tail.is_empty() {
            return Err(WireError::Trailing {
                what: "SubmitMessageRequest",
                n: tail.len(),
            });
        }
        Ok(Self {
            protocol: *protocol,
            app_message,
            sending_uri: IdentifierUri::from_vlbytes(uri_bytes)?,
        })
    }

    /// Convenience constructor from an already-built `MlsMessageOut`, matching how a real sender
    /// would call this: the message is built once, then framed for the wire.
    pub fn from_mls_message(
        msg: &MlsMessageOut,
        sending_uri: impl Into<String>,
    ) -> Result<Self, WireError> {
        let app_message = msg
            .tls_serialize_detached()
            .map_err(|e| WireError::MlsMessage(e.to_string()))?;
        Ok(Self {
            protocol: PROTOCOL_MLS10,
            app_message,
            sending_uri: IdentifierUri(sending_uri.into()),
        })
    }
}

/// §5.4 `SubmitResponseCode` (line 1568-1573 of the draft): `accepted(0), notAllowed(1),
/// epochTooOld(2)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmitResponseCode {
    Accepted,
    NotAllowed,
    EpochTooOld,
}

impl SubmitResponseCode {
    const fn to_u8(self) -> u8 {
        match self {
            Self::Accepted => 0,
            Self::NotAllowed => 1,
            Self::EpochTooOld => 2,
        }
    }

    const fn from_u8(v: u8) -> Result<Self, WireError> {
        match v {
            0 => Ok(Self::Accepted),
            1 => Ok(Self::NotAllowed),
            2 => Ok(Self::EpochTooOld),
            other => Err(WireError::InvalidSubmitResponseCode(other)),
        }
    }
}

/// §5.4 `Frank`: what a hub that franks returns with an accepted message, `server_frank[32]`, the
/// `CipherSuite` of the franking signature, and `franking_integrity_signature<V>`. A frank another hub sent is read
/// and kept as sent; nothing here verifies its signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frank {
    pub server_frank: [u8; 32],
    pub franking_signature_ciphersuite: u16,
    pub franking_integrity_signature: Vec<u8>,
}

impl Frank {
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        out.extend_from_slice(&self.server_frank);
        out.extend_from_slice(&self.franking_signature_ciphersuite.to_be_bytes());
        VLBytes::new(self.franking_integrity_signature.clone())
            .tls_serialize(out)
            .map_err(|e| codec_err("franking_integrity_signature", e))?;
        Ok(())
    }

    /// A `Frank` that is the whole of `bytes`.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let used = frank_len(bytes)?;
        if used != bytes.len() {
            return Err(WireError::Trailing {
                what: "Frank",
                n: bytes.len() - used,
            });
        }
        let mut server_frank = [0u8; FRANK_SERVER_FRANK_LEN];
        server_frank.copy_from_slice(&bytes[..FRANK_SERVER_FRANK_LEN]);
        let suite = &bytes[FRANK_SERVER_FRANK_LEN..FRANK_SERVER_FRANK_LEN + 2];
        let mut signature = &bytes[FRANK_SERVER_FRANK_LEN + 2..];
        let franking_integrity_signature = VLBytes::tls_deserialize(&mut signature)
            .map_err(|e| codec_err("franking_integrity_signature", e))?
            .as_slice()
            .to_vec();
        Ok(Self {
            server_frank,
            franking_signature_ciphersuite: u16::from_be_bytes([suite[0], suite[1]]),
            franking_integrity_signature,
        })
    }
}

/// §5.4 `SubmitMessageResponse`. `success` is `accepted_timestamp` then `optional Frank frank`: a 1-byte presence tag,
/// then the `Frank` when present: the hub's frank in a room that franks, the tag 0 in any other. A frank a peer's hub
/// returns is read and kept as sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmitMessageResponse {
    Accepted {
        accepted_timestamp: u64,
        frank: Option<Frank>,
    },
    NotAllowed,
    EpochTooOld {
        current_epoch: u64,
    },
}

impl SubmitMessageResponse {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![PROTOCOL_MLS10];
        match self {
            Self::Accepted {
                accepted_timestamp,
                frank,
            } => {
                out.push(SubmitResponseCode::Accepted.to_u8());
                out.extend_from_slice(&accepted_timestamp.to_be_bytes());
                match frank {
                    None => out.push(0),
                    Some(frank) => {
                        out.push(1);
                        frank
                            .encode(&mut out)
                            .expect("a Frank's signature fits a <V> vector");
                    }
                }
            }
            Self::NotAllowed => {
                out.push(SubmitResponseCode::NotAllowed.to_u8());
            }
            Self::EpochTooOld { current_epoch } => {
                out.push(SubmitResponseCode::EpochTooOld.to_u8());
                out.extend_from_slice(&current_epoch.to_be_bytes());
            }
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let (&protocol, rest) = bytes
            .split_first()
            .ok_or(WireError::UnsupportedProtocol(0))?;
        if protocol != PROTOCOL_MLS10 {
            return Err(WireError::UnsupportedProtocol(protocol));
        }
        let (&code_byte, rest) = rest
            .split_first()
            .ok_or(WireError::InvalidSubmitResponseCode(0))?;
        let code = SubmitResponseCode::from_u8(code_byte)?;
        match code {
            SubmitResponseCode::Accepted => {
                let ts_bytes = rest.get(..8).ok_or_else(|| WireError::Codec {
                    what: "accepted_timestamp",
                    detail: format!("need 8 bytes, got {}", rest.len()),
                })?;
                let ts = read_u64(ts_bytes, "accepted_timestamp")?;
                let tail = &rest[8..];
                let (&frank_tag, tail) = tail.split_first().ok_or_else(|| WireError::Codec {
                    what: "frank presence tag",
                    detail: "truncated".into(),
                })?;
                let frank = match frank_tag {
                    0 => {
                        if !tail.is_empty() {
                            return Err(WireError::Trailing {
                                what: "SubmitMessageResponse(accepted)",
                                n: tail.len(),
                            });
                        }
                        None
                    }
                    1 => Some(Frank::decode(tail)?),
                    other => {
                        return Err(WireError::Codec {
                            what: "frank presence tag",
                            detail: format!("expected 0 or 1, got {other}"),
                        })
                    }
                };
                Ok(Self::Accepted {
                    accepted_timestamp: ts,
                    frank,
                })
            }
            SubmitResponseCode::NotAllowed => {
                if !rest.is_empty() {
                    return Err(WireError::Trailing {
                        what: "SubmitMessageResponse(notAllowed)",
                        n: rest.len(),
                    });
                }
                Ok(Self::NotAllowed)
            }
            SubmitResponseCode::EpochTooOld => {
                let epoch = read_u64(rest, "currentEpoch")?;
                Ok(Self::EpochTooOld {
                    current_epoch: epoch,
                })
            }
        }
    }

    /// The encoded `Frank` of an accepted answer, the bytes as the hub sent them (without the presence tag), when it
    /// carries one. The whole answer is decoded first, so bytes that do not decode are refused. A hub that passes a
    /// frank on to its client passes these, so the client verifies what the room's hub signed, never a rebuilt copy.
    pub fn frank_bytes(bytes: &[u8]) -> Result<Option<&[u8]>, WireError> {
        // The protocol, the code, `accepted_timestamp`, and the presence tag come before the Frank.
        const FRANK_AT: usize = 1 + 1 + 8 + 1;
        match Self::decode(bytes)? {
            Self::Accepted { frank: Some(_), .. } => Ok(bytes.get(FRANK_AT..)),
            _ => Ok(None),
        }
    }
}

fn read_u64(bytes: &[u8], what: &'static str) -> Result<u64, WireError> {
    let arr: [u8; 8] = bytes
        .get(..8)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| WireError::Codec {
            what,
            detail: format!("need 8 bytes, got {}", bytes.len()),
        })?;
    if bytes.len() != 8 {
        return Err(WireError::Trailing {
            what,
            n: bytes.len() - 8,
        });
    }
    Ok(u64::from_be_bytes(arr))
}

// ============================ consent (§5.7) ============================

/// §5.7 `ConsentEntry` wire form: `{ ConsentOperation consentOperation; IdentifierUri requesterUri;
/// IdentifierUri targetUri; optional<RoomId> roomId; select(consentOperation){ case grant: KeyPackage
/// clientKeyPackages<V>; }; AppDataDictionary consent_extensions; }`.
///
/// `consent_extensions` IS decoded into the real `draft-ietf-mls-extensions` §4.6
/// `AppDataDictionary` shape: `struct { ComponentData component_data<V>; } AppDataDictionary;` where
/// `ComponentData = { uint16 component_id; opaque data<V>; }`. The field itself carries no further
/// `<V>` beyond `AppDataDictionary`'s own `component_data<V>`, so one outer length-prefixed window
/// wraps the concatenated, self-delimiting `ComponentData` entries - see
/// [`encode_consent_extensions`]/[`decode_consent_extensions`].
pub fn encode_consent_entry(e: &ConsentEntry) -> Result<Vec<u8>, WireError> {
    let mut out = Vec::new();
    out.push(u8::from(e.operation));
    IdentifierUri(e.requester_uri.clone())
        .to_vlbytes()
        .tls_serialize(&mut out)
        .map_err(|err| codec_err("requesterUri", err))?;
    IdentifierUri(e.target_uri.clone())
        .to_vlbytes()
        .tls_serialize(&mut out)
        .map_err(|err| codec_err("targetUri", err))?;
    // optional<RoomId>: a 1-byte presence tag (0/1), matching openmls's own `optional<T>` convention
    // for a TLS-PL Option (see e.g. `Welcome`'s optional fields in the RFC 9420 grammar).
    match &e.room_uri {
        Some(room) => {
            out.push(1);
            IdentifierUri(room.clone())
                .to_vlbytes()
                .tls_serialize(&mut out)
                .map_err(|err| codec_err("roomId", err))?;
        }
        None => out.push(0),
    }
    if e.operation == ConsentOperation::Grant {
        // `KeyPackage clientKeyPackages<V>` is ONE outer length wrapping concatenated
        // self-delimiting KeyPackage objects -- NOT a vector of individually length-prefixed
        // blobs. Each `client_key_packages` element is already exactly one KeyPackage's own
        // serialized bytes, so concatenate them raw under a single VLBytes.
        let mut concatenated = Vec::new();
        for kp in &e.client_key_packages {
            concatenated.extend_from_slice(kp);
        }
        VLBytes::new(concatenated)
            .tls_serialize(&mut out)
            .map_err(|err| codec_err("clientKeyPackages", err))?;
    }
    let ext_bytes = encode_consent_extensions(&e.consent_extensions)?;
    VLBytes::new(ext_bytes)
        .tls_serialize(&mut out)
        .map_err(|err| codec_err("consent_extensions", err))?;
    Ok(out)
}

/// `accepted` is the ciphersuites a carried KeyPackage may name; one outside it refuses the entry.
pub fn decode_consent_entry(bytes: &[u8], accepted: &[u16]) -> Result<ConsentEntry, WireError> {
    let (&op_byte, rest) = bytes.split_first().ok_or_else(|| WireError::Codec {
        what: "consentOperation",
        detail: "empty input".into(),
    })?;
    let operation = ConsentOperation::try_from(op_byte).map_err(|e| WireError::Codec {
        what: "consentOperation",
        detail: e,
    })?;
    // Bound every scalar VLBytes decode too, not just outer run windows - the
    // same short-read tls_codec panic applies regardless of nesting.
    let (requester_bounded, rest) =
        bounded_run_input(rest, "requesterUri", MAX_RUN_AGGREGATE_BYTES)?;
    let (requester_bytes, _requester_tail) = VLBytes::tls_deserialize_bytes(requester_bounded)
        .map_err(|e| codec_err("requesterUri", e))?;
    let requester_uri = IdentifierUri::from_vlbytes(requester_bytes)?.0;
    let (target_bounded, rest) = bounded_run_input(rest, "targetUri", MAX_RUN_AGGREGATE_BYTES)?;
    let (target_bytes, _target_tail) =
        VLBytes::tls_deserialize_bytes(target_bounded).map_err(|e| codec_err("targetUri", e))?;
    let target_uri = IdentifierUri::from_vlbytes(target_bytes)?.0;
    let (&room_tag, rest) = rest.split_first().ok_or_else(|| WireError::Codec {
        what: "roomId presence tag",
        detail: "truncated".into(),
    })?;
    let (room_uri, rest) = match room_tag {
        0 => (None, rest),
        1 => {
            let (room_bounded, rest) = bounded_run_input(rest, "roomId", MAX_RUN_AGGREGATE_BYTES)?;
            let (room_bytes, _room_tail) =
                VLBytes::tls_deserialize_bytes(room_bounded).map_err(|e| codec_err("roomId", e))?;
            (Some(IdentifierUri::from_vlbytes(room_bytes)?.0), rest)
        }
        other => {
            return Err(WireError::Codec {
                what: "roomId presence tag",
                detail: format!("expected 0 or 1, got {other}"),
            })
        }
    };
    let (client_key_packages, rest) = if operation == ConsentOperation::Grant {
        // Bound the input to the declared window before decoding it, not just peek
        // the declared length - closes the class even for a window whose own decode step turns
        // out to be a manual per-element loop (below), consistent with every other run-decoder in
        // this module.
        let (bounded, next_rest) =
            bounded_run_input(rest, "clientKeyPackages", MAX_RUN_AGGREGATE_BYTES)?;
        let rest = next_rest;
        // Mirror of the encode side: one outer VLBytes window bounds a run of
        // self-delimiting KeyPackage objects, not individually length-prefixed blobs. Decode
        // each KeyPackage in turn (same consumed-byte-count technique as
        // `KeyMaterialResponse::decode` above) until the window is exactly exhausted.
        let (window, _tail) = VLBytes::tls_deserialize_bytes(bounded)
            .map_err(|e| codec_err("clientKeyPackages", e))?;
        let window = window.as_slice();
        // `KeyPackageIn::tls_deserialize_bytes` can PANIC (not just Err) on certain malformed
        // nested-length-prefix inputs -- an internal tls_codec assertion (the pinned 0.5 still
        // debug-asserts on a byte string that runs past the end of its input).
        // `clientKeyPackages` is peer-controlled; catch_unwind turns a
        // hostile/malformed KeyPackage into a decode error instead of an unhandled panic in the
        // request task, matching this crate's own "hostile input must never panic" rule
        // (content.rs's module doc states the same discipline for the content codec).
        let mut offset = 0usize;
        let mut kps = Vec::new();
        let mut budget = RunBudget::new();
        while offset < window.len() {
            let slice = &window[offset..];
            let (_kp, consumed) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                KeyPackageIn::tls_deserialize_bytes(slice)
                    .map(|(kp, tail)| (kp, slice.len() - tail.len()))
            }))
            .map_err(|_| WireError::Codec {
                what: "clientKeyPackages[]",
                detail: "malformed KeyPackage (decoder panicked)".into(),
            })?
            .map_err(|e| codec_err("clientKeyPackages[]", e))?;
            let kp_bytes = window[offset..offset + consumed].to_vec();
            budget.record("clientKeyPackages[]", kp_bytes.len())?;
            // A consent grant's carried KeyPackages are join material a requester
            // may add to a group directly - gate each one at decode, same as `/keyMaterial`.
            crate::gate::mimi_gate_keypackage(&kp_bytes, accepted)?;
            kps.push(kp_bytes);
            offset += consumed;
        }
        (kps, rest)
    } else {
        (Vec::new(), rest)
    };
    // This outer window needs its own pre-check independent of the inner one - the
    // name/value pairs inside it (`decode_consent_extensions`) are budgeted separately, so an
    // over-budget declared length here would otherwise be cloned in full before that inner
    // budget gets a chance to run.
    let (ext_bounded, rest) =
        bounded_run_input(rest, "consent_extensions", MAX_RUN_AGGREGATE_BYTES)?;
    let (ext_window, _tail) = VLBytes::tls_deserialize_bytes(ext_bounded)
        .map_err(|e| codec_err("consent_extensions", e))?;
    if !rest.is_empty() {
        return Err(WireError::Trailing {
            what: "ConsentEntry",
            n: rest.len(),
        });
    }
    let consent_extensions = decode_consent_extensions(ext_window.as_slice())?;
    let entry = ConsentEntry {
        operation,
        requester_uri,
        target_uri,
        room_uri,
        client_key_packages,
        consent_extensions,
    };
    // No publicly-reachable path returns an unvalidated ConsentEntry - the
    // clientKeyPackages suite gate above runs on each element as it is parsed;
    // this checks the entry's own semantic invariants once it is fully assembled.
    crate::consent::validate_consent_entry(&entry)?;
    Ok(entry)
}

/// `consent_extensions` (the `AppDataDictionary`, §5.7 via `draft-ietf-mls-extensions` §4.6) as a
/// run of `ComponentData` entries: `{ uint16 component_id; opaque data<V>; }`, concatenated and
/// wrapped in one outer window - the same "one window, self-delimiting elements" convention this
/// module already uses for `clientKeyPackages<V>` and `moreProposals<V>`. The draft requires entries
/// "sorted by component_id" with "at most one entry for each component_id" (§4.6) - enforced on
/// both directions: encode sorts by id and rejects a caller-supplied duplicate; decode rejects a
/// peer-supplied run whose ids are not strictly ascending, fail-closed (a silent accept would let
/// this hub and a strict peer disagree about which entry "wins" for a duplicated id).
fn encode_consent_extensions(entries: &[(u16, Vec<u8>)]) -> Result<Vec<u8>, WireError> {
    let mut sorted: Vec<&(u16, Vec<u8>)> = entries.iter().collect();
    sorted.sort_by_key(|(component_id, _)| *component_id);
    for pair in sorted.windows(2) {
        if pair[0].0 == pair[1].0 {
            return Err(WireError::Codec {
                what: "consent_extensions",
                detail: format!("duplicate component_id {}", pair[0].0),
            });
        }
    }
    let mut buf = Vec::new();
    for (component_id, data) in sorted {
        buf.extend_from_slice(&component_id.to_be_bytes());
        VLBytes::new(data.clone())
            .tls_serialize(&mut buf)
            .map_err(|e| codec_err("consent_extensions[].data", e))?;
    }
    Ok(buf)
}

/// Decode side of [`encode_consent_extensions`]. Budgeted from the start - a peer-
/// controlled run of entries is exactly the class `RunBudget` exists for.
fn decode_consent_extensions(window: &[u8]) -> Result<Vec<(u16, Vec<u8>)>, WireError> {
    let mut entries: Vec<(u16, Vec<u8>)> = Vec::new();
    let mut budget = RunBudget::new();
    let mut cursor = window;
    while !cursor.is_empty() {
        // `component_id` is a raw fixed-width uint16 (NOT a <V>-length-prefixed field) - the
        // same fixed-width-then-VLBytes shape `SubmitMessageResponse`'s `accepted_timestamp`/u64
        // fields use elsewhere in this module.
        let id_bytes = cursor.get(..2).ok_or_else(|| WireError::Codec {
            what: "consent_extensions[].component_id",
            detail: format!("need 2 bytes, got {}", cursor.len()),
        })?;
        let component_id = u16::from_be_bytes([id_bytes[0], id_bytes[1]]);
        let after_id = &cursor[2..];
        // Uniform with every other run-decoder in this module - bound then decode.
        let (data_bounded, rest) = bounded_run_input(
            after_id,
            "consent_extensions[].data",
            MAX_RUN_AGGREGATE_BYTES,
        )?;
        let (data_bytes, _tail) = VLBytes::tls_deserialize_bytes(data_bounded)
            .map_err(|e| codec_err("consent_extensions[].data", e))?;
        let data = data_bytes.as_slice().to_vec();
        if let Some((last_id, _)) = entries.last() {
            if component_id <= *last_id {
                return Err(WireError::Codec {
                    what: "consent_extensions",
                    detail: format!(
                        "component_id {component_id} out of order or duplicate (previous {last_id})"
                    ),
                });
            }
        }
        // Use the actual on-wire consumed length (the 2-byte id plus the data VLBytes
        // and its own length prefix), not data.len() alone.
        let consumed = cursor.len() - rest.len();
        budget.record("consent_extensions[]", consumed)?;
        entries.push((component_id, data));
        cursor = rest;
    }
    Ok(entries)
}

// ============================ keyMaterial (§5.2) ============================

/// §5.2 `KeyMaterialRequest`. The negotiation fields (`acceptable_ciphersuites`,
/// `required_capabilities`, `requester_signature_key`, `requester_credential`,
/// `key_material_request_signature`) are decoded for wire fidelity (each is a self-delimiting
/// TLS-PL struct that must be parsed correctly to find the following field's boundary).
/// `acceptable_ciphersuites` and `required_capabilities` are what `crate::gate::keypackage_meets` checks a KeyPackage
/// against; the signature fields are not verified. `room_id` is an empty `IdentifierUri` when the request is not
/// room-scoped (the draft's struct has no `optional<>` wrapper on this field).
#[derive(Debug, Clone)]
pub struct KeyMaterialRequest {
    pub protocol: Protocol,
    pub requesting_user: IdentifierUri,
    pub target_user: IdentifierUri,
    pub room_id: IdentifierUri,
    pub acceptable_ciphersuites: Vec<Ciphersuite>,
    pub required_capabilities: RequiredCapabilitiesExtension,
    pub requester_signature_key: SignaturePublicKey,
    pub requester_credential: Credential,
    pub key_material_request_signature: Vec<u8>,
}

impl KeyMaterialRequest {
    /// `requester_credential`'s embedded identity bytes - for a `BasicCredential` whose identity is the
    /// user's URI, this lets a caller compare a self-signed request's claimed identity against its
    /// `requesting_user` without needing openmls's `Credential` type in scope itself.
    pub fn requester_credential_identity(&self) -> &[u8] {
        self.requester_credential.serialized_content()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let (&protocol, rest) = bytes
            .split_first()
            .ok_or(WireError::UnsupportedProtocol(0))?;
        if protocol != PROTOCOL_MLS10 {
            return Err(WireError::UnsupportedProtocol(protocol));
        }
        // Bound every scalar VLBytes decode too - live from mimihubd's
        // keyMaterial HTTP handler, the most peer-exposed decode in this crate.
        let (requesting_user_bounded, rest) =
            bounded_run_input(rest, "requestingUser", MAX_RUN_AGGREGATE_BYTES)?;
        let (requesting_user, _requesting_user_tail) =
            VLBytes::tls_deserialize_bytes(requesting_user_bounded)
                .map_err(|e| codec_err("requestingUser", e))?;
        let (target_user_bounded, rest) =
            bounded_run_input(rest, "targetUser", MAX_RUN_AGGREGATE_BYTES)?;
        let (target_user, _target_user_tail) = VLBytes::tls_deserialize_bytes(target_user_bounded)
            .map_err(|e| codec_err("targetUser", e))?;
        let (room_id_bounded, rest) = bounded_run_input(rest, "roomId", MAX_RUN_AGGREGATE_BYTES)?;
        let (room_id, _room_id_tail) =
            VLBytes::tls_deserialize_bytes(room_id_bounded).map_err(|e| codec_err("roomId", e))?;
        // `Vec<Ciphersuite>::tls_deserialize_bytes` is tls_codec's own blanket impl - a
        // single opaque call, not a loop this module writes, so a per-element RunBudget can't be
        // interjected here. `Ciphersuite` is a fixed-size element (no nested variable-length
        // field), so it is not independently exposed to the nested-overshoot class, but routes
        // through the same bounding helper as every other run in this module for uniformity.
        let (bounded, rest) =
            bounded_run_input(rest, "acceptableCiphersuites", MAX_RUN_AGGREGATE_BYTES)?;
        let (acceptable_ciphersuites, _tail) =
            Vec::<Ciphersuite>::tls_deserialize_bytes(bounded)
                .map_err(|e| codec_err("acceptableCiphersuites", e))?;
        // `RequiredCapabilitiesExtension` and `Credential` are multi-field openmls
        // types, not a single `<V>`-prefixed blob this crate can bound externally the way a
        // scalar `VLBytes` field is bounded - their own internal length-prefixed sub-fields are
        // opaque to this crate. Probed directly: `RequiredCapabilitiesExtension` panics on a
        // length-prefix byte selecting the 8-byte varint form (the same
        // `debug_assert_eq!`-before-`Err` bug `read_declared_length` closes for this crate's own
        // reads, reached here through openmls's own internal call into tls_codec);
        // `Credential` was not observed to panic on the one byte layout tried, but its own
        // `serialized_credential_content` field is the identical shape and not proven safe.
        // `catch_unwind` is this crate's established mitigation for this class of opaque
        // external-type decode (`KeyPackageIn`/`MlsMessageIn` elsewhere in this file, `gate.rs`).
        // `SignaturePublicKey` does NOT need this: it wraps a single `VLBytes` directly, so
        // bounding it externally via `bounded_run_input` (below) closes both the short-read and
        // the 8-byte-form class the same way a scalar field does, verified.
        let (required_capabilities, rest) =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                RequiredCapabilitiesExtension::tls_deserialize_bytes(rest)
            }))
            .map_err(|_| WireError::Codec {
                what: "requiredCapabilities",
                detail: "malformed RequiredCapabilitiesExtension (decoder panicked)".into(),
            })?
            .map_err(|e| codec_err("requiredCapabilities", e))?;
        let (sig_key_bounded, rest) =
            bounded_run_input(rest, "requesterSignatureKey", MAX_RUN_AGGREGATE_BYTES)?;
        let (requester_signature_key, _sig_key_tail) =
            SignaturePublicKey::tls_deserialize_bytes(sig_key_bounded)
                .map_err(|e| codec_err("requesterSignatureKey", e))?;
        let (requester_credential, rest) =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                Credential::tls_deserialize_bytes(rest)
            }))
            .map_err(|_| WireError::Codec {
                what: "requesterCredential",
                detail: "malformed Credential (decoder panicked)".into(),
            })?
            .map_err(|e| codec_err("requesterCredential", e))?;
        let (sig_bounded, rest) = bounded_run_input(
            rest,
            "key_material_request_signature",
            MAX_RUN_AGGREGATE_BYTES,
        )?;
        let (sig, _sig_tail) = VLBytes::tls_deserialize_bytes(sig_bounded)
            .map_err(|e| codec_err("key_material_request_signature", e))?;
        if !rest.is_empty() {
            return Err(WireError::Trailing {
                what: "KeyMaterialRequest",
                n: rest.len(),
            });
        }
        Ok(Self {
            protocol,
            requesting_user: IdentifierUri::from_vlbytes(requesting_user)?,
            target_user: IdentifierUri::from_vlbytes(target_user)?,
            room_id: IdentifierUri::from_vlbytes(room_id)?,
            acceptable_ciphersuites,
            required_capabilities,
            requester_signature_key,
            requester_credential,
            key_material_request_signature: sig.as_slice().to_vec(),
        })
    }

    /// Test/client-side convenience constructor for a minimal request naming only the fields this
    /// reference hub's serve path actually reads (`target_user`). The negotiation fields are given
    /// permissive-but-valid defaults so the encoded bytes are a real, decodable request.
    pub fn minimal(
        requesting_user: impl Into<String>,
        target_user: impl Into<String>,
    ) -> Result<Self, WireError> {
        Ok(Self {
            protocol: PROTOCOL_MLS10,
            requesting_user: IdentifierUri(requesting_user.into()),
            target_user: IdentifierUri(target_user.into()),
            room_id: IdentifierUri(String::new()),
            acceptable_ciphersuites: vec![
                Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
            ],
            required_capabilities: RequiredCapabilitiesExtension::default(),
            requester_signature_key: SignaturePublicKey::from(Vec::<u8>::new()),
            requester_credential: openmls::credentials::BasicCredential::new(
                requesting_user_bytes(),
            )
            .into(),
            key_material_request_signature: Vec::new(),
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        if self.protocol != PROTOCOL_MLS10 {
            return Err(WireError::UnsupportedProtocol(self.protocol));
        }
        let mut out = vec![self.protocol];
        self.requesting_user
            .to_vlbytes()
            .tls_serialize(&mut out)
            .map_err(|e| codec_err("requestingUser", e))?;
        self.target_user
            .to_vlbytes()
            .tls_serialize(&mut out)
            .map_err(|e| codec_err("targetUser", e))?;
        self.room_id
            .to_vlbytes()
            .tls_serialize(&mut out)
            .map_err(|e| codec_err("roomId", e))?;
        self.acceptable_ciphersuites
            .tls_serialize(&mut out)
            .map_err(|e| codec_err("acceptableCiphersuites", e))?;
        self.required_capabilities
            .tls_serialize(&mut out)
            .map_err(|e| codec_err("requiredCapabilities", e))?;
        self.requester_signature_key
            .tls_serialize(&mut out)
            .map_err(|e| codec_err("requesterSignatureKey", e))?;
        self.requester_credential
            .tls_serialize(&mut out)
            .map_err(|e| codec_err("requesterCredential", e))?;
        VLBytes::new(self.key_material_request_signature.clone())
            .tls_serialize(&mut out)
            .map_err(|e| codec_err("key_material_request_signature", e))?;
        Ok(out)
    }
}

fn requesting_user_bytes() -> Vec<u8> {
    b"wire-proof-requester".to_vec()
}

/// §5.2 `KeyMaterialUserCode` (0-7, per the draft's own enum). `NoConsent`/`NoConsentForThisRoom`
/// are live (`key_material_wire` routes through `serve_key_material_gated`, whose
/// `KeyPackageAccess` denial maps directly to these two). `UserUnknown`/`UserDeleted` are modeled
/// for completeness; this reference hub's v1 store never distinguishes them, so encoding them is
/// dead-but-correct until a caller produces them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyMaterialUserCode {
    Success,
    PartialSuccess,
    IncompatibleProtocol,
    NoCompatibleMaterial,
    UserUnknown,
    NoConsent,
    NoConsentForThisRoom,
    UserDeleted,
}

impl KeyMaterialUserCode {
    const fn to_u8(self) -> u8 {
        match self {
            Self::Success => 0,
            Self::PartialSuccess => 1,
            Self::IncompatibleProtocol => 2,
            Self::NoCompatibleMaterial => 3,
            Self::UserUnknown => 4,
            Self::NoConsent => 5,
            Self::NoConsentForThisRoom => 6,
            Self::UserDeleted => 7,
        }
    }

    fn from_u8(v: u8) -> Result<Self, WireError> {
        match v {
            0 => Ok(Self::Success),
            1 => Ok(Self::PartialSuccess),
            2 => Ok(Self::IncompatibleProtocol),
            3 => Ok(Self::NoCompatibleMaterial),
            4 => Ok(Self::UserUnknown),
            5 => Ok(Self::NoConsent),
            6 => Ok(Self::NoConsentForThisRoom),
            7 => Ok(Self::UserDeleted),
            other => Err(WireError::Codec {
                what: "KeyMaterialUserCode",
                detail: format!("invalid value {other}"),
            }),
        }
    }
}

/// §5.2 `KeyMaterialClientCode` (0-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyMaterialClientCode {
    Success,
    KeyMaterialExhausted,
    NothingCompatible,
}

impl KeyMaterialClientCode {
    const fn to_u8(self) -> u8 {
        match self {
            Self::Success => 0,
            Self::KeyMaterialExhausted => 1,
            Self::NothingCompatible => 2,
        }
    }

    fn from_u8(v: u8) -> Result<Self, WireError> {
        match v {
            0 => Ok(Self::Success),
            1 => Ok(Self::KeyMaterialExhausted),
            2 => Ok(Self::NothingCompatible),
            other => Err(WireError::Codec {
                what: "KeyMaterialClientCode",
                detail: format!("invalid value {other}"),
            }),
        }
    }
}

/// §5.2 `KeyMaterialResponse` shaped for this reference hub's single-KeyPackage-per-user v1 model:
/// at most one `ClientKeyMaterial` entry, since v1 has no per-client enumeration. `Success` carries
/// the already-gate-validated KeyPackage bytes as stored (embedding, not re-parsing, since they
/// were proven well-formed at publish time); `Exhausted` covers the no-material-available case.
/// The draft does not specify which `KeyMaterialUserCode` wraps a single `keyMaterialExhausted`
/// client (the aggregation rule across `clients<V>` is unstated): `PartialSuccess` is used rather
/// than `UserUnknown`, on the reasoning that the target user is known (one client was enumerated
/// for them, it just has nothing to offer). Flagged as a named judgment call, not treated as
/// settled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyMaterialResponse {
    Success {
        user_uri: IdentifierUri,
        key_package: Vec<u8>,
    },
    Exhausted {
        user_uri: IdentifierUri,
    },
    /// The consent-aware gate (`Provider::serve_key_material_gated`) denied the request. `code`
    /// is `NoConsent` or `NoConsentForThisRoom` (§5.2's own userStatus codes 5/6). Carries NO client
    /// entries (`clients<V>` is empty) - there is no key material to describe, unlike Success/
    /// Exhausted which always carry exactly one.
    Denied {
        user_uri: IdentifierUri,
        code: KeyMaterialUserCode,
    },
    /// Any other well-formed response: the user status as sent and every client entry in order. A response of one of the
    /// shapes above decodes to that variant; everything else, including several clients, a client URI that is not the
    /// user's, a `nothingCompatible` entry and the user codes that carry no client, decodes to this one, so a decode followed
    /// by an encode returns the bytes that were read.
    Clients {
        user_uri: IdentifierUri,
        user_status: KeyMaterialUserCode,
        clients: Vec<ClientKeyMaterial>,
    },
}

/// §5.2 `ClientKeyMaterial`: one client's status and what it supplied. A `success` client carries a `key_package`, which is
/// suite-gated when decoded; a `nothingCompatible` client can carry `capabilities` (the draft makes them optional there),
/// kept as the bytes that were sent. Every other combination is refused on both encode and decode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientKeyMaterial {
    pub status: KeyMaterialClientCode,
    pub client_uri: IdentifierUri,
    pub key_package: Option<Vec<u8>>,
    pub capabilities: Option<Vec<u8>>,
}

impl ClientKeyMaterial {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        let shaped = match self.status {
            KeyMaterialClientCode::Success => {
                self.key_package.is_some() && self.capabilities.is_none()
            }
            KeyMaterialClientCode::KeyMaterialExhausted => {
                self.key_package.is_none() && self.capabilities.is_none()
            }
            KeyMaterialClientCode::NothingCompatible => self.key_package.is_none(),
        };
        if !shaped {
            return Err(WireError::Codec {
                what: "ClientKeyMaterial",
                detail: format!("fields do not fit client status {:?}", self.status),
            });
        }
        out.push(self.status.to_u8());
        self.client_uri
            .to_vlbytes()
            .tls_serialize(out)
            .map_err(|e| codec_err("clientUri", e))?;
        match self.status {
            KeyMaterialClientCode::Success => {
                out.extend_from_slice(self.key_package.as_deref().unwrap_or_default());
            }
            KeyMaterialClientCode::KeyMaterialExhausted => {}
            KeyMaterialClientCode::NothingCompatible => match &self.capabilities {
                Some(capabilities) => {
                    out.push(1);
                    out.extend_from_slice(capabilities);
                }
                None => out.push(0),
            },
        }
        Ok(())
    }

    /// Read one entry from the front of `window`; returns it and the bytes it used.
    fn decode_from(window: &[u8], accepted: &[u16]) -> Result<(Self, usize), WireError> {
        let (&status_byte, rest) = window.split_first().ok_or_else(|| WireError::Codec {
            what: "clientStatus",
            detail: "truncated".into(),
        })?;
        let status = KeyMaterialClientCode::from_u8(status_byte)?;
        // `clientUri`'s declared length can exceed what is left of this entry, the same short-read class as any
        // nested element, so it is bounded first.
        let (uri_bounded, after_uri) =
            bounded_run_input(rest, "clientUri", MAX_RUN_AGGREGATE_BYTES)?;
        let (uri_bytes, _tail) =
            VLBytes::tls_deserialize_bytes(uri_bounded).map_err(|e| codec_err("clientUri", e))?;
        let client_uri = IdentifierUri::from_vlbytes(uri_bytes)?;
        let (key_package, capabilities, tail) = match status {
            KeyMaterialClientCode::Success => {
                // `KeyPackageIn::tls_deserialize_bytes` can PANIC (not just Err) on certain malformed
                // nested-length-prefix input, so a hostile KeyPackage becomes a decode error.
                let (_kp, consumed) =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        KeyPackageIn::tls_deserialize_bytes(after_uri)
                            .map(|(kp, tail)| (kp, after_uri.len() - tail.len()))
                    }))
                    .map_err(|_| WireError::Codec {
                        what: "keyPackage",
                        detail: "malformed KeyPackage (decoder panicked)".into(),
                    })?
                    .map_err(|e| codec_err("keyPackage", e))?;
                let key_package = after_uri[..consumed].to_vec();
                // A remote hub's claim that a KeyPackage is well-formed is not a claim that it carries an accepted
                // ciphersuite: a suite outside `accepted` never leaves `decode()` wrapped in a success.
                crate::gate::mimi_gate_keypackage(&key_package, accepted)?;
                (Some(key_package), None, &after_uri[consumed..])
            }
            KeyMaterialClientCode::KeyMaterialExhausted => (None, None, after_uri),
            KeyMaterialClientCode::NothingCompatible => {
                let (&present, after_tag) =
                    after_uri.split_first().ok_or_else(|| WireError::Codec {
                        what: "clientCapabilities",
                        detail: "truncated".into(),
                    })?;
                match present {
                    0 => (None, None, after_tag),
                    1 => {
                        let (_caps, consumed) =
                            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                Capabilities::tls_deserialize_bytes(after_tag)
                                    .map(|(c, tail)| (c, after_tag.len() - tail.len()))
                            }))
                            .map_err(|_| WireError::Codec {
                                what: "clientCapabilities",
                                detail: "malformed Capabilities (decoder panicked)".into(),
                            })?
                            .map_err(|e| codec_err("clientCapabilities", e))?;
                        (
                            None,
                            Some(after_tag[..consumed].to_vec()),
                            &after_tag[consumed..],
                        )
                    }
                    other => {
                        return Err(WireError::Codec {
                            what: "clientCapabilities",
                            detail: format!("presence tag must be 0 or 1, got {other}"),
                        })
                    }
                }
            }
        };
        Ok((
            Self {
                status,
                client_uri,
                key_package,
                capabilities,
            },
            window.len() - tail.len(),
        ))
    }
}

impl KeyMaterialResponse {
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut out = vec![PROTOCOL_MLS10];
        match self {
            Self::Success {
                user_uri,
                key_package,
            } => {
                out.push(KeyMaterialUserCode::Success.to_u8());
                user_uri
                    .to_vlbytes()
                    .tls_serialize(&mut out)
                    .map_err(|e| codec_err("userUri", e))?;
                // clients<V>: a <V> vector of ClientKeyMaterial is (byte-length-of-concatenated-
                // elements, then the elements). With exactly one element that is the same wire
                // shape as VLBytes(the element's own serialized bytes), so build the one element
                // then wrap it in VLBytes rather than hand-writing a second varint primitive.
                let mut client_buf = Vec::new();
                client_buf.push(KeyMaterialClientCode::Success.to_u8());
                user_uri
                    .to_vlbytes()
                    .tls_serialize(&mut client_buf)
                    .map_err(|e| codec_err("clientUri", e))?;
                client_buf.extend_from_slice(key_package);
                VLBytes::new(client_buf)
                    .tls_serialize(&mut out)
                    .map_err(|e| codec_err("clients", e))?;
            }
            Self::Exhausted { user_uri } => {
                out.push(KeyMaterialUserCode::PartialSuccess.to_u8());
                user_uri
                    .to_vlbytes()
                    .tls_serialize(&mut out)
                    .map_err(|e| codec_err("userUri", e))?;
                let mut client_buf = Vec::new();
                client_buf.push(KeyMaterialClientCode::KeyMaterialExhausted.to_u8());
                user_uri
                    .to_vlbytes()
                    .tls_serialize(&mut client_buf)
                    .map_err(|e| codec_err("clientUri", e))?;
                VLBytes::new(client_buf)
                    .tls_serialize(&mut out)
                    .map_err(|e| codec_err("clients", e))?;
            }
            Self::Denied { user_uri, code } => {
                out.push(code.to_u8());
                user_uri
                    .to_vlbytes()
                    .tls_serialize(&mut out)
                    .map_err(|e| codec_err("userUri", e))?;
                // no client material to describe - clients<V> is empty.
                VLBytes::new(Vec::new())
                    .tls_serialize(&mut out)
                    .map_err(|e| codec_err("clients", e))?;
            }
            Self::Clients {
                user_uri,
                user_status,
                clients,
            } => {
                out.push(user_status.to_u8());
                user_uri
                    .to_vlbytes()
                    .tls_serialize(&mut out)
                    .map_err(|e| codec_err("userUri", e))?;
                let mut window = Vec::new();
                for client in clients {
                    client.encode_into(&mut window)?;
                }
                VLBytes::new(window)
                    .tls_serialize(&mut out)
                    .map_err(|e| codec_err("clients", e))?;
            }
        }
        Ok(out)
    }

    /// `accepted` is the ciphersuites a carried MLS object may name; one outside it refuses the whole answer.
    pub fn decode(bytes: &[u8], accepted: &[u16]) -> Result<Self, WireError> {
        let (&protocol, rest) = bytes
            .split_first()
            .ok_or(WireError::UnsupportedProtocol(0))?;
        if protocol != PROTOCOL_MLS10 {
            return Err(WireError::UnsupportedProtocol(protocol));
        }
        let (&user_status_byte, rest) = rest.split_first().ok_or_else(|| WireError::Codec {
            what: "userStatus",
            detail: "truncated".into(),
        })?;
        let user_status = KeyMaterialUserCode::from_u8(user_status_byte)?;
        // Bound the scalar userUri too, same short-read panic class as any nested
        // element.
        let (user_uri_bounded, rest) = bounded_run_input(rest, "userUri", MAX_RUN_AGGREGATE_BYTES)?;
        let (user_uri_bytes, _user_uri_tail) = VLBytes::tls_deserialize_bytes(user_uri_bounded)
            .map_err(|e| codec_err("userUri", e))?;
        let user_uri = IdentifierUri::from_vlbytes(user_uri_bytes)?;
        // This window needs the same bounding as every other peer-controlled run: no peek, no
        // budget, means an unbounded declared length gets cloned in full. Semantically this
        // window carries at most one client entry (checked below), but that check runs after
        // this clone, so the clone itself must be bounded first.
        let (bounded, rest) = bounded_run_input(rest, "clients", MAX_RUN_AGGREGATE_BYTES)?;
        let (clients_blob, _tail) =
            VLBytes::tls_deserialize_bytes(bounded).map_err(|e| codec_err("clients", e))?;
        if !rest.is_empty() {
            return Err(WireError::Trailing {
                what: "KeyMaterialResponse",
                n: rest.len(),
            });
        }
        let client_bytes = clients_blob.as_slice();
        if matches!(
            user_status,
            KeyMaterialUserCode::NoConsent | KeyMaterialUserCode::NoConsentForThisRoom
        ) {
            if !client_bytes.is_empty() {
                return Err(WireError::Codec {
                    what: "KeyMaterialResponse.clients",
                    detail:
                        "a denial (NoConsent/NoConsentForThisRoom) must carry zero client entries"
                            .into(),
                });
            }
            return Ok(Self::Denied {
                user_uri,
                code: user_status,
            });
        }
        let mut clients = Vec::new();
        let mut budget = RunBudget::new();
        let mut offset = 0usize;
        while offset < client_bytes.len() {
            let (client, used) = ClientKeyMaterial::decode_from(&client_bytes[offset..], accepted)?;
            budget.record("clients[]", used)?;
            clients.push(client);
            offset += used;
        }
        // §5.2: success and partialSuccess enumerate every client; noCompatibleMaterial MAY; no other user code
        // populates the list. Success means key material for every client.
        match user_status {
            KeyMaterialUserCode::Success | KeyMaterialUserCode::PartialSuccess => {
                if clients.is_empty() {
                    return Err(WireError::Codec {
                        what: "KeyMaterialResponse.clients",
                        detail:
                            "a success or partialSuccess response enumerates its clients, got zero"
                                .into(),
                    });
                }
                if user_status == KeyMaterialUserCode::Success
                    && clients
                        .iter()
                        .any(|client| client.status != KeyMaterialClientCode::Success)
                {
                    return Err(WireError::Codec {
                        what: "KeyMaterialResponse.clients",
                        detail: "a success response carries key material for every client".into(),
                    });
                }
            }
            KeyMaterialUserCode::NoCompatibleMaterial => {}
            _ => {
                if !clients.is_empty() {
                    return Err(WireError::Codec {
                        what: "KeyMaterialResponse.clients",
                        detail: format!(
                            "user status {user_status:?} must carry zero client entries"
                        ),
                    });
                }
            }
        }
        // The shapes this hub emits keep their own variants, as long as the bytes would be written back identically.
        if let [only] = clients.as_slice() {
            if only.client_uri == user_uri {
                match (user_status, only.status) {
                    (KeyMaterialUserCode::Success, KeyMaterialClientCode::Success) => {
                        if let Some(key_package) = &only.key_package {
                            return Ok(Self::Success {
                                user_uri,
                                key_package: key_package.clone(),
                            });
                        }
                    }
                    (
                        KeyMaterialUserCode::PartialSuccess,
                        KeyMaterialClientCode::KeyMaterialExhausted,
                    ) => return Ok(Self::Exhausted { user_uri }),
                    _ => {}
                }
            }
        }
        Ok(Self::Clients {
            user_uri,
            user_status,
            clients,
        })
    }
}

// ============================ update (§5.3) - codec only, not wired ============================
//
// This section builds the §5.3 `HandshakeBundle`/`UpdateRequest`/`UpdateResponseCode`/
// `UpdateRoomResponse` codec and tests it against real openmls Commit/Proposal messages. It is not
// wired to an HTTP route. The draft's `update` transaction is how a client submits an MLS Commit
// or Proposal (carrying an AppSync CustomProposal for participant-list/room-policy changes, per
// §4.3.2) for the hub to validate and fan out. This reference hub's v1 `roomPolicy`/`memberRole`/
// `addParticipant` endpoints implement the policy outcome of that flow through ad-hoc JSON RPCs;
// they do not parse or process a real MLS Commit/Proposal at all, and there is no Provider method
// that does. Building one would mean writing the AppSync CustomProposal dispatch logic (0xF7A0,
// `participant_list.rs`) into a live accept-path - new protocol processing, which is out of
// scope for this module (wire framing only). Framing the wire shape without a real handler
// behind it would be a route that always answers success without doing anything, which is
// worse than no route.

/// §5.3 `GroupInfoRepresentation` (0-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupInfoRepresentation {
    Full,
    Partial,
}

impl GroupInfoRepresentation {
    const fn to_u8(self) -> u8 {
        match self {
            Self::Full => 1,
            Self::Partial => 2,
        }
    }

    fn from_u8(v: u8) -> Result<Self, WireError> {
        match v {
            1 => Ok(Self::Full),
            2 => Ok(Self::Partial),
            other => Err(WireError::Codec {
                what: "GroupInfoRepresentation",
                detail: format!("invalid value {other}"),
            }),
        }
    }
}

/// §5.3 `GroupInfoOption`. The draft carries `payload` raw, self-delimited by its own TLS structure, not
/// `<V>`-length-prefixed. A `Full` payload (`GroupInfo`) is written and read that way: its end is found by decoding it as an
/// `openmls::messages::group_info::VerifiableGroupInfo` (absent from `openmls::prelude` but public), and it is suite-gated at
/// decode via `crate::gate::mimi_gate_group_info`. A `Partial` payload (`PartialGroupInfo`) is written and read raw too: its
/// end is found by decoding it with `crate::partial_group_info`. It carries no ciphersuite, so it is not suite-gated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupInfoOption {
    pub representation: GroupInfoRepresentation,
    pub payload: Vec<u8>,
}

/// §5.3 `HandshakeBundle`. `proposal_or_commit` is the real MLS wire envelope (bounded the same
/// way `SubmitMessageRequest.app_message` is: parsed via `MlsMessageIn` to find the boundary, then
/// the already-consumed bytes are kept verbatim). `welcome` is `optional<Welcome>` -- a presence
/// tag then the bare RFC 9420 `Welcome` (cipher suite, secrets, encrypted group info), not wrapped in an `MLSMessage`;
/// it is TLS-self-delimiting, so there is no length wrap, and it is suite-gated at decode via
/// `crate::gate::mimi_gate_welcome_bare`. `ratchet_tree_option` is the trailing field of the `commit` case, so
/// it needs no length prefix either -- it is simply everything left after `groupInfoOption`. See
/// `GroupInfoOption`'s own doc for how the `groupInfoOption` payload is framed.
///
/// `decode` requires `proposal_or_commit` to be `PublicMessage`-framed (matches §4.2's "the
/// PublicMessage encapsulation provides sender authentication, including the ability for actors
/// outside the group... to originate AppSync proposals", the reason the hub needs to read this
/// content at all) and rejects `PrivateMessage`. openmls's `MlsGroupCreateConfig::builder()`
/// without an explicit `wire_format_policy` produces `PrivateMessage`-framed Commits and
/// Proposals by default, discovered while writing this module's own tests: a caller building a
/// MIMI-conformant client needs `wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)` (or an
/// equivalent policy admitting `PublicMessage` handshake traffic) on the group, or every commit
/// and proposal it sends will be silently unreadable by a spec-conformant hub.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandshakeBundle {
    Commit {
        proposal_or_commit: Vec<u8>,
        welcome: Option<Vec<u8>>,
        group_info_option: GroupInfoOption,
        ratchet_tree_option: Vec<u8>,
    },
    Proposal {
        proposal_or_commit: Vec<u8>,
        more_proposals: Vec<Vec<u8>>,
    },
}

impl HandshakeBundle {
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut out = Vec::new();
        match self {
            Self::Commit {
                proposal_or_commit,
                welcome,
                group_info_option,
                ratchet_tree_option,
            } => {
                out.extend_from_slice(proposal_or_commit);
                match welcome {
                    // The bare Welcome is self-delimiting TLS -- no length wrap and no MLSMessage
                    // envelope, matching the draft's literal `optional<Welcome>` (a presence tag then
                    // the value).
                    Some(w) => {
                        out.push(1);
                        out.extend_from_slice(w);
                    }
                    None => out.push(0),
                }
                out.push(group_info_option.representation.to_u8());
                // A GroupInfo and a PartialGroupInfo are each self-delimiting TLS: raw, as the draft writes them.
                out.extend_from_slice(&group_info_option.payload);
                // ratchetTreeOption is the trailing field of the commit case -- no length prefix
                // needed at all, raw bytes to the end.
                out.extend_from_slice(ratchet_tree_option);
            }
            Self::Proposal {
                proposal_or_commit,
                more_proposals,
            } => {
                out.extend_from_slice(proposal_or_commit);
                // Same class of bug as elsewhere in this module: `MLSMessage moreProposals<V>` is ONE outer
                // length wrapping concatenated self-delimiting MLSMessage objects, not a vector of
                // individually length-prefixed blobs.
                let mut concatenated = Vec::new();
                for p in more_proposals {
                    concatenated.extend_from_slice(p);
                }
                VLBytes::new(concatenated)
                    .tls_serialize(&mut out)
                    .map_err(|e| codec_err("moreProposals", e))?;
            }
        }
        Ok(out)
    }

    /// `accepted` is the ciphersuites a carried MLS object may name; one outside it refuses the whole bundle.
    pub fn decode(bytes: &[u8], accepted: &[u16]) -> Result<Self, WireError> {
        // `MlsMessageIn::tls_deserialize` can PANIC (not just Err) on certain malformed
        // nested-length-prefix input -- the same tls_codec-internal panic risk as the welcome/
        // moreProposals parses below in this same function (peer-controlled bytes). catch_unwind
        // turns a hostile/malformed proposalOrCommit into a decode error instead of an unhandled
        // panic in the request task.
        //
        // A Commit that carries an AppDataUpdate is read through its rewritten form, so openmls built without
        // `extensions-draft-08` can find where it ends; the bytes kept are the original ones.
        let normalized = crate::commit_wire::normalize_app_data_updates(bytes)?;
        let readable: &[u8] = normalized.as_ref().map_or(bytes, |n| n.bytes.as_slice());
        let (msg, readable_len) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut c: &[u8] = readable;
            MlsMessageIn::tls_deserialize(&mut c).map(|m| (m, readable.len() - c.len()))
        }))
        .map_err(|_| WireError::Codec {
            what: "proposalOrCommit",
            detail: "malformed MLSMessage (decoder panicked)".into(),
        })?
        .map_err(|e| WireError::MlsMessage(format!("{e:?}")))?;
        let consumed = match &normalized {
            Some(n) => usize::try_from(readable_len as isize - n.delta)
                .ok()
                .filter(|&used| used <= bytes.len())
                .ok_or_else(|| WireError::Codec {
                    what: "proposalOrCommit",
                    detail: "the rewritten commit's end does not map back".into(),
                })?,
            None => readable_len,
        };
        let cursor: &[u8] = &bytes[consumed..];
        let proposal_or_commit = bytes[..consumed].to_vec();
        let content_type = match msg.extract() {
            openmls::prelude::MlsMessageBodyIn::PublicMessage(pm) => pm.content_type(),
            other => {
                return Err(WireError::MlsMessage(format!(
                    "expected a PublicMessage-framed Commit or Proposal, got {other:?}"
                )))
            }
        };
        match content_type {
            openmls::prelude::ContentType::Commit => {
                let (&welcome_tag, rest) =
                    cursor.split_first().ok_or_else(|| WireError::Codec {
                        what: "welcome presence tag",
                        detail: "truncated".into(),
                    })?;
                // The welcome is a bare Welcome, RAW and self-delimiting: no length wrap and no MLSMessage
                // envelope. The foreign-suite refusal reads its leading cipher suite before anything is
                // decoded; catch_unwind for the tls_codec-internal-panic reason as the KeyPackage gates,
                // since a Welcome is peer-controlled.
                let (welcome, rest) = match welcome_tag {
                    0 => (None, rest),
                    1 => {
                        crate::gate::refuse_foreign_welcome_suite(rest, accepted)?;
                        let (_w, consumed_len) =
                            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                let mut c: &[u8] = rest;
                                Welcome::tls_deserialize(&mut c).map(|w| (w, rest.len() - c.len()))
                            }))
                            .map_err(|_| WireError::Codec {
                                what: "welcome",
                                detail: "malformed Welcome (decoder panicked)".into(),
                            })?
                            .map_err(|e| codec_err("welcome", e))?;
                        let w = rest[..consumed_len].to_vec();
                        // A hub forwarding a Commit's welcome is exactly the "decode -> join" path the
                        // accept-gate exists for.
                        crate::gate::mimi_gate_welcome_bare(&w, accepted)?;
                        (Some(w), &rest[consumed_len..])
                    }
                    other => {
                        return Err(WireError::Codec {
                            what: "welcome presence tag",
                            detail: format!("expected 0 or 1, got {other}"),
                        })
                    }
                };
                let (&repr_byte, rest) = rest.split_first().ok_or_else(|| WireError::Codec {
                    what: "GroupInfoRepresentation",
                    detail: "truncated".into(),
                })?;
                let representation = GroupInfoRepresentation::from_u8(repr_byte)?;
                // A Full GroupInfo is raw and self-delimiting: its end is found by decoding it, and it is
                // join material a caller could feed to `join_by_external_commit`, so it is suite-gated. A
                // Partial payload (`PartialGroupInfo`) has no decoder anywhere in this crate or in openmls's
                // public surface, so it keeps its length wrap and cannot be suite-checked here; that is a
                // disclosed residual, not an oversight (see the type's own doc).
                let (gi_payload, rest): (Vec<u8>, &[u8]) = match representation {
                    GroupInfoRepresentation::Full => {
                        use openmls::messages::group_info::VerifiableGroupInfo;
                        let (_info, used) =
                            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                let mut c: &[u8] = rest;
                                VerifiableGroupInfo::tls_deserialize(&mut c)
                                    .map(|i| (i, rest.len() - c.len()))
                            }))
                            .map_err(|_| WireError::Codec {
                                what: "groupInfoOption.payload",
                                detail: "malformed GroupInfo (decoder panicked)".into(),
                            })?
                            .map_err(|e| codec_err("groupInfoOption.payload", e))?;
                        let payload = rest[..used].to_vec();
                        crate::gate::mimi_gate_group_info(&payload, accepted)?;
                        (payload, &rest[used..])
                    }
                    GroupInfoRepresentation::Partial => {
                        // `ratchet_tree_presence`, then two `<V>` fields, each bounded before it is read (the same
                        // short-read class as any other scalar VLBytes field); the PartialGroupInfo then decodes whole.
                        let after_presence = rest.get(1..).ok_or_else(|| WireError::Codec {
                            what: "groupInfoOption.payload",
                            detail: "no PartialGroupInfo".into(),
                        })?;
                        let (extensions, after_extensions) = bounded_run_input(
                            after_presence,
                            "groupInfoOption.payload",
                            MAX_RUN_AGGREGATE_BYTES,
                        )?;
                        let (signature, _) = bounded_run_input(
                            after_extensions,
                            "groupInfoOption.payload",
                            MAX_RUN_AGGREGATE_BYTES,
                        )?;
                        let used = 1 + extensions.len() + signature.len();
                        let payload = rest[..used].to_vec();
                        crate::partial_group_info::PartialGroupInfo::decode(&payload)?;
                        (payload, &rest[used..])
                    }
                };
                // ratchetTreeOption is the trailing field -- everything left, raw, no wrap.
                let rt_option = rest;
                Ok(Self::Commit {
                    proposal_or_commit,
                    welcome,
                    group_info_option: GroupInfoOption {
                        representation,
                        payload: gi_payload,
                    },
                    ratchet_tree_option: rt_option.to_vec(),
                })
            }
            openmls::prelude::ContentType::Proposal => {
                let (more, len) = proposals_of(cursor, "moreProposals")?;
                if len != cursor.len() {
                    return Err(WireError::Trailing {
                        what: "HandshakeBundle(proposal)",
                        n: cursor.len() - len,
                    });
                }
                Ok(Self::Proposal {
                    proposal_or_commit,
                    more_proposals: more.into_iter().map(<[u8]>::to_vec).collect(),
                })
            }
            other => Err(WireError::MlsMessage(format!(
                "HandshakeBundle's proposalOrCommit must be a Commit or Proposal, got {other:?}"
            ))),
        }
    }
}

/// §5.3 `UpdateResponseCode` (0-3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateResponseCode {
    Success,
    WrongEpoch,
    NotAllowed,
    InvalidProposal,
}

impl UpdateResponseCode {
    const fn to_u8(self) -> u8 {
        match self {
            Self::Success => 0,
            Self::WrongEpoch => 1,
            Self::NotAllowed => 2,
            Self::InvalidProposal => 3,
        }
    }

    fn from_u8(v: u8) -> Result<Self, WireError> {
        match v {
            0 => Ok(Self::Success),
            1 => Ok(Self::WrongEpoch),
            2 => Ok(Self::NotAllowed),
            3 => Ok(Self::InvalidProposal),
            other => Err(WireError::Codec {
                what: "UpdateResponseCode",
                detail: format!("invalid value {other}"),
            }),
        }
    }
}

/// §5.3 `UpdateRoomResponse`. `invalid_proposals` (the `invalidProposal` case's `ProposalRef
/// invalidProposals<V>`) is carried as a list of opaque refs (`ProposalRef` is a plain hash
/// value elsewhere in openmls; a `Vec<VLBytes>` of its raw bytes is wire-equivalent without
/// pulling in the type solely for this one field).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateRoomResponse {
    Success {
        error_description: String,
        accepted_timestamp: u64,
    },
    WrongEpoch {
        error_description: String,
        current_epoch: u64,
    },
    NotAllowed {
        error_description: String,
    },
    InvalidProposal {
        error_description: String,
        invalid_proposals: Vec<Vec<u8>>,
    },
}

impl UpdateRoomResponse {
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut out = Vec::new();
        let (code, desc) = match self {
            Self::Success {
                error_description, ..
            } => (UpdateResponseCode::Success, error_description),
            Self::WrongEpoch {
                error_description, ..
            } => (UpdateResponseCode::WrongEpoch, error_description),
            Self::NotAllowed { error_description } => {
                (UpdateResponseCode::NotAllowed, error_description)
            }
            Self::InvalidProposal {
                error_description, ..
            } => (UpdateResponseCode::InvalidProposal, error_description),
        };
        out.push(code.to_u8());
        VLBytes::new(desc.clone().into_bytes())
            .tls_serialize(&mut out)
            .map_err(|e| codec_err("errorDescription", e))?;
        match self {
            Self::Success {
                accepted_timestamp, ..
            } => out.extend_from_slice(&accepted_timestamp.to_be_bytes()),
            Self::WrongEpoch { current_epoch, .. } => {
                out.extend_from_slice(&current_epoch.to_be_bytes())
            }
            Self::NotAllowed { .. } => {}
            Self::InvalidProposal {
                invalid_proposals, ..
            } => {
                let wrapped: Vec<VLBytes> = invalid_proposals
                    .iter()
                    .map(|r| VLBytes::new(r.clone()))
                    .collect();
                wrapped
                    .tls_serialize(&mut out)
                    .map_err(|e| codec_err("invalidProposals", e))?;
            }
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let (&code_byte, rest) = bytes.split_first().ok_or_else(|| WireError::Codec {
            what: "UpdateResponseCode",
            detail: "empty input".into(),
        })?;
        let code = UpdateResponseCode::from_u8(code_byte)?;
        // Bound before decoding, same short-read panic class as any other scalar
        // VLBytes field.
        let (desc_bounded, rest) =
            bounded_run_input(rest, "errorDescription", MAX_RUN_AGGREGATE_BYTES)?;
        let (desc_bytes, _desc_tail) = VLBytes::tls_deserialize_bytes(desc_bounded)
            .map_err(|e| codec_err("errorDescription", e))?;
        let error_description =
            String::from_utf8(desc_bytes.as_slice().to_vec()).map_err(|_| WireError::Codec {
                what: "errorDescription",
                detail: "not valid UTF-8".into(),
            })?;
        match code {
            UpdateResponseCode::Success => {
                let ts = read_u64(rest, "accepted_timestamp")?;
                Ok(Self::Success {
                    error_description,
                    accepted_timestamp: ts,
                })
            }
            UpdateResponseCode::WrongEpoch => {
                let epoch = read_u64(rest, "currentEpoch")?;
                Ok(Self::WrongEpoch {
                    error_description,
                    current_epoch: epoch,
                })
            }
            UpdateResponseCode::NotAllowed => {
                if !rest.is_empty() {
                    return Err(WireError::Trailing {
                        what: "UpdateRoomResponse(notAllowed)",
                        n: rest.len(),
                    });
                }
                Ok(Self::NotAllowed { error_description })
            }
            UpdateResponseCode::InvalidProposal => {
                // `Vec<VLBytes>::tls_deserialize_bytes` is tls_codec's own blanket
                // impl, and it does not bound an element's own declared length to what remains of
                // the outer window - it hands each element whatever slice it is given, so an
                // inner `VLBytes` that declares more than the outer window has left is still
                // handed to tls_codec's decode, which hits its short-read `debug_assert_eq!` and
                // panics under `cargo test` (compiled out under `--release`, so outer-only
                // bounding alone masks this under `--release` while still panicking in
                // debug/CI). Fix: decode this run one element at a time, bounding each element to
                // its own declared length before the real decode runs, so an overshooting element
                // fails closed (`WireError`) instead of ever reaching tls_codec's short-read path.
                // Not live in this hub's own HTTP handlers (no accept-path for `update`, per this
                // module's own doc), but public API any consumer decodes an `UpdateRoomResponse`
                // with.
                let (bounded, tail) =
                    bounded_run_input(rest, "invalidProposals", MAX_RUN_AGGREGATE_BYTES)?;
                let (window_vlbytes, _outer_tail) = VLBytes::tls_deserialize_bytes(bounded)
                    .map_err(|e| codec_err("invalidProposals", e))?;
                let mut cursor = window_vlbytes.as_slice();
                let mut invalid_proposals = Vec::new();
                let mut budget = RunBudget::new();
                while !cursor.is_empty() {
                    let (elem_bounded, next_cursor) =
                        bounded_run_input(cursor, "invalidProposals[]", MAX_RUN_AGGREGATE_BYTES)?;
                    let (elem, _elem_tail) = VLBytes::tls_deserialize_bytes(elem_bounded)
                        .map_err(|e| codec_err("invalidProposals[]", e))?;
                    budget.record("invalidProposals[]", cursor.len() - next_cursor.len())?;
                    // VLBytes -> Vec<u8> is an owned move (`impl From<VLBytes> for Vec<u8>`),
                    // not a second clone of already-owned bytes.
                    invalid_proposals.push(Vec::from(elem));
                    cursor = next_cursor;
                }
                if !tail.is_empty() {
                    return Err(WireError::Trailing {
                        what: "UpdateRoomResponse(invalidProposal)",
                        n: tail.len(),
                    });
                }
                Ok(Self::InvalidProposal {
                    error_description,
                    invalid_proposals,
                })
            }
        }
    }
}

// ============================ notify inbound-receive (§5.5) ============================
//
// The draft's literal §5.5 struct starts DIRECTLY with `uint64 timestamp` -- no leading
// `Protocol` field at all (confirmed against the published protocol-06 text, not assumed) - this
// is the draft's actual shape, not a draft gap needing a workaround. `protocol` stays as a
// Rust-level field (every sibling type in this module keys its `select(protocol)` branch on
// one; mls10 is the only value this hub speaks) but is no longer written to or read from the
// wire.
//
// The four `select (message.wire_format)` tails (application/welcome/proposal/commit) are kept with
// their message as one opaque blob, since nothing downstream interprets them, but each is sized by
// its own framing so a message ends where its tail does: that is how a body of several concatenated
// FanoutMessage objects is read (`decode_batch`). `message`'s boundary is found with `MlsMessageIn`,
// the same technique used throughout this module. A hub building one to send uses the constructors
// below, one per `select` arm, which write that arm's tail.

/// §5.5 `FanoutMessage`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FanoutMessage {
    pub protocol: Protocol,
    pub timestamp: u64,
    /// The MLS message envelope plus everything the `select (message.wire_format)` tail carries,
    /// kept as one opaque blob (see the section doc for why: nothing downstream interprets it).
    pub message_and_tail: Vec<u8>,
}

impl FanoutMessage {
    /// A Commit (a `PublicMessage` MLSMessage), with an empty `externalProposals`: a hub that takes no external Commit
    /// has none to staple.
    pub fn commit(timestamp: u64, commit: &[u8]) -> Self {
        Self::with_tail(timestamp, commit, &[0])
    }

    /// A proposal (a `PublicMessage` MLSMessage) and the `moreProposals` of the bundle it came in, each an MLSMessage,
    /// as one length-prefixed run of them (§5.5: the same list as the `HandshakeBundle`'s).
    pub fn proposal(
        timestamp: u64,
        proposal: &[u8],
        more_proposals: &[Vec<u8>],
    ) -> Result<Self, WireError> {
        let mut tail = Vec::new();
        VLBytes::new(more_proposals.concat())
            .tls_serialize(&mut tail)
            .map_err(|e| codec_err("moreProposals", e))?;
        Ok(Self::with_tail(timestamp, proposal, &tail))
    }

    /// An application message (a `PrivateMessage` MLSMessage), with no `frank`.
    pub fn application(timestamp: u64, message: &[u8]) -> Self {
        Self::with_tail(timestamp, message, &[0])
    }

    /// An application message with the encoded `Frank` the hub made for it: `optional Frank frank`, present.
    pub fn application_franked(timestamp: u64, message: &[u8], frank: &[u8]) -> Self {
        Self::with_tail(timestamp, message, &[&[1], frank].concat())
    }

    /// A Welcome, given bare as a `HandshakeBundle` carries it: wrapped as an `mls_welcome` MLSMessage (protocol
    /// version `mls10`, wire format 3), followed by the bundle's `RatchetTreeOption`.
    pub fn welcome(timestamp: u64, bare_welcome: &[u8], ratchet_tree_option: &[u8]) -> Self {
        let message = [&[0x00, 0x01, 0x00, 0x03][..], bare_welcome].concat();
        Self::with_tail(timestamp, &message, ratchet_tree_option)
    }

    fn with_tail(timestamp: u64, message: &[u8], tail: &[u8]) -> Self {
        Self {
            protocol: PROTOCOL_MLS10,
            timestamp,
            message_and_tail: [message, tail].concat(),
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        if self.protocol != PROTOCOL_MLS10 {
            return Err(WireError::UnsupportedProtocol(self.protocol));
        }
        let mut out = Vec::new();
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out.extend_from_slice(&self.message_and_tail);
        Ok(out)
    }

    /// One FanoutMessage that is the whole of `bytes`. A body carrying several (§5.5: "The hub can include multiple
    /// concatenated FanoutMessage objects relevant to the same room") is read with [`Self::decode_batch`]; here bytes
    /// after the first are refused, never kept as part of its tail.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let (message, used) = Self::decode_first(bytes)?;
        if used != bytes.len() {
            return Err(WireError::Trailing {
                what: "FanoutMessage",
                n: bytes.len() - used,
            });
        }
        Ok(message)
    }

    /// Every FanoutMessage of a body of one or more concatenated ones, in order. The body must be exactly them: a
    /// message that does not decode, or bytes after the last that are not one, refuses the whole body, so a caller
    /// delivers all of them or none.
    pub fn decode_batch(bytes: &[u8]) -> Result<Vec<Self>, WireError> {
        let mut messages = Vec::new();
        let mut rest = bytes;
        while !rest.is_empty() {
            if messages.len() >= MAX_RUN_ELEMENTS {
                return Err(WireError::RunBudgetExceeded {
                    what: "FanoutMessage batch",
                    detail: format!("more than {MAX_RUN_ELEMENTS} messages"),
                });
            }
            let (message, used) = Self::decode_first(rest)?;
            messages.push(message);
            rest = &rest[used..];
        }
        if messages.is_empty() {
            return Err(WireError::Codec {
                what: "FanoutMessage batch",
                detail: "empty body".into(),
            });
        }
        Ok(messages)
    }

    /// The FanoutMessage at the start of `bytes`, and how many bytes it takes: its timestamp, its MLSMessage, and the
    /// tail its `message.wire_format` selects (§5.5), sized by that tail's own framing.
    fn decode_first(bytes: &[u8]) -> Result<(Self, usize), WireError> {
        let timestamp = read_u64(&bytes[..bytes.len().min(8)], "timestamp")?;
        let rest = bytes.get(8..).ok_or_else(|| WireError::Codec {
            what: "timestamp",
            detail: "truncated".into(),
        })?;
        let protocol = PROTOCOL_MLS10;
        let (message_len, kind) = message_split(rest)?;
        let tail = &rest[message_len..];
        let tail_len = match kind {
            MessageKind::Welcome => ratchet_tree_option_len(tail)?,
            MessageKind::Content(content_type) => content_tail_len(content_type, tail)?,
        };
        let used = message_len + tail_len;
        Ok((
            Self {
                protocol,
                timestamp,
                message_and_tail: rest[..used].to_vec(),
            },
            8 + used,
        ))
    }

    /// Every MLSMessage a client of the room is to be handed, in order, each exactly its own bytes (§5.5): the message,
    /// and after it the proposals of its tail, a proposal's `moreProposals` or a Commit's `externalProposals`, which are of
    /// the epoch that Commit begins. A later Commit names each of them, so a client that lacks one cannot follow it.
    pub fn messages(&self) -> Result<Vec<&[u8]>, WireError> {
        let (message_len, kind) = message_split(&self.message_and_tail)?;
        let (message, tail) = self.message_and_tail.split_at(message_len);
        let mut messages = vec![message];
        if let MessageKind::Content(content_type) = kind {
            if let Some(what) = proposals_tail(content_type) {
                let (proposals, len) = proposals_of(tail, what)?;
                if len != tail.len() {
                    return Err(WireError::Trailing {
                        what: "FanoutMessage",
                        n: tail.len() - len,
                    });
                }
                messages.extend(proposals);
            }
        }
        Ok(messages)
    }

    /// An application message's MLSMessage and the encoded `Frank` its tail carries, as the hub that accepted it sent
    /// them (§5.5: `optional Frank frank`, without its presence tag). `None` when this FanoutMessage carries a Commit, a
    /// proposal or a Welcome. The Frank's bytes are returned as they are, never decoded or rebuilt: a hub passes them
    /// to its clients, which verify them.
    pub fn application_parts(&self) -> Result<Option<ApplicationParts<'_>>, WireError> {
        let (message_len, kind) = message_split(&self.message_and_tail)?;
        if kind != MessageKind::Content(ContentType::Application) {
            return Ok(None);
        }
        let (message, tail) = self.message_and_tail.split_at(message_len);
        let tail_len = optional_frank_len(tail)?;
        if tail_len != tail.len() {
            return Err(WireError::Trailing {
                what: "FanoutMessage",
                n: tail.len() - tail_len,
            });
        }
        Ok(Some(ApplicationParts {
            message,
            frank: (tail_len > 1).then(|| &tail[1..]),
        }))
    }
}

/// The name of the list of proposals a FanoutMessage's tail is for an MLSMessage of `content_type`; `None` where it is none.
const fn proposals_tail(content_type: ContentType) -> Option<&'static str> {
    match content_type {
        ContentType::Application => None,
        ContentType::Proposal => Some("moreProposals"),
        ContentType::Commit => Some("externalProposals"),
    }
}

/// The proposals of the list `what` (`MLSMessage what<V>`) at the start of `tail`, in order, and the bytes the list takes,
/// its length prefix included. One outer window bounds a run of self-delimiting MLSMessages. An entry that is no proposal
/// is refused, and the list with it.
fn proposals_of<'a>(
    tail: &'a [u8],
    what: &'static str,
) -> Result<(Vec<&'a [u8]>, usize), WireError> {
    let (bounded, _) = bounded_run_input(tail, what, MAX_RUN_AGGREGATE_BYTES)?;
    let (_, prefix) = read_declared_length(bounded, what, MAX_RUN_AGGREGATE_BYTES)?;
    let mut rest = &bounded[prefix..];
    let mut proposals = Vec::new();
    let mut budget = RunBudget::new();
    while !rest.is_empty() {
        let (len, kind) = message_split(rest)?;
        if kind != MessageKind::Content(ContentType::Proposal) {
            return Err(WireError::Codec {
                what,
                detail: "an entry is no proposal".into(),
            });
        }
        budget.record(what, len)?;
        let (proposal, after) = rest.split_at(len);
        proposals.push(proposal);
        rest = after;
    }
    Ok((proposals, bounded.len()))
}

/// An application message's FanoutMessage taken apart ([`FanoutMessage::application_parts`]): its MLSMessage, and the
/// encoded `Frank` the accepting hub sent with it, when it sent one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApplicationParts<'a> {
    pub message: &'a [u8],
    pub frank: Option<&'a [u8]>,
}

/// What a FanoutMessage's MLSMessage is, which selects its tail (§5.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MessageKind {
    Welcome,
    Content(ContentType),
}

/// Where the MLSMessage at the start of `rest` ends, and what it is.
fn message_split(rest: &[u8]) -> Result<(usize, MessageKind), WireError> {
    // Confirm `message` parses as a real MLS envelope, and find where it ends. `MlsMessageIn::tls_deserialize` can
    // PANIC (not just Err) on certain malformed nested-length-prefix input -- the same tls_codec-internal panic risk
    // as the other peer-controlled MLSMessage sites in this file. catch_unwind turns a hostile/malformed `message`
    // into a decode error instead of an unhandled panic in the request task.
    //
    // A Commit or proposal carrying AppDataUpdates (how a protocol-07 room changes its participant list and policy) is
    // read as its rewritten copy, which the pinned openmls can read (`commit_wire::normalize_app_data_updates`); its
    // length in the bytes sent is the copy's less the rewrite's difference, and the bytes kept are the ones sent.
    let normalized = crate::commit_wire::normalize_app_data_updates(rest)
        .ok()
        .flatten();
    let (checked, delta) = normalized.as_ref().map_or((rest, 0), |normalized| {
        (normalized.bytes.as_slice(), normalized.delta)
    });
    let (parsed, read) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut c: &[u8] = checked;
        MlsMessageIn::tls_deserialize(&mut c).map(|message| (message, checked.len() - c.len()))
    }))
    .map_err(|_| WireError::Codec {
        what: "message",
        detail: "malformed MLSMessage (decoder panicked)".into(),
    })?
    .map_err(|e| WireError::MlsMessage(format!("{e:?}")))?;
    let message_len = isize::try_from(read)
        .ok()
        .and_then(|read| usize::try_from(read - delta).ok())
        .filter(|len| *len <= rest.len())
        .ok_or_else(|| WireError::Codec {
            what: "message",
            detail: "its length does not fit the body".into(),
        })?;
    let kind = match parsed.extract() {
        MlsMessageBodyIn::Welcome(_) => MessageKind::Welcome,
        MlsMessageBodyIn::PublicMessage(message) => MessageKind::Content(message.content_type()),
        MlsMessageBodyIn::PrivateMessage(message) => MessageKind::Content(message.content_type()),
        _ => return Err(WireError::Codec {
            what: "message",
            detail:
                "a FanoutMessage carries an application message, a proposal, a commit or a Welcome"
                    .into(),
        }),
    };
    Ok((message_len, kind))
}

/// The length of a variable-length vector (`<V>`) at the start of `bytes`, its length prefix included.
fn vl_len(bytes: &[u8], what: &'static str) -> Result<usize, WireError> {
    let mut rest = bytes;
    VLBytes::tls_deserialize(&mut rest).map_err(|e| codec_err(what, e))?;
    Ok(bytes.len() - rest.len())
}

/// The length of the tail a FanoutMessage's MLSMessage of `content_type` selects (§5.5): an application message's
/// `optional Frank frank`, a proposal's `moreProposals<V>`, a commit's `externalProposals<V>`.
fn content_tail_len(content_type: ContentType, tail: &[u8]) -> Result<usize, WireError> {
    match content_type {
        ContentType::Application => optional_frank_len(tail),
        // Read, not only measured, so a list that isn't one refuses the message before anything of it is delivered.
        ContentType::Proposal => Ok(proposals_of(tail, "moreProposals")?.1),
        ContentType::Commit => Ok(proposals_of(tail, "externalProposals")?.1),
    }
}

/// The length of an `optional Frank` at the start of `bytes`: a presence tag, then the `Frank` when present (§5.4.1).
fn optional_frank_len(bytes: &[u8]) -> Result<usize, WireError> {
    match bytes.first() {
        Some(0) => Ok(1),
        Some(1) => Ok(1 + frank_len(&bytes[1..])?),
        Some(other) => Err(WireError::Codec {
            what: "frank presence tag",
            detail: format!("expected 0 or 1, got {other}"),
        }),
        None => Err(WireError::Codec {
            what: "frank presence tag",
            detail: "truncated".into(),
        }),
    }
}

/// `Frank.server_frank`'s fixed length.
const FRANK_SERVER_FRANK_LEN: usize = 32;

/// The length of a `Frank` at the start of `bytes`: `server_frank[32]`, a `CipherSuite`, and
/// `franking_integrity_signature<V>`.
fn frank_len(bytes: &[u8]) -> Result<usize, WireError> {
    let fixed = FRANK_SERVER_FRANK_LEN + 2;
    let signature = bytes.get(fixed..).ok_or_else(|| WireError::Codec {
        what: "frank",
        detail: "truncated".into(),
    })?;
    Ok(fixed + vl_len(signature, "franking_integrity_signature")?)
}

/// ratchet-tree-options `RatchetTreeRepresentation`: `full`, `httpsUrl`, `outOfBand`, `distributionService`.
const RATCHET_TREE_FULL: u8 = 1;
const RATCHET_TREE_HTTPS_URL: u8 = 2;
const RATCHET_TREE_OUT_OF_BAND: u8 = 3;
const RATCHET_TREE_DISTRIBUTION_SERVICE: u8 = 4;

/// The length of a `RatchetTreeOption` (draft-ietf-mls-ratchet-tree-options §3) at the start of `bytes`: its
/// representation, then the tree (`full`) or the URL (`httpsUrl`) as a `<V>` vector, or nothing.
pub fn ratchet_tree_option_len(bytes: &[u8]) -> Result<usize, WireError> {
    match bytes.first() {
        Some(&RATCHET_TREE_FULL) => Ok(1 + vl_len(&bytes[1..], "ratchet_tree")?),
        Some(&RATCHET_TREE_HTTPS_URL) => Ok(1 + vl_len(&bytes[1..], "ratchet_tree_url")?),
        Some(&RATCHET_TREE_OUT_OF_BAND | &RATCHET_TREE_DISTRIBUTION_SERVICE) => Ok(1),
        Some(other) => Err(WireError::Codec {
            what: "RatchetTreeOption.representation",
            detail: format!("unknown representation {other}"),
        }),
        None => Err(WireError::Codec {
            what: "RatchetTreeOption",
            detail: "truncated".into(),
        }),
    }
}

// ============================ identifierQuery (§5.8) ============================
//
// Request framed fully (`IdentifierRequest`/`QueryElement`), matching wire fidelity for a real
// client's query. This reference hub's own `identifier_query` handler is DIV-4 (a documented
// PRIVACY-UPGRADE divergence, stronger than the spec default): it answers a single opt-in-enrolled
// username lookup and returns NO response body over JSON, by design, so a found-vs-not-found
// answer can never be distinguished by response shape (only by status). On the wire lane only the first query
// element's search value is used (matching the v1 single-username model). mimihubd's wire route answers with an `IdentifierResponse`: `success` and the URI for an enrollee, and one
// `notFound` answer, the same bytes, for everything else (DIV-4).

/// §5.8 `SearchIdentifierType` (0-8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchIdentifierType {
    Handle,
    Nick,
    Email,
    Phone,
    PartialName,
    WholeProfile,
    OidcStdClaim,
    VcardField,
}

impl SearchIdentifierType {
    const fn to_u8(self) -> u8 {
        match self {
            Self::Handle => 1,
            Self::Nick => 2,
            Self::Email => 3,
            Self::Phone => 4,
            Self::PartialName => 5,
            Self::WholeProfile => 6,
            Self::OidcStdClaim => 7,
            Self::VcardField => 8,
        }
    }

    fn from_u8(v: u8) -> Result<Self, WireError> {
        match v {
            1 => Ok(Self::Handle),
            2 => Ok(Self::Nick),
            3 => Ok(Self::Email),
            4 => Ok(Self::Phone),
            5 => Ok(Self::PartialName),
            6 => Ok(Self::WholeProfile),
            7 => Ok(Self::OidcStdClaim),
            8 => Ok(Self::VcardField),
            other => Err(WireError::Codec {
                what: "SearchIdentifierType",
                detail: format!("invalid or reserved(0) value {other}"),
            }),
        }
    }
}

/// §5.8 `QueryElement`. `qualifier` carries `claimName`/`propertyName` for the two search types
/// that need one (empty otherwise); `search_value` is always present.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryElement {
    pub search_type: SearchIdentifierType,
    pub qualifier: Vec<u8>,
    pub search_value: Vec<u8>,
}

impl QueryElement {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        out.push(self.search_type.to_u8());
        if matches!(
            self.search_type,
            SearchIdentifierType::OidcStdClaim | SearchIdentifierType::VcardField
        ) {
            VLBytes::new(self.qualifier.clone())
                .tls_serialize(out)
                .map_err(|e| codec_err("QueryElement qualifier", e))?;
        }
        VLBytes::new(self.search_value.clone())
            .tls_serialize(out)
            .map_err(|e| codec_err("searchValue", e))?;
        Ok(())
    }

    fn decode_from(bytes: &[u8]) -> Result<(Self, &[u8]), WireError> {
        let (&type_byte, rest) = bytes.split_first().ok_or_else(|| WireError::Codec {
            what: "QueryElement.searchType",
            detail: "truncated".into(),
        })?;
        let search_type = SearchIdentifierType::from_u8(type_byte)?;
        // `qualifier`/`searchValue` sit inside `elems_blob`'s already-bounded
        // window, but their own declared lengths (attacker content within that window) can still
        // exceed what is left in it - bound each before decoding, same class as any other scalar.
        let (qualifier, rest) = if matches!(
            search_type,
            SearchIdentifierType::OidcStdClaim | SearchIdentifierType::VcardField
        ) {
            let (q_bounded, rest) = bounded_run_input(rest, "qualifier", MAX_RUN_AGGREGATE_BYTES)?;
            let (q, _q_tail) =
                VLBytes::tls_deserialize_bytes(q_bounded).map_err(|e| codec_err("qualifier", e))?;
            (q.as_slice().to_vec(), rest)
        } else {
            (Vec::new(), rest)
        };
        let (value_bounded, rest) =
            bounded_run_input(rest, "searchValue", MAX_RUN_AGGREGATE_BYTES)?;
        let (value, _value_tail) = VLBytes::tls_deserialize_bytes(value_bounded)
            .map_err(|e| codec_err("searchValue", e))?;
        Ok((
            Self {
                search_type,
                qualifier,
                search_value: value.as_slice().to_vec(),
            },
            rest,
        ))
    }
}

/// §5.8 `IdentifierRequest`. `id_request_extensions` (`AppDataDictionary`) is carried as an opaque
/// `<V>` blob, the same treatment used for every other `AppDataDictionary`/sibling-draft field in
/// this module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentifierRequest {
    pub query_elements: Vec<QueryElement>,
}

impl IdentifierRequest {
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut elems_buf = Vec::new();
        for e in &self.query_elements {
            e.encode_into(&mut elems_buf)?;
        }
        let mut out = Vec::new();
        VLBytes::new(elems_buf)
            .tls_serialize(&mut out)
            .map_err(|e| codec_err("query_elements", e))?;
        VLBytes::new(Vec::new())
            .tls_serialize(&mut out)
            .map_err(|e| codec_err("id_request_extensions", e))?;
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        // The identifier-query wire format allows more than one query element, but this
        // hub's own `primary_search_value` only ever reads the first (see its doc below) - a
        // per-site budget tighter than the shared run default reflects that real usage, not a
        // spec-derived limit. Bound the input to the declared window before decoding it.
        let (bounded, rest) =
            bounded_run_input(bytes, "query_elements", MAX_QUERY_AGGREGATE_BYTES)?;
        let (elems_blob, _tail) =
            VLBytes::tls_deserialize_bytes(bounded).map_err(|e| codec_err("query_elements", e))?;
        // This run has no pre-check before this clone; the same bounding this module
        // applies to every other peer-controlled run applies here too.
        let (ext_bounded, rest) =
            bounded_run_input(rest, "id_request_extensions", MAX_RUN_AGGREGATE_BYTES)?;
        let (_ext_blob, _ext_tail) = VLBytes::tls_deserialize_bytes(ext_bounded)
            .map_err(|e| codec_err("id_request_extensions", e))?;
        if !rest.is_empty() {
            return Err(WireError::Trailing {
                what: "IdentifierRequest",
                n: rest.len(),
            });
        }
        let mut elems = Vec::new();
        let mut cursor = elems_blob.as_slice();
        let mut budget = RunBudget::with_limits(MAX_QUERY_ELEMENTS, MAX_QUERY_AGGREGATE_BYTES);
        while !cursor.is_empty() {
            let (e, tail) = QueryElement::decode_from(cursor)?;
            budget.record("query_elements[]", cursor.len() - tail.len())?;
            elems.push(e);
            cursor = tail;
        }
        Ok(Self {
            query_elements: elems,
        })
    }

    /// The effective username this reference hub's v1 `identifier_query` looks up. Requires EXACTLY
    /// ONE query element, of type `Handle` (the reference hub has no other identifier type - no
    /// email/phone/OIDC/vcard search backing store exists), decoded as UTF-8; returns `None`
    /// otherwise (zero elements, more than one element, or a non-Handle element - a decoder that
    /// silently ignored these and only ever looked at the first element regardless of type or count
    /// would have the wrong AND-across-elements semantics the draft implies for a multi-element
    /// query). This hub still can't honor true AND-semantics across heterogeneous identifier types -
    /// see DIVERGENCES.md DIV-4 - but it never pretends a query it can't evaluate matched.
    pub fn primary_search_value(&self) -> Option<String> {
        let [element] = self.query_elements.as_slice() else {
            return None;
        };
        if element.search_type != SearchIdentifierType::Handle {
            return None;
        }
        String::from_utf8(element.search_value.clone()).ok()
    }

    /// The one query element's type and value, when the request carries exactly one element of type `Handle` or `Nick`
    /// with a UTF-8 value; `None` otherwise. §5.8: a `handle` search matches the entire handle URI, a `nick` search the
    /// nickname or handle user part. The same single-element rule as [`Self::primary_search_value`] applies.
    pub fn primary_search(&self) -> Option<(SearchIdentifierType, String)> {
        let [element] = self.query_elements.as_slice() else {
            return None;
        };
        if !matches!(
            element.search_type,
            SearchIdentifierType::Handle | SearchIdentifierType::Nick
        ) {
            return None;
        }
        String::from_utf8(element.search_value.clone())
            .ok()
            .map(|value| (element.search_type, value))
    }
}

/// §5.8 `IdentifierQueryCode` (0-4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentifierQueryCode {
    Success,
    NotFound,
    Ambiguous,
    Forbidden,
    UnsupportedField,
}

impl IdentifierQueryCode {
    const fn to_u8(self) -> u8 {
        match self {
            Self::Success => 0,
            Self::NotFound => 1,
            Self::Ambiguous => 2,
            Self::Forbidden => 3,
            Self::UnsupportedField => 4,
        }
    }
}

/// §5.8 `IdentifierResponse`. `foundProfiles<V>` and
/// `id_response_extensions` are always empty in this reference hub's usage (DIV-4: it never
/// discloses profile data, only an opt-in-enrolled/not existence signal) so this only encodes the
/// zero-profile shape rather than the general `ProfileField` list.
///
/// `uri` is `IdentifierUri uri<V>` in the draft - a **vector** of `IdentifierUri` (0+ matches,
/// consistent with "the response ... can contain multiple matches"), not a single scalar URI. Each
/// element is itself already self-delimiting (`IdentifierUri = opaque uri<V>`), so the wire form is
/// one outer length-prefixed window wrapping the concatenated per-element bytes - the same
/// "one window, self-delimiting elements" convention this module uses for `clientKeyPackages<V>`/
/// `clients<V>`. A single-match response therefore carries TWO nested length prefixes (the outer
/// vector window, then that one element's own), not one - `uris` is named in the plural to keep
/// this visible at the call site instead of inviting a single-URI encoding again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentifierResponse {
    pub response_code: IdentifierQueryCode,
    pub uris: Vec<IdentifierUri>,
}

impl IdentifierResponse {
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut out = vec![self.response_code.to_u8()];
        let mut uris_buf = Vec::new();
        for u in &self.uris {
            u.to_vlbytes()
                .tls_serialize(&mut uris_buf)
                .map_err(|e| codec_err("uri[]", e))?;
        }
        VLBytes::new(uris_buf)
            .tls_serialize(&mut out)
            .map_err(|e| codec_err("uri", e))?;
        VLBytes::new(Vec::new()) // foundProfiles<V>: always empty here
            .tls_serialize(&mut out)
            .map_err(|e| codec_err("foundProfiles", e))?;
        VLBytes::new(Vec::new()) // id_response_extensions
            .tls_serialize(&mut out)
            .map_err(|e| codec_err("id_response_extensions", e))?;
        Ok(out)
    }

    /// Decode side of [`Self::encode`]. Not reachable from any live route today (see the module
    /// doc) but kept symmetric with every other wire type in this file so conformance tests can
    /// assert a real round-trip, not just an encode-only shape.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let (&code_byte, rest) = bytes.split_first().ok_or_else(|| WireError::Codec {
            what: "responseCode",
            detail: "truncated".into(),
        })?;
        let response_code = match code_byte {
            0 => IdentifierQueryCode::Success,
            1 => IdentifierQueryCode::NotFound,
            2 => IdentifierQueryCode::Ambiguous,
            3 => IdentifierQueryCode::Forbidden,
            4 => IdentifierQueryCode::UnsupportedField,
            other => {
                return Err(WireError::Codec {
                    what: "responseCode",
                    detail: format!("invalid IdentifierQueryCode {other}"),
                })
            }
        };
        let (uris_bounded, rest) = bounded_run_input(rest, "uri", MAX_RUN_AGGREGATE_BYTES)?;
        let (uris_blob, _tail) =
            VLBytes::tls_deserialize_bytes(uris_bounded).map_err(|e| codec_err("uri", e))?;
        let mut uris = Vec::new();
        let mut cursor = uris_blob.as_slice();
        let mut budget = RunBudget::new();
        while !cursor.is_empty() {
            let (bounded, tail) = bounded_run_input(cursor, "uri[]", MAX_RUN_AGGREGATE_BYTES)?;
            let (elem, _elem_tail) =
                VLBytes::tls_deserialize_bytes(bounded).map_err(|e| codec_err("uri[]", e))?;
            let consumed = cursor.len() - tail.len();
            budget.record("uri[]", consumed)?;
            uris.push(IdentifierUri::from_vlbytes(elem)?);
            cursor = tail;
        }
        let (profiles_bounded, rest) =
            bounded_run_input(rest, "foundProfiles", MAX_RUN_AGGREGATE_BYTES)?;
        let (_profiles_blob, _tail) = VLBytes::tls_deserialize_bytes(profiles_bounded)
            .map_err(|e| codec_err("foundProfiles", e))?;
        let (ext_bounded, rest) =
            bounded_run_input(rest, "id_response_extensions", MAX_RUN_AGGREGATE_BYTES)?;
        let (_ext_blob, _tail) = VLBytes::tls_deserialize_bytes(ext_bounded)
            .map_err(|e| codec_err("id_response_extensions", e))?;
        if !rest.is_empty() {
            return Err(WireError::Trailing {
                what: "IdentifierResponse",
                n: rest.len(),
            });
        }
        Ok(Self {
            response_code,
            uris,
        })
    }
}

// ============================ reportAbuse (§5.9) ============================

/// §5.9 `AbuseType` (`enum { reserved(0), (255) } AbuseType;`) - modeled as a raw `u8`, not a Rust
/// enum, the same GREASE-tolerant treatment `Protocol` gets: the draft defines no taxonomy yet
/// beyond `reserved(0)` and reserves the range to 255 for a future registry (the draft's own *TODO*
/// notes IANA's Messaging Abuse Report Format parameters are insufficient), so an unknown value
/// must still round-trip rather than error on decode.
pub type AbuseType = u8;
pub const ABUSE_TYPE_RESERVED: AbuseType = 0;

/// The most `AbusiveMessage` entries one `AbuseReport` may carry. The draft allows "a handful"; each one costs the hub a
/// content decode, an HMAC and a signature check.
pub const MAX_ABUSIVE_MESSAGES: usize = 16;

/// §5.9 `AbusiveMessage`: an allegedly abusive message as its receiver decrypted it, with the `Frank` and the
/// `accepted_timestamp` the hub's fan-out carried. `message_content` is the MLS application data, the bytes the
/// sender's `franking_tag` is the HMAC of. The hub that made the frank validates it (see the hub's `reportAbuse`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AbusiveMessage {
    pub message_content: Vec<u8>,
    pub frank: Frank,
    pub accepted_timestamp: u64,
}

impl AbusiveMessage {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        VLBytes::new(self.message_content.clone())
            .tls_serialize(out)
            .map_err(|e| codec_err("message_content", e))?;
        self.frank.encode(out)?;
        out.extend_from_slice(&self.accepted_timestamp.to_be_bytes());
        Ok(())
    }

    /// The `AbusiveMessage` at the start of `bytes`, and how many bytes it used.
    fn decode_prefix(bytes: &[u8]) -> Result<(Self, usize), WireError> {
        let mut rest = bytes;
        let message_content = VLBytes::tls_deserialize(&mut rest)
            .map_err(|e| codec_err("message_content", e))?
            .as_slice()
            .to_vec();
        let frank_bytes = frank_len(rest)?;
        let frank = Frank::decode(&rest[..frank_bytes])?;
        rest = &rest[frank_bytes..];
        let (timestamp, rest) = rest
            .split_first_chunk::<8>()
            .ok_or_else(|| WireError::Codec {
                what: "accepted_timestamp",
                detail: "truncated".into(),
            })?;
        Ok((
            Self {
                message_content,
                frank,
                accepted_timestamp: u64::from_be_bytes(*timestamp),
            },
            bytes.len() - rest.len(),
        ))
    }

    /// The content of a `messages<V>` vector: at most [`MAX_ABUSIVE_MESSAGES`] entries, each decoded whole.
    fn decode_run(mut bytes: &[u8]) -> Result<Vec<Self>, WireError> {
        let mut budget = RunBudget::with_limits(MAX_ABUSIVE_MESSAGES, MAX_RUN_AGGREGATE_BYTES);
        let mut messages = Vec::new();
        while !bytes.is_empty() {
            let (message, used) = Self::decode_prefix(bytes)?;
            budget.record("messages", used)?;
            messages.push(message);
            bytes = &bytes[used..];
        }
        Ok(messages)
    }
}

/// §5.9 `AbuseReport`. Each of `messages` is an `AbusiveMessage` the hub validates against the frank it made before it
/// accepts the report. `abuse_extensions` (`AppDataDictionary`) is carried opaque - the same
/// choice `id_request_extensions`/`id_response_extensions` make elsewhere in this module - nothing
/// in this codebase produces or consumes report-extension data.
///
/// `reportingUser` is `IdentifierUri reportingUser;` (not `optional<IdentifierUri>`) in the struct,
/// even though the prose says it "optionally contains the identity" of the reporter. The wire field
/// is not optional. This implementation accepts an empty IdentifierUri to represent an unspecified
/// reporter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AbuseReport {
    pub reporting_user: IdentifierUri,
    pub alleged_abuser_uri: IdentifierUri,
    pub reason_code: AbuseType,
    pub note: String,
    pub messages: Vec<AbusiveMessage>,
}

impl AbuseReport {
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut out = Vec::new();
        self.reporting_user
            .to_vlbytes()
            .tls_serialize(&mut out)
            .map_err(|e| codec_err("reportingUser", e))?;
        self.alleged_abuser_uri
            .to_vlbytes()
            .tls_serialize(&mut out)
            .map_err(|e| codec_err("allegedAbuserUri", e))?;
        out.push(self.reason_code);
        VLBytes::new(self.note.clone().into_bytes())
            .tls_serialize(&mut out)
            .map_err(|e| codec_err("note", e))?;
        let mut messages = Vec::new();
        for message in &self.messages {
            message.encode(&mut messages)?;
        }
        VLBytes::new(messages)
            .tls_serialize(&mut out)
            .map_err(|e| codec_err("messages", e))?;
        VLBytes::new(Vec::new()) // abuse_extensions: opaque, always empty
            .tls_serialize(&mut out)
            .map_err(|e| codec_err("abuse_extensions", e))?;
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let (reporting_bounded, rest) =
            bounded_run_input(bytes, "reportingUser", MAX_RUN_AGGREGATE_BYTES)?;
        let (reporting_bytes, _tail) = VLBytes::tls_deserialize_bytes(reporting_bounded)
            .map_err(|e| codec_err("reportingUser", e))?;
        let reporting_user = IdentifierUri::from_vlbytes(reporting_bytes)?;
        let (abuser_bounded, rest) =
            bounded_run_input(rest, "allegedAbuserUri", MAX_RUN_AGGREGATE_BYTES)?;
        let (abuser_bytes, _tail) = VLBytes::tls_deserialize_bytes(abuser_bounded)
            .map_err(|e| codec_err("allegedAbuserUri", e))?;
        let alleged_abuser_uri = IdentifierUri::from_vlbytes(abuser_bytes)?;
        let (&reason_code, rest) = rest.split_first().ok_or_else(|| WireError::Codec {
            what: "reasonCode",
            detail: "truncated".into(),
        })?;
        let (note_bounded, rest) = bounded_run_input(rest, "note", MAX_RUN_AGGREGATE_BYTES)?;
        let (note_bytes, _tail) =
            VLBytes::tls_deserialize_bytes(note_bounded).map_err(|e| codec_err("note", e))?;
        let note =
            String::from_utf8(note_bytes.as_slice().to_vec()).map_err(|_| WireError::Codec {
                what: "note",
                detail: "not valid UTF-8".into(),
            })?;
        let (messages_bounded, rest) =
            bounded_run_input(rest, "messages", MAX_RUN_AGGREGATE_BYTES)?;
        let (messages_blob, _tail) = VLBytes::tls_deserialize_bytes(messages_bounded)
            .map_err(|e| codec_err("messages", e))?;
        let messages = AbusiveMessage::decode_run(messages_blob.as_slice())?;
        let (ext_bounded, rest) =
            bounded_run_input(rest, "abuse_extensions", MAX_RUN_AGGREGATE_BYTES)?;
        let (_ext_blob, _tail) = VLBytes::tls_deserialize_bytes(ext_bounded)
            .map_err(|e| codec_err("abuse_extensions", e))?;
        if !rest.is_empty() {
            return Err(WireError::Trailing {
                what: "AbuseReport",
                n: rest.len(),
            });
        }
        Ok(Self {
            reporting_user,
            alleged_abuser_uri,
            reason_code,
            note,
            messages,
        })
    }
}

#[cfg(test)]
#[path = "protocol_wire_key_material_tests.rs"]
mod key_material_tests;

#[cfg(all(test, feature = "test-helpers"))]
#[path = "protocol_wire_fanout_tests.rs"]
mod fanout_tests;

#[cfg(test)]
#[path = "protocol_wire_abuse_tests.rs"]
mod abuse_tests;

#[cfg(test)]
#[path = "protocol_wire_frank_tests.rs"]
mod frank_tests;

#[cfg(test)]
#[path = "protocol_wire_handshake_bundle_tests.rs"]
mod handshake_bundle_wire_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consent::ConsentEntry;

    fn tohex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// A real, `KeyPackageIn`-decodable KeyPackage's serialized bytes -- shared by every test that
    /// needs a genuine self-delimiting KeyPackage rather than a placeholder blob (a placeholder
    /// silently passes a decoder that never actually parses the field, hiding exactly the class
    /// of bug this file's KATs need to catch).
    fn real_key_package_bytes(credential_name: &[u8]) -> Vec<u8> {
        use openmls::credentials::{BasicCredential, CredentialWithKey};
        use openmls::prelude::{Extensions, KeyPackage, Lifetime, OpenMlsCrypto, SignatureScheme};
        use openmls_rust_crypto::OpenMlsRustCrypto;
        use openmls_traits::signatures::{Signer, SignerError};
        use openmls_traits::OpenMlsProvider;

        struct S {
            key: Vec<u8>,
            scheme: SignatureScheme,
        }
        impl Signer for S {
            fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
                OpenMlsRustCrypto::default()
                    .crypto()
                    .sign(self.scheme, payload, &self.key)
                    .map_err(|_| SignerError::SigningError)
            }
            fn signature_scheme(&self) -> SignatureScheme {
                self.scheme
            }
        }

        let provider = OpenMlsRustCrypto::default();
        let suite = openmls::prelude::Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
        let scheme = SignatureScheme::ED25519;
        let (priv_b, pub_b) = provider.crypto().signature_key_gen(scheme).unwrap();
        let pk = SignaturePublicKey::try_from(pub_b).unwrap();
        let cwk = CredentialWithKey {
            credential: BasicCredential::new(credential_name.to_vec()).into(),
            signature_key: pk,
        };
        let signer = S {
            key: priv_b,
            scheme,
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let lifetime: Lifetime = serde_json::from_value(serde_json::json!({
            "not_before": now.saturating_sub(3600),
            "not_after": now + 60 * 60 * 24 * 84,
        }))
        .unwrap();
        let kpb = KeyPackage::builder()
            .key_package_extensions(Extensions::empty())
            .key_package_lifetime(lifetime)
            .build(suite, &provider, &signer, cwk)
            .unwrap();
        kpb.key_package().tls_serialize_detached().unwrap()
    }

    // ---- ConsentEntry: hand-constructed byte-level KAT. A self-round-trip alone proves nothing
    // cross-implementation, so the expected bytes below are computed independently from the struct
    // layout, not derived from the encoder itself. ----
    #[test]
    fn consent_entry_kat_request_no_room() {
        // operation=request(1) requesterUri="mimi://a.example/u/alice" (24B) targetUri="mimi://b.example/u/bob" (22B)
        // roomId tag=0 (absent) [grant-only field skipped] consent_extensions=<V> empty(00)
        let e = ConsentEntry {
            operation: ConsentOperation::Request,
            requester_uri: "mimi://a.example/u/alice".to_string(),
            target_uri: "mimi://b.example/u/bob".to_string(),
            room_uri: None,
            client_key_packages: Vec::new(),
            consent_extensions: Vec::new(),
        };
        let encoded = encode_consent_entry(&e).unwrap();
        // 1 (op) + [varint-len(24)=18 + 24B requester] + [varint-len(22)=16 + 22B target] + 1 (room tag=0) + 1 (ext len=00)
        let mut want = vec![0x01u8];
        want.push(24); // requester uri length (single-byte QUIC varint, <64)
        want.extend_from_slice(b"mimi://a.example/u/alice");
        want.push(22);
        want.extend_from_slice(b"mimi://b.example/u/bob");
        want.push(0x00); // roomId absent
        want.push(0x00); // consent_extensions empty
        assert_eq!(tohex(&encoded), tohex(&want), "hand-computed KAT mismatch");
        assert_eq!(
            decode_consent_entry(&encoded, crate::test_fixtures::ONLY_AES).unwrap(),
            e,
            "round-trip"
        );
    }

    #[test]
    fn consent_entry_kat_grant_with_room_and_kp() {
        // Note: a real, KeyPackageIn-decodable KeyPackage, not a placeholder blob --
        // the old placeholder silently passed the (broken) per-element-length-prefixed decoder,
        // a textbook case of a hand-written KAT locking in the divergence it should catch.
        let kp_bytes = real_key_package_bytes(b"bob");
        let e = ConsentEntry {
            operation: ConsentOperation::Grant,
            requester_uri: "mimi://a.example/u/alice".to_string(),
            target_uri: "mimi://b.example/u/bob".to_string(),
            room_uri: Some("mimi://a.example/r/team".to_string()),
            client_key_packages: vec![kp_bytes.clone()],
            consent_extensions: Vec::new(),
        };
        let encoded = encode_consent_entry(&e).unwrap();
        let mut want = vec![0x02u8]; // grant
        want.push(24);
        want.extend_from_slice(b"mimi://a.example/u/alice");
        want.push(22);
        want.extend_from_slice(b"mimi://b.example/u/bob");
        want.push(0x01); // roomId present
        want.push(23);
        want.extend_from_slice(b"mimi://a.example/r/team");
        // clientKeyPackages<V>: ONE outer length wrapping the KeyPackage bytes directly --
        // NOT a per-element length-prefixed blob. The wrap-width itself is QUIC-varint (VLBytes's
        // own encoding, tls_codec's quic_vec module) and not what this KAT is proving; VLBytes is
        // used here as a trusted primitive to compute the expected wrap, the way the existing
        // key_material_response tests already treat it. What this KAT proves is the STRUCTURE: one
        // wrap of the raw bytes, not a wrap-of-wraps.
        let mut wrapped_kp = Vec::new();
        VLBytes::new(kp_bytes.clone())
            .tls_serialize(&mut wrapped_kp)
            .unwrap();
        want.extend_from_slice(&wrapped_kp);
        want.push(0x00); // consent_extensions empty
        assert_eq!(tohex(&encoded), tohex(&want), "hand-computed KAT mismatch");
        assert_eq!(
            decode_consent_entry(&encoded, crate::test_fixtures::ONLY_AES).unwrap(),
            e,
            "round-trip"
        );
    }

    #[test]
    fn consent_entry_decode_rejects_old_double_length_prefixed_shape() {
        // Regression guard: the OLD (buggy) encoding -- outer_len || (kp_len || kp_bytes), i.e.
        // literally `Vec<VLBytes>` -- must now be REJECTED, not silently accepted as if it were
        // the correct outer_len || kp_bytes shape.
        let kp_bytes = real_key_package_bytes(b"bob");
        let mut bad = vec![0x02u8]; // grant
        bad.push(24);
        bad.extend_from_slice(b"mimi://a.example/u/alice");
        bad.push(22);
        bad.extend_from_slice(b"mimi://b.example/u/bob");
        bad.push(0x00); // no room
                        // the exact old buggy encoder: Vec<VLBytes> serialization (double-wrapped).
        let old_buggy: Vec<VLBytes> = vec![VLBytes::new(kp_bytes.clone())];
        old_buggy.tls_serialize(&mut bad).unwrap();
        bad.push(0x00); // consent_extensions empty
        assert!(decode_consent_entry(&bad, crate::test_fixtures::ONLY_AES).is_err());
    }

    #[test]
    fn consent_entry_decode_rejects_trailing_bytes() {
        let e = ConsentEntry {
            operation: ConsentOperation::Cancel,
            requester_uri: "mimi://a.example/u/a".to_string(),
            target_uri: "mimi://b.example/u/b".to_string(),
            room_uri: None,
            client_key_packages: Vec::new(),
            consent_extensions: Vec::new(),
        };
        let mut bytes = encode_consent_entry(&e).unwrap();
        bytes.push(0xFF);
        assert!(matches!(
            decode_consent_entry(&bytes, crate::test_fixtures::ONLY_AES),
            Err(WireError::Trailing { .. })
        ));
    }

    #[test]
    fn consent_entry_decode_rejects_bad_operation_byte() {
        let bytes = unhex("ff00");
        assert!(decode_consent_entry(&bytes, crate::test_fixtures::ONLY_AES).is_err());
    }

    /// A consent grant's `clientKeyPackages` are join material a requester may
    /// add to a group directly, mirroring `real_key_package_bytes` but under a non-pinned suite
    /// The accept-gate must reject the
    /// whole entry before the foreign-suite KeyPackage can leave `decode_consent_entry` at all.
    fn foreign_suite_key_package_bytes(credential_name: &[u8]) -> Vec<u8> {
        use openmls::credentials::{BasicCredential, CredentialWithKey};
        use openmls::prelude::{Extensions, KeyPackage, Lifetime, OpenMlsCrypto, SignatureScheme};
        use openmls_rust_crypto::OpenMlsRustCrypto;
        use openmls_traits::signatures::{Signer, SignerError};
        use openmls_traits::OpenMlsProvider;

        struct S {
            key: Vec<u8>,
            scheme: SignatureScheme,
        }
        impl Signer for S {
            fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
                OpenMlsRustCrypto::default()
                    .crypto()
                    .sign(self.scheme, payload, &self.key)
                    .map_err(|_| SignerError::SigningError)
            }
            fn signature_scheme(&self) -> SignatureScheme {
                self.scheme
            }
        }

        let provider = OpenMlsRustCrypto::default();
        // A suite the gate is asked not to accept.
        let suite =
            openmls::prelude::Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;
        let scheme = SignatureScheme::ED25519;
        let (priv_b, pub_b) = provider.crypto().signature_key_gen(scheme).unwrap();
        let pk = SignaturePublicKey::try_from(pub_b).unwrap();
        let cwk = CredentialWithKey {
            credential: BasicCredential::new(credential_name.to_vec()).into(),
            signature_key: pk,
        };
        let signer = S {
            key: priv_b,
            scheme,
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let lifetime: Lifetime = serde_json::from_value(serde_json::json!({
            "not_before": now.saturating_sub(3600),
            "not_after": now + 60 * 60 * 24 * 84,
        }))
        .unwrap();
        let kpb = KeyPackage::builder()
            .key_package_extensions(Extensions::empty())
            .key_package_lifetime(lifetime)
            .build(suite, &provider, &signer, cwk)
            .unwrap();
        kpb.key_package().tls_serialize_detached().unwrap()
    }

    #[test]
    fn consent_entry_decode_rejects_foreign_suite_keypackage() {
        let kp_bytes = foreign_suite_key_package_bytes(b"eve");
        let e = ConsentEntry {
            operation: ConsentOperation::Grant,
            requester_uri: "mimi://a.example/u/alice".to_string(),
            target_uri: "mimi://b.example/u/eve".to_string(),
            room_uri: None,
            client_key_packages: vec![kp_bytes],
            consent_extensions: Vec::new(),
        };
        let encoded = encode_consent_entry(&e).unwrap();
        let err = decode_consent_entry(&encoded, crate::test_fixtures::ONLY_AES)
            .expect_err("a 0x0003 KeyPackage must never leave decode_consent_entry");
        assert!(
            matches!(err, WireError::CiphersuiteGate(_)),
            "expected the ciphersuite accept-gate to reject it, got: {err:?}"
        );
    }

    /// `decode_consent_entry` must call `validate_consent_entry` and never return an
    /// entry that fails semantic validation - a room URI as the requester parses fine (any
    /// well-formed `IdentifierUri` bytes decode) but is semantically invalid (§5.7 requires a
    /// user URI there). Fail-before/pass-after: this exact payload decoded successfully before
    /// the validation call was wired in.
    #[test]
    fn consent_entry_decode_rejects_semantically_invalid_requester() {
        let e = ConsentEntry {
            operation: ConsentOperation::Request,
            requester_uri: "mimi://a.example/r/notauser".to_string(),
            target_uri: "mimi://b.example/u/bob".to_string(),
            room_uri: None,
            client_key_packages: Vec::new(),
            consent_extensions: Vec::new(),
        };
        let encoded = encode_consent_entry(&e).unwrap();
        let err = decode_consent_entry(&encoded, crate::test_fixtures::ONLY_AES)
            .expect_err("a room URI as requesterUri must fail semantic validation");
        assert!(
            matches!(err, WireError::ConsentValidation(_)),
            "expected the semantic-validation error variant, got: {err:?}"
        );
    }

    /// A non-empty `consent_extensions` (the AppDataDictionary bag) must survive
    /// encode->decode intact, never silently zeroed on either side. Covers an empty
    /// `data` (a component_id-only marker entry) and a multi-byte `data` in the same run, supplied
    /// out of component_id order to prove the encoder sorts rather than requiring caller discipline.
    #[test]
    fn consent_entry_extensions_round_trip_non_empty() {
        let e = ConsentEntry {
            operation: ConsentOperation::Request,
            requester_uri: "mimi://a.example/u/alice".to_string(),
            target_uri: "mimi://b.example/u/bob".to_string(),
            room_uri: None,
            client_key_packages: Vec::new(),
            consent_extensions: vec![(7, b"hello consent extensions".to_vec()), (3, Vec::new())],
        };
        let encoded = encode_consent_entry(&e).unwrap();
        let decoded = decode_consent_entry(&encoded, crate::test_fixtures::ONLY_AES).unwrap();
        let mut want_sorted = e.consent_extensions.clone();
        want_sorted.sort_by_key(|(id, _)| *id);
        assert_eq!(
            decoded.consent_extensions, want_sorted,
            "consent_extensions must round-trip byte-identical (component_id-sorted per §4.6), not silently empty"
        );
    }

    /// The draft's "at most one entry for each component_id" MUST is enforced fail-closed on both
    /// directions: the encoder refuses a caller-supplied duplicate rather than silently emitting a
    /// wire form no strict peer could parse back to the caller's intent.
    #[test]
    fn consent_extensions_encode_rejects_duplicate_component_id() {
        let entries = vec![(3u16, b"first".to_vec()), (3u16, b"second".to_vec())];
        let err = encode_consent_extensions(&entries).expect_err("duplicate id must be rejected");
        assert!(matches!(
            err,
            WireError::Codec {
                what: "consent_extensions",
                ..
            }
        ));
    }

    /// A peer that sends component_ids out of ascending order (or a duplicate) violates the
    /// draft's §4.6 MUST - decode must reject it, not silently accept and reorder.
    #[test]
    fn consent_extensions_decode_rejects_out_of_order_component_id() {
        // Hand-build two entries with ids 5 then 2 (descending - never produced by our own
        // encoder, which always sorts, so this can only arrive from a non-conformant or hostile peer).
        let mut window = Vec::new();
        window.extend_from_slice(&5u16.to_be_bytes());
        VLBytes::new(Vec::new()).tls_serialize(&mut window).unwrap();
        window.extend_from_slice(&2u16.to_be_bytes());
        VLBytes::new(Vec::new()).tls_serialize(&mut window).unwrap();
        let err =
            decode_consent_extensions(&window).expect_err("out-of-order ids must be rejected");
        assert!(matches!(
            err,
            WireError::Codec {
                what: "consent_extensions",
                ..
            }
        ));
    }

    /// The `consent_extensions` outer window needs its own pre-check independent of the
    /// name/value pairs budgeted inside it, otherwise an over-budget declared
    /// length on the window itself would be cloned in full before that inner budget got a chance
    /// to run. Strips the real (empty, single-byte) trailing window off a legitimately-encoded
    /// entry and replaces it with an over-budget declared length and no body.
    #[test]
    fn consent_entry_decode_rejects_over_budget_consent_extensions_outer_window_before_allocation()
    {
        let e = ConsentEntry {
            operation: ConsentOperation::Request,
            requester_uri: "mimi://a.example/u/alice".to_string(),
            target_uri: "mimi://b.example/u/bob".to_string(),
            room_uri: None,
            client_key_packages: Vec::new(),
            consent_extensions: Vec::new(),
        };
        let mut bytes = encode_consent_entry(&e).unwrap();
        bytes.pop(); // the real (empty) consent_extensions window is one 0x00 length byte
        tls_codec::vlen::write_length(&mut bytes, MAX_RUN_AGGREGATE_BYTES + 1).unwrap();
        let err = decode_consent_entry(&bytes, crate::test_fixtures::ONLY_AES).expect_err(
            "an over-budget consent_extensions declared length must be rejected before allocation",
        );
        assert!(matches!(err, WireError::RunBudgetExceeded { .. }));
    }

    /// The test above only proves the outer `consent_extensions` window is
    /// rejected when its own declared length exceeds the budget - it says nothing about an outer
    /// window that is within budget but contains one inner name/value pair whose own declared
    /// length overshoots what is left of that outer window. `decode_consent_extensions` already
    /// bounds each name/value pair individually, so this proves that per-element
    /// bounding actually closes the class here too, the same shape as the nested-overshoot proofs
    /// for `invalidProposals`/`added`/`participants` elsewhere in this crate.
    #[test]
    fn consent_entry_decode_rejects_consent_extensions_inner_name_that_overshoots_an_in_budget_outer_window(
    ) {
        let e = ConsentEntry {
            operation: ConsentOperation::Request,
            requester_uri: "mimi://a.example/u/alice".to_string(),
            target_uri: "mimi://b.example/u/bob".to_string(),
            room_uri: None,
            client_key_packages: Vec::new(),
            consent_extensions: Vec::new(),
        };
        let mut bytes = encode_consent_entry(&e).unwrap();
        bytes.pop(); // the real (empty) consent_extensions window is one 0x00 length byte

        let mut name_prefix = Vec::new();
        tls_codec::vlen::write_length(&mut name_prefix, 4096).unwrap();
        assert_eq!(name_prefix.len(), 2, "this proof needs a full 2-byte inner prefix, not a 1-byte one the outer window would truncate before it can be read");

        // Outer window: exactly 2 bytes, well within MAX_RUN_AGGREGATE_BYTES.
        tls_codec::vlen::write_length(&mut bytes, name_prefix.len()).unwrap();
        bytes.extend_from_slice(&name_prefix); // the full inner name prefix, zero payload bytes for it

        let err = decode_consent_entry(&bytes, crate::test_fixtures::ONLY_AES).expect_err(
            "an inner name prefix overshooting an in-budget outer window must be rejected, not panic",
        );
        assert!(matches!(err, WireError::Codec { .. }));
    }

    // ---- RunBudget - the shared element-count + aggregate-byte guard ----

    #[test]
    fn run_budget_rejects_element_count_overflow() {
        let mut budget = RunBudget::new();
        for _ in 0..MAX_RUN_ELEMENTS {
            budget.record("test", 1).expect("within the element budget");
        }
        let err = budget
            .record("test", 1)
            .expect_err("the element after the budget must be rejected");
        assert!(matches!(err, WireError::RunBudgetExceeded { .. }));
    }

    #[test]
    fn run_budget_rejects_aggregate_byte_overflow() {
        // Two elements, each under the count cap, whose combined size exceeds the aggregate cap -
        // proves the byte budget fires independently of the element-count budget.
        let mut budget = RunBudget::new();
        budget
            .record("test", MAX_RUN_AGGREGATE_BYTES)
            .expect("exactly at the aggregate budget");
        let err = budget
            .record("test", 1)
            .expect_err("one more byte must exceed the aggregate budget");
        assert!(matches!(err, WireError::RunBudgetExceeded { .. }));
    }

    /// The decisive proof that `bounded_run_input` rejects an over-budget
    /// declared length before any body allocation - a length prefix declaring more than the
    /// budget allows, with zero body bytes following it at all. `bounded_run_input` rejects on
    /// the declared value during the prefix read itself, before it ever tries to slice out a
    /// body.
    ///
    /// `VLBytes::tls_deserialize_bytes` on the same bytes also fails on this path, with
    /// `DecodingError`, not `EndOfStream` (verified directly against the vendored source,
    /// `quic_vec.rs`: the crate's own `remainder.get(..length).ok_or(Error::EndOfStream)` result
    /// is discarded on the short-read path and replaced with a `DecodingError`). That call is not
    /// exercised here: on a zero-body short read, `quic_vec.rs`'s short-read branch runs a
    /// `debug_assert_eq!` before constructing that `DecodingError`, which panics under
    /// `cargo test` (debug_assertions on, matching CI) though not under `--release`. Asserting the
    /// raw call's return value would couple this test's pass/fail to tls_codec's own debug-vs-
    /// release behavior on a path this test isn't about.
    #[test]
    fn bounded_run_input_rejects_before_any_body_bytes_exist() {
        let declared = MAX_RUN_AGGREGATE_BYTES + 1;
        let mut prefix_only = Vec::new();
        tls_codec::vlen::write_length(&mut prefix_only, declared).unwrap();
        // No body bytes appended - proves the reject comes from the prefix alone.
        let err = bounded_run_input(&prefix_only, "test", MAX_RUN_AGGREGATE_BYTES)
            .expect_err("a declared length past the budget must be rejected from the prefix alone");
        assert!(matches!(err, WireError::RunBudgetExceeded { .. }));
    }

    /// `bounded_run_input` must fail closed, never panic, when a declared length
    /// is under the budget but larger than the bytes actually available - the truncation itself
    /// (`bytes.get(..total)`) has to be a checked bound, not a panicking index. This is the
    /// non-budget short-read case `bounded_run_input_rejects_before_any_body_bytes_exist` above
    /// does not cover.
    #[test]
    fn bounded_run_input_rejects_declared_length_larger_than_available_bytes() {
        let mut input = Vec::new();
        tls_codec::vlen::write_length(&mut input, 100).unwrap();
        input.extend_from_slice(&[0u8; 10]); // far fewer than the declared 100 bytes
        let err = bounded_run_input(&input, "test", MAX_RUN_AGGREGATE_BYTES)
            .expect_err("a declared length past the available bytes must be rejected, not panic");
        assert!(matches!(err, WireError::Codec { .. }));
    }

    /// `read_declared_length` rejects the QUIC varint's 8-byte/62-bit wire form
    /// (top two bits `11`) itself, before calling into `tls_codec` at all. `budget_limit` here is
    /// `usize::MAX` specifically to prove the rejection is this crate's own upfront check, not the
    /// ordinary budget comparison (which `tls_codec::vlen::read_length` would need to run first,
    /// and - unpatched - panics under `cargo test` on this exact byte via a `debug_assert_eq!`
    /// immediately before its own correct `Err` return, `quic_vec.rs`'s `calculate_length`).
    #[test]
    fn bounded_run_input_rejects_the_8_byte_varint_form_before_calling_tls_codec() {
        let mut input = vec![0xC0u8]; // top bits 11 -> declares the 8-byte/62-bit form
        input.extend_from_slice(&[0u8; 7]); // the rest of that form's length field, value irrelevant
        let err = bounded_run_input(&input, "test", usize::MAX)
            .expect_err("the 8-byte varint form must be rejected outright");
        assert!(matches!(err, WireError::Codec { .. }));
    }

    /// The same rejection, exercised through a real public decode function rather
    /// than `bounded_run_input` in isolation - `decode_consent_entry`'s `requesterUri` is the
    /// first length-prefixed field any peer-supplied `ConsentEntry` reaches. Before this
    /// fix, this panicked under `cargo test` (silently passed under `--release`, the same
    /// release-masks-debug-panics gap closed for the short-read case).
    #[test]
    fn consent_entry_decode_rejects_the_8_byte_varint_form_on_requester_uri() {
        let mut bytes = vec![u8::from(ConsentOperation::Request)];
        bytes.push(0xC0);
        bytes.extend_from_slice(&[0u8; 20]);
        let err = decode_consent_entry(&bytes, crate::test_fixtures::ONLY_AES)
            .expect_err("the 8-byte varint form on requesterUri must be rejected, not panic");
        assert!(matches!(err, WireError::Codec { .. }));
    }

    /// The decisive proof of the truncation itself, not just the budget check -
    /// a declared length at the budget boundary is accepted, the returned bounded slice covers
    /// the prefix plus that many payload bytes (nothing more), and the returned remainder is
    /// only what follows the declared window, not the whole untruncated input.
    #[test]
    fn bounded_run_input_bounds_the_slice_to_exactly_the_declared_window() {
        let mut input = Vec::new();
        tls_codec::vlen::write_length(&mut input, MAX_RUN_AGGREGATE_BYTES).unwrap();
        let prefix_len = input.len();
        input.extend(std::iter::repeat_n(0u8, MAX_RUN_AGGREGATE_BYTES));
        input.extend_from_slice(b"trailing-not-in-window");
        let (bounded, remainder) = bounded_run_input(&input, "test", MAX_RUN_AGGREGATE_BYTES)
            .expect("a declared length exactly at budget must be accepted");
        assert_eq!(bounded.len(), prefix_len + MAX_RUN_AGGREGATE_BYTES);
        assert_eq!(remainder, b"trailing-not-in-window");
    }

    #[test]
    fn consent_extensions_decode_rejects_element_count_overflow() {
        // MAX_RUN_ELEMENTS + 1 distinct-id, zero-data entries - cheap to construct (no crypto),
        // exercises the budget through the real decode path, not just the RunBudget unit itself.
        let entries: Vec<(u16, Vec<u8>)> = (0..=MAX_RUN_ELEMENTS as u16)
            .map(|i| (i, Vec::new()))
            .collect();
        let window = encode_consent_extensions(&entries).unwrap();
        let err = decode_consent_extensions(&window)
            .expect_err("a run past the element-count budget must be rejected");
        assert!(matches!(err, WireError::RunBudgetExceeded { .. }));
    }

    #[test]
    fn consent_extensions_decode_rejects_aggregate_byte_overflow() {
        // Two entries, EACH individually under the aggregate-byte budget, whose combined size
        // exceeds it - the "few huge elements" attack shape the element-count cap alone misses.
        let entries: Vec<(u16, Vec<u8>)> = vec![
            (1, vec![0u8; MAX_RUN_AGGREGATE_BYTES - 2]),
            (2, vec![0u8; 10]),
        ];
        let window = encode_consent_extensions(&entries).unwrap();
        let err = decode_consent_extensions(&window)
            .expect_err("a run past the aggregate-byte budget must be rejected");
        assert!(matches!(err, WireError::RunBudgetExceeded { .. }));
    }

    // ---- SubmitMessageResponse: hand-constructed byte-level KAT ----
    #[test]
    fn submit_response_kat_accepted() {
        let r = SubmitMessageResponse::Accepted {
            accepted_timestamp: 0x0102030405060708,
            frank: None,
        };
        let encoded = r.encode();
        // mls10(01) accepted(00) u64 BE(0102030405060708) optional-Frank-absent(00)
        let want = unhex("0100010203040506070800");
        assert_eq!(tohex(&encoded), tohex(&want));
        assert_eq!(SubmitMessageResponse::decode(&encoded).unwrap(), r);
    }

    #[test]
    fn submit_response_kat_accepted_rejects_missing_frank_tag() {
        // Note: the draft's optional<T> presence tag is mandatory even when the
        // value is absent -- a decoder MUST NOT accept a response that omits it.
        let short = unhex("01000102030405060708"); // no trailing frank tag
        assert!(SubmitMessageResponse::decode(&short).is_err());
    }

    #[test]
    fn submit_response_kat_accepted_rejects_trailing_after_frank_tag() {
        let with_trailing = unhex("0100010203040506070800ff");
        assert!(SubmitMessageResponse::decode(&with_trailing).is_err());
    }

    #[test]
    fn submit_response_kat_not_allowed() {
        let r = SubmitMessageResponse::NotAllowed;
        let encoded = r.encode();
        assert_eq!(tohex(&encoded), "0101");
        assert_eq!(SubmitMessageResponse::decode(&encoded).unwrap(), r);
    }

    #[test]
    fn submit_response_kat_epoch_too_old() {
        let r = SubmitMessageResponse::EpochTooOld { current_epoch: 42 };
        let encoded = r.encode();
        let want = unhex("0102000000000000002a"); // mls10(01) epochTooOld(02) u64 BE 42
        assert_eq!(tohex(&encoded), tohex(&want));
        assert_eq!(SubmitMessageResponse::decode(&encoded).unwrap(), r);
    }

    #[test]
    fn submit_response_decode_rejects_unsupported_protocol() {
        let bytes = unhex("02000000000000000000");
        assert!(matches!(
            SubmitMessageResponse::decode(&bytes),
            Err(WireError::UnsupportedProtocol(2))
        ));
    }

    // ---- SubmitMessageRequest: round-trip against a real openmls application message. Builds a
    // single-member group and a real PrivateMessage via `create_message`, the same construction
    // gate.rs's own tests use for Welcome, applied here to prove the framing finds the MLS message's
    // self-described end boundary before the following IdentifierUri. ----
    use openmls::group::{MlsGroup, MlsGroupCreateConfig};
    use openmls::prelude::OpenMlsCrypto;
    use openmls::prelude::{Ciphersuite, CredentialWithKey, KeyPackage, Lifetime};
    use openmls::{
        ciphersuite::signature::SignaturePublicKey, credentials::BasicCredential,
        prelude::Extensions,
    };
    use openmls_rust_crypto::OpenMlsRustCrypto;
    use openmls_traits::signatures::{Signer, SignerError};
    use openmls_traits::OpenMlsProvider;

    struct TestSigner {
        key: Vec<u8>,
        scheme: openmls::prelude::SignatureScheme,
    }
    impl Signer for TestSigner {
        fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
            OpenMlsRustCrypto::default()
                .crypto()
                .sign(self.scheme, payload, &self.key)
                .map_err(|_| SignerError::SigningError)
        }
        fn signature_scheme(&self) -> openmls::prelude::SignatureScheme {
            self.scheme
        }
    }

    fn real_application_message() -> (MlsMessageOut, Vec<u8>, u64) {
        let provider = OpenMlsRustCrypto::default();
        let suite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
        let scheme = openmls::prelude::SignatureScheme::ED25519;
        let (priv_b, pub_b) = provider.crypto().signature_key_gen(scheme).unwrap();
        let pk = SignaturePublicKey::try_from(pub_b).unwrap();
        let cwk = CredentialWithKey {
            credential: BasicCredential::new(b"alice".to_vec()).into(),
            signature_key: pk,
        };
        let signer = TestSigner {
            key: priv_b,
            scheme,
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let lifetime: Lifetime = serde_json::from_value(serde_json::json!({
            "not_before": now.saturating_sub(3600),
            "not_after": now + 60 * 60 * 24 * 84,
        }))
        .unwrap();
        // group creator's own KeyPackage isn't needed to found a group (MlsGroup::new self-founds).
        let _ = KeyPackage::builder()
            .key_package_extensions(Extensions::empty())
            .key_package_lifetime(lifetime)
            .build(suite, &provider, &signer, cwk.clone());
        let cfg = MlsGroupCreateConfig::builder().ciphersuite(suite).build();
        let mut group = MlsGroup::new(&provider, &signer, &cfg, cwk).unwrap();
        group
            .propose_self_update(
                &provider,
                &signer,
                openmls::treesync::LeafNodeParameters::default(),
            )
            .unwrap();
        let (_commit, _welcome, _group_info) = group
            .commit_to_pending_proposals(&provider, &signer)
            .unwrap();
        group.merge_pending_commit(&provider).unwrap();
        let group_id = group.group_id().as_slice().to_vec();
        let epoch = group.epoch().as_u64();
        let message = group
            .create_message(&provider, &signer, b"hello mimi wire test")
            .unwrap();
        (message, group_id, epoch)
    }

    #[test]
    fn submit_message_request_round_trip_with_real_mls_message() {
        let (msg, _, _) = real_application_message();
        let req = SubmitMessageRequest::from_mls_message(&msg, "mimi://a.example/u/alice").unwrap();
        let encoded = req.encode().unwrap();
        let decoded = SubmitMessageRequest::decode(&encoded).unwrap();
        assert_eq!(decoded.protocol, PROTOCOL_MLS10);
        assert_eq!(
            decoded.sending_uri,
            IdentifierUri("mimi://a.example/u/alice".to_string())
        );
        assert_eq!(
            decoded.app_message,
            msg.tls_serialize_detached().unwrap(),
            "the MLS envelope must round-trip byte-identical"
        );
    }

    #[test]
    fn submit_message_request_decode_rejects_trailing_bytes_after_uri() {
        let (msg, _, _) = real_application_message();
        let req = SubmitMessageRequest::from_mls_message(&msg, "mimi://a.example/u/alice").unwrap();
        let mut encoded = req.encode().unwrap();
        encoded.push(0xEE);
        assert!(matches!(
            SubmitMessageRequest::decode(&encoded),
            Err(WireError::Trailing { .. })
        ));
    }

    #[test]
    fn submit_message_request_decode_rejects_garbage_mls_bytes() {
        let bytes = [&[PROTOCOL_MLS10][..], &[0xFF; 32]].concat();
        assert!(matches!(
            SubmitMessageRequest::decode(&bytes),
            Err(WireError::MlsMessage(_))
        ));
    }

    #[test]
    fn outer_header_inspection_reads_ciphertext_without_a_key_or_plaintext() {
        let (msg, group_id, epoch) = real_application_message();
        let mut ciphertext = msg.tls_serialize_detached().unwrap();
        *ciphertext.last_mut().unwrap() ^= 0x80;

        assert_eq!(
            inspect_mls_outer_header(&ciphertext).unwrap(),
            MlsOuterHeader { group_id, epoch },
            "the outer header remains readable when the sealed body is changed"
        );
    }

    #[test]
    fn outer_header_inspection_refuses_a_malformed_envelope() {
        assert!(matches!(
            inspect_mls_outer_header(&[0xff; 32]),
            Err(WireError::MlsMessage(_)) | Err(WireError::Codec { .. })
        ));
    }

    #[test]
    fn submit_message_request_decode_does_not_panic_on_malformed_app_message() {
        // submitMessage is the live, peer-facing endpoint (§5.4) -- the most exposed of this
        // file's MLSMessage parse sites. Reaches the catch_unwind-guarded
        // MlsMessageIn::tls_deserialize call over a wider set of malformed payloads than
        // `_rejects_garbage_mls_bytes` above. Proves fail-closed: every payload returns Err, the
        // test process doesn't crash even if one happens to trip tls_codec's internal panic.
        let garbage_bodies: [&[u8]; 4] = [
            b"",
            b"\x00",
            b"not an mls object at all",
            &[0x00, 0x01, 0x02, 0x03, 0x04],
        ];
        for body in garbage_bodies {
            let bytes = [&[PROTOCOL_MLS10][..], body].concat();
            assert!(
                SubmitMessageRequest::decode(&bytes).is_err(),
                "malformed app_message bytes must be rejected, not panic: {body:?}"
            );
        }
    }

    // ---- KeyMaterialRequest/Response ----

    #[test]
    fn key_material_request_round_trip() {
        let req = KeyMaterialRequest::minimal("mimi://a.example/u/alice", "mimi://b.example/u/bob")
            .unwrap();
        let encoded = req.encode().unwrap();
        let decoded = KeyMaterialRequest::decode(&encoded).unwrap();
        assert_eq!(decoded.protocol, PROTOCOL_MLS10);
        assert_eq!(
            decoded.requesting_user,
            IdentifierUri("mimi://a.example/u/alice".to_string())
        );
        assert_eq!(
            decoded.target_user,
            IdentifierUri("mimi://b.example/u/bob".to_string())
        );
        assert_eq!(decoded.room_id, IdentifierUri(String::new()));
        assert_eq!(
            decoded.acceptable_ciphersuites,
            vec![Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519]
        );
    }

    /// `RequiredCapabilitiesExtension::tls_deserialize_bytes` panics on a
    /// length-prefix byte selecting the QUIC varint's 8-byte form (probed directly against this
    /// crate's own vendored openmls/tls_codec) - the identical `debug_assert_eq!`-before-`Err` bug
    /// `read_declared_length` closes for this crate's own reads, reached here through an opaque
    /// openmls type this crate does not control the internals of. `catch_unwind` closes it the
    /// same way this file already closes it for `KeyPackageIn`/`MlsMessageIn`.
    #[test]
    fn key_material_request_decode_rejects_the_8_byte_varint_form_in_required_capabilities() {
        let mut bytes = vec![PROTOCOL_MLS10];
        for uri in ["mimi://a.example/u/alice", "mimi://b.example/u/bob", ""] {
            VLBytes::new(uri.as_bytes().to_vec())
                .tls_serialize(&mut bytes)
                .unwrap();
        }
        Vec::<Ciphersuite>::new().tls_serialize(&mut bytes).unwrap(); // empty acceptableCiphersuites
        bytes.push(0xC0); // requiredCapabilities: 8-byte varint form selector
        bytes.extend_from_slice(&[0u8; 7]);

        let err = KeyMaterialRequest::decode(&bytes).expect_err(
            "the 8-byte varint form in requiredCapabilities must be rejected, not panic",
        );
        assert!(matches!(err, WireError::Codec { .. }));
    }

    #[test]
    fn key_material_request_decode_rejects_trailing_bytes() {
        let req = KeyMaterialRequest::minimal("mimi://a.example/u/alice", "mimi://b.example/u/bob")
            .unwrap();
        let mut encoded = req.encode().unwrap();
        encoded.push(0xEE);
        assert!(matches!(
            KeyMaterialRequest::decode(&encoded),
            Err(WireError::Trailing { .. })
        ));
    }

    /// Same class as the `requiredCapabilities` test above, for
    /// `requesterCredential` (`Credential`) - a second opaque openmls type this crate wraps in
    /// `catch_unwind` for the same reason.
    #[test]
    fn key_material_request_decode_rejects_the_8_byte_varint_form_in_requester_credential() {
        let mut bytes = vec![PROTOCOL_MLS10];
        for uri in ["mimi://a.example/u/alice", "mimi://b.example/u/bob", ""] {
            VLBytes::new(uri.as_bytes().to_vec())
                .tls_serialize(&mut bytes)
                .unwrap();
        }
        Vec::<Ciphersuite>::new().tls_serialize(&mut bytes).unwrap();
        RequiredCapabilitiesExtension::default()
            .tls_serialize(&mut bytes)
            .unwrap();
        VLBytes::new(Vec::new())
            .tls_serialize(&mut bytes) // requesterSignatureKey: empty, valid
            .unwrap();
        // Credential { credential_type: u16; serialized_credential_content: VLBytes }: the u16
        // leads, so the varint form selector has to sit in serialized_credential_content's own
        // length prefix, not the first byte of the field.
        bytes.extend_from_slice(&0u16.to_be_bytes()); // credential_type, value irrelevant
        bytes.push(0xC0); // serialized_credential_content: 8-byte varint form selector
        bytes.extend_from_slice(&[0u8; 7]);

        let err = KeyMaterialRequest::decode(&bytes).expect_err(
            "the 8-byte varint form in requesterCredential must be rejected, not panic",
        );
        assert!(matches!(err, WireError::Codec { .. }));
    }

    /// Proves `requesterSignatureKey` (`SignaturePublicKey`) is closed by
    /// `bounded_run_input` the same way a scalar `VLBytes` field is - no `catch_unwind` needed
    /// here, unlike `requiredCapabilities`/`requesterCredential` above, because
    /// `SignaturePublicKey` wraps a single `VLBytes` and this crate bounds the input externally
    /// before ever calling its decode.
    #[test]
    fn key_material_request_decode_rejects_the_8_byte_varint_form_in_signature_key() {
        let mut bytes = vec![PROTOCOL_MLS10];
        for uri in ["mimi://a.example/u/alice", "mimi://b.example/u/bob", ""] {
            VLBytes::new(uri.as_bytes().to_vec())
                .tls_serialize(&mut bytes)
                .unwrap();
        }
        Vec::<Ciphersuite>::new().tls_serialize(&mut bytes).unwrap();
        RequiredCapabilitiesExtension::default()
            .tls_serialize(&mut bytes)
            .unwrap();
        bytes.push(0xC0); // requesterSignatureKey: 8-byte varint form selector
        bytes.extend_from_slice(&[0u8; 7]);

        let err = KeyMaterialRequest::decode(&bytes).expect_err(
            "the 8-byte varint form in requesterSignatureKey must be rejected, not panic",
        );
        assert!(matches!(err, WireError::Codec { .. }));
    }

    /// `KeyMaterialRequest::decode` is live from `mimihubd`'s `/keyMaterial` HTTP
    /// handler - proves the pre-check is actually wired into the real decoder, not just tested in
    /// isolation on `bounded_run_input`. Hand-built prefix (protocol + 3 URIs, matching what
    /// `decode` expects) plus an over-budget acceptableCiphersuites declared length with NO body
    /// following - the reject must happen before `decode` would need that body at all.
    #[test]
    fn key_material_request_decode_rejects_over_budget_ciphersuites_declared_length() {
        let mut bytes = vec![PROTOCOL_MLS10];
        IdentifierUri("mimi://a.example/u/alice".to_string())
            .to_vlbytes()
            .tls_serialize(&mut bytes)
            .unwrap();
        IdentifierUri("mimi://b.example/u/bob".to_string())
            .to_vlbytes()
            .tls_serialize(&mut bytes)
            .unwrap();
        IdentifierUri(String::new())
            .to_vlbytes()
            .tls_serialize(&mut bytes)
            .unwrap();
        tls_codec::vlen::write_length(&mut bytes, MAX_RUN_AGGREGATE_BYTES + 1).unwrap();
        let err = KeyMaterialRequest::decode(&bytes)
            .expect_err("an over-budget declared ciphersuites length must be rejected");
        assert!(matches!(err, WireError::RunBudgetExceeded { .. }));
    }

    #[test]
    fn key_material_response_exhausted_kat() {
        let r = KeyMaterialResponse::Exhausted {
            user_uri: IdentifierUri("mimi://b.example/u/bob".to_string()),
        };
        let encoded = r.encode().unwrap();
        // protocol(01) userStatus=partialSuccess(01) userUri(<V> len=22 + 22B)
        // clients<V>: outer len = 1(clientStatus)+1(clientUri len)+22(clientUri bytes) = 24
        let mut want = vec![0x01u8, 0x01];
        want.push(22);
        want.extend_from_slice(b"mimi://b.example/u/bob");
        want.push(24); // clients<V> byte length
        want.push(0x01); // clientStatus = keyMaterialExhausted
        want.push(22);
        want.extend_from_slice(b"mimi://b.example/u/bob");
        assert_eq!(tohex(&encoded), tohex(&want), "hand-computed KAT mismatch");
        assert_eq!(
            KeyMaterialResponse::decode(&encoded, crate::test_fixtures::ONLY_AES).unwrap(),
            r
        );
    }

    #[test]
    fn key_material_response_success_round_trip_with_real_keypackage() {
        use openmls::credentials::{BasicCredential, CredentialWithKey};
        use openmls::prelude::{Extensions, KeyPackage, Lifetime, OpenMlsCrypto, SignatureScheme};
        use openmls_rust_crypto::OpenMlsRustCrypto;
        use openmls_traits::signatures::{Signer, SignerError};
        use openmls_traits::OpenMlsProvider;

        struct S {
            key: Vec<u8>,
            scheme: SignatureScheme,
        }
        impl Signer for S {
            fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
                OpenMlsRustCrypto::default()
                    .crypto()
                    .sign(self.scheme, payload, &self.key)
                    .map_err(|_| SignerError::SigningError)
            }
            fn signature_scheme(&self) -> SignatureScheme {
                self.scheme
            }
        }

        let provider = OpenMlsRustCrypto::default();
        let suite = openmls::prelude::Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
        let scheme = SignatureScheme::ED25519;
        let (priv_b, pub_b) = provider.crypto().signature_key_gen(scheme).unwrap();
        let pk = SignaturePublicKey::try_from(pub_b).unwrap();
        let cwk = CredentialWithKey {
            credential: BasicCredential::new(b"bob".to_vec()).into(),
            signature_key: pk,
        };
        let signer = S {
            key: priv_b,
            scheme,
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let lifetime: Lifetime = serde_json::from_value(serde_json::json!({
            "not_before": now.saturating_sub(3600),
            "not_after": now + 60 * 60 * 24 * 84,
        }))
        .unwrap();
        let kpb = KeyPackage::builder()
            .key_package_extensions(Extensions::empty())
            .key_package_lifetime(lifetime)
            .build(suite, &provider, &signer, cwk)
            .unwrap();
        let kp_bytes = kpb.key_package().tls_serialize_detached().unwrap();

        let r = KeyMaterialResponse::Success {
            user_uri: IdentifierUri("mimi://b.example/u/bob".to_string()),
            key_package: kp_bytes.clone(),
        };
        let encoded = r.encode().unwrap();
        let decoded =
            KeyMaterialResponse::decode(&encoded, crate::test_fixtures::ONLY_AES).unwrap();
        match decoded {
            KeyMaterialResponse::Success {
                user_uri,
                key_package,
            } => {
                assert_eq!(
                    user_uri,
                    IdentifierUri("mimi://b.example/u/bob".to_string())
                );
                assert_eq!(
                    key_package, kp_bytes,
                    "the KeyPackage must round-trip byte-identical"
                );
            }
            other => panic!("expected Success, got {other:?}"),
        }
    }

    /// A wire-valid `KeyMaterialResponse::Success` carrying a foreign-suite (non-0x0001)
    /// KeyPackage must be rejected by `decode()` itself - the accept-gate runs on the receive
    /// path, not left to whichever caller eventually calls `add_member` on the returned bytes.
    /// The suite here is one the gate is asked not to accept, constructed to prove the gate
    /// fires, never a production path.
    #[test]
    fn key_material_response_decode_rejects_foreign_suite_keypackage() {
        use openmls::credentials::{BasicCredential, CredentialWithKey};
        use openmls::prelude::{Extensions, KeyPackage, Lifetime, OpenMlsCrypto, SignatureScheme};
        use openmls_rust_crypto::OpenMlsRustCrypto;
        use openmls_traits::signatures::{Signer, SignerError};
        use openmls_traits::OpenMlsProvider;

        struct S {
            key: Vec<u8>,
            scheme: SignatureScheme,
        }
        impl Signer for S {
            fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
                OpenMlsRustCrypto::default()
                    .crypto()
                    .sign(self.scheme, payload, &self.key)
                    .map_err(|_| SignerError::SigningError)
            }
            fn signature_scheme(&self) -> SignatureScheme {
                self.scheme
            }
        }

        let provider = OpenMlsRustCrypto::default();
        // A suite the gate is asked not to accept.
        let suite =
            openmls::prelude::Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;
        let scheme = SignatureScheme::ED25519;
        let (priv_b, pub_b) = provider.crypto().signature_key_gen(scheme).unwrap();
        let pk = SignaturePublicKey::try_from(pub_b).unwrap();
        let cwk = CredentialWithKey {
            credential: BasicCredential::new(b"eve".to_vec()).into(),
            signature_key: pk,
        };
        let signer = S {
            key: priv_b,
            scheme,
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let lifetime: Lifetime = serde_json::from_value(serde_json::json!({
            "not_before": now.saturating_sub(3600),
            "not_after": now + 60 * 60 * 24 * 84,
        }))
        .unwrap();
        let kpb = KeyPackage::builder()
            .key_package_extensions(Extensions::empty())
            .key_package_lifetime(lifetime)
            .build(suite, &provider, &signer, cwk)
            .unwrap();
        let kp_bytes = kpb.key_package().tls_serialize_detached().unwrap();

        let r = KeyMaterialResponse::Success {
            user_uri: IdentifierUri("mimi://b.example/u/eve".to_string()),
            key_package: kp_bytes,
        };
        let encoded = r.encode().unwrap();
        let err = KeyMaterialResponse::decode(&encoded, crate::test_fixtures::ONLY_AES)
            .expect_err("a 0x0003 KeyPackage must never decode as Success");
        assert!(
            matches!(err, WireError::CiphersuiteGate(_)),
            "expected the ciphersuite accept-gate to reject it, got: {err:?}"
        );
    }

    #[test]
    fn key_material_response_decode_rejects_garbage() {
        let bytes = unhex("01ff0000");
        assert!(KeyMaterialResponse::decode(&bytes, crate::test_fixtures::ONLY_AES).is_err());
    }

    #[test]
    fn key_material_response_decode_does_not_panic_on_malformed_keypackage() {
        // Reaches the catch_unwind-guarded KeyPackageIn::tls_deserialize_bytes call in the
        // Success branch (past the earlier enum/VLBytes framing `_rejects_garbage` above
        // exercises) by building well-formed wire framing around a malformed `keyPackage` field.
        // Proves fail-closed: every payload returns Err, the test process doesn't crash even if
        // one happens to trip tls_codec's internal panic.
        let garbage_payloads: [&[u8]; 4] = [
            b"",
            b"\x00",
            &[0xff; 64],
            &[0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07],
        ];
        for bad in garbage_payloads {
            let r = KeyMaterialResponse::Success {
                user_uri: IdentifierUri("mimi://b.example/u/bob".to_string()),
                key_package: bad.to_vec(),
            };
            let encoded = r.encode().unwrap();
            assert!(
                KeyMaterialResponse::decode(&encoded, crate::test_fixtures::ONLY_AES).is_err(),
                "malformed keyPackage bytes must be rejected, not panic: {bad:?}"
            );
        }
    }

    /// `clients<V>` needs its own pre-check like every other peer-controlled run in this
    /// module - not the nested-overshoot class (it is a single `VLBytes`
    /// clone, not a `Vec<T>` blanket-impl run of elements, so its own declared length already
    /// bounds its own clone), but without a dedicated check on this site: an
    /// over-budget declared length here would be cloned in full before the "exactly one client"
    /// check downstream ever ran. Proves the fix the same way the original
    /// `bounded_run_input_rejects_before_any_body_bytes_exist` proof does - reject on the
    /// declared value alone, with no body bytes present to clone.
    #[test]
    fn key_material_response_decode_rejects_over_budget_clients_declared_length_before_allocation()
    {
        let mut bytes = vec![PROTOCOL_MLS10, KeyMaterialUserCode::Success.to_u8()];
        IdentifierUri("mimi://b.example/u/bob".to_string())
            .to_vlbytes()
            .tls_serialize(&mut bytes)
            .unwrap();
        // clients<V> declares a length over the shared budget, with NO body bytes following.
        tls_codec::vlen::write_length(&mut bytes, MAX_RUN_AGGREGATE_BYTES + 1).unwrap();
        let err = KeyMaterialResponse::decode(&bytes, crate::test_fixtures::ONLY_AES).expect_err(
            "an over-budget clients declared length must be rejected before allocation",
        );
        assert!(matches!(err, WireError::RunBudgetExceeded { .. }));
    }

    // ---- HandshakeBundle / UpdateRoomResponse ----

    mod handshake_bundle_tests {
        use super::super::*;
        use openmls::ciphersuite::signature::SignaturePublicKey;
        use openmls::credentials::{BasicCredential, CredentialWithKey};
        use openmls::group::{MlsGroup, MlsGroupCreateConfig};
        use openmls::prelude::{
            Extensions, KeyPackage, KeyPackageIn, Lifetime, OpenMlsCrypto, ProtocolVersion,
            SignatureScheme,
        };
        use openmls_rust_crypto::OpenMlsRustCrypto;
        use openmls_traits::signatures::{Signer, SignerError};
        use openmls_traits::OpenMlsProvider;

        struct S {
            key: Vec<u8>,
            scheme: SignatureScheme,
        }
        impl Signer for S {
            fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
                OpenMlsRustCrypto::default()
                    .crypto()
                    .sign(self.scheme, payload, &self.key)
                    .map_err(|_| SignerError::SigningError)
            }
            fn signature_scheme(&self) -> SignatureScheme {
                self.scheme
            }
        }

        fn ident(user: &str, provider: &OpenMlsRustCrypto) -> (Vec<u8>, S, CredentialWithKey) {
            let scheme = SignatureScheme::ED25519;
            let (priv_b, pub_b) = provider.crypto().signature_key_gen(scheme).unwrap();
            let pk = SignaturePublicKey::try_from(pub_b).unwrap();
            let cwk = CredentialWithKey {
                credential: BasicCredential::new(user.as_bytes().to_vec()).into(),
                signature_key: pk,
            };
            let signer = S {
                key: priv_b,
                scheme,
            };
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let lifetime: Lifetime = serde_json::from_value(serde_json::json!({
                "not_before": now.saturating_sub(3600),
                "not_after": now + 60 * 60 * 24 * 84,
            }))
            .unwrap();
            let suite = openmls::prelude::Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
            let kpb = KeyPackage::builder()
                .key_package_extensions(Extensions::empty())
                .key_package_lifetime(lifetime)
                .build(suite, provider, &signer, cwk.clone())
                .unwrap();
            (
                kpb.key_package().tls_serialize_detached().unwrap(),
                signer,
                cwk,
            )
        }

        #[test]
        fn decode_does_not_panic_on_malformed_proposal_or_commit() {
            // Reaches the catch_unwind-guarded MlsMessageIn::tls_deserialize call that parses
            // `proposalOrCommit` -- the very first thing HandshakeBundle::decode does, unlike the
            // already-guarded welcome/moreProposals parses further down. Proves fail-closed: every
            // payload returns Err, the test process doesn't crash even if one happens to trip
            // tls_codec's internal panic.
            let garbage_payloads: [&[u8]; 5] = [
                b"",
                b"\x00",
                b"not an mls object at all",
                &[0xff; 64],
                &[0x00, 0x01, 0x02, 0x03, 0x04],
            ];
            for bad in garbage_payloads {
                assert!(
                    HandshakeBundle::decode(bad, crate::test_fixtures::ONLY_AES).is_err(),
                    "malformed proposalOrCommit bytes must be rejected, not panic: {bad:?}"
                );
            }
        }

        #[test]
        fn commit_round_trip_with_real_welcome_and_group_info() {
            let provider = OpenMlsRustCrypto::default();
            let suite = openmls::prelude::Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
            let (_akp, asigner, acwk) = ident("alice", &provider);
            let cfg = MlsGroupCreateConfig::builder()
                .ciphersuite(suite)
                .wire_format_policy(openmls::prelude::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
                // `Full`-representation groupInfoOption payloads are suite-gated at
                // decode (`mimi_gate_group_info`), which requires a payload that decodes as a
                // `VerifiableGroupInfo` - a placeholder byte sequence like `[0xAA, 0xBB]` is
                // indistinguishable from garbage to that gate. `use_ratchet_tree_extension`
                // is what makes `add_members` actually export one.
                .use_ratchet_tree_extension(true)
                .build();
            let mut group = MlsGroup::new(&provider, &asigner, &cfg, acwk).unwrap();
            let (bob_kp_bytes, _bsigner, _bcwk) = ident("bob", &provider);
            let mut s = bob_kp_bytes.as_slice();
            let bob_kp = KeyPackageIn::tls_deserialize(&mut s)
                .unwrap()
                .validate(provider.crypto(), ProtocolVersion::Mls10)
                .unwrap();
            let (commit, welcome, gi) = group.add_members(&provider, &asigner, &[bob_kp]).unwrap();
            let commit_bytes = commit.tls_serialize_detached().unwrap();
            let welcome_bytes = bare_welcome(&welcome);
            let gi_bytes = gi
                .expect("use_ratchet_tree_extension(true) must produce a GroupInfo")
                .tls_serialize_detached()
                .unwrap();

            let bundle = HandshakeBundle::Commit {
                proposal_or_commit: commit_bytes.clone(),
                welcome: Some(welcome_bytes.clone()),
                group_info_option: GroupInfoOption {
                    representation: GroupInfoRepresentation::Full,
                    payload: gi_bytes.clone(),
                },
                ratchet_tree_option: vec![0xCC],
            };
            let encoded = bundle.encode().unwrap();
            let decoded =
                HandshakeBundle::decode(&encoded, crate::test_fixtures::ONLY_AES).unwrap();
            match decoded {
                HandshakeBundle::Commit {
                    proposal_or_commit,
                    welcome,
                    group_info_option,
                    ratchet_tree_option,
                } => {
                    assert_eq!(
                        proposal_or_commit, commit_bytes,
                        "commit envelope round-trip"
                    );
                    assert_eq!(welcome, Some(welcome_bytes), "welcome round-trip");
                    assert_eq!(
                        group_info_option.representation,
                        GroupInfoRepresentation::Full
                    );
                    assert_eq!(group_info_option.payload, gi_bytes, "GroupInfo round-trip");
                    assert_eq!(ratchet_tree_option, vec![0xCC]);
                }
                HandshakeBundle::Proposal { .. } => panic!("expected Commit"),
            }
        }

        #[test]
        fn commit_decode_rejects_bad_welcome_tag() {
            let provider = OpenMlsRustCrypto::default();
            let suite = openmls::prelude::Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
            let (_akp, asigner, acwk) = ident("alice", &provider);
            let cfg = MlsGroupCreateConfig::builder()
                .ciphersuite(suite)
                .wire_format_policy(openmls::prelude::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
                .build();
            let mut group = MlsGroup::new(&provider, &asigner, &cfg, acwk).unwrap();
            let (bob_kp_bytes, _bsigner, _bcwk) = ident("bob", &provider);
            let mut s = bob_kp_bytes.as_slice();
            let bob_kp = KeyPackageIn::tls_deserialize(&mut s)
                .unwrap()
                .validate(provider.crypto(), ProtocolVersion::Mls10)
                .unwrap();
            let (commit, _welcome, _gi) =
                group.add_members(&provider, &asigner, &[bob_kp]).unwrap();
            let mut bytes = commit.tls_serialize_detached().unwrap();
            bytes.push(0xFF); // bad welcome-presence tag right after the commit envelope
            assert!(HandshakeBundle::decode(&bytes, crate::test_fixtures::ONLY_AES).is_err());
        }

        /// Same shape as `ident`, but lets the caller pick the ciphersuite - needed to build a
        /// self-consistent foreign-suite KeyPackage that can actually be added to a
        /// foreign-suite group (openmls requires the KeyPackage's suite to match the group's).
        fn ident_under(
            user: &str,
            provider: &OpenMlsRustCrypto,
            suite: openmls::prelude::Ciphersuite,
        ) -> (Vec<u8>, S, CredentialWithKey) {
            let scheme = SignatureScheme::ED25519;
            let (priv_b, pub_b) = provider.crypto().signature_key_gen(scheme).unwrap();
            let pk = SignaturePublicKey::try_from(pub_b).unwrap();
            let cwk = CredentialWithKey {
                credential: BasicCredential::new(user.as_bytes().to_vec()).into(),
                signature_key: pk,
            };
            let signer = S {
                key: priv_b,
                scheme,
            };
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let lifetime: Lifetime = serde_json::from_value(serde_json::json!({
                "not_before": now.saturating_sub(3600),
                "not_after": now + 60 * 60 * 24 * 84,
            }))
            .unwrap();
            let kpb = KeyPackage::builder()
                .key_package_extensions(Extensions::empty())
                .key_package_lifetime(lifetime)
                .build(suite, provider, &signer, cwk.clone())
                .unwrap();
            (
                kpb.key_package().tls_serialize_detached().unwrap(),
                signer,
                cwk,
            )
        }

        /// The bare RFC 9420 `Welcome` inside the `MLSMessage` openmls hands back: the envelope is a `version` and a
        /// `wire_format` (`mls10`, `mls_welcome`), four bytes, and the `Welcome` follows.
        fn bare_welcome(wrapped: &openmls::prelude::MlsMessageOut) -> Vec<u8> {
            let bytes = wrapped.tls_serialize_detached().unwrap();
            assert_eq!(
                bytes[..4],
                [0x00, 0x01, 0x00, 0x03],
                "an MLSMessage carrying a Welcome"
            );
            bytes[4..].to_vec()
        }

        /// `HandshakeBundle::decode`'s welcome field is a bare `Welcome`, and the suite gate fires on it before
        /// anything is decoded - the same refusal `mimi_gate_welcome` makes for a wrapped one on the `/keyMaterial` path.
        #[test]
        fn commit_decode_rejects_foreign_suite_welcome() {
            let provider = OpenMlsRustCrypto::default();
            // A suite the gate is asked not to accept.
            let suite =
                openmls::prelude::Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;
            let (_akp, asigner, acwk) = ident("alice", &provider);
            let cfg = MlsGroupCreateConfig::builder()
                .ciphersuite(suite)
                .wire_format_policy(openmls::prelude::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
                .build();
            let mut group = MlsGroup::new(&provider, &asigner, &cfg, acwk).unwrap();
            let (bob_kp_bytes, _bsigner, _bcwk) = ident_under("bob", &provider, suite);
            let mut s = bob_kp_bytes.as_slice();
            let bob_kp = KeyPackageIn::tls_deserialize(&mut s)
                .unwrap()
                .validate(provider.crypto(), ProtocolVersion::Mls10)
                .unwrap();
            let (commit, welcome, _gi) = group.add_members(&provider, &asigner, &[bob_kp]).unwrap();
            let commit_bytes = commit.tls_serialize_detached().unwrap();
            let welcome_bytes = bare_welcome(&welcome);

            let bundle = HandshakeBundle::Commit {
                proposal_or_commit: commit_bytes,
                welcome: Some(welcome_bytes),
                // Never reached: the welcome gate errors and `decode()` returns via `?` before
                // parsing these fields, so their contents don't matter for this test.
                group_info_option: GroupInfoOption {
                    representation: GroupInfoRepresentation::Partial,
                    payload: vec![],
                },
                ratchet_tree_option: vec![],
            };
            let encoded = bundle.encode().unwrap();
            let err = HandshakeBundle::decode(&encoded, crate::test_fixtures::ONLY_AES)
                .expect_err("a 0x0003 Welcome must never leave HandshakeBundle::decode as Ok");
            assert!(
                matches!(err, WireError::CiphersuiteGate(_)),
                "expected the ciphersuite accept-gate to reject it, got: {err:?}"
            );
        }

        /// `HandshakeBundle::decode`'s `Full`-representation `groupInfoOption`
        /// payload must be suite-gated too. Isolated from the welcome gate: the outer commit and
        /// welcome stay pinned-suite (0x0001) and only the groupInfoOption payload is swapped for
        /// one minted under a foreign suite from an unrelated group, so a failure here can only
        /// be attributed to the group_info gate specifically.
        #[test]
        fn commit_decode_rejects_foreign_suite_group_info() {
            let provider = OpenMlsRustCrypto::default();
            let suite = openmls::prelude::Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
            let (_akp, asigner, acwk) = ident("alice", &provider);
            let cfg = MlsGroupCreateConfig::builder()
                .ciphersuite(suite)
                .wire_format_policy(openmls::prelude::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
                .build();
            let mut group = MlsGroup::new(&provider, &asigner, &cfg, acwk).unwrap();
            let (bob_kp_bytes, _bsigner, _bcwk) = ident("bob", &provider);
            let mut s = bob_kp_bytes.as_slice();
            let bob_kp = KeyPackageIn::tls_deserialize(&mut s)
                .unwrap()
                .validate(provider.crypto(), ProtocolVersion::Mls10)
                .unwrap();
            let (commit, welcome, _gi) = group.add_members(&provider, &asigner, &[bob_kp]).unwrap();
            let commit_bytes = commit.tls_serialize_detached().unwrap();
            let welcome_bytes = bare_welcome(&welcome);

            // A separate foreign-suite group, only to mint a decodable but wrong-suite
            // GroupInfo.
            let foreign_suite =
                openmls::prelude::Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;
            let (_fakp, fasigner, facwk) = ident_under("mallory", &provider, foreign_suite);
            let foreign_cfg = MlsGroupCreateConfig::builder()
                .ciphersuite(foreign_suite)
                .use_ratchet_tree_extension(true)
                .build();
            let mut foreign_group =
                MlsGroup::new(&provider, &fasigner, &foreign_cfg, facwk).unwrap();
            let (foreign_member_kp_bytes, _fmsigner, _fmcwk) =
                ident_under("trudy", &provider, foreign_suite);
            let mut fs = foreign_member_kp_bytes.as_slice();
            let foreign_member_kp = KeyPackageIn::tls_deserialize(&mut fs)
                .unwrap()
                .validate(provider.crypto(), ProtocolVersion::Mls10)
                .unwrap();
            let (_fcommit, _fwelcome, foreign_gi) = foreign_group
                .add_members(&provider, &fasigner, &[foreign_member_kp])
                .unwrap();
            let foreign_gi_bytes = foreign_gi
                .expect("use_ratchet_tree_extension(true) must produce a GroupInfo")
                .tls_serialize_detached()
                .unwrap();

            let bundle = HandshakeBundle::Commit {
                proposal_or_commit: commit_bytes,
                welcome: Some(welcome_bytes),
                group_info_option: GroupInfoOption {
                    representation: GroupInfoRepresentation::Full,
                    payload: foreign_gi_bytes,
                },
                ratchet_tree_option: vec![],
            };
            let encoded = bundle.encode().unwrap();
            let err = HandshakeBundle::decode(&encoded, crate::test_fixtures::ONLY_AES)
                .expect_err("a 0x0003 GroupInfo must never leave HandshakeBundle::decode as Ok");
            assert!(
                matches!(err, WireError::CiphersuiteGate(_)),
                "expected the ciphersuite accept-gate to reject it, got: {err:?}"
            );
        }

        #[test]
        fn proposal_round_trip() {
            let provider = OpenMlsRustCrypto::default();
            let suite = openmls::prelude::Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
            let (_akp, asigner, acwk) = ident("alice", &provider);
            let cfg = MlsGroupCreateConfig::builder()
                .ciphersuite(suite)
                .wire_format_policy(openmls::prelude::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
                .build();
            let mut group = MlsGroup::new(&provider, &asigner, &cfg, acwk).unwrap();
            let (proposal_msg, _proposal_ref) = group
                .propose_self_update(
                    &provider,
                    &asigner,
                    openmls::treesync::LeafNodeParameters::default(),
                )
                .unwrap();
            let proposal_bytes = proposal_msg.tls_serialize_detached().unwrap();
            // Note: `moreProposals<V>` requires each element to be a real,
            // self-delimiting MLSMessage -- two more real self-update proposals, not placeholder
            // bytes (a placeholder silently passed the old per-element-length-prefixed decoder).
            let (more_1, _) = group
                .propose_self_update(
                    &provider,
                    &asigner,
                    openmls::treesync::LeafNodeParameters::default(),
                )
                .unwrap();
            let (more_2, _) = group
                .propose_self_update(
                    &provider,
                    &asigner,
                    openmls::treesync::LeafNodeParameters::default(),
                )
                .unwrap();
            let more_proposals_expected = vec![
                more_1.tls_serialize_detached().unwrap(),
                more_2.tls_serialize_detached().unwrap(),
            ];

            let bundle = HandshakeBundle::Proposal {
                proposal_or_commit: proposal_bytes.clone(),
                more_proposals: more_proposals_expected.clone(),
            };
            let encoded = bundle.encode().unwrap();
            let decoded =
                HandshakeBundle::decode(&encoded, crate::test_fixtures::ONLY_AES).unwrap();
            match decoded {
                HandshakeBundle::Proposal {
                    proposal_or_commit,
                    more_proposals,
                } => {
                    assert_eq!(proposal_or_commit, proposal_bytes);
                    assert_eq!(more_proposals, more_proposals_expected);
                }
                HandshakeBundle::Commit { .. } => panic!("expected Proposal"),
            }
        }

        #[test]
        fn decode_rejects_non_handshake_mls_message() {
            let provider = OpenMlsRustCrypto::default();
            let suite = openmls::prelude::Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
            let (_akp, asigner, acwk) = ident("alice", &provider);
            let cfg = MlsGroupCreateConfig::builder()
                .ciphersuite(suite)
                .wire_format_policy(openmls::prelude::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
                .build();
            let mut group = MlsGroup::new(&provider, &asigner, &cfg, acwk).unwrap();
            let app_msg = group
                .create_message(&provider, &asigner, b"not a handshake message")
                .unwrap();
            let bytes = app_msg.tls_serialize_detached().unwrap();
            let err = HandshakeBundle::decode(&bytes, crate::test_fixtures::ONLY_AES).unwrap_err();
            assert!(matches!(err, WireError::MlsMessage(_)));
        }
    }

    #[test]
    fn update_room_response_kat_success() {
        let r = UpdateRoomResponse::Success {
            error_description: String::new(),
            accepted_timestamp: 0x0102030405060708,
        };
        let encoded = r.encode().unwrap();
        let want = unhex("00000102030405060708"); // code(00) desc<V>=empty(00) u64 BE
        assert_eq!(tohex(&encoded), tohex(&want));
        assert_eq!(UpdateRoomResponse::decode(&encoded).unwrap(), r);
    }

    #[test]
    fn update_room_response_round_trip_wrong_epoch_with_description() {
        let r = UpdateRoomResponse::WrongEpoch {
            error_description: "stale epoch".to_string(),
            current_epoch: 7,
        };
        let encoded = r.encode().unwrap();
        assert_eq!(UpdateRoomResponse::decode(&encoded).unwrap(), r);
    }

    #[test]
    fn update_room_response_round_trip_invalid_proposal() {
        let r = UpdateRoomResponse::InvalidProposal {
            error_description: "bad proposal ref".to_string(),
            invalid_proposals: vec![vec![0xDE, 0xAD], vec![0xBE, 0xEF, 0x00]],
        };
        let encoded = r.encode().unwrap();
        assert_eq!(UpdateRoomResponse::decode(&encoded).unwrap(), r);
    }

    #[test]
    fn update_room_response_decode_rejects_bad_code() {
        let bytes = unhex("ff00");
        assert!(UpdateRoomResponse::decode(&bytes).is_err());
    }

    /// A nested-overshoot shape: an outer run declaring length
    /// 1 (far too small for any real element), immediately followed by one real, well-formed
    /// `VLBytes` element whose own declared length is large. A pre-check that only peeks the
    /// outer "1" against the budget (trivially within it) and then hands the untruncated
    /// remainder to `Vec::<VLBytes>::tls_deserialize_bytes` is not sufficient - per `tls_codec`
    /// 0.4.2's blanket impl, that call decodes each element against whatever slice
    /// it is given, not against the outer window, so it would clone the big element anyway
    /// and return `Ok`. `bounded_run_input` truncates the input to the declared 1 byte first,
    /// so the inner element's own length prefix cannot even be fully read inside that window and
    /// the whole decode fails closed.
    #[test]
    fn update_room_response_invalid_proposal_rejects_nested_oversized_element_before_the_big_clone()
    {
        let mut real_element = Vec::new();
        VLBytes::new(vec![0xAAu8; 4096])
            .tls_serialize(&mut real_element)
            .unwrap();

        let mut bytes = vec![UpdateResponseCode::InvalidProposal.to_u8()];
        VLBytes::new(Vec::new())
            .tls_serialize(&mut bytes) // empty errorDescription
            .unwrap();
        tls_codec::vlen::write_length(&mut bytes, 1).unwrap(); // outer declares "1 byte" - a lie
        bytes.extend_from_slice(&real_element); // the real element is much bigger than that

        let err = UpdateRoomResponse::decode(&bytes).expect_err(
            "an outer declared length of 1 must not let a 4096-byte inner element through",
        );
        assert!(
            matches!(err, WireError::Codec { .. }),
            "expected the inner decode to fail closed inside the truncated window, got {err:?}"
        );
    }

    /// A distinct shape from the test above: an outer declared length
    /// of 1 truncates the inner element's own length prefix before it can even be read in full.
    /// This test uses an outer declared length that exactly fits a real, complete inner length
    /// prefix (2 bytes for a QUIC varint declaring 4096) but leaves zero payload bytes for that
    /// inner element - the inner prefix reads successfully, then tls_codec tries to clone 4096
    /// payload bytes it does not have. Before per-element bounded decode, this reached
    /// `tls_codec`'s short-read `debug_assert_eq!` and panicked under `cargo test` (compiled out,
    /// so silent, under `--release`).
    #[test]
    fn update_room_response_invalid_proposal_rejects_inner_prefix_that_reads_but_overshoots_its_own_payload(
    ) {
        let mut inner_prefix = Vec::new();
        tls_codec::vlen::write_length(&mut inner_prefix, 4096).unwrap();
        assert_eq!(inner_prefix.len(), 2, "this proof needs a full 2-byte inner prefix, not a 1-byte one the outer window would truncate before it can be read");

        let mut bytes = vec![UpdateResponseCode::InvalidProposal.to_u8()];
        VLBytes::new(Vec::new())
            .tls_serialize(&mut bytes) // empty errorDescription
            .unwrap();
        tls_codec::vlen::write_length(&mut bytes, inner_prefix.len()).unwrap(); // outer declares exactly 2 bytes
        bytes.extend_from_slice(&inner_prefix); // the full inner prefix, zero payload bytes for it

        let err = UpdateRoomResponse::decode(&bytes).expect_err(
            "an inner prefix declaring more payload than the outer window has left must be rejected, not panic",
        );
        assert!(matches!(err, WireError::Codec { .. }));
    }

    // ---- FanoutMessage ----

    #[test]
    fn fanout_message_kat_no_leading_protocol_byte() {
        // Note: the draft's literal §5.5 struct starts directly with `uint64
        // timestamp` -- hand-construct the expected bytes independently of `.encode()` to prove
        // there is no leading Protocol byte, not just that encode/decode agree with each other.
        // An application message's tail is its `optional Frank frank`, here absent: the presence tag 0.
        let (msg, _, _) = real_application_message();
        let mls_bytes = msg.tls_serialize_detached().unwrap();
        let fm = FanoutMessage {
            protocol: PROTOCOL_MLS10,
            timestamp: 0x0102030405060708,
            message_and_tail: [&mls_bytes[..], &[0]].concat(),
        };
        let encoded = fm.encode().unwrap();
        let mut want = 0x0102030405060708u64.to_be_bytes().to_vec();
        want.extend_from_slice(&mls_bytes);
        want.push(0);
        assert_eq!(tohex(&encoded), tohex(&want), "hand-computed KAT mismatch");
        let decoded = FanoutMessage::decode(&encoded).unwrap();
        assert_eq!(decoded, fm);
    }

    #[test]
    fn fanout_message_decode_rejects_garbage_message() {
        let mut bytes = 99u64.to_be_bytes().to_vec();
        bytes.extend_from_slice(&[0xFF; 16]);
        assert!(matches!(
            FanoutMessage::decode(&bytes),
            Err(WireError::MlsMessage(_))
        ));
    }

    #[test]
    fn fanout_message_decode_does_not_panic_on_malformed_message() {
        // Reaches the catch_unwind-guarded MlsMessageIn::tls_deserialize call over a wider set of
        // malformed payloads than `_rejects_garbage_message` above. Proves fail-closed: every
        // payload returns Err, the test process doesn't crash even if one happens to trip
        // tls_codec's internal panic.
        let garbage_bodies: [&[u8]; 4] = [
            b"",
            b"\x00",
            b"not an mls object at all",
            &[0x00, 0x01, 0x02, 0x03, 0x04],
        ];
        for body in garbage_bodies {
            let mut bytes = 99u64.to_be_bytes().to_vec();
            bytes.extend_from_slice(body);
            assert!(
                FanoutMessage::decode(&bytes).is_err(),
                "malformed message bytes must be rejected, not panic: {body:?}"
            );
        }
    }

    #[test]
    fn fanout_message_decode_rejects_truncated_timestamp() {
        let bytes = vec![0x00, 0x01];
        assert!(FanoutMessage::decode(&bytes).is_err());
    }

    // ---- identifierQuery ----

    #[test]
    fn identifier_request_round_trip_handle_query() {
        let req = IdentifierRequest {
            query_elements: vec![QueryElement {
                search_type: SearchIdentifierType::Handle,
                qualifier: Vec::new(),
                search_value: b"alice".to_vec(),
            }],
        };
        let encoded = req.encode().unwrap();
        let decoded = IdentifierRequest::decode(&encoded).unwrap();
        assert_eq!(decoded, req);
        assert_eq!(decoded.primary_search_value(), Some("alice".to_string()));
    }

    #[test]
    fn identifier_request_round_trip_oidc_claim_with_qualifier() {
        let req = IdentifierRequest {
            query_elements: vec![QueryElement {
                search_type: SearchIdentifierType::OidcStdClaim,
                qualifier: b"given_name".to_vec(),
                search_value: b"Alice".to_vec(),
            }],
        };
        let encoded = req.encode().unwrap();
        assert_eq!(IdentifierRequest::decode(&encoded).unwrap(), req);
    }

    #[test]
    fn identifier_request_round_trip_multiple_elements_and_semantics() {
        let req = IdentifierRequest {
            query_elements: vec![
                QueryElement {
                    search_type: SearchIdentifierType::Handle,
                    qualifier: Vec::new(),
                    search_value: b"alice".to_vec(),
                },
                QueryElement {
                    search_type: SearchIdentifierType::Email,
                    qualifier: Vec::new(),
                    search_value: b"alice@example.com".to_vec(),
                },
            ],
        };
        let encoded = req.encode().unwrap();
        let decoded = IdentifierRequest::decode(&encoded).unwrap();
        assert_eq!(decoded.query_elements.len(), 2);
        assert_eq!(decoded, req);
        // This hub can't evaluate a multi-element query (no data model for Email etc.) - it must
        // not silently answer using only the first element, ignoring the rest.
        assert_eq!(
            decoded.primary_search_value(),
            None,
            "a 2-element request (even Handle-first) is unanswerable, not silently truncated to element 0"
        );
    }

    /// `IdentifierRequest`'s per-site budget (`MAX_QUERY_ELEMENTS=16`) is tighter
    /// than the shared run default (`MAX_RUN_ELEMENTS=1024`) - a run that would pass the generic
    /// default must still be rejected here, proving the tightened per-site limit is what's
    /// actually enforced, not just the shared one.
    #[test]
    fn identifier_request_decode_rejects_run_past_the_tightened_per_site_budget() {
        let req = IdentifierRequest {
            query_elements: (0..=MAX_QUERY_ELEMENTS)
                .map(|_| QueryElement {
                    search_type: SearchIdentifierType::Handle,
                    qualifier: Vec::new(),
                    search_value: b"x".to_vec(),
                })
                .collect(),
        };
        let encoded = req.encode().unwrap();
        let err = IdentifierRequest::decode(&encoded)
            .expect_err("a run past MAX_QUERY_ELEMENTS must be rejected");
        assert!(matches!(err, WireError::RunBudgetExceeded { .. }));
    }

    /// `id_request_extensions` needs the same pre-check as every other peer-controlled run
    /// in this crate - no check at all before this clone would leave it unguarded. Mirrors
    /// the proof for `KeyMaterialResponse.clients`: an over-budget
    /// declared length with no body must be rejected before allocation.
    #[test]
    fn identifier_request_decode_rejects_over_budget_id_request_extensions_before_allocation() {
        let req = IdentifierRequest {
            query_elements: Vec::new(),
        };
        let mut bytes = req.encode().unwrap();
        bytes.pop(); // the real (empty) id_request_extensions window is one 0x00 length byte
        tls_codec::vlen::write_length(&mut bytes, MAX_RUN_AGGREGATE_BYTES + 1).unwrap();
        let err = IdentifierRequest::decode(&bytes).expect_err(
            "an over-budget id_request_extensions declared length must be rejected before allocation",
        );
        assert!(matches!(err, WireError::RunBudgetExceeded { .. }));
    }

    #[test]
    fn identifier_request_primary_search_value_rejects_zero_elements() {
        let req = IdentifierRequest {
            query_elements: vec![],
        };
        assert_eq!(req.primary_search_value(), None);
    }

    #[test]
    fn identifier_request_primary_search_value_rejects_non_handle_type() {
        let req = IdentifierRequest {
            query_elements: vec![QueryElement {
                search_type: SearchIdentifierType::Email,
                qualifier: Vec::new(),
                search_value: b"alice@example.com".to_vec(),
            }],
        };
        assert_eq!(
            req.primary_search_value(),
            None,
            "a single Email-typed element is unanswerable (v1 has no email lookup), not \
             quietly treated as a username"
        );
    }

    #[test]
    fn identifier_request_decode_rejects_bad_search_type() {
        let bytes = unhex("00000000");
        assert!(IdentifierRequest::decode(&bytes).is_err());
    }

    #[test]
    fn identifier_response_encode_kat_not_found() {
        let r = IdentifierResponse {
            response_code: IdentifierQueryCode::NotFound,
            uris: Vec::new(),
        };
        let encoded = r.encode().unwrap();
        // code(01) uri<V>=empty-vector(00) foundProfiles<V>=empty(00) id_response_extensions<V>=empty(00)
        assert_eq!(tohex(&encoded), "01000000");
    }

    /// A one-element uri<V> contains an outer vector length and the element's IdentifierUri length.
    /// This known-answer test checks both prefixes independently of decode.
    #[test]
    fn identifier_response_encode_kat_success_single_match() {
        let r = IdentifierResponse {
            response_code: IdentifierQueryCode::Success,
            uris: vec![IdentifierUri("mimi://a.example/u/alice".to_string())],
        };
        let encoded = r.encode().unwrap();
        let uri_bytes = b"mimi://a.example/u/alice";
        let mut want = vec![0x00]; // responseCode = success(0)
                                   // outer uri<V> window: one element, that element's own VLBytes(uri_bytes)
        want.push((uri_bytes.len() + 1) as u8); // outer length = 1-byte inner prefix + uri bytes
        want.push(uri_bytes.len() as u8); // inner element's own opaque uri<V> length prefix
        want.extend_from_slice(uri_bytes);
        want.push(0x00); // foundProfiles<V> empty
        want.push(0x00); // id_response_extensions empty
        assert_eq!(
            tohex(&encoded),
            tohex(&want),
            "a single-match uri<V> must carry TWO nested length prefixes, not one"
        );
    }

    #[test]
    fn identifier_response_round_trips_zero_and_multi_match() {
        for r in [
            IdentifierResponse {
                response_code: IdentifierQueryCode::NotFound,
                uris: Vec::new(),
            },
            IdentifierResponse {
                response_code: IdentifierQueryCode::Success,
                uris: vec![IdentifierUri("mimi://a.example/u/alice".to_string())],
            },
            IdentifierResponse {
                response_code: IdentifierQueryCode::Ambiguous,
                uris: vec![
                    IdentifierUri("mimi://a.example/u/alice".to_string()),
                    IdentifierUri("mimi://b.example/u/bob".to_string()),
                ],
            },
        ] {
            let encoded = r.encode().unwrap();
            let decoded = IdentifierResponse::decode(&encoded).unwrap();
            assert_eq!(
                decoded, r,
                "IdentifierResponse must round-trip byte-identical"
            );
        }
    }

    // ---- AbuseReport (§5.9, DIV-8) ----

    #[test]
    fn abuse_report_round_trips() {
        let r = AbuseReport {
            reporting_user: IdentifierUri("mimi://a.example/u/alice".to_string()),
            alleged_abuser_uri: IdentifierUri("mimi://b.example/u/mallory".to_string()),
            reason_code: ABUSE_TYPE_RESERVED,
            note: "spam in the room".to_string(),
            messages: Vec::new(),
        };
        let encoded = r.encode().unwrap();
        let decoded = AbuseReport::decode(&encoded).unwrap();
        assert_eq!(decoded, r, "AbuseReport must round-trip byte-identical");
    }

    #[test]
    fn abuse_report_round_trips_with_empty_reporting_user_and_note() {
        // reportingUser "optionally" identifies the reporter (draft prose) - modeled as an
        // empty-string IdentifierUri, not an Option, matching the literal (non-optional-wrapped)
        // struct field. An empty note is explicitly valid ("can be empty", draft prose).
        let r = AbuseReport {
            reporting_user: IdentifierUri(String::new()),
            alleged_abuser_uri: IdentifierUri("mimi://b.example/u/mallory".to_string()),
            reason_code: ABUSE_TYPE_RESERVED,
            note: String::new(),
            messages: Vec::new(),
        };
        let encoded = r.encode().unwrap();
        let decoded = AbuseReport::decode(&encoded).unwrap();
        assert_eq!(decoded, r);
    }

    #[test]
    fn abuse_report_decode_rejects_a_malformed_message() {
        let r = AbuseReport {
            reporting_user: IdentifierUri("mimi://a.example/u/alice".to_string()),
            alleged_abuser_uri: IdentifierUri("mimi://b.example/u/mallory".to_string()),
            reason_code: ABUSE_TYPE_RESERVED,
            note: String::new(),
            messages: Vec::new(),
        };
        let mut encoded = r.encode().unwrap();
        // The real (empty) messages<V> window is the second-to-last byte (0x00), immediately
        // before the (also empty, 0x00) abuse_extensions window. Replace it with a non-empty
        // one-byte "message" window to prove decode refuses it rather than silently dropping it.
        // 0xAA opens a 4-byte length prefix the window does not hold.
        let ext_tag = encoded.pop().unwrap(); // abuse_extensions empty tag
        encoded.pop(); // the real empty messages<V> tag
        encoded.push(0x01); // messages<V> declares 1 byte of content
        encoded.push(0xAA);
        encoded.push(ext_tag);
        let err =
            AbuseReport::decode(&encoded).expect_err("a malformed AbusiveMessage must be rejected");
        assert!(matches!(
            err,
            WireError::Codec {
                what: "message_content",
                ..
            }
        ));
    }

    #[test]
    fn abuse_report_decode_rejects_trailing_bytes() {
        let r = AbuseReport {
            reporting_user: IdentifierUri("mimi://a.example/u/alice".to_string()),
            alleged_abuser_uri: IdentifierUri("mimi://b.example/u/mallory".to_string()),
            reason_code: ABUSE_TYPE_RESERVED,
            note: String::new(),
            messages: Vec::new(),
        };
        let mut encoded = r.encode().unwrap();
        encoded.push(0xFF);
        let err = AbuseReport::decode(&encoded).expect_err("trailing bytes must be rejected");
        assert!(matches!(
            err,
            WireError::Trailing {
                what: "AbuseReport",
                ..
            }
        ));
    }
}
