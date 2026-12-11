//! mimi-core - pure MIMI/MLS provider logic. Self-contained: no networking, no server deps, no
//! WASM-incompatible dependencies (see Cargo.toml for the WHY).
//!
//! - [`gate`] - the security-critical foreign-input ingest logic: the ciphersuite accept-gate (a
//!   suite outside the accepted list never reaches openmls), the `identifier_query` answer shape
//!   (DIV-4), the one-time KeyPackage store contract (K1/K2), and the `/notify` dedup (M5).
//! - [`content`] - the MIMI content codec (content-09 §4–6): deterministic CBOR (§4.2.1, NOT the
//!   forbidden length-first order), the part type system, and the validation MUSTs (depth, nohtml,
//!   reply-loop).
//! - [`message_id`] - the content-09 §3.3 message ID derivation: the hash over sender URI, room URI,
//!   encoded message and salt that names a message for reply, reaction, edit, delete and report.
//! - [`uri`] - MIMI identifier URIs (protocol-06 §4): the `mimi://authority/{u|r|d}/path` addressing
//!   primitive - authority extraction is how a provider knows the destination.
//! - [`virtual_clients`] - draft-ietf-mls-virtual-clients-01 §5-§6: the emulation-group secret
//!   derivation, Small-Space PRP + reuse_guard, and generation-ID mechanism multiple emulator clients
//!   use to jointly act as one virtual client under a single higher-level-group leaf.
//!
//! All modules are self-contained; their tests are self-contained.
//!
//! `external-ops` (default-off Cargo feature): when enabled, compiles a small proof-only test module
//! (`spec_capability_proof`, `#[cfg(all(feature = "external-ops", test))]`) demonstrating that
//! openmls's own external-commit and external-proposal mechanisms work against this crate's
//! fixtures. It is a test, not an acceptance path: this crate does not yet serve a GroupInfo or
//! accept an external commit (DIVERGENCES DIV-1; see `crate::gate`'s join note).

pub mod app_components;
pub mod app_data;
pub mod commit_wire;
pub mod consent;
pub mod content;
pub mod delivery_public;
pub mod external;
pub mod franking;
pub mod gate;
pub mod group_info_wire;
pub mod key_material_request;
pub mod key_material_signature;
pub mod message_id;
pub mod operational_parameters;
pub mod partial_group_info;
pub mod participant_list;
pub mod protocol_wire;
pub mod room_metadata;
pub mod room_policy;
pub mod room_policy_wire;
#[cfg(all(feature = "external-ops", test))]
mod spec_capability_proof;
#[cfg(test)]
mod test_fixtures;
#[cfg(feature = "test-helpers")]
pub mod test_helpers;
#[cfg(test)]
mod test_vectors;
pub mod uri;
pub mod virtual_clients;
