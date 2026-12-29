//! mimihubd - a reference MIMI hub daemon (native, server-side).
//!
//! v1 hub semantics: membership by Add, or by external join where a room allows it; text-only content; the
//! ciphersuites the policy accepts. The stateful
//! request-handling core is [`Provider`] (backed by the durable [`store::SqliteStore`]); the async
//! HTTP transport is [`http`]; mTLS termination is [`tls`]. Every foreign-input path runs the
//! `mimi-core` gate before openmls.
//!
//! Core [`Provider`] methods (conformance rows in parens, see `mimi-core`'s own conformance tracking):
//!   [`Provider::directory`]                (T5)     [`Provider::serve_key_material`]      (K1,K2)
//!   [`Provider::ingest_foreign_keypackage`] (K5)     [`Provider::submit_notify`]           (M5)
//!   [`Provider::ingest_foreign_welcome`]    (K5)     [`Provider::identifier_query`]        (DIV-4/C3)
//!
//! The peer route table, the JSON lane and the `/mimi/pl/*` wire lane, is in [`http`]; the operator's routes are in
//! [`admin`] and the client lane's in [`client_http`]. Out of v1 scope: assets and OHTTP (§5.10, DIV-3); the rest of
//! what is not built is in DIVERGENCES.md at the repo root.

pub mod abuse_report;
pub mod activity;
pub mod admin;
pub mod client_http;
pub mod client_lane;
pub mod client_lane_consent;
pub mod client_lane_events;
pub mod client_lane_ops;
pub mod client_lane_relay;
pub mod client_lane_rooms;
pub mod consent_delivery;
mod credential;
pub use credential::{configure_did_webvh, DidWebvhPoints};
mod app_components_update;
pub mod clean_stop;
pub mod client_ca_domains;
pub mod client_certificate;
#[cfg(test)]
mod didwebvh_fixtures;
mod didwebvh_rules;
pub mod enroll;
pub mod event_push;
pub mod external_join;
pub mod fanout;
pub mod follower;
pub mod franking;
pub mod group_info_endpoint;
pub mod group_store;
mod held_together;
mod held_update;
mod hosted_untracked;
pub mod http;
pub mod identifier_search;
pub mod key_material_proxy;
mod keypackage_consent;
mod leaf_support;
mod list_leaves;
mod missed;
#[cfg(test)]
mod mls_fixtures;
pub mod notify_source;
#[cfg(feature = "otlp")]
mod otlp;
pub mod outbound;
pub mod outbox;
pub mod peer;
pub mod peer_directory;
pub mod peers_seen;
pub mod policy;
pub mod problem;
pub mod provider_auth;
mod queued_welcome;
pub mod request_signing;
pub mod requester;
pub mod role_checks;
pub mod room_tree;
mod seed_check;
pub mod signature;
pub mod snapshot;
pub mod store;
mod store_canonical;
pub mod submit;
mod taken_welcome;
pub mod telemetry;
pub mod tls;

use mimi_core::commit_wire::{
    changes_refusal, check_changes, decode_commit_proposals, decode_proposal_message,
    DecodedCommit, ReadProposal,
};
use mimi_core::consent::{
    validate_consent_entry, ConsentEntry, ConsentOperation, KeyPackageAccess,
};
use mimi_core::gate::{
    identifier_query, keypackage_ref, mimi_gate_keypackage, mimi_gate_welcome,
    IdentifierQueryResult,
};
use mimi_core::participant_list::{
    apply_update, decode_participant_list_update, ParticipantListData, ParticipantListUpdate,
    UserRolePair, MIMI_PARTICIPANT_LIST_PROPOSAL_TYPE,
};
use mimi_core::protocol_wire::{
    GroupInfoOption, GroupInfoRepresentation, HandshakeBundle, WireError,
};
use mimi_core::room_policy::{
    RoomPolicy, MIMI_BASE_ROOM_POLICY_PROPOSAL_TYPE, MIMI_ROLES_LIST_PROPOSAL_TYPE,
};
use mimi_core::room_policy_wire::{decode_base_room_policy, decode_role_data};
use mimi_core::uri::{MimiKind, MimiUri};

/// Whether `peer`'s proof authenticates the provider domain of `user_uri`.
fn peer_speaks_for(peer: Option<&crate::peer::PeerIdentity>, user_uri: &str) -> bool {
    user_domain(user_uri).is_some_and(|domain| peer.is_some_and(|peer| peer.authenticates(&domain)))
}

/// The provider domain of a user URI: its authority, lowercased, with a port taken off. `None` for a URI that is not a
/// user URI.
fn user_domain(user_uri: &str) -> Option<String> {
    uri_domain(user_uri, MimiKind::User)
}

/// The provider domain of a URI of `kind`: its authority, lowercased, with a port taken off. `None` for a URI that is
/// not of that kind.
fn uri_domain(uri: &str, kind: MimiKind) -> Option<String> {
    let uri = MimiUri::parse(uri).ok()?;
    if uri.kind != Some(kind) {
        return None;
    }
    let host = match uri.authority.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => host,
        _ => uri.authority.as_str(),
    };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

/// Upper bound on a member/room URI we will store (anti-DoS on the routing key; a real mimi:// URI is
/// far shorter). Parsed URIs longer than this are rejected before any work.
const MAX_URI_LEN: usize = 512;

use crate::store::{ParticipantRow, SqliteStore};

/// Published KeyPackages live this long before K2 expiry prunes them from claims.
const KEYPACKAGE_TTL_SECS: u64 = 30 * 24 * 3600; // 30 days
/// How long the hub remembers what it was already sent, to know a duplicate by.
const SEEN_TTL_SECS: u64 = 24 * 3600; // 24 hours

/// Why `update` did not apply a request, in the terms §5.3's `UpdateRoomResponse` answers with.
#[derive(Debug, PartialEq, Eq)]
pub enum UpdateRefusal {
    /// The hub did not accept the update: the room is not one this hub hosts, the bundle carries material under another
    /// ciphersuite, or a store limit (the participant cap) would be exceeded. One answer covers all of them, so a refusal
    /// does not say which applied.
    NotAllowed,
    /// The request, or the proposal it carries, is not one this hub can read or apply. The text is fixed wording, never
    /// the peer's bytes.
    Invalid(&'static str),
    /// As [`Self::Invalid`], naming the proposals at fault by their `ProposalRef`: a reference this hub holds nothing
    /// for, or a held proposal the Commit leaves out.
    InvalidProposals(&'static str, Vec<Vec<u8>>),
    /// The proposals are not of the room's current epoch, which is this one.
    WrongEpoch(u64),
    /// The room's policy refuses the change: a role the policy does not define, a role list or base policy that is not
    /// valid, a base policy before any roles, or a role list beside a participant-list change (room-policy-04 §3).
    /// Answered `notAllowed` with these words: protocol-07 §5.3, "some type of policy or authorization prevented the hub
    /// provider from accepting".
    Policy(&'static str),
    /// A peer that may leave the room asked for more than the hub holds for one room's next Commit. Answered
    /// `notAllowed` with these words; only a provider of the room's participants reaches it, or a request too large for
    /// any room, so it says nothing about whether a room exists.
    Limit(&'static str),
    /// The store failed. This is the hub's own fault, not a verdict on the request.
    Store,
}

/// What a Commit is refused with when someone it adds has no room for their Welcome.
const NO_ROOM_FOR_WELCOME: &str = "a user this Commit adds has no room for their Welcome";

impl std::fmt::Display for UpdateRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAllowed => f.write_str("the hub did not accept this update"),
            Self::Invalid(why)
            | Self::InvalidProposals(why, _)
            | Self::Limit(why)
            | Self::Policy(why) => f.write_str(why),
            Self::WrongEpoch(_) => f.write_str("this update is not for the room's current epoch"),
            Self::Store => f.write_str("the hub could not store this update"),
        }
    }
}

impl std::error::Error for UpdateRefusal {}

/// What a Commit refused for the changes it carries together is answered: the room-policy rule (a role list beside a
/// participant-list change, room-policy-04 §3) as a policy refusal, this hub's own reading limits as not readable.
fn change_refusal(reason: &'static str) -> UpdateRefusal {
    if reason == mimi_core::commit_wire::ROLE_LIST_BESIDE_PARTICIPANT_CHANGE {
        UpdateRefusal::Policy(reason)
    } else {
        UpdateRefusal::Invalid(reason)
    }
}

/// A store error is the hub's own failure when it comes from SQLite; any other error the store raises is a limit it
/// enforces on the request (the participant cap).
pub(crate) fn store_refusal(error: &anyhow::Error) -> UpdateRefusal {
    if error.downcast_ref::<rusqlite::Error>().is_some() {
        UpdateRefusal::Store
    } else {
        UpdateRefusal::NotAllowed
    }
}

/// Outcome of a `/notify` fanout submission (MIMI §5.5, conformance M5). Both arms map to HTTP 201;
/// the distinction is whether the caller should PROCESS the body or treat it as an already-handled
/// duplicate. (Returning 201 for duplicates is the spec's idempotency requirement.)
#[derive(Debug, PartialEq, Eq)]
pub enum NotifyOutcome {
    /// First time we've seen this exact body: process it, then 201.
    Process,
    /// Byte-exact duplicate: do NOT re-process, still 201.
    DuplicateIgnored,
}

/// The hub fan-out plan for one room (M3): which members get LOCAL delivery (enqueue here) vs FOREIGN
/// (forward the ciphertext to that provider's authority). Pure routing metadata; no plaintext.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct FanoutPlan {
    /// member URIs whose provider is THIS provider → local enqueue.
    pub local: Vec<String>,
    /// (provider_authority, member_uri) for members on OTHER providers → forward to that provider.
    pub foreign: Vec<(String, String)>,
}

/// The provider's state, backed by the durable SQLite store (no in-memory residue).
pub struct Provider {
    /// This hub's own domain, e.g. "example.com", used in the directory response and From handling.
    domain: String,
    /// Where this hub's endpoints are reachable, e.g. "https://mimi.example.com:8443", when that is
    /// not `https://{domain}`. Only the directory's endpoint URLs use it; identifiers keep `domain`.
    public_base_url: Option<String>,
    /// What this hub accepts and answers where the drafts leave it to the deployment.
    policy: policy::HubPolicy,
    store: SqliteStore,
    /// Notified after fan-out is queued, so the outbox worker sends it without waiting for its next tick.
    outbox_waker: Option<std::sync::Arc<tokio::sync::Notify>>,
    /// The outbound client and directory cache, for requests the hub makes while answering one (`key_material_proxy`).
    peer_access: Option<std::sync::Arc<peer_directory::PeerAccess>>,
    /// The hub's own MLS key and credential, which sign a GroupInfoResponse as its `hub_sender` (`group_info_endpoint`).
    hub_signer: Option<std::sync::Arc<mimi_core::group_info_wire::HubSigner>>,
    /// The hub's franking keys (`MIMI_FRANKING_KEYS`, `franking.rs`); without them it franks nothing, and refuses a room
    /// that names a franking agent.
    franking: Option<std::sync::Arc<franking::FrankingKeys>>,
    /// Whether a claimed last-resort KeyPackage stays to be handed out again (`MIMI_LAST_RESORT_REUSE`; off by default,
    /// so it is handed out once, as protocol-07 §5.2 has key material; DIVERGENCES DIV-23).
    last_resort_reuse: bool,
    /// keyMaterial requests on the provider path, per requesting provider and target (`key_material_wire`).
    pub(crate) key_material_cap: client_lane_relay::PeerKeyMaterialCap,
}

/// The capability each room-policy component's change needs (room-policy-04 §8.6), with the refusal that names it.
const POLICY_CHANGE_CAPABILITIES: [(u16, mimi_core::room_policy::Capability, &str); 3] = [
    (
        MIMI_ROLES_LIST_PROPOSAL_TYPE,
        mimi_core::room_policy::Capability::ChangeRoleDefinitions,
        "the committer's role may not change the room's roles (canChangeRoleDefinitions)",
    ),
    (
        MIMI_BASE_ROOM_POLICY_PROPOSAL_TYPE,
        mimi_core::room_policy::Capability::ChangeRoomMembershipStyle,
        "the committer's role may not change the room's base policy (canChangeRoomMembershipStyle)",
    ),
    (
        mimi_core::operational_parameters::MIMI_OPERATIONAL_POLICY_PROPOSAL_TYPE,
        mimi_core::room_policy::Capability::ChangeMlsOperationalPolicies,
        "the committer's role may not change the room's operational policy (canChangeMlsOperationalPolicies)",
    ),
];

/// One line for what a fan-out queued, or why it could not.
pub(crate) fn log_fanout(what: &str, room_uri: &str, report: anyhow::Result<fanout::FanoutReport>) {
    match report {
        Ok(report) => eprintln!(
            "[mimihubd] fan-out: {what} for {room_uri} queued for {} provider(s) {:?} and {} local member(s), {} skipped (queue refused)",
            report.providers.len(),
            report.providers,
            report.local,
            report.skipped.len()
        ),
        Err(error) => eprintln!("[mimihubd] fan-out: {what} for {room_uri} could not be queued: {error}"),
    }
}

/// Whether a Commit's changes add a `roles_list` to a group that has none: refused for a tracked room (room-policy PR #52,
/// still open: a `roles_list` is set when the group is created).
pub(crate) fn adds_first_roles_list(
    had_roles_list: bool,
    updates: &[mimi_core::commit_wire::DecodedCustomProposal],
) -> bool {
    !had_roles_list
        && updates
            .iter()
            .any(|change| change.proposal_type == MIMI_ROLES_LIST_PROPOSAL_TYPE)
}

impl Provider {
    /// Open a provider backed by a SQLite file (production).
    pub fn open(domain: impl Into<String>, db_path: &str) -> anyhow::Result<Self> {
        let domain = domain.into();
        let store = SqliteStore::open(db_path)?;
        // KeyPackages a user of this provider published under its URI join those published under its name.
        let folded = store.fold_local_user_keys(&domain)?;
        if folded > 0 {
            eprintln!(
                "[mimihubd] {folded} stored KeyPackage row(s) of this provider's users moved from their URI to their name"
            );
        }
        Ok(Self {
            domain,
            public_base_url: None,
            policy: policy::HubPolicy::default(),
            store,
            outbox_waker: None,
            peer_access: None,
            hub_signer: None,
            franking: None,
            last_resort_reuse: false,
            key_material_cap: client_lane_relay::PeerKeyMaterialCap::default(),
        })
    }

    /// Open a provider backed by an in-memory SQLite db (tests).
    pub fn in_memory(domain: impl Into<String>) -> anyhow::Result<Self> {
        Ok(Self {
            domain: domain.into(),
            public_base_url: None,
            policy: policy::HubPolicy::default(),
            store: SqliteStore::in_memory()?,
            outbox_waker: None,
            peer_access: None,
            hub_signer: None,
            franking: None,
            last_resort_reuse: false,
            key_material_cap: client_lane_relay::PeerKeyMaterialCap::default(),
        })
    }

    /// Serve the directory's endpoint URLs from `url` instead of `https://{domain}` - for a hub
    /// behind a reverse proxy, on a port other than 443, or on a dedicated host (protocol-07 §5.1:
    /// the directory conveys the endpoint URLs rather than hard-coding them). `url` must be an
    /// `https://` URL with a host and no query or fragment; one trailing `/` is dropped.
    pub fn with_public_base_url(mut self, url: &str) -> anyhow::Result<Self> {
        let rest = url
            .strip_prefix("https://")
            .ok_or_else(|| anyhow::anyhow!("public base URL must start with https://: {url:?}"))?;
        let host_len = rest.find('/').unwrap_or(rest.len());
        if host_len == 0 || rest.contains(['?', '#']) || rest.contains(char::is_whitespace) {
            anyhow::bail!("public base URL needs a host and no query, fragment or spaces: {url:?}");
        }
        self.public_base_url = Some(url.strip_suffix('/').unwrap_or(url).to_string());
        Ok(self)
    }

    /// Run with `policy` instead of the drafts' defaults.
    pub fn with_policy(mut self, policy: policy::HubPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// Keep a claimed last-resort KeyPackage to hand out again, when `reuse` (DIVERGENCES DIV-23). Off, it is handed out
    /// once and deleted like any other.
    pub fn with_last_resort_reuse(mut self, reuse: bool) -> Self {
        self.last_resort_reuse = reuse;
        self
    }

    pub fn policy(&self) -> &policy::HubPolicy {
        &self.policy
    }

    /// The MLS ciphersuites accepted from other providers.
    pub fn accepted_suites(&self) -> &[u16] {
        &self.policy.mls_ciphersuites
    }

    pub fn domain(&self) -> &str {
        &self.domain
    }

    // ---- enrollment (`mimihubd enroll`: who identifierQuery finds under `identifier_discovery = "enrolled"`) ----

    pub fn enroll(&self, username: &str) -> anyhow::Result<()> {
        self.store.enroll(username)
    }

    pub fn is_enrolled(&self, username: &str) -> anyhow::Result<bool> {
        self.store.is_enrolled(username)
    }

    pub fn add_key_package(
        &self,
        username: &str,
        kp_bytes: &[u8],
        not_after: u64,
    ) -> anyhow::Result<()> {
        self.store.add_key_package(username, kp_bytes, not_after)
    }

    // ---- T5: directory ----

    /// The `/.well-known/mimi-protocol-directory` document. Advertises our endpoints + the SINGLE
    /// supported MLS ciphersuite (0x0001, DIV-2) + the conformant draft revisions, AND discloses the
    /// unsupported set: it advertises only what v1 actually serves.
    ///
    /// protocol-07 §5.1's own example is a FLAT object: top-level keys are the ten endpoint names,
    /// values are absolute HTTPS URLs (e.g. `"keyMaterial": "https://mimi.example.com/v1/keyMaterial/
    /// {targetUser}"`). This document publishes those flat, draft-shaped keys for the eight
    /// endpoints this hub actually wire-routes (`keyMaterial`/`submitMessage`/`notify`/
    /// `identifierQuery`/`requestConsent`/`updateConsent`/`reportAbuse`/`update`) - the other two
    /// draft keys (`groupInfo`/`proxyDownload`) are omitted since nothing here serves them, per the
    /// same "advertise only what's served" discipline as `unsupported` below. `endpoints` (relative paths,
    /// JSON compat lane) and `wireEndpoints` (relative paths, mirrors the flat keys) are additive
    /// non-standard keys kept for existing consumers - a strict §5.1 client ignores unknown keys.
    /// The flat URLs start at `https://{domain}`, or at the public base URL when one is set
    /// ([`Provider::with_public_base_url`]).
    pub fn directory(&self) -> serde_json::Value {
        let mut doc = serde_json::json!({
            "provider": self.domain,
            "mls_ciphersuites": self.policy.mls_ciphersuites,
            "protocol_drafts": { "protocol": "07", "content": "10", "room-policy": "04" },
            "endpoints": {
                "notify": "/mimi/v1/notify",
                "welcome": "/mimi/v1/welcome",
                "submitMessage": "/mimi/v1/submitMessage",
                "message": "/mimi/v1/message",
                "identifierQuery": "/mimi/v1/identifierQuery",
                "updateConsent": "/mimi/v1/updateConsent",
                "requestConsent": "/mimi/v1/requestConsent"
            },
            "wireEndpoints": {
                "keyMaterial": "/mimi/pl/keyMaterial/{targetUser}",
                "submitMessage": "/mimi/pl/submitMessage/{roomId}",
                "notify": "/mimi/pl/notify/{roomId}",
                "identifierQuery": "/mimi/pl/identifierQuery/{domain}",
                "requestConsent": "/mimi/pl/requestConsent/{targetDomain}",
                "updateConsent": "/mimi/pl/updateConsent/{requesterDomain}",
                "reportAbuse": "/mimi/pl/reportAbuse/{roomId}",
                "update": "/mimi/pl/update/{roomId}",
                "groupInfo": "/mimi/pl/groupInfo/{roomId}"
            },
            "unsupported": {
                "groupInfo_joining_code": "DIV-1: a GroupInfoRequest with a joining code is refused; preauthorized users are not read",
                "assets_ohttp": "DIV-3: v1 is messaging-only",
                "update_wire_endpoint_mixed_commits": "DIV-10: a Commit is applied when it carries participant-list changes, room-policy changes, or both (one change per policy component; a role list never beside a participant-list change, room-policy-04 §3), alone or with Add and Remove proposals beside it, and in a room whose tree this hub keeps an AppDataUpdate of the did_webvh_heads record (DIV-24) or of app_components (DIV-27: each component it adds listed by every member, each one it drops leaving no state, and a change that sets or removes no state with it made by a committer holding canChangeRoomMembershipStyle); proposals by reference are accepted only when they are the ones this hub holds: a member's leave, or a member's own Update renewing its leaf in a room whose tree this hub keeps, and a Commit that carries only held Updates changes no list and is applied; in a room whose tree this hub keeps, a Commit that only adds or removes clients is applied when each is the committer's own (canAddOwnClient, canRemoveOwnClient) or a kick (canKick) (DIV-25), and a Commit that adds and removes no client and changes no list is applied as the committer renewing its own path (RFC 9420 §12.4), alone, beside held Updates, or with the did_webvh_heads record as a did_webvh member's log move, held to the group rules. A second change of one policy component, a role list beside a participant-list change, a Commit with no change and no held Update in a room whose tree this hub does not keep, a client change alone in such a room, an app_components change in such a room, any other proposal type and any other proposal by reference are refused",
                "reportAbuse_framed_content": "DIV-8: in a room this hub franks, an attached AbusiveMessage is read as MIMI content, and one whose application data begins with an ApplicationFraming is refused"
            }
        });
        let base = self
            .public_base_url
            .clone()
            .unwrap_or_else(|| format!("https://{}", self.domain));
        for (key, path) in [
            ("keyMaterial", "/mimi/pl/keyMaterial/{targetUser}"),
            ("submitMessage", "/mimi/pl/submitMessage/{roomId}"),
            ("notify", "/mimi/pl/notify/{roomId}"),
            ("identifierQuery", "/mimi/pl/identifierQuery/{domain}"),
            ("requestConsent", "/mimi/pl/requestConsent/{targetDomain}"),
            ("updateConsent", "/mimi/pl/updateConsent/{requesterDomain}"),
            ("reportAbuse", "/mimi/pl/reportAbuse/{roomId}"),
            ("update", "/mimi/pl/update/{roomId}"),
            ("groupInfo", "/mimi/pl/groupInfo/{roomId}"),
        ] {
            doc[key] = serde_json::Value::String(format!("{base}{path}"));
        }
        doc
    }

    // ---- K1/K2: serve a local user's KeyPackage ----

    pub fn serve_key_material(
        &self,
        username: &str,
        now_unix: u64,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        self.store.claim_key_package(
            &self.key_package_user(username),
            now_unix,
            self.last_resort_reuse,
        )
    }

    /// The key a user's KeyPackages are kept under: the name, for a user of this provider named by name or by URI;
    /// anything else as given (another provider's user, whom only that provider publishes for). One user, one pool.
    pub fn key_package_user(&self, user: &str) -> String {
        self.local_name(user).unwrap_or_else(|| user.to_string())
    }

    // ---- K5: gate every foreign object BEFORE openmls ----

    pub fn ingest_foreign_keypackage(&self, kp_bytes: &[u8]) -> anyhow::Result<()> {
        Ok(mimi_gate_keypackage(kp_bytes, self.accepted_suites())?)
    }

    pub fn ingest_foreign_welcome(&self, mls_message_bytes: &[u8]) -> anyhow::Result<()> {
        Ok(mimi_gate_welcome(
            mls_message_bytes,
            self.accepted_suites(),
        )?)
    }

    // ---- store-and-forward delivery (the cross-provider relay) ----
    // The provider stores OPAQUE ciphertext keyed by a caller-supplied recipient (routing metadata).
    // It never decrypts. KeyPackages + Welcomes are suite-gated at ingest against the policy's suites;
    // application messages are opaque PrivateMessages (size-bounded only, their suite is not in clear).

    /// Whether `peer` may act on the provider path for `user`: only for a user of a domain its proof authenticates.
    /// Never for a user of this provider (a URI on its domain, or a bare name): a peer neither publishes KeyPackages
    /// under one's name nor reads what is queued for one. The operator does both on its own listener (`admin.rs`).
    pub fn peer_serves_user(&self, user: &str, peer: Option<&crate::peer::PeerIdentity>) -> bool {
        if !user.contains("://") {
            return false;
        }
        match MimiUri::parse(user) {
            Ok(uri) if uri.kind == Some(MimiKind::User) && !uri.is_local_to(&self.domain) => {
                user_domain(user)
                    .is_some_and(|domain| peer.is_some_and(|peer| peer.authenticates(&domain)))
            }
            _ => false,
        }
    }

    /// The provider domain on whose proof `peer` may ask, on the provider path, for KeyPackages on behalf of
    /// `requester`: the requester's provider, when the peer's proof authenticates it (never a user of this provider, see
    /// [`Self::peer_serves_user`]), or else the provider of the room the request names, when the room is on another
    /// provider and the peer's proof authenticates it, the room's hub. protocol-07 §5.2 has every keyMaterial request go
    /// through the room's hub ("MUST be sent via the hub provider of whatever room they will be used in"), so a user's
    /// provider hears most of them from the hub. `None`: the peer may not.
    pub fn key_material_peer_domain(
        &self,
        requester: &str,
        room: Option<&str>,
        peer: Option<&crate::peer::PeerIdentity>,
    ) -> Option<String> {
        if self.peer_serves_user(requester, peer) {
            return user_domain(requester);
        }
        let room = room?;
        match MimiUri::parse(room) {
            Ok(uri) if uri.kind == Some(MimiKind::Room) && !uri.is_local_to(&self.domain) => {
                uri_domain(room, MimiKind::Room)
                    .filter(|domain| peer.is_some_and(|peer| peer.authenticates(domain)))
            }
            _ => None,
        }
    }

    /// Whether a peer may publish KeyPackages for `user` (see [`Self::peer_serves_user`]).
    pub fn may_publish_for(&self, user: &str, peer: Option<&crate::peer::PeerIdentity>) -> bool {
        self.peer_serves_user(user, peer)
    }

    /// Whether `user` is a user of this provider: a bare name, or a user URI on its domain.
    pub fn is_local_user(&self, user: &str) -> bool {
        if !user.contains("://") {
            return true;
        }
        MimiUri::parse(user)
            .is_ok_and(|uri| uri.kind == Some(MimiKind::User) && uri.is_local_to(&self.domain))
    }

    /// Whether `user` is one of the test users the policy lets the operator record consent for
    /// (`operator_consent_test_users`). A bare name is a user of this domain, and both sides are compared in canonical
    /// form, so a bare name and its URI are the same user. Whether the user is this provider's is asked separately
    /// ([`Self::is_local_user`]).
    pub fn is_operator_consent_test_user(&self, user: &str) -> bool {
        let named = |user: &str| {
            let uri = if user.contains("://") {
                user.to_owned()
            } else {
                format!("mimi://{}/u/{user}", self.domain)
            };
            mimi_core::uri::canonical(&uri)
        };
        let user = named(user);
        self.policy
            .operator_consent_test_users
            .iter()
            .any(|listed| named(listed) == user)
    }

    /// Publish a local user's KeyPackage so cross-provider peers can claim it. Suite-gated, THEN stored with a TTL,
    /// marked last-resort when it carries that marker (draft-ietf-mls-extensions): one-time KeyPackages are handed out
    /// first and once each, a last-resort one only when none is left, and it stays to be handed out again. (Distinct
    /// from `ingest_foreign_keypackage`, which only validates.)
    pub fn publish_key_package(
        &self,
        username: &str,
        kp_bytes: &[u8],
        now_unix: u64,
    ) -> anyhow::Result<()> {
        self.publish_client_key_package(username, None, kp_bytes, now_unix)
    }

    /// [`Self::publish_key_package`] for the user's client tagged `client`, so that client counts and withdraws its own
    /// packages apart from the user's other clients' ([`store::Store::add_client_key_package`]).
    pub fn publish_client_key_package(
        &self,
        username: &str,
        client: Option<&str>,
        kp_bytes: &[u8],
        now_unix: u64,
    ) -> anyhow::Result<()> {
        mimi_gate_keypackage(kp_bytes, self.accepted_suites())?; // K5: a suite outside the policy is refused before storing
        let not_after = now_unix + KEYPACKAGE_TTL_SECS;
        // K4: the follower associates this served KeyPackageRef -> its local client, so an inbound
        // Welcome carrying that ref can be delivered to the right user. Computed over the SAME bytes we
        // gated/store, so it is byte-identical to the ref a Welcome's secrets carry.
        let kpref = keypackage_ref(kp_bytes, self.accepted_suites())?;
        let username = self.key_package_user(username);
        self.store
            .associate_kpref_client(&kpref, &username, not_after)?;
        let last_resort = {
            use openmls::prelude::tls_codec::Deserialize as _;
            let crypto = openmls_rust_crypto::OpenMlsRustCrypto::default();
            openmls::prelude::KeyPackageIn::tls_deserialize_exact(kp_bytes)?
                .validate(
                    openmls_traits::OpenMlsProvider::crypto(&crypto),
                    openmls::prelude::ProtocolVersion::Mls10,
                )?
                .last_resort()
        };
        self.store
            .add_client_key_package(&username, client, kp_bytes, not_after, last_resort)
    }

    // ---- K3/K4: KeyPackageRef routing associations ----

    /// K3 (hub side): on claiming a remote user's KeyPackage to add them, associate the canonical
    /// KeyPackageRef with the target provider, so the resulting Welcome can be forwarded there.
    /// `kp_bytes` is the claimed (already suite-gated by the serving provider) KeyPackage; the ref is
    /// computed locally so it matches the Welcome's secrets. `not_after` should track the KP lifetime.
    pub fn associate_claimed_keypackage(
        &self,
        kp_bytes: &[u8],
        provider_authority: &str,
        not_after: u64,
    ) -> anyhow::Result<Vec<u8>> {
        let kpref = keypackage_ref(kp_bytes, self.accepted_suites())?;
        self.store
            .associate_kpref_provider(&kpref, provider_authority, not_after)?;
        Ok(kpref)
    }

    /// Resolve a KeyPackageRef to the local client it was served for (K4). None if unknown.
    pub fn client_for_kpref(&self, kpref: &[u8]) -> anyhow::Result<Option<String>> {
        self.store.client_for_kpref(kpref)
    }

    /// Resolve a KeyPackageRef to the provider that owns it (K3). None if unknown.
    pub fn provider_for_kpref(&self, kpref: &[u8]) -> anyhow::Result<Option<String>> {
        self.store.provider_for_kpref(kpref)
    }

    /// Forget both associations for this ref. Delivering a Welcome does not: a last-resort KeyPackage's ref names its
    /// user for every Welcome sent for it.
    pub fn forget_kpref(&self, kpref: &[u8]) -> anyhow::Result<()> {
        self.store.forget_kpref(kpref)
    }

    /// Relay a Welcome to `recipient`, with the room it joins when the caller knows it. Suite-gated, THEN enqueued as
    /// opaque bytes (deliver-once).
    pub fn relay_welcome(
        &self,
        recipient: &str,
        room: Option<&str>,
        welcome_bytes: &[u8],
        ratchet_tree_option: Option<&[u8]>,
        now_unix: u64,
    ) -> anyhow::Result<()> {
        mimi_gate_welcome(welcome_bytes, self.accepted_suites())?; // K5, before it touches a queue
                                                                   // The tree that came with the Welcome is kept beside it, for the lane to hand the client (`queued_welcome.rs`).
        self.store.enqueue_room_welcome(
            recipient,
            room,
            welcome_bytes,
            crate::queued_welcome::kept_option(ratchet_tree_option),
            now_unix,
        )
    }

    /// A Welcome that reached this provider in a `notify` (protocol-07 §5.5) from the hub of `room`, a room it does not
    /// host: it is queued for each local user whose KeyPackage it names, found by the `KeyPackageRef` this provider
    /// recorded when it published that KeyPackage, with the room the notify named. The recipient comes from this
    /// provider's own map, never from the peer. Returns how many it queued; a notify that carries no Welcome, or names no
    /// KeyPackage of ours, queues nothing.
    pub fn deliver_notified_welcome(
        &self,
        room: &str,
        message_and_tail: &[u8],
        now_unix: u64,
    ) -> anyhow::Result<usize> {
        Ok(self
            .deliver_notified_welcome_to(room, message_and_tail, now_unix)?
            .len())
    }

    /// As [`Self::deliver_notified_welcome`], returning the users it was queued for.
    pub fn deliver_notified_welcome_to(
        &self,
        room: &str,
        message_and_tail: &[u8],
        now_unix: u64,
    ) -> anyhow::Result<Vec<String>> {
        let Ok((welcome, members)) = mimi_core::gate::welcome_new_members(message_and_tail) else {
            return Ok(Vec::new());
        };
        let mut users = Vec::new();
        let mut refused = Vec::new();
        for kpref in members {
            if let Some(user) = self.store.client_for_kpref(&kpref)? {
                // A Welcome into a room the user's consent does not cover is dropped for that user only.
                if !self.deliver_welcome_consented(&user, &kpref, room)? {
                    continue;
                }
                // A user whose Welcome queue refuses it is told they missed it; the Welcome still reaches the others it
                // names. The room is another hub's, so its Commit stands.
                let tree = message_and_tail.get(welcome.len()..);
                match self.relay_welcome(&user, Some(room), &welcome, tree, now_unix) {
                    Ok(()) => users.push(user),
                    Err(error) if error.downcast_ref::<store::QueueRefused>().is_some() => {
                        eprintln!(
                            "[mimihubd] welcome: skipped a local user, its queue refused the Welcome: {error}"
                        );
                        refused.push(user);
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        for user in &refused {
            self.note_missed(user, room, missed::missed_of(&[&welcome]), now_unix)?;
        }
        Ok(users)
    }

    pub fn fetch_welcome(&self, recipient: &str) -> anyhow::Result<Option<Vec<u8>>> {
        self.store.fetch_welcome(recipient)
    }

    /// [`Self::fetch_welcome`], with the room and the `RatchetTreeOption` the Welcome was queued with.
    pub fn fetch_welcome_item(&self, recipient: &str) -> anyhow::Result<Option<store::QueuedItem>> {
        self.store.take_welcome_item(recipient)
    }

    /// Take one Welcome queued for a user of this provider, named by name or by URI: a Welcome for a KeyPackage is
    /// queued under the key the KeyPackage was kept under (its name), and one queued earlier may sit under the URI, so
    /// both are read, the name first, whichever spelling the user is named by.
    pub fn take_local_welcome(&self, user: &str) -> anyhow::Result<Option<Vec<u8>>> {
        Ok(self.take_local_welcome_item(user)?.map(|item| item.bytes))
    }

    /// [`Self::take_local_welcome`], with the room and the `RatchetTreeOption` the Welcome was queued with.
    pub fn take_local_welcome_item(&self, user: &str) -> anyhow::Result<Option<store::QueuedItem>> {
        let name = self.key_package_user(user);
        if let Some(welcome) = self.store.take_welcome_item(&name)? {
            return Ok(Some(welcome));
        }
        let uri = format!("mimi://{}/u/{name}", self.domain);
        if !self.is_local_user(&uri) || name.contains('/') {
            return Ok(None);
        }
        self.store.take_welcome_item(&uri)
    }

    /// Submit an application message (opaque MLS PrivateMessage) for `recipient`. NOT suite-gated - it
    /// is end-to-end ciphertext the provider never inspects; the store bounds size.
    pub fn submit_message(
        &self,
        recipient: &str,
        msg_bytes: &[u8],
        now_unix: u64,
    ) -> anyhow::Result<()> {
        self.store.enqueue_message(recipient, msg_bytes, now_unix)
    }

    pub fn fetch_message(&self, recipient: &str) -> anyhow::Result<Option<Vec<u8>>> {
        self.store.fetch_message(recipient)
    }

    /// Forget what the hub was sent longer than a day ago, which only finds duplicates, and drop the KeyPackages past
    /// their own `not_after`. The delivery queues are left alone, however old: a Commit that is gone unsaid leaves its
    /// member behind in the room for good.
    pub fn sweep_expired(&self, now_unix: u64) -> anyhow::Result<usize> {
        let seen_cutoff = now_unix.saturating_sub(SEEN_TTL_SECS);
        let seen = self.store.sweep_expired_notify_seen(seen_cutoff)?
            + self.store.sweep_followed_seen(seen_cutoff)?;
        let keypackages = self.store.sweep_expired_keypackages(now_unix)?;
        Ok(seen + keypackages)
    }

    // ---- M5: /notify idempotency ----

    /// Record a `/notify` body for dedup. The proof says the request came from the hub of the room it names
    /// (`notify_source`); there is no way to call this without one, so a request from anyone else is never stored.
    pub fn submit_notify(
        &self,
        _source: &notify_source::VerifiedNotifySource,
        body: &[u8],
        now_unix: u64,
    ) -> anyhow::Result<NotifyOutcome> {
        if self.store.notify_seen(body, now_unix)? {
            Ok(NotifyOutcome::DuplicateIgnored)
        } else {
            Ok(NotifyOutcome::Process)
        }
    }

    // ---- R1-R3 / M3: room participant list + hub fan-out ----
    //
    // SECURITY (routing integrity): a member's provider authority is the fan-out routing key - it decides
    // where that member's ciphertext is sent. It MUST be derived from the member's own URI, never supplied
    // as a decoupled parameter (a mismatch would misroute/exfiltrate ciphertext). Membership mutation is
    // also gated on the room's owning authority (the hub-of-record): only this provider may mutate rooms
    // it hosts. Re-adds cannot silently flip a member's authority (store enforces same-authority on
    // conflict). These three together close the decoupled-authority + IDOR + key-flip findings.

    /// Assert this provider is the hub-of-record for `room_uri` (the room URI's authority is our domain).
    /// Mutating/serving membership for a room we don't host is rejected (no cross-room IDOR).
    pub(crate) fn assert_hub_of_record(&self, room_uri: &str) -> anyhow::Result<MimiUri> {
        if room_uri.len() > MAX_URI_LEN {
            anyhow::bail!("room URI too long");
        }
        let u = MimiUri::parse(room_uri)?;
        if u.kind != Some(MimiKind::Room) {
            anyhow::bail!("not a room URI: {room_uri}");
        }
        if !u.is_local_to(&self.domain) {
            anyhow::bail!(
                "not the hub-of-record for {room_uri} (this provider is {})",
                self.domain
            );
        }
        Ok(u)
    }

    /// Add a participant to a room. The provider authority is DERIVED from `member_uri` (parsed), never
    /// supplied separately, so the stored routing key always matches the member's real provider. Caller
    /// must be the hub-of-record for the room. R1.
    pub fn add_participant(
        &self,
        room_uri: &str,
        member_uri: &str,
        now_unix: u64,
    ) -> anyhow::Result<()> {
        self.assert_hub_of_record(room_uri)?;
        if member_uri.len() > MAX_URI_LEN {
            anyhow::bail!("member URI too long");
        }
        let m = MimiUri::parse(member_uri)?;
        if m.kind != Some(MimiKind::User) {
            anyhow::bail!("member must be a user URI: {member_uri}");
        }
        // authority is the member's OWN URI host, normalized (parser lowercases via is_local_to; store
        // the canonical lowercase form so fan-out comparison is exact). NOT a caller-supplied value.
        let authority = m.authority.to_ascii_lowercase();
        self.store
            .add_participant(room_uri, member_uri, &authority, now_unix)
    }

    /// Remove a participant: they no longer receive fan-out (R2/R3). Hub-of-record gated.
    pub fn remove_participant(&self, room_uri: &str, member_uri: &str) -> anyhow::Result<bool> {
        self.assert_hub_of_record(room_uri)?;
        self.store.remove_participant(room_uri, member_uri)
    }

    pub fn list_participants(&self, room_uri: &str) -> anyhow::Result<Vec<(String, String)>> {
        self.assert_hub_of_record(room_uri)?;
        self.store.list_participants(room_uri)
    }

    /// THE HUB FAN-OUT ROUTING DECISION (M3). Given a room WE HOST, partition its participants into those
    /// LOCAL to this provider (deliver via the local queue) and those on FOREIGN providers (the ciphertext
    /// must be forwarded to that provider). Pure metadata routing; the hub never sees plaintext.
    /// `exclude` (typically the sender) is omitted. The stored authority was derived from
    /// each member's own URI at add-time, so it cannot have been spoofed to misroute.
    pub fn fanout_targets(&self, room_uri: &str, exclude: &str) -> anyhow::Result<FanoutPlan> {
        self.assert_hub_of_record(room_uri)?;
        let mut plan = FanoutPlan::default();
        let exclude = mimi_core::uri::canonical(exclude);
        for (member, authority) in self.store.list_participants(room_uri)? {
            if member == exclude {
                continue;
            }
            if authority.eq_ignore_ascii_case(&self.domain) {
                plan.local.push(member);
            } else {
                plan.foreign.push((authority, member));
            }
        }
        Ok(plan)
    }

    // ---- DIV-4 / C3: opt-in-only identifierQuery ----

    /// Found ONLY for opt-in enrollees; otherwise NotFound, indistinguishable from non-existent.
    /// Structurally leak-free: the answer depends only on enrollment.
    /// Whether `identifierQuery` finds `username` under the policy's discovery setting: an enrolled user always; with
    /// `all`, also a user this hub holds an unexpired KeyPackage for, under the name or its `mimi://` URI here.
    pub fn identifier_query(
        &self,
        username: &str,
        now_unix: u64,
    ) -> anyhow::Result<IdentifierQueryResult> {
        let answerable = self.is_enrolled(username)?
            || (self.policy.identifier_discovery == policy::Discovery::All
                && (self.store.holds_key_material(username, now_unix)?
                    || self.store.holds_key_material(
                        &format!("mimi://{}/u/{username}", self.domain),
                        now_unix,
                    )?));
        Ok(identifier_query(answerable))
    }

    // ---- C1/C2/C3: consent (protocol §5.7) ----
    //
    // A directional (requester -> target) authorization the TARGET's provider holds. Requests/updates
    // arrive from a peer provider; they are VALIDATED (mimi-core) then recorded. Privacy (§5.7): the
    // caller (http) answers the same whether or not the user or requester exists (201 on the JSON lane, 202 on the
    // wire lane): no oracle.
    // room_key '' = global scope; a room-specific record overrides global.

    fn room_key(room_uri: &Option<String>) -> &str {
        room_uri.as_deref().unwrap_or("")
    }

    /// C1: accept + process a `requestConsent` from another provider: a `request` or a `cancel` (§5.7).
    ///
    /// A `request` records a pending request UNLESS a terminal decision (grant/revoke) already exists for the scope (a
    /// request must not clobber a decision). A `cancel` withdraws the pending request of the same ConsentScope, and only
    /// when `peer`, the certificate the connection presented, authenticates the domain of the requester URI (§5.7: the
    /// requesterUri is in one of the domains of the sending provider): only the requester's own provider can withdraw
    /// its request. A cancel withdraws a pending request and nothing else, so a grant, a revoke or a preemptive denial
    /// the target made stays. A cancel with no matching request, or from another provider, changes nothing; the caller
    /// answers it as any other, so it says nothing about what exists. Validates well-formedness first (fail-closed).
    pub fn process_request_consent(
        &self,
        entry: &ConsentEntry,
        peer: Option<&crate::peer::PeerIdentity>,
        now_unix: u64,
    ) -> anyhow::Result<()> {
        validate_consent_entry(entry)?;
        let rk = Self::room_key(&entry.room_uri);
        match entry.operation {
            ConsentOperation::Request => {
                // §5.7: "the targetUri needs to be in one of the domains of the receiving provider, and the
                // requesterUri needs to be in one of the domains of the sending provider".
                if !self.is_local_user(&entry.target_uri)
                    || !peer_speaks_for(peer, &entry.requester_uri)
                {
                    anyhow::bail!(
                        "a requestConsent is taken only from the requester's provider, for a user of this provider"
                    );
                }
                // A request past `consent_request_days` is dropped first, so asking again renews it.
                self.expire_consent_requests(now_unix)?;
                if self
                    .store
                    .consent_state(&entry.requester_uri, &entry.target_uri, rk)?
                    .is_none()
                {
                    self.store.set_consent(
                        &entry.requester_uri,
                        &entry.target_uri,
                        rk,
                        "requested",
                        now_unix,
                    )?;
                }
            }
            ConsentOperation::Cancel => {
                let requester = user_domain(&entry.requester_uri)
                    .ok_or_else(|| anyhow::anyhow!("the requester URI names no provider domain"))?;
                if !peer.is_some_and(|peer| peer.authenticates(&requester)) {
                    anyhow::bail!("a cancel is taken only from the requester's provider");
                }
                self.store
                    .withdraw_consent_request(&entry.requester_uri, &entry.target_uri, rk)?;
            }
            ConsentOperation::Grant | ConsentOperation::Revoke => {
                anyhow::bail!("requestConsent takes request or cancel");
            }
        }
        Ok(())
    }

    /// C2: accept + process an `updateConsent` (grant / revoke) from another provider: the target's provider telling this
    /// one, the requester's, of its user's decision (§5.7: "For updateConsent the requesterUri needs to be in one of the
    /// domains of the receiving provider, and the targetUri needs to be in one of the domains of the sending
    /// provider"). It is recorded only when `peer`, the proof the request came with, authenticates the target's domain
    /// and the requester is a user of this provider; anything else changes nothing, and the caller answers it as any
    /// other. So no peer can record a decision for this provider's own users, whose KeyPackages the decisions gate
    /// ([`Self::keypackage_access`]); those are their own ([`Self::record_consent_decision`]).
    pub fn process_update_consent(
        &self,
        entry: &ConsentEntry,
        peer: Option<&crate::peer::PeerIdentity>,
        now_unix: u64,
    ) -> anyhow::Result<()> {
        validate_consent_entry(entry)?;
        if !self.is_local_user(&entry.requester_uri) || !peer_speaks_for(peer, &entry.target_uri) {
            anyhow::bail!(
                "an updateConsent is taken only from the target's provider, for a requester of this provider"
            );
        }
        self.record_consent_decision(entry, now_unix)
    }

    /// Record a grant or revoke as made by the entry's target: `grant`→granted, `revoke`→revoked (valid preemptively,
    /// no prior request needed). For a target of this provider this is the decision that gates its KeyPackages, so it
    /// is called only for a decision the target made itself, never for one a peer reports. A cancel is the
    /// requester's and goes through `requestConsent` ([`Self::process_request_consent`]). Any grant-carried
    /// client_key_packages are suite-gated against the policy's suites before they could be stored/used.
    pub fn record_consent_decision(
        &self,
        entry: &ConsentEntry,
        now_unix: u64,
    ) -> anyhow::Result<()> {
        validate_consent_entry(entry)?;
        let rk = Self::room_key(&entry.room_uri);
        match entry.operation {
            ConsentOperation::Grant => {
                for kp in &entry.client_key_packages {
                    mimi_gate_keypackage(kp, self.accepted_suites())?; // a grant's KeyPackages are gated before it is honoured
                }
                self.store.set_consent(
                    &entry.requester_uri,
                    &entry.target_uri,
                    rk,
                    "granted",
                    now_unix,
                )?;
            }
            ConsentOperation::Revoke => {
                self.store.set_consent(
                    &entry.requester_uri,
                    &entry.target_uri,
                    rk,
                    "revoked",
                    now_unix,
                )?;
            }
            ConsentOperation::Request | ConsentOperation::Cancel => {
                anyhow::bail!("a request or a cancel is a requestConsent, not an updateConsent");
            }
        }
        Ok(())
    }

    /// C3: the KeyPackage-access consent gate (protocol §5.2). Resolves whether `requester` may access
    /// `target`'s keying material (optionally for a specific room). A room-specific revoke →
    /// `NoConsentForThisRoom(6)`; a global revoke or no consent at all → `NoConsent(5)`; a grant (room or
    /// global) → `Allowed`. This is the enforcement PRIMITIVE; `serve_key_material_gated` applies it.
    pub fn keypackage_access(
        &self,
        requester_uri: &str,
        target_uri: &str,
        room_uri: Option<&str>,
    ) -> anyhow::Result<KeyPackageAccess> {
        // room-specific decision wins.
        if let Some(room) = room_uri {
            match self
                .store
                .consent_state(requester_uri, target_uri, room)?
                .as_deref()
            {
                Some("granted") => return Ok(KeyPackageAccess::Allowed),
                Some("revoked") => return Ok(KeyPackageAccess::NoConsentForThisRoom),
                _ => {} // fall through to the global scope
            }
        }
        match self
            .store
            .consent_state(requester_uri, target_uri, "")?
            .as_deref()
        {
            Some("granted") => return Ok(KeyPackageAccess::Allowed),
            Some("revoked") => return Ok(KeyPackageAccess::NoConsent),
            _ => {}
        }
        // A decision for every user of the requester's provider, read after the requester's own
        // (`consent_provider_grants`, `client_lane_consent.rs`).
        if self.policy.consent_provider_grants {
            if let Some(domain) = user_domain(requester_uri) {
                let scope = crate::client_lane_consent::provider_scope(&domain);
                if self.store.consent_state(&scope, target_uri, "")?.as_deref() == Some("granted") {
                    return Ok(KeyPackageAccess::Allowed);
                }
            }
        }
        Ok(KeyPackageAccess::NoConsent) // default-deny: no consent on record ⇒ no access
    }

    /// C3: consent-enforced KeyPackage serve. Returns `Ok(Some(kp))` only when `requester` is consented
    /// to reach `target`; otherwise `Ok(None)` carrying WHY via the [`KeyPackageAccess`] gate code (the
    /// caller maps 5/6 to the wire). The plain `serve_key_material` has no consent gate and no listener serves it:
    /// every KeyPackage a peer or a client takes goes through a consent-aware path.
    pub fn serve_key_material_gated(
        &self,
        requester_uri: &str,
        target_username: &str,
        target_uri: &str,
        room_uri: Option<&str>,
        now_unix: u64,
    ) -> anyhow::Result<Result<Option<Vec<u8>>, KeyPackageAccess>> {
        match self.keypackage_access(requester_uri, target_uri, room_uri)? {
            KeyPackageAccess::Allowed => {
                Ok(Ok(self.serve_key_material(target_username, now_unix)?))
            }
            deny => Ok(Err(deny)),
        }
    }

    /// `serve_key_material_gated` for a peer's `KeyMaterialRequest`: the same consent gate, then the oldest KeyPackage
    /// `meets` accepts (for the wire route, `mimi_core::gate::keypackage_meets` over the request's ciphersuites and
    /// required capabilities). KeyPackages that don't meet the request are left for another.
    pub fn serve_key_material_for(
        &self,
        requester_uri: &str,
        target_username: &str,
        target_uri: &str,
        room_uri: Option<&str>,
        now_unix: u64,
        meets: impl Fn(&[u8]) -> bool,
    ) -> anyhow::Result<Result<crate::store::KeyClaim, KeyPackageAccess>> {
        match self.keypackage_access(requester_uri, target_uri, room_uri)? {
            KeyPackageAccess::Allowed => {
                let claim = self.store.claim_key_package_meeting(
                    &self.key_package_user(target_username),
                    now_unix,
                    self.last_resort_reuse,
                    meets,
                )?;
                // Who it was served to, for whom and for which room: a Welcome that spends it reaches the user only in a
                // room that consent covers when it arrives (`keypackage_consent.rs`).
                if let crate::store::KeyClaim::Claimed(bytes) = &claim {
                    let kpref = keypackage_ref(bytes, self.accepted_suites())?;
                    self.store.record_kpref_served(
                        &kpref,
                        requester_uri,
                        target_uri,
                        room_uri,
                        now_unix,
                        now_unix + KEYPACKAGE_TTL_SECS,
                    )?;
                }
                Ok(Ok(claim))
            }
            deny => Ok(Err(deny)),
        }
    }

    // ---- report abuse (§5.9, DIV-8) ----

    /// §5.9: persist an abuse report from `peer`, after [`Self::authorize_reporter`]: the reporter must be a user of the
    /// peer's provider holding `canReportAbuse` in the room, refused with an [`abuse_report::ReportNotAllowed`] otherwise.
    /// `alleged_abuser_uri` MUST parse as a MIMI user
    /// URI (fail-closed: a report naming a malformed or non-user target is rejected rather than
    /// recorded against garbage); `reporting_user` may be empty (the draft's "optionally" reporter
    /// identity - see `AbuseReport`'s own doc comment). In a room this hub franks, every attached
    /// `AbusiveMessage` must carry this hub's frank for that message, sent by the alleged abuser in
    /// this room ([`abuse_report::check_messages`]); a report with one that does not is refused whole,
    /// and the error is an [`abuse_report::Unverified`]. In any other room the messages are counted
    /// as unverified and the report is accepted. The draft: "There is no response body. The
    /// response code only indicates if the abuse report was accepted, not if any specific automated
    /// or human action was taken." The schema has no message-body field: attached content is not
    /// kept. The caller-supplied note is stored verbatim, and no automated action is taken.
    pub fn process_report_abuse(
        &self,
        room_uri: &str,
        report: &mimi_core::protocol_wire::AbuseReport,
        peer: Option<&crate::peer::PeerIdentity>,
        now_unix: u64,
    ) -> anyhow::Result<()> {
        // Who may report is settled before any attached message is read, so a reporter who may not learns nothing of
        // the franks.
        self.authorize_reporter(room_uri, &report.reporting_user.0, peer)?;
        let room_franks = !report.messages.is_empty() && self.room_franking(room_uri)?.is_some();
        self.record_report_abuse(room_uri, report, room_franks, now_unix)
    }

    /// [`Self::process_report_abuse`] for a room this hub franks when `room_franks`.
    pub(crate) fn record_report_abuse(
        &self,
        room_uri: &str,
        report: &mimi_core::protocol_wire::AbuseReport,
        room_franks: bool,
        now_unix: u64,
    ) -> anyhow::Result<()> {
        let abuser = MimiUri::parse(&report.alleged_abuser_uri.0)?;
        if abuser.kind != Some(MimiKind::User) {
            anyhow::bail!(
                "allegedAbuserUri must be a user URI: {}",
                report.alleged_abuser_uri.0
            );
        }
        let counts =
            abuse_report::check_messages(self.franking.as_deref(), room_franks, room_uri, report)?;
        self.store
            .record_abuse_report(room_uri, report, counts, now_unix)
    }

    /// Count of persisted abuse reports for a room (test/inspection helper).
    pub fn abuse_report_count(&self, room_uri: &str) -> anyhow::Result<i64> {
        self.store.abuse_report_count(room_uri)
    }

    /// The (verified, unverified) message counts of a room's persisted abuse reports, oldest first (test/inspection
    /// helper).
    pub fn abuse_report_message_counts(&self, room_uri: &str) -> anyhow::Result<Vec<(i64, i64)>> {
        self.store.abuse_report_message_counts(room_uri)
    }

    // ---- M2 / R3: sender authorization (protocol §5.4 / §5.3) ----

    /// M2 + R3: authorize a message sender in a room this hub hosts. The `sending_uri` MUST be a
    /// valid MIMI user URI and an active participant (M2). This same check enforces R3: a
    /// removed/banned participant is no longer in `room_participants`, so their traffic is rejected.
    /// Ok(()) = may send.
    ///
    /// Deviation from the draft: §5.3 says block a removed member's messages/commits/proposals except
    /// a Remove/SelfRemove proposal. This hub relays opaque ciphertext and cannot see
    /// MLS handshake types inside it, so it blocks at participant-list granularity: once removed, a
    /// member can send nothing. This is stricter and correct for a ciphertext relay; there is nothing
    /// legitimate left for a removed member to send (a live member's own SelfRemove is sent while
    /// still in the list, so it passes this check before removal takes effect).
    pub fn authorize_sender(&self, room_uri: &str, sending_uri: &str) -> anyhow::Result<()> {
        self.assert_hub_of_record(room_uri)?;
        if sending_uri.len() > MAX_URI_LEN {
            anyhow::bail!("sendingUri too long");
        }
        let s = MimiUri::parse(sending_uri)?;
        if s.kind != Some(MimiKind::User) {
            anyhow::bail!("sendingUri must be a user URI: {sending_uri}");
        }
        let is_active = self
            .store
            .list_participants(room_uri)?
            .iter()
            .any(|(member, _authority)| *member == mimi_core::uri::canonical(sending_uri));
        if !is_active {
            anyhow::bail!(
                "sendingUri {sending_uri} is not an active participant of {room_uri} (M2/R3 reject)"
            );
        }
        // P5: if the room has a policy, the hub ALSO enforces canSendMessage (the ONE capability the hub
        // enforces per room-policy-04 §8.3; all other caps are client-enforced BY DESIGN). No policy set
        // ⇒ active-participation alone governs (backward-compatible with pre-C5 rooms).
        if let Some(policy) = self.room_policy(room_uri)? {
            let role = self.store.member_role(room_uri, sending_uri)?.unwrap_or(0);
            if !policy.can_send_message(role) {
                anyhow::bail!(
                    "sendingUri {sending_uri} (role {role}) lacks canSendMessage in {room_uri} (P5)"
                );
            }
        }
        Ok(())
    }

    // ---- P1-P6: room policy / RBAC (room-policy-04) ----

    /// Set a room's policy (validated before storage). Hub-of-record gated. Rejects a malformed
    /// policy before storage (`RoomPolicy::validate`). The hub enforces canSendMessage at runtime;
    /// the policy is also the authoritative source for role-change authorization checks.
    pub fn set_room_policy(
        &self,
        room_uri: &str,
        policy: &RoomPolicy,
        now_unix: u64,
    ) -> anyhow::Result<()> {
        self.assert_hub_of_record(room_uri)?;
        policy.validate()?;
        let json = serde_json::to_string(policy)?;
        self.store.set_room_policy(room_uri, &json, now_unix)
    }

    /// The room's policy (None = default-permissive, no policy set). Hub-of-record gated.
    pub fn room_policy(&self, room_uri: &str) -> anyhow::Result<Option<RoomPolicy>> {
        self.assert_hub_of_record(room_uri)?;
        match self.store.room_policy_json(room_uri)? {
            Some(json) => Ok(Some(serde_json::from_str(&json)?)),
            None => Ok(None),
        }
    }

    /// Assign a member's role in a room (P1: one role per member). Hub-of-record gated.
    pub fn set_member_role(
        &self,
        room_uri: &str,
        member_uri: &str,
        role_index: u32,
    ) -> anyhow::Result<()> {
        self.assert_hub_of_record(room_uri)?;
        self.store.set_member_role(room_uri, member_uri, role_index)
    }

    /// P4 (+P6): authorize a role change in a room, using the room's authoritative policy. The actor's
    /// current role (from member_role) must be permitted to move `target` from→to per the policy's
    /// authorized_role_changes. Errors if no policy is set (a role change needs a policy to authorize it).
    pub fn authorize_role_change(
        &self,
        room_uri: &str,
        actor_uri: &str,
        from_role: u32,
        to_role: u32,
    ) -> anyhow::Result<()> {
        let policy = self.room_policy(room_uri)?.ok_or_else(|| {
            anyhow::anyhow!("no room policy set for {room_uri}; cannot authorize a role change")
        })?;
        let actor_role = self
            .store
            .member_role(room_uri, actor_uri)?
            .ok_or_else(|| anyhow::anyhow!("actor {actor_uri} has no role in {room_uri}"))?;
        Ok(policy.authorize_role_change(actor_role, from_role, to_role)?)
    }

    // ---- DIV-10: applying a participant-list or room-policy change from a Commit ----

    /// Decode a `PublicMessage`-wrapped Commit (`mimi_core::commit_wire`) and apply its single
    /// custom proposal to this room's stored state. Dispatches on `proposal_type`; a value that
    /// matches neither custom proposal type this hub reads is refused. Hub-of-record gated (via the
    /// individual `add_participant`/`remove_participant`/`set_member_role`/`set_room_policy` calls
    /// this delegates to, each of which already enforces it).
    pub fn apply_update_commit(
        &self,
        room_uri: &str,
        commit_bytes: &[u8],
        now_unix: u64,
    ) -> Result<(), UpdateRefusal> {
        self.apply_commit_bundle(room_uri, commit_bytes, None, None, now_unix)
    }

    /// [`Self::apply_update_commit`] with the rest of the Commit's bundle: its `GroupInfoOption` and `RatchetTreeOption`,
    /// and the peer that sent it. For a room whose tree the hub keeps, the Commit is verified against the tree and staged
    /// before anything changes, and merged once the hub's tables are written; one the tree refuses changes nothing. For
    /// a room it does not keep yet, a Commit whose bundle carries a Full GroupInfo and a full tree seeds it
    /// (`room_tree`); by default the room's first Commit and any change that needs its proposer must seed it, checked
    /// before anything changes (`hosted_untracked`).
    fn apply_commit_bundle<'r>(
        &self,
        room_uri: &str,
        commit_bytes: &[u8],
        bundle: Option<(&GroupInfoOption, &Vec<u8>)>,
        requester: impl Into<crate::requester::Requester<'r>>,
        now_unix: u64,
    ) -> Result<(), UpdateRefusal> {
        let requester = requester.into();
        // A Commit refused for the changes it carries together says which rule refused it; any other is unreadable.
        let mut commit = decode_commit_proposals(commit_bytes).map_err(|error| {
            changes_refusal(&error).map_or(
                UpdateRefusal::Invalid("the commit is not one this hub can read"),
                change_refusal,
            )
        })?;
        // What the shared decoder does not read is decided here. The did_webvh_heads record is taken, for the room's
        // group rules to check (`didwebvh_rules`); so is `app_components`, held to `app_components_update` in a room
        // whose tree this hub keeps; any other component this hub has no rule for is refused as unreadable, as before
        // the decoder handed such updates back.
        if commit.unread_app_data.iter().any(|unread| {
            Some(unread.component) != crate::didwebvh_rules::heads_component()
                && unread.component != mimi_core::app_components::APP_COMPONENTS
        }) {
            return Err(UpdateRefusal::Invalid(
                "the commit is not one this hub can read",
            ));
        }
        // A KeyPackage the gate refuses (a foreign suite, a bad signature) refuses the whole Commit before anything changes.
        for added in &commit.adds {
            mimi_core::gate::mimi_gate_keypackage(&added.key_package, self.accepted_suites())
                .map_err(|_| UpdateRefusal::NotAllowed)?;
        }
        self.assert_hub_of_record(room_uri)
            .map_err(|_| UpdateRefusal::NotAllowed)?;
        // A Commit is accepted only at the epoch the hub learned from the room's latest accepted Commit, so one replayed
        // after it was accepted (or sent at an older epoch) changes nothing. A room the hub has seen no Commit for takes
        // the first at its own epoch.
        if let Some(room_epoch) = self
            .store
            .room_epoch(room_uri)
            .map_err(|_| UpdateRefusal::Store)?
        {
            if commit.epoch != room_epoch {
                return Err(UpdateRefusal::WrongEpoch(room_epoch));
            }
        }
        let tracked = match self
            .room_tracking(room_uri)
            .map_err(|_| UpdateRefusal::Store)?
        {
            Some(tracking) => Some(
                self.stage_tracked_commit(
                    room_uri,
                    &tracking,
                    commit_bytes,
                    bundle.map(|(group_info, _)| group_info),
                )
                .map_err(|refusal| {
                    self.naming_held_updates(room_uri, &commit, now_unix, refusal)
                })?,
            ),
            None => None,
        };
        // A client of one of our users is added only into a room the user's consent covers (`keypackage_consent.rs`),
        // checked before anything changes.
        self.require_added_clients_consented(
            room_uri,
            &commit,
            tracked.as_ref().and_then(|staged| staged.sender.as_deref()),
        )?;
        // A did_webvh client or the record is held to the group rules, which need the room's tree. A room whose tree the
        // hub does not keep takes either only in the Commit that seeds it, with the seed verified first (the rules a
        // joiner checks, `room_tree::verify_seed`), whatever the policy for untracked rooms.
        let all_basic = commit.adds.iter().all(crate::credential::added_is_basic);
        let changes_app_components = commit
            .unread_app_data
            .iter()
            .any(|unread| unread.component == mimi_core::app_components::APP_COMPONENTS);
        // Which components every member must list is checked against the tree, which only a tracked room has.
        if tracked.is_none() && changes_app_components {
            return Err(UpdateRefusal::Policy(
                "an app_components change to a room whose ratchet tree this hub does not keep",
            ));
        }
        let did_webvh_content = !all_basic || !commit.unread_app_data.is_empty();
        if tracked.is_none() && did_webvh_content {
            let seeds = bundle.is_some_and(|(group_info, ratchet_tree)| {
                group_info.representation == GroupInfoRepresentation::Full
                    && crate::room_tree::full_ratchet_tree(ratchet_tree).is_some()
            });
            if !seeds {
                return Err(UpdateRefusal::Policy(if all_basic {
                    "a did_webvh_heads change to a room whose ratchet tree this hub does not keep"
                } else {
                    "a client whose credential is not Basic, added to a room whose ratchet tree this hub does not keep"
                }));
            }
        }
        // An external Commit is verified against the room's tree, which only a tracked room has.
        if commit.external && tracked.is_none() {
            return Err(UpdateRefusal::Policy(
                "an external Commit to a room whose ratchet tree this hub does not keep",
            ));
        }
        // An external Commit's leaf is signed by the joiner's own key, so nothing in it ties the user it names to a provider:
        // the requester must speak for that user (a peer: the user's provider, as on `groupInfo`; a lane user: itself).
        if commit.external {
            let joiner = tracked
                .as_ref()
                .and_then(|staged| staged.joiner.as_deref())
                .and_then(|joiner| {
                    mimi_core::uri::MimiUri::parse(joiner)
                        .ok()
                        .map(|uri| (joiner, uri.authority))
                });
            if !joiner.is_some_and(|(joiner, domain)| {
                requester.may_speak_for(joiner, &domain, &self.domain)
            }) {
                return Err(UpdateRefusal::Policy(
                    "an external Commit's joiner is not a user of the provider that sent it",
                ));
            }
        }
        // An untracked room hosted here takes its first Commit, or one carrying a participant-list or room-policy change,
        // only with a bundle that seeds its tree (`hosted_untracked.rs`).
        let needs_seed = tracked.is_none()
            && (did_webvh_content
                || (self.policy.untracked_rooms == policy::UntrackedRooms::Refuse
                    && self.untracked_needs_seed(room_uri, &commit)?));
        let by_value = commit.updates.clone();
        // A tracked room's changes carried by value are the committer's to make (room-policy-04 §8.1); a change named
        // by reference was authorized for its own proposer when it was held.
        if let Some(staged) = &tracked {
            self.authorize_tracked_commit(room_uri, staged, &commit, now_unix)?;
        }
        let held_updates = self.include_held_proposals(room_uri, &mut commit, now_unix)?;
        // A tracked room's clients and its list stay paired (`list_leaves.rs`), held proposals counted.
        if let Some(staged) = &tracked {
            self.require_list_leaves_paired(room_uri, staged, &commit)?;
        }
        let seed = if needs_seed {
            let seed = self
                .required_seed(room_uri, commit_bytes, &commit, &by_value, bundle, requester)
                .inspect_err(|why| {
                    eprintln!(
                        "[mimihubd] {room_uri}: refused a Commit to a room whose tree this hub does not keep: {why:?}"
                    );
                })?;
            Some(seed)
        } else {
            None
        };
        // A Commit that will seed the room's tree may not replace the room's state with the group's (`seed_check.rs`).
        if let (None, Some((group_info, ratchet_tree))) = (&tracked, bundle) {
            let creator = match &seed {
                Some((_, creator)) => creator.clone(),
                None => self.new_room_creator(
                    room_uri,
                    commit.epoch,
                    group_info,
                    ratchet_tree,
                    requester,
                )?,
            };
            self.check_seed_keeps_room_state(
                room_uri,
                &commit,
                group_info,
                ratchet_tree,
                creator.as_deref(),
            )?;
        }
        let epoch = commit.epoch;
        let joiner = tracked.as_ref().and_then(|staged| staged.joiner.clone());
        self.apply_decoded_commit(
            room_uri,
            &commit,
            joiner.as_deref(),
            held_updates > 0,
            tracked.is_some(),
            now_unix,
        )?;
        self.store
            .commit_accepted_at(room_uri, epoch)
            .map_err(|_| UpdateRefusal::Store)?;
        match (tracked, bundle, seed) {
            (Some(staged), _, _) => {
                self.merge_tracked_commit(staged)?;
                self.keep_group_info_after(room_uri, epoch + 1, bundle.map(|(info, _)| info))
            }
            (None, Some((group_info, _)), Some((seed, _))) => {
                self.write_seed(room_uri, epoch, seed, group_info)
            }
            (None, Some((group_info, ratchet_tree)), None) => {
                self.seed_from_bundle(room_uri, epoch, requester, group_info, ratchet_tree)
            }
            (None, None, _) => Ok(()),
        }
    }

    /// For a tracked room, the checks on what a Commit carries by value that need its committer: a first `roles_list` is
    /// refused (room-policy PR #52: a `roles_list` is set when the group is created), and each participant-list change is
    /// authorized for the committer against the room's policy and list as they stand.
    fn authorize_tracked_commit(
        &self,
        room_uri: &str,
        staged: &crate::room_tree::StagedRoomCommit,
        commit: &DecodedCommit,
        now_unix: u64,
    ) -> Result<(), UpdateRefusal> {
        // An external Commit (protocol-07 §5.6): the room must allow one, nothing may be held for the epoch (no proposal
        // would be lost, since this hub staples none), it may change the list only to add its joiner, and the joiner
        // must be one who may join that way (`external_join.rs`).
        if let Some(joiner) = &staged.joiner {
            if commit
                .updates
                .iter()
                .any(|change| change.proposal_type != MIMI_PARTICIPANT_LIST_PROPOSAL_TYPE)
            {
                return Err(UpdateRefusal::Policy(
                    "an external Commit may change nothing but its joiner's place in the participant list",
                ));
            }
            if !commit.references.is_empty()
                || !self
                    .store
                    .held_proposals(room_uri, commit.epoch, now_unix)
                    .map_err(|_| UpdateRefusal::Store)?
                    .is_empty()
            {
                return Err(UpdateRefusal::Policy(
                    "external Commits are refused while proposals are held for the epoch",
                ));
            }
            let change = commit
                .updates
                .iter()
                .find(|change| change.proposal_type == MIMI_PARTICIPANT_LIST_PROPOSAL_TYPE)
                .map(|change| {
                    decode_participant_list_update(&change.payload).map(|mut update| {
                        for added in &mut update.added_participants {
                            added.user_uri = mimi_core::uri::canonical(&added.user_uri);
                        }
                        update
                    })
                })
                .transpose()
                .map_err(|_| UpdateRefusal::Invalid("the participant list update is malformed"))?;
            return self.authorize_external_join(room_uri, joiner, change.as_ref());
        }
        if adds_first_roles_list(staged.had_roles_list, &commit.updates) {
            return Err(UpdateRefusal::Policy(
                "a roles_list is set when the room's group is created, not added by a later Commit",
            ));
        }
        // A change to a room-policy component needs its capability in the committer's role (room-policy-04 §8.6, the
        // proposer of a change carried by value), in a room that has roles: `canChangeRoleDefinitions` for the
        // roles_list, `canChangeRoomMembershipStyle` for the base policy, and `canChangeMlsOperationalPolicies` (listed
        // "(reserved)" in -04, read as the draft's own capability) for the operational policy. Each participant-list
        // change is authorized for the committer against the room's policy and list as they stand.
        let policy = self
            .room_policy(room_uri)
            .map_err(|_| UpdateRefusal::Store)?;
        let rows = self
            .store
            .list_participant_rows(room_uri)
            .map_err(|_| UpdateRefusal::Store)?;
        // A bare change to which components every member must list (one that sets or removes no state with it) narrows
        // who may join the room, as a base policy change does, and needs the same capability. One that comes with its
        // component's state is authorized by that state's own rule, above.
        if let Some(roled) = policy.as_ref().filter(|policy| !policy.roles.is_empty()) {
            let (before, after) = staged.contexts();
            if crate::app_components_update::change(before, after)
                .is_some_and(|change| crate::app_components_update::is_bare(&change, before, after))
            {
                let role = staged.sender.as_deref().and_then(|sender| {
                    rows.iter()
                        .find(|row| row.member_uri == sender)
                        .and_then(|row| row.role_index)
                });
                if !role.and_then(|role| roled.role(role)).is_some_and(|role| {
                    role.has(mimi_core::room_policy::Capability::ChangeRoomMembershipStyle)
                }) {
                    return Err(UpdateRefusal::Policy(
                        "the committer's role may not change which components the room requires \
                         (canChangeRoomMembershipStyle)",
                    ));
                }
            }
        }
        crate::role_checks::authorize_by_value(
            policy.as_ref(),
            &rows,
            staged.sender.as_deref(),
            &commit.updates,
        )
    }

    /// Refuse a Commit to a tracked room after which its clients and its participant list are not paired: a client added
    /// for a user not listed after it, a user taken off the list who keeps a client, or a listed user's client removed by
    /// anyone but that user as its own (room-policy-04 §8.1.2, `list_leaves.rs`).
    fn require_list_leaves_paired(
        &self,
        room_uri: &str,
        staged: &crate::room_tree::StagedRoomCommit,
        commit: &DecodedCommit,
    ) -> Result<(), UpdateRefusal> {
        let rows = self
            .store
            .list_participant_rows(room_uri)
            .map_err(|_| UpdateRefusal::Store)?;
        let before = mimi_core::participant_list::ParticipantListData {
            participants: rows
                .iter()
                .map(|row| mimi_core::participant_list::UserRolePair {
                    user_uri: row.member_uri.clone(),
                    role_index: row.role_index.unwrap_or(0),
                })
                .collect(),
        };
        let after = mimi_core::participant_list::apply_updates(
            &before,
            &crate::hosted_untracked::list_updates(&commit.updates)?,
        )
        .map_err(|_| {
            UpdateRefusal::Invalid("the participant list update does not apply to the room's list")
        })?;
        let view = staged.list_and_leaves(
            before
                .participants
                .into_iter()
                .map(|pair| (pair.user_uri, pair.role_index))
                .collect(),
            after
                .participants
                .into_iter()
                .map(|pair| pair.user_uri)
                .collect(),
        )?;
        let policy = self
            .room_policy(room_uri)
            .map_err(|_| UpdateRefusal::Store)?;
        crate::list_leaves::require_paired(&view, policy.as_ref()).map_err(|why| {
            eprintln!("[mimihubd] refused a Commit for {room_uri} (tracked): {why}");
            UpdateRefusal::Invalid(why)
        })
    }

    /// `refusal` of a Commit that does not apply to the room's group, saying which held Updates it names, when it names any:
    /// its committer can make it again without them, since the next Commit need not include an Update.
    fn naming_held_updates(
        &self,
        room_uri: &str,
        commit: &DecodedCommit,
        now_unix: u64,
        refusal: UpdateRefusal,
    ) -> UpdateRefusal {
        if !matches!(refusal, UpdateRefusal::NotAllowed) || commit.references.is_empty() {
            return refusal;
        }
        let Ok(held) = self.store.held_proposals(room_uri, commit.epoch, now_unix) else {
            return refusal;
        };
        let updates: Vec<Vec<u8>> = held
            .into_iter()
            .filter(|(name, message)| {
                commit.references.contains(name)
                    && decode_proposal_message(message)
                        .is_ok_and(|held| matches!(held.proposal, ReadProposal::Update(_)))
            })
            .map(|(name, _)| name)
            .collect();
        if updates.is_empty() {
            return refusal;
        }
        UpdateRefusal::InvalidProposals(
            "the Commit does not apply to the room's group with the Updates it names; it need not include them",
            updates,
        )
    }

    /// Read the proposals `commit` names by reference into it, from what this hub holds for the room at the Commit's
    /// epoch (protocol-07 §3.5, RFC 9420 §12.4). Every reference must name a proposal held for that epoch, and every
    /// proposal of a held leave must be named ([`held_together::demanded`]): the hub requires the next Commit to include
    /// them. A held Remove joins the Commit's Removes and a held change becomes its change; a held change beside one sent by value is a second change.
    /// Answers how many held Updates it includes.
    fn include_held_proposals(
        &self,
        room_uri: &str,
        commit: &mut DecodedCommit,
        now_unix: u64,
    ) -> Result<usize, UpdateRefusal> {
        let held = self
            .store
            .held_proposals(room_uri, commit.epoch, now_unix)
            .map_err(|_| UpdateRefusal::Store)?;
        let unknown: Vec<Vec<u8>> = commit
            .references
            .iter()
            .enumerate()
            .filter(|(at, reference)| {
                commit.references[..*at].contains(reference)
                    || !held.iter().any(|(name, _)| name == *reference)
            })
            .map(|(_, reference)| reference.clone())
            .collect();
        if !unknown.is_empty() {
            return Err(UpdateRefusal::InvalidProposals(
                "the Commit names a proposal this hub does not hold for its epoch, or names one twice",
                unknown,
            ));
        }
        let left_out: Vec<Vec<u8>> = held_together::demanded(&held)?
            .into_iter()
            .filter(|name| !commit.references.contains(name))
            .collect();
        if !left_out.is_empty() {
            return Err(UpdateRefusal::InvalidProposals(
                "the Commit leaves out proposals this hub holds for its epoch",
                left_out,
            ));
        }
        let mut updates = 0;
        for reference in &commit.references {
            let (_, message) = held
                .iter()
                .find(|(name, _)| name == reference)
                .ok_or(UpdateRefusal::Store)?;
            match decode_proposal_message(message)
                .map_err(|_| UpdateRefusal::Store)?
                .proposal
            {
                ReadProposal::Remove(leaf) => commit.removes.push(leaf),
                ReadProposal::Change(change) => commit.updates.push(change),
                ReadProposal::Update(_) => updates += 1,
            }
        }
        check_changes(&commit.updates).map_err(change_refusal)?;
        Ok(updates)
    }

    /// Apply a Commit whose references are already read in: its participant-list updates, merged into one against the
    /// list before the Commit (protocol-07 §7.5, [`mimi_core::participant_list::merge_updates`]), its room-policy change,
    /// or both ([`check_changes`] has already refused any other combination). Everything is decoded and checked before
    /// anything is written; the participant change is written first and the room policy second, so only a store failure
    /// between the two writes could leave one without the other.
    fn apply_decoded_commit(
        &self,
        room_uri: &str,
        commit: &DecodedCommit,
        joiner: Option<&str>,
        carries_held_update: bool,
        tracked: bool,
        now_unix: u64,
    ) -> Result<(), UpdateRefusal> {
        // A Commit that changes no list or policy is taken when it is an external Commit by a listed user's new client;
        // when its every proposal is a member's Update this hub held, taken in by reference; or, in a room whose tree
        // this hub keeps, when it adds or removes clients and nothing else: each such client was judged against the
        // list before this (`list_leaves.rs`: a further client of one's own by canAddOwnClient, one's own client removed
        // by canRemoveOwnClient, another's by canKick, room-policy-04 §8.1.1-§8.1.2). A room whose tree this hub does not
        // keep cannot name the committer of such a Commit, and refuses it.
        //
        // In a room whose tree this hub keeps, it is also taken when it adds and removes no client: the committer renews
        // its own path, beside Updates this hub held or the did_webvh_heads record. RFC 9420 §12.4: "A member of the
        // group MAY send a Commit that references no proposals at all, which would thus have an empty proposals vector.
        // Such a Commit resets the sender's leaf and the nodes along its direct path, and provides forward secrecy and
        // post-compromise security with regard to the sender of the Commit." With the record it is a did_webvh member's
        // log move (§Updating a Credential): its new credential in a leaf of its own and the record raised to the new
        // head. By here the Commit was staged on the tree, every renewed leaf (the update path's included) is a successor
        // of the one it replaces (`list_leaves.rs`), and the group rules decided the leaf and the record
        // (`didwebvh_rules::check_commit`); the decoder took no proposal but these, and any other unread component was
        // refused above.
        if commit.updates.is_empty() {
            let only_held_updates = carries_held_update
                && commit.adds.is_empty()
                && commit.removes.is_empty()
                && commit.unread_app_data.is_empty();
            let own_path_only = tracked && commit.adds.is_empty() && commit.removes.is_empty();
            // Beside its clients, such a Commit may carry the did_webvh_heads record, the only unread component this hub
            // takes (checked above, and held to the group rules on the room's tree): a did_webvh member's Add raises
            // the record to the head that authorizes the device it adds.
            let only_clients = !commit.adds.is_empty() || !commit.removes.is_empty();
            return match joiner {
                Some(_) => Ok(()),
                None if only_held_updates || own_path_only => Ok(()),
                None if only_clients && tracked => Ok(()),
                None if only_clients => Err(UpdateRefusal::Invalid(
                    "no-change-untracked: a Commit that adds or removes clients and changes no list, in a room whose \
                     tree this hub does not keep, so its committer cannot be named",
                )),
                None => Err(UpdateRefusal::Invalid(
                    "the Commit carries no participant-list, room-policy or room-metadata change",
                )),
            };
        }
        let mut operational = None;
        let mut list_updates = Vec::new();
        let mut roles = None;
        let mut base = None;
        let mut metadata = None;
        for change in &commit.updates {
            match change.proposal_type {
                MIMI_PARTICIPANT_LIST_PROPOSAL_TYPE => {
                    let mut update =
                        decode_participant_list_update(&change.payload).map_err(|_| {
                            UpdateRefusal::Invalid("the participant list update is malformed")
                        })?;
                    // Users are named in one form, so a differently spelled URI is the same user.
                    for added in &mut update.added_participants {
                        added.user_uri = mimi_core::uri::canonical(&added.user_uri);
                    }
                    list_updates.push(update);
                }
                MIMI_ROLES_LIST_PROPOSAL_TYPE => {
                    roles = Some(
                        decode_role_data(&change.payload)
                            .map_err(|_| UpdateRefusal::Invalid("the role list is malformed"))?,
                    );
                }
                MIMI_BASE_ROOM_POLICY_PROPOSAL_TYPE => {
                    base = Some(decode_base_room_policy(&change.payload).map_err(|_| {
                        UpdateRefusal::Invalid("the base room policy is malformed")
                    })?);
                }
                mimi_core::operational_parameters::MIMI_OPERATIONAL_POLICY_PROPOSAL_TYPE => {
                    mimi_core::operational_parameters::decode_operational_parameters(
                        &change.payload,
                    )
                    .map_err(|_| UpdateRefusal::Invalid("the operational policy is malformed"))?;
                    operational = Some(change.payload.clone());
                }
                mimi_core::room_metadata::MIMI_ROOM_METADATA_PROPOSAL_TYPE => {
                    // Display data (protocol-07 §10): read with bounds, kept as sent, and enforced on nothing. It names
                    // its own room, so a value naming another room is refused (the seed's rule too).
                    crate::room_tree::check_room_metadata(&change.payload, room_uri).map_err(
                        |refusal| {
                            UpdateRefusal::Invalid(match refusal {
                                crate::room_tree::MetadataRefusal::Malformed => {
                                    "the room metadata is malformed"
                                }
                                crate::room_tree::MetadataRefusal::AnotherRoom => {
                                    "the room metadata names another room"
                                }
                            })
                        },
                    )?;
                    metadata = Some(change.payload.clone());
                }
                _ => {
                    return Err(UpdateRefusal::Invalid(
                        "the proposal type is not recognized",
                    ))
                }
            }
        }
        // Every update indexes the list before the Commit, so they are applied as one; a user two of them touch is
        // refused where that one update is checked against the list.
        let participants = if list_updates.is_empty() {
            None
        } else {
            Some(mimi_core::participant_list::merge_updates(&list_updates))
        };
        self.assert_hub_of_record(room_uri)
            .map_err(|_| UpdateRefusal::NotAllowed)?;
        self.check_commit_against_list(
            room_uri,
            commit,
            joiner,
            participants
                .as_ref()
                .unwrap_or(&ParticipantListUpdate::default()),
        )?;
        // The policy the room ends with: a new role list keeps the base policy (or the draft's default while the room
        // has none); a new base policy keeps the roles, and a room with no roles stored takes the roles first.
        let policy = if roles.is_some() || base.is_some() {
            let stored = self
                .room_policy(room_uri)
                .map_err(|_| UpdateRefusal::Store)?;
            let roles = match (roles, &stored) {
                (Some(roles), _) => roles,
                (None, Some(stored)) => stored.roles.clone(),
                (None, None) => {
                    return Err(UpdateRefusal::Policy(
                        "the room has no roles yet; send the role list first",
                    ))
                }
            };
            let base = base
                .or_else(|| stored.map(|policy| policy.base))
                .unwrap_or_default();
            let policy = RoomPolicy { base, roles };
            policy
                .validate()
                .map_err(|_| UpdateRefusal::Policy("the room policy is not valid"))?;
            Some(policy)
        } else {
            None
        };
        if let Some(update) = &participants {
            self.check_roles_held(room_uri, policy.as_ref(), update)?;
            self.apply_participant_list_update(room_uri, update, now_unix)?;
        }
        if let Some(policy) = policy {
            self.store_room_policy(room_uri, policy, now_unix)?;
        }
        if let Some(operational) = operational {
            self.set_operational_policy(room_uri, &operational)?;
        }
        match metadata {
            Some(metadata) => self
                .store
                .set_room_metadata(room_uri, &metadata, now_unix)
                .map_err(|e| store_refusal(&e)),
            None => Ok(()),
        }
    }

    /// Every role a participant-list change puts a user in is one the room's policy defines (or 0, out of the room):
    /// the policy this Commit ends with when it carries one, else the stored one. A ban into role 1 is therefore refused
    /// while the list does not define role 1 (room-policy PR #51). A room with no policy has no roles to check against
    /// and is not checked. Who made the change is checked only for a room whose ratchet tree the hub keeps, where the
    /// sender's leaf maps to a member ([`crate::role_checks`]); for any other room it is not (DIVERGENCES, DIV-15).
    fn check_roles_held(
        &self,
        room_uri: &str,
        ending_policy: Option<&RoomPolicy>,
        update: &ParticipantListUpdate,
    ) -> Result<(), UpdateRefusal> {
        let stored;
        let policy = match ending_policy {
            Some(policy) => policy,
            None => {
                stored = self
                    .room_policy(room_uri)
                    .map_err(|_| UpdateRefusal::Store)?;
                match &stored {
                    Some(policy) => policy,
                    None => return Ok(()),
                }
            }
        };
        let roles = update
            .added_participants
            .iter()
            .map(|added| added.role_index)
            .chain(
                update
                    .changed_role_participants
                    .iter()
                    .map(|changed| changed.role_index),
            );
        for role in roles {
            if !policy.role_can_be_held(role) {
                return Err(UpdateRefusal::Policy(
                    "a participant is given a role the room's policy does not define",
                ));
            }
        }
        Ok(())
    }

    /// The room's metadata as its last accepted update sent it (protocol-07 §10), if it has any.
    pub fn room_metadata(&self, room_uri: &str) -> anyhow::Result<Option<Vec<u8>>> {
        self.store.room_metadata(room_uri)
    }

    /// What a Commit's `Add` and `Remove` proposals must say beside its change (when it has any), checked against the list the room holds now
    /// and the update (§7.5): every user the update adds has an `Add` for one of its clients, no `Add` is for a user who is
    /// neither listed nor added by the update, and an update that removes users has a `Remove` to go with them. Here a
    /// `Remove` is only a leaf index: in an untracked room the hub holds no ratchet tree to map it to a user, so a `Remove`
    /// without a removed user (one device of a listed user) is allowed, and an `Add` for a listed user (a second device)
    /// too. A tracked room's Removes are also checked against its tree (`list_leaves.rs`).
    fn check_commit_against_list(
        &self,
        room_uri: &str,
        commit: &DecodedCommit,
        joiner: Option<&str>,
        update: &ParticipantListUpdate,
    ) -> Result<(), UpdateRefusal> {
        const MISMATCH: UpdateRefusal =
            UpdateRefusal::Invalid("the Commit's Add and Remove proposals do not match its change");
        self.assert_hub_of_record(room_uri)
            .map_err(|_| UpdateRefusal::NotAllowed)?;
        // A Commit with the change alone is read as it always was: a participant can be listed before any client is added.
        if commit.adds.is_empty() && commit.removes.is_empty() && joiner.is_none() {
            return Ok(());
        }
        let rows = self
            .store
            .list_participant_rows(room_uri)
            .map_err(|_| UpdateRefusal::Store)?;
        // Stored URIs and a decoded update's are canonical; an Add's user is read in the same form, by its credential.
        let added_users: Vec<Option<String>> = commit
            .adds
            .iter()
            .map(|added| crate::credential::added_user(added, self.accepted_suites()))
            .collect();
        let named = |user: &Option<String>| -> bool {
            user.as_ref().is_some_and(|uri| {
                rows.iter().any(|row| &row.member_uri == uri)
                    || update
                        .added_participants
                        .iter()
                        .any(|added| &added.user_uri == uri)
            })
        };
        if added_users.iter().any(|user| !named(user)) {
            return Err(MISMATCH);
        }
        for added in &update.added_participants {
            // An external Commit's joiner arrives by its ExternalInit, not by an Add.
            if joiner != Some(added.user_uri.as_str())
                && !added_users
                    .iter()
                    .any(|user| user.as_deref() == Some(added.user_uri.as_str()))
            {
                return Err(MISMATCH);
            }
        }
        if !update.removed_indices.is_empty() && commit.removes.is_empty() {
            return Err(MISMATCH);
        }
        Ok(())
    }

    /// Validate and store a room policy that arrived in an update.
    fn store_room_policy(
        &self,
        room_uri: &str,
        policy: RoomPolicy,
        now_unix: u64,
    ) -> Result<(), UpdateRefusal> {
        policy
            .validate()
            .map_err(|_| UpdateRefusal::Policy("the room policy is not valid"))?;
        self.set_room_policy(room_uri, &policy, now_unix)
            .map_err(|e| store_refusal(&e))
    }

    /// `update` (§5.3): the request body is an `UpdateRequest`, which for MLS is a `HandshakeBundle`. A Commit bundle's
    /// commit goes through [`Self::apply_update_commit`]; a bundle of proposals is a member leaving (protocol-07 §3.5)
    /// and goes through [`Self::hold_leave_proposals`]. The Welcome, `GroupInfoOption` and `RatchetTreeOption` of a Commit
    /// bundle are read and suite-gated by the codec.
    ///
    /// What an accepted request changes and what is handed out of it are one write: the room's list, policy, epoch and
    /// tree, the other providers' outbox rows and the local members' queues. A hub that stops anywhere in it, or whose
    /// store fails, is where it was before the request, answers [`UpdateRefusal::Store`] if it still can, and takes the
    /// same request again.
    pub fn apply_update_request<'r>(
        &self,
        room_uri: &str,
        body: &[u8],
        requester: impl Into<crate::requester::Requester<'r>>,
        now_unix: u64,
    ) -> Result<(), UpdateRefusal> {
        let requester = requester.into();
        let bundle =
            HandshakeBundle::decode(body, self.accepted_suites()).map_err(|error| match error {
                WireError::CiphersuiteGate(_) => UpdateRefusal::NotAllowed,
                _ => UpdateRefusal::Invalid("the body is not an UpdateRequest this hub can read"),
            })?;
        match bundle {
            HandshakeBundle::Commit {
                proposal_or_commit,
                welcome,
                group_info_option,
                ratchet_tree_option,
            } => {
                let welcome = welcome
                    .as_deref()
                    .map(|welcome| (welcome, ratchet_tree_option.as_slice()));
                // The size every local queue takes (`store::MAX_HANDSHAKE_BYTES`), asked before anything is written.
                if proposal_or_commit.len() > store::MAX_HANDSHAKE_BYTES {
                    return Err(UpdateRefusal::Limit(
                        "the commit is larger than this hub hands out",
                    ));
                }
                if welcome.is_some_and(|(bare, _)| {
                    bare.len() + fanout::WELCOME_ENVELOPE_BYTES > store::MAX_HANDSHAKE_BYTES
                }) {
                    return Err(UpdateRefusal::Limit(
                        "the welcome is larger than this hub hands out",
                    ));
                }
                if welcome.is_some_and(|(bare, tree)| !fanout::welcome_is_read(bare, tree)) {
                    return Err(UpdateRefusal::Invalid(
                        "the bundle's Welcome is not one this hub can read",
                    ));
                }
                self.in_one_write("Commit", room_uri, || {
                    let before = self
                        .store
                        .list_participant_rows(room_uri)
                        .map_err(|_| UpdateRefusal::Store)?;
                    self.apply_commit_bundle(
                        room_uri,
                        &proposal_or_commit,
                        Some((&group_info_option, &ratchet_tree_option)),
                        requester,
                        now_unix,
                    )?;
                    Ok(self.fan_out_commit(
                        room_uri,
                        &proposal_or_commit,
                        welcome,
                        &before,
                        now_unix,
                    ))
                })
            }
            HandshakeBundle::Proposal {
                proposal_or_commit,
                more_proposals,
            } => {
                // One proposal alone that is an Update is a member renewing its own leaf; anything else is a leave.
                let lone_update = more_proposals.is_empty()
                    && decode_proposal_message(&proposal_or_commit)
                        .is_ok_and(|proposal| matches!(proposal.proposal, ReadProposal::Update(_)));
                self.in_one_write("held proposals", room_uri, || {
                    let held = if lone_update {
                        self.hold_update_proposal(
                            room_uri,
                            requester,
                            &proposal_or_commit,
                            now_unix,
                        )?;
                        vec![proposal_or_commit.clone()]
                    } else {
                        self.hold_leave_proposals(
                            room_uri,
                            requester,
                            std::iter::once(&proposal_or_commit).chain(&more_proposals),
                            now_unix,
                        )?
                    };
                    // A member that is handed a proposal has to find it in the next Commit, so only what is held goes out.
                    Ok(match held.split_first() {
                        Some((first, more)) => {
                            self.fan_out_proposals(room_uri, first, more, now_unix)
                        }
                        None => Ok(fanout::FanoutReport::default()),
                    })
                })
            }
        }
    }

    /// Run `writes`, a change to `room_uri` and the hand-out of `what` changed it, as one write. A hand-out the store
    /// fails takes the change back with it, and so does a new member here whose queue has no room for their Welcome.
    fn in_one_write(
        &self,
        what: &str,
        room_uri: &str,
        writes: impl FnOnce() -> Result<anyhow::Result<fanout::FanoutReport>, UpdateRefusal>,
    ) -> Result<(), UpdateRefusal> {
        let written = self.store.atomically(|| {
            writes()?.map_err(|error| {
                // Of what is handed out, only a new member's Welcome ends the write when a queue refuses it.
                if error.downcast_ref::<store::QueueRefused>().is_some() {
                    eprintln!("[mimihubd] {what} for {room_uri} is refused: a new member's Welcome queue refused the Welcome: {error}");
                    return UpdateRefusal::Limit(NO_ROOM_FOR_WELCOME);
                }
                eprintln!("[mimihubd] fan-out: {what} for {room_uri} could not be queued, so nothing of it is kept: {error}");
                UpdateRefusal::Store
            })
        });
        let report = written.map_err(|error| {
            eprintln!("[mimihubd] {what} for {room_uri} could not be written: {error}");
            UpdateRefusal::Store
        })??;
        log_fanout(what, room_uri, Ok(report));
        Ok(())
    }

    /// Hold a leaving member's proposals for the room's next Commit (protocol-07 §3.5): one participant-list change that
    /// only removes participants, and `Remove`s for the devices of the user leaving, all of one epoch. They are held by
    /// `ProposalRef`, and the next Commit at that epoch must include every one by reference.
    ///
    /// The hub verifies no proposal's signature (it holds no group state), so what it requires a Commit to include is
    /// bounded by who asked: every user the change removes is one the requester speaks for (a peer: a user of a provider
    /// its proof authenticates; a lane user: itself, see `requester.rs`). A
    /// `Remove` is a leaf index, which the hub maps to a user only in a room whose tree it keeps; in any other it is not
    /// bound to a provider, and the room's bounds on what it holds (`store::MAX_PENDING_PROPOSALS_PER_ROOM`, the byte bounds) and their expiry
    /// (`store::PROPOSAL_TTL_SECS`) bound what a leave can make the next Commit carry. Members verify each proposal before
    /// committing it, so one they cannot verify holds the room's Commits at that epoch until it expires.
    ///
    /// The epoch is the one the hub learned from the room's latest accepted Commit (persisted with the room); a room the
    /// hub has not seen a Commit for takes a leave at the leave's own epoch.
    ///
    /// Refused, in this order: what is not a leave, read from the messages alone (`invalidProposal`: a change that adds
    /// or changes a role, a room-policy change, two changes, proposals of more than one epoch, or `Remove`s with no
    /// change, since a Commit of `Remove`s alone is not one this hub reads and holding them would hold the room); a peer with
    /// no certificate (`notAllowed`); another epoch than the room's (`wrongEpoch` naming it, so a leave replayed after its
    /// Commit says so whatever its indices name now); a removed index past the room's list (`invalidProposal`) or a
    /// removed user the requester does not speak for (`notAllowed`, as a room this hub does not host); in a room whose tree
    /// this hub keeps, `Remove`s that are not exactly the clients of the users the change takes off (`notAllowed`: "the
    /// removal of every device of its user, itself included", protocol-07 §3.5); a message or a room's held
    /// proposals past their bounds (`notAllowed` saying so).
    ///
    /// Answers the messages it holds now, which are the ones to hand out: what is held already, as when two devices of one
    /// user leave at once, is not held a second time ([`held_together::not_held_yet`]), since one Commit could not carry
    /// both.
    pub fn hold_leave_proposals<'a, 'r>(
        &self,
        room_uri: &str,
        requester: impl Into<crate::requester::Requester<'r>>,
        messages: impl Iterator<Item = &'a Vec<u8>>,
        now_unix: u64,
    ) -> Result<Vec<Vec<u8>>, UpdateRefusal> {
        let requester = requester.into();
        const NOT_A_LEAVE: UpdateRefusal = UpdateRefusal::Invalid(
            "proposals are taken only as a leave: Removes and one participant-list change that only removes",
        );
        self.assert_hub_of_record(room_uri)
            .map_err(|_| UpdateRefusal::NotAllowed)?;
        // What the messages are is read first, from their bytes alone; then that the request named its sender, the
        // room's epoch, whose provider the removed users are, and the bounds. Only the provider of a participant a leave
        // removes learns what the room holds.
        let mut epoch = None;
        let mut change = None;
        let mut change_at = 0;
        let mut oversized = false;
        let mut sent = Vec::new();
        for message in messages {
            oversized |= message.len() > crate::store::MAX_PROPOSAL_BYTES;
            let proposal = decode_proposal_message(message)
                .map_err(|_| UpdateRefusal::Invalid("a proposal is not one this hub can read"))?;
            if *epoch.get_or_insert(proposal.epoch) != proposal.epoch {
                return Err(UpdateRefusal::Invalid(
                    "the proposals are not all of one epoch",
                ));
            }
            match &proposal.proposal {
                // -07 §3.5: the leaving client proposes the removal of every device of its user, itself included.
                ReadProposal::Remove(_) => {}
                // An Update is held alone (`held_update.rs`), never as part of a leave.
                ReadProposal::Update(_) => return Err(NOT_A_LEAVE),
                ReadProposal::Change(decoded) => {
                    if change.is_some()
                        || decoded.proposal_type != MIMI_PARTICIPANT_LIST_PROPOSAL_TYPE
                    {
                        return Err(NOT_A_LEAVE);
                    }
                    let update =
                        decode_participant_list_update(&decoded.payload).map_err(|_| {
                            UpdateRefusal::Invalid("the participant list update is malformed")
                        })?;
                    if update.removed_indices.is_empty()
                        || !update.added_participants.is_empty()
                        || !update.changed_role_participants.is_empty()
                    {
                        return Err(NOT_A_LEAVE);
                    }
                    change = Some(update);
                    change_at = sent.len();
                }
            }
            sent.push((proposal.reference, message.clone()));
        }
        let (Some(epoch), Some(change)) = (epoch, change) else {
            return Err(NOT_A_LEAVE);
        };
        if !requester.is_named() {
            return Err(UpdateRefusal::NotAllowed);
        }
        // A room the hub has not seen a Commit for has no epoch here to hold the leave to: it is held at its own epoch,
        // and binds only a Commit at that epoch. The epoch is read before the indices, so a leave replayed after its
        // Commit is answered as of a past epoch, whatever its indices name in the room now.
        if let Some(room_epoch) = self
            .store
            .room_epoch(room_uri)
            .map_err(|_| UpdateRefusal::Store)?
        {
            if epoch != room_epoch {
                return Err(UpdateRefusal::WrongEpoch(room_epoch));
            }
        }
        let rows = self
            .store
            .list_participant_rows(room_uri)
            .map_err(|_| UpdateRefusal::Store)?;
        for index in &change.removed_indices {
            let row = rows.get(*index as usize).ok_or(UpdateRefusal::Invalid(
                "the participant list update does not fit the room",
            ))?;
            if !requester.may_speak_for(&row.member_uri, &row.authority, &self.domain) {
                return Err(UpdateRefusal::NotAllowed);
            }
        }
        if oversized {
            return Err(UpdateRefusal::Limit(
                "a proposal is larger than a leave needs",
            ));
        }
        let held = self
            .store
            .held_proposals(room_uri, epoch, now_unix)
            .map_err(|_| UpdateRefusal::Store)?;
        let new = held_together::not_held_yet(sent.clone(), &change.removed_indices, &held)?;
        // A tracked room's group holds them too, verified against its tree, so the Commit that names them stages; the
        // change is authorized for its own proposer, the leaving member (room-policy-04 §8.1.2, canRemoveSelf).
        if let Some(tracking) = self
            .room_tracking(room_uri)
            .map_err(|_| UpdateRefusal::Store)?
        {
            let messages: Vec<&[u8]> = sent.iter().map(|(_, message)| message.as_slice()).collect();
            let verified = self.verify_tracked_proposals(room_uri, &tracking, &messages)?;
            let leaving: Vec<String> = change
                .removed_indices
                .iter()
                .filter_map(|index| rows.get(*index as usize))
                .map(|row| row.member_uri.clone())
                .collect();
            if !verified.remove_every_client_of(&leaving) {
                return Err(UpdateRefusal::NotAllowed);
            }
            let proposer = verified
                .senders
                .get(change_at)
                .cloned()
                .flatten()
                .ok_or(UpdateRefusal::NotAllowed)?;
            let policy = self
                .room_policy(room_uri)
                .map_err(|_| UpdateRefusal::Store)?;
            crate::role_checks::authorize_change(policy.as_ref(), &rows, &proposer, &change)?;
            verified.queue_only(&self.store.groups(), |at| new.contains(&sent[at]))?;
        }
        self.store
            .hold_proposals(room_uri, epoch, &new, now_unix)
            .map_err(|e| match store_refusal(&e) {
                UpdateRefusal::NotAllowed => UpdateRefusal::Limit(
                    "the room holds as many proposals as it can for its next Commit",
                ),
                other => other,
            })?;
        Ok(new.into_iter().map(|(_, message)| message).collect())
    }

    /// Enact a `ParticipantListUpdate` on this room's participants vector, as ONE atomic transition: a failure
    /// (the participant cap, a refused update) leaves the room as it was.
    ///
    /// What an update does to a list is decided in one place, `mimi_core::participant_list::apply_update`, the
    /// draft's own rules (§7.5): indices count the vector as it stood before the update, a removal does not shift
    /// the other indices, added participants are appended, and a user who is already listed cannot be added (so a
    /// user removed and added in the same update is refused too: the list an update is checked against is the one
    /// before it). The room is then written from that result; there is no second resolver here.
    fn apply_participant_list_update(
        &self,
        room_uri: &str,
        update: &ParticipantListUpdate,
        now_unix: u64,
    ) -> Result<(), UpdateRefusal> {
        self.assert_hub_of_record(room_uri)
            .map_err(|_| UpdateRefusal::NotAllowed)?;
        let rows = self
            .store
            .list_participant_rows(room_uri)
            .map_err(|_| UpdateRefusal::Store)?;
        let current = ParticipantListData {
            participants: rows
                .iter()
                .map(|row| UserRolePair {
                    user_uri: row.member_uri.clone(),
                    // A member the hub holds no role for reads as role 0 here; `role_index` of the stored row
                    // stays `None` unless the update names the member.
                    role_index: row.role_index.unwrap_or(0),
                })
                .collect(),
        };
        let next = apply_update(&current, update).map_err(|_| {
            UpdateRefusal::Invalid("the participant list update does not fit the room")
        })?;

        // authority is DERIVED from each added member's own URI (parsed), never supplied separately.
        let mut written = Vec::with_capacity(next.participants.len());
        for member in &next.participants {
            let kept = rows.iter().find(|row| row.member_uri == member.user_uri);
            let named = update
                .changed_role_participants
                .iter()
                .any(|c| current.participants[c.user_index as usize].user_uri == member.user_uri);
            written.push(match kept {
                Some(row) => ParticipantRow {
                    member_uri: row.member_uri.clone(),
                    authority: row.authority.clone(),
                    role_index: if named {
                        Some(member.role_index)
                    } else {
                        row.role_index
                    },
                },
                None => {
                    const BAD_MEMBER: UpdateRefusal =
                        UpdateRefusal::Invalid("an added participant is not a user URI");
                    if member.user_uri.len() > MAX_URI_LEN {
                        return Err(BAD_MEMBER);
                    }
                    let parsed = MimiUri::parse(&member.user_uri).map_err(|_| BAD_MEMBER)?;
                    if parsed.kind != Some(MimiKind::User) {
                        return Err(BAD_MEMBER);
                    }
                    ParticipantRow {
                        member_uri: member.user_uri.clone(),
                        authority: parsed.authority.to_ascii_lowercase(),
                        role_index: Some(member.role_index),
                    }
                }
            });
        }
        self.store
            .replace_participants(room_uri, &written, now_unix)
            .map_err(|e| store_refusal(&e))
    }
}

#[cfg(test)]
mod participant_order_tests;

#[cfg(test)]
mod update_fixtures;

#[cfg(test)]
mod handshake_bounds_tests;

#[cfg(test)]
mod one_write_tests;

#[cfg(test)]
#[path = "identifier_discovery_tests.rs"]
mod identifier_discovery_tests;

#[cfg(test)]
#[path = "key_package_user_tests.rs"]
mod key_package_user_tests;

#[cfg(test)]
#[path = "hosted_untracked_tests.rs"]
mod hosted_untracked_tests;

#[cfg(test)]
#[path = "did_webvh_types_tests.rs"]
mod did_webvh_types_tests;

#[cfg(test)]
#[path = "update_didwebvh_tests.rs"]
mod update_didwebvh_tests;

#[cfg(test)]
#[path = "welcome_room_tests.rs"]
mod welcome_room_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a real, canonical 0x0001 KeyPackage (the same serialization openmls hashes for its ref).
    /// Mirrors mimi-core's gate-test builder; used to prove the K3/K4 wiring end-to-end.
    fn real_keypackage(user: &str) -> Vec<u8> {
        use openmls::ciphersuite::signature::SignaturePublicKey;
        use openmls::credentials::{BasicCredential, CredentialWithKey};
        use openmls::prelude::*;
        use openmls_rust_crypto::OpenMlsRustCrypto;
        use openmls_traits::signatures::{Signer, SignerError};
        use openmls_traits::OpenMlsProvider;
        use tls_codec::Serialize as _;

        struct TestSigner {
            key: Vec<u8>,
            scheme: SignatureScheme,
        }
        impl Signer for TestSigner {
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
        let scheme = SignatureScheme::ED25519;
        let (priv_b, pub_b) = provider.crypto().signature_key_gen(scheme).unwrap();
        let pk = SignaturePublicKey::try_from(pub_b).unwrap();
        let cwk = CredentialWithKey {
            credential: BasicCredential::new(user.as_bytes().to_vec()).into(),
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
        let kpb = KeyPackage::builder()
            .key_package_extensions(Extensions::empty())
            .key_package_lifetime(lifetime)
            .build(
                Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
                &provider,
                &signer,
                cwk,
            )
            .unwrap();
        kpb.key_package().tls_serialize_detached().unwrap()
    }

    #[test]
    fn publish_associates_kpref_to_local_client_k4() {
        let p = Provider::in_memory("havenmessenger.com").unwrap();
        let kp = real_keypackage("alice");
        p.publish_key_package("alice", &kp, 1000).unwrap();
        // the ref is the canonical openmls ref over the same bytes → resolves to the served client.
        let kpref = keypackage_ref(&kp, &[0x0001]).unwrap();
        assert_eq!(
            p.client_for_kpref(&kpref).unwrap(),
            Some("alice".into()),
            "K4: ref -> local client"
        );
        assert_eq!(p.client_for_kpref(b"unknown").unwrap(), None);
        // and the KP itself is still claimable (publish stored both the KP and the association).
        assert_eq!(
            p.serve_key_material("alice", 1000).unwrap(),
            Some(kp),
            "KP still claimable"
        );
    }

    #[test]
    fn hub_associates_kpref_to_provider_k3_and_forgets() {
        let hub = Provider::in_memory("mimi.havenmessenger.com").unwrap();
        let kp = real_keypackage("bob");
        // K3: hub claims bob's KP from provider B → records ref -> B.
        let kpref = hub
            .associate_claimed_keypackage(&kp, "mimi-b.havenmessenger.com", 9_999)
            .unwrap();
        assert_eq!(
            kpref,
            keypackage_ref(&kp, &[0x0001]).unwrap(),
            "returns the canonical ref"
        );
        assert_eq!(
            hub.provider_for_kpref(&kpref).unwrap(),
            Some("mimi-b.havenmessenger.com".into()),
            "K3: ref -> target provider"
        );
        // forget on consume (after the Welcome is forwarded).
        hub.forget_kpref(&kpref).unwrap();
        assert_eq!(
            hub.provider_for_kpref(&kpref).unwrap(),
            None,
            "consumed -> forgotten"
        );
    }

    #[test]
    fn publish_rejects_foreign_suite_before_associating() {
        // a non-KeyPackage (or foreign suite) must error at the gate; nothing gets associated/stored.
        let p = Provider::in_memory("havenmessenger.com").unwrap();
        assert!(p
            .publish_key_package("alice", b"not a keypackage", 1000)
            .is_err());
        assert_eq!(
            p.client_for_kpref(b"anything").unwrap(),
            None,
            "no association on a rejected publish"
        );
    }

    // ---- C3: consent (process + gate) ----

    fn consent_entry(op: ConsentOperation, room: Option<&str>) -> ConsentEntry {
        ConsentEntry {
            operation: op,
            requester_uri: "mimi://mimi-b.havenmessenger.com/u/bob".into(),
            target_uri: "mimi://mimi.havenmessenger.com/u/alice".into(),
            room_uri: room.map(|s| s.to_string()),
            client_key_packages: vec![],
            consent_extensions: vec![],
        }
    }

    /// requestConsent is taken only from the requester's provider and for a user here (§5.7). Revert check: drop the
    /// binding and a third provider's request is recorded.
    #[test]
    fn a_consent_request_is_taken_only_from_the_requesters_provider() {
        let p = Provider::in_memory("mimi.havenmessenger.com").unwrap();
        let entry = consent_entry(ConsentOperation::Request, None);
        let third = crate::peer::PeerIdentity::signed("c.example");
        assert!(p.process_request_consent(&entry, Some(&third), 1).is_err());
        assert!(p.process_request_consent(&entry, None, 1).is_err());
        assert_eq!(
            p.store
                .consent_state(&entry.requester_uri, &entry.target_uri, "")
                .unwrap(),
            None,
            "PLANT-CONSENT-REQUEST-BINDING: a request from another provider records nothing"
        );
        let own = crate::peer::PeerIdentity::signed("mimi-b.havenmessenger.com");
        p.process_request_consent(&entry, Some(&own), 1).unwrap();
        assert_eq!(
            p.store
                .consent_state(&entry.requester_uri, &entry.target_uri, "")
                .unwrap()
                .as_deref(),
            Some("requested")
        );
    }

    #[test]
    fn consent_request_then_grant_then_gate_allows() {
        let p = Provider::in_memory("mimi.havenmessenger.com").unwrap();
        let req = "mimi://mimi-b.havenmessenger.com/u/bob";
        let tgt = "mimi://mimi.havenmessenger.com/u/alice";
        // before any consent: default-deny → NoConsent(5)
        assert_eq!(
            p.keypackage_access(req, tgt, None).unwrap(),
            KeyPackageAccess::NoConsent
        );
        // a request is recorded but does NOT grant access
        p.process_request_consent(
            &consent_entry(ConsentOperation::Request, None),
            Some(&crate::peer::PeerIdentity::signed(
                "mimi-b.havenmessenger.com",
            )),
            1,
        )
        .unwrap();
        assert_eq!(
            p.keypackage_access(req, tgt, None).unwrap(),
            KeyPackageAccess::NoConsent
        );
        // a grant opens it
        p.record_consent_decision(&consent_entry(ConsentOperation::Grant, None), 2)
            .unwrap();
        assert_eq!(
            p.keypackage_access(req, tgt, None).unwrap(),
            KeyPackageAccess::Allowed
        );
    }

    #[test]
    fn consent_preemptive_revoke_and_room_override() {
        let p = Provider::in_memory("mimi.havenmessenger.com").unwrap();
        let req = "mimi://mimi-b.havenmessenger.com/u/bob";
        let tgt = "mimi://mimi.havenmessenger.com/u/alice";
        let room = "mimi://mimi.havenmessenger.com/r/x";
        // preemptive revoke (no prior request) → NoConsent
        p.record_consent_decision(&consent_entry(ConsentOperation::Revoke, None), 1)
            .unwrap();
        assert_eq!(
            p.keypackage_access(req, tgt, None).unwrap(),
            KeyPackageAccess::NoConsent
        );
        // global grant, but a room-specific revoke overrides for that room
        p.record_consent_decision(&consent_entry(ConsentOperation::Grant, None), 2)
            .unwrap();
        p.record_consent_decision(&consent_entry(ConsentOperation::Revoke, Some(room)), 3)
            .unwrap();
        assert_eq!(
            p.keypackage_access(req, tgt, Some(room)).unwrap(),
            KeyPackageAccess::NoConsentForThisRoom
        );
        // a DIFFERENT room still rides the global grant
        let other = "mimi://mimi.havenmessenger.com/r/y";
        assert_eq!(
            p.keypackage_access(req, tgt, Some(other)).unwrap(),
            KeyPackageAccess::Allowed
        );
    }

    #[test]
    fn gated_serve_returns_kp_only_when_consented() {
        let p = Provider::in_memory("mimi.havenmessenger.com").unwrap();
        let req = "mimi://mimi-b.havenmessenger.com/u/bob";
        let tgt = "mimi://mimi.havenmessenger.com/u/alice";
        let kp = real_keypackage("alice");
        p.publish_key_package("alice", &kp, 1000).unwrap();
        // no consent → Err(NoConsent), KP NOT served (and still claimable later)
        match p
            .serve_key_material_gated(req, "alice", tgt, None, 1000)
            .unwrap()
        {
            Err(KeyPackageAccess::NoConsent) => {}
            other => panic!("expected NoConsent deny, got {other:?}"),
        }
        // grant → KP served
        p.record_consent_decision(&consent_entry(ConsentOperation::Grant, None), 1)
            .unwrap();
        let served = p
            .serve_key_material_gated(req, "alice", tgt, None, 1000)
            .unwrap()
            .unwrap();
        assert_eq!(served, Some(kp), "consented requester gets the KP");
    }

    #[test]
    fn consent_rejects_malformed_and_wrong_op() {
        let p = Provider::in_memory("mimi.havenmessenger.com").unwrap();
        // request with a grant op → rejected by process_request_consent
        assert!(p
            .process_request_consent(&consent_entry(ConsentOperation::Grant, None), None, 1)
            .is_err());
        // grant carrying a garbage (non-0x0001) KeyPackage → gated out
        let mut bad = consent_entry(ConsentOperation::Grant, None);
        bad.client_key_packages = vec![b"not a keypackage".to_vec()];
        assert!(
            p.record_consent_decision(&bad, 1).is_err(),
            "grant KP suite-gated"
        );
    }

    // ---- M2 / R3: sender authorization ----

    #[test]
    fn authorize_sender_enforces_active_participation_m2_r3() {
        let hub = Provider::in_memory("mimi.havenmessenger.com").unwrap();
        let room = "mimi://mimi.havenmessenger.com/r/x";
        let alice = "mimi://mimi.havenmessenger.com/u/alice";
        let bob = "mimi://mimi-b.havenmessenger.com/u/bob";
        hub.add_participant(room, alice, 1).unwrap();
        hub.add_participant(room, bob, 1).unwrap();
        // active participants may send (M2)
        assert!(hub.authorize_sender(room, alice).is_ok());
        assert!(hub.authorize_sender(room, bob).is_ok());
        // a non-participant may not (M2)
        assert!(hub
            .authorize_sender(room, "mimi://mimi.havenmessenger.com/u/eve")
            .is_err());
        // R3: once removed, the (formerly active) member is rejected
        hub.remove_participant(room, bob).unwrap();
        assert!(
            hub.authorize_sender(room, bob).is_err(),
            "removed participant blocked (R3)"
        );
        // malformed / non-user sendingUri rejected
        assert!(hub.authorize_sender(room, "https://evil/u/x").is_err());
        assert!(hub
            .authorize_sender(room, "mimi://mimi.havenmessenger.com/r/notauser")
            .is_err());
        // a room we don't host → rejected (no cross-room IDOR)
        assert!(hub
            .authorize_sender("mimi://mimi-b.havenmessenger.com/r/foreign", alice)
            .is_err());
    }

    // ---- P1-P6: room policy / RBAC ----

    // Role-change graph lives on the ACTOR's (admin's) own authorized_role_changes - room-policy-04
    // §8.1.3 grants canChangeUserRole "according to the holder's authorized_role_changes list", and the
    // holder is the actor, not whatever role happens to equal the target's from_role.
    fn rbac_policy() -> RoomPolicy {
        use mimi_core::room_policy::{
            BaseRoomPolicy, Capability, Role, SingleSourceRoleChangeTargets,
        };
        RoomPolicy {
            base: BaseRoomPolicy::default(),
            roles: vec![
                Role {
                    role_index: 0,
                    role_name: "non-participant".into(),
                    capabilities: vec![],
                    authorized_role_changes: vec![],
                    maximum_participants: None,
                    maximum_active_participants: None,
                },
                Role {
                    role_index: 1,
                    role_name: "banned".into(),
                    capabilities: vec![],
                    authorized_role_changes: vec![],
                    maximum_participants: None,
                    maximum_active_participants: None,
                },
                Role {
                    role_index: 2,
                    role_name: "admin".into(),
                    capabilities: vec![
                        Capability::SendMessage,
                        Capability::AddParticipant,
                        Capability::RemoveParticipant,
                        Capability::Ban,
                    ],
                    authorized_role_changes: vec![
                        SingleSourceRoleChangeTargets {
                            from_role_index: 0,
                            target_role_indexes: vec![2, 3],
                        },
                        SingleSourceRoleChangeTargets {
                            from_role_index: 3,
                            target_role_indexes: vec![0, 1],
                        },
                    ],
                    maximum_participants: None,
                    maximum_active_participants: None,
                },
                Role {
                    role_index: 3,
                    role_name: "member".into(),
                    capabilities: vec![Capability::SendMessage],
                    authorized_role_changes: vec![],
                    maximum_participants: None,
                    maximum_active_participants: None,
                },
            ],
        }
    }

    #[test]
    fn p5_hub_enforces_can_send_message_when_policy_set() {
        let hub = Provider::in_memory("mimi.havenmessenger.com").unwrap();
        let room = "mimi://mimi.havenmessenger.com/r/x";
        let alice = "mimi://mimi.havenmessenger.com/u/alice"; // will be a member (can send)
        let mallory = "mimi://mimi.havenmessenger.com/u/mallory"; // will be banned (cannot send)
        hub.add_participant(room, alice, 1).unwrap();
        hub.add_participant(room, mallory, 1).unwrap();
        // BEFORE a policy: active participation alone governs (backward-compatible) - both may send.
        assert!(hub.authorize_sender(room, alice).is_ok());
        assert!(hub.authorize_sender(room, mallory).is_ok());
        // set a policy + roles
        hub.set_room_policy(room, &rbac_policy(), 1).unwrap();
        hub.set_member_role(room, alice, 3).unwrap(); // member
        hub.set_member_role(room, mallory, 1).unwrap(); // banned
                                                        // P5 now ALSO applies: member sends, banned cannot.
        assert!(
            hub.authorize_sender(room, alice).is_ok(),
            "member with SendMessage may send"
        );
        assert!(
            hub.authorize_sender(room, mallory).is_err(),
            "banned role cannot send (P5)"
        );
        // a member still in the participant list but with no role assigned defaults to role 0 → cannot send
        let ghost = "mimi://mimi.havenmessenger.com/u/ghost";
        hub.add_participant(room, ghost, 1).unwrap();
        assert!(
            hub.authorize_sender(room, ghost).is_err(),
            "unassigned role (0) cannot send under a policy"
        );
    }

    #[test]
    fn p4_p6_role_change_uses_room_authoritative_policy() {
        let hub = Provider::in_memory("mimi.havenmessenger.com").unwrap();
        let room = "mimi://mimi.havenmessenger.com/r/x";
        let admin = "mimi://mimi.havenmessenger.com/u/admin";
        let member = "mimi://mimi.havenmessenger.com/u/member";
        hub.set_room_policy(room, &rbac_policy(), 1).unwrap();
        hub.set_member_role(room, admin, 2).unwrap();
        hub.set_member_role(room, member, 3).unwrap();
        // admin may add (0->3) and ban (3->1)
        assert!(hub.authorize_role_change(room, admin, 0, 3).is_ok());
        assert!(hub.authorize_role_change(room, admin, 3, 1).is_ok());
        // the member (only SendMessage) may NOT add
        assert!(
            hub.authorize_role_change(room, member, 0, 3).is_err(),
            "member lacks AddParticipant (P4)"
        );
        // a role change with no policy set is refused (needs an authoritative policy, P6)
        let other = "mimi://mimi.havenmessenger.com/r/nopolicy";
        assert!(hub.authorize_role_change(other, admin, 0, 3).is_err());
    }

    #[test]
    fn room_policy_validate_rejects_malformed_before_store() {
        use mimi_core::room_policy::{BaseRoomPolicy, Capability, Role};
        let hub = Provider::in_memory("mimi.havenmessenger.com").unwrap();
        let room = "mimi://mimi.havenmessenger.com/r/x";
        // a fixed_membership policy whose role holds AddParticipant is invalid (P3) → set rejected.
        let bad = RoomPolicy {
            base: BaseRoomPolicy {
                fixed_membership: true,
                ..BaseRoomPolicy::default()
            },
            roles: vec![Role {
                role_index: 2,
                role_name: "admin".into(),
                capabilities: vec![Capability::AddParticipant],
                authorized_role_changes: vec![],
                maximum_participants: None,
                maximum_active_participants: None,
            }],
        };
        assert!(
            hub.set_room_policy(room, &bad, 1).is_err(),
            "invalid policy rejected before storage"
        );
        assert!(
            hub.room_policy(room).unwrap().is_none(),
            "nothing stored on a rejected policy"
        );
    }

    #[test]
    fn directory_advertises_the_accepted_suites_and_discloses_unsupported() {
        let p = Provider::in_memory("havenmessenger.com").unwrap();
        let dir = p.directory();
        assert_eq!(dir["provider"], "havenmessenger.com");
        assert_eq!(
            dir["mls_ciphersuites"],
            serde_json::json!(mimi_core::gate::default_mls_ciphersuites())
        );
        assert!(dir["unsupported"]["groupInfo_joining_code"].is_string());
        assert!(dir["unsupported"]["assets_ohttp"].is_string());
    }

    #[test]
    fn directory_advertises_the_wire_lane_with_real_path_templates() {
        let p = Provider::in_memory("havenmessenger.com").unwrap();
        let dir = p.directory();
        let wire = &dir["wireEndpoints"];
        assert_eq!(wire["submitMessage"], "/mimi/pl/submitMessage/{roomId}");
        assert_eq!(wire["keyMaterial"], "/mimi/pl/keyMaterial/{targetUser}");
        assert_eq!(wire["notify"], "/mimi/pl/notify/{roomId}");
        assert_eq!(wire["identifierQuery"], "/mimi/pl/identifierQuery/{domain}");
        assert_eq!(
            wire["requestConsent"],
            "/mimi/pl/requestConsent/{targetDomain}"
        );
        assert_eq!(
            wire["updateConsent"],
            "/mimi/pl/updateConsent/{requesterDomain}"
        );
        assert_eq!(wire["reportAbuse"], "/mimi/pl/reportAbuse/{roomId}");
        assert_eq!(wire["update"], "/mimi/pl/update/{roomId}");
        assert_eq!(wire["groupInfo"], "/mimi/pl/groupInfo/{roomId}");
        // download and the 4 admin endpoints have no wire route: the directory must not claim one exists.
        assert!(wire.get("roomPolicy").is_none());
        assert!(dir["unsupported"]["update_wire_endpoint_mixed_commits"].is_string());
        assert!(dir["unsupported"]["reportAbuse_framed_content"].is_string());
        assert!(dir["unsupported"].get("reportAbuse_role_check").is_none());
    }

    #[test]
    fn the_directory_names_the_drafts_it_follows() {
        let p = Provider::in_memory("havenmessenger.com").unwrap();
        let drafts = &p.directory()["protocol_drafts"];
        assert_eq!(drafts["protocol"], "07");
        assert_eq!(drafts["content"], "10");
        assert_eq!(drafts["room-policy"], "04");
    }

    /// What the directory says of a Commit sent to `update` is what the route does: Add and Remove beside its changes
    /// are applied, proposals by reference are taken only when held (a leave or a renewed leaf), and a second change of one
    /// kind is refused.
    #[test]
    fn the_directory_says_which_commits_update_applies_and_which_it_refuses() {
        let p = Provider::in_memory("havenmessenger.com").unwrap();
        let said = p.directory()["unsupported"]["update_wire_endpoint_mixed_commits"]
            .as_str()
            .expect("a statement")
            .to_owned();
        let (applied, refused) = said
            .split_once(" A second change of one policy component")
            .expect("what is applied, then what is refused");
        assert!(applied.starts_with("DIV-10: "), "{said}");
        assert!(
            applied.contains("participant-list changes, room-policy changes, or both"),
            "{said}"
        );
        assert!(applied.contains("Add and Remove"), "{said}");
        assert!(applied.contains("by reference"), "{said}");
        assert!(applied.contains("held Updates changes no list"), "{said}");
        assert!(refused.ends_with("are refused"), "{said}");
    }

    #[test]
    fn directory_advertises_flat_draft_shaped_keys_for_wire_routed_endpoints() {
        // protocol-07 §5.1's own example directory is a FLAT object - top-level keys are the
        // endpoint names, values are absolute HTTPS URLs. `endpoints`/`wireEndpoints` are this hub's
        // additive non-standard nesting; a strict §5.1 client looks at the top level directly.
        let p = Provider::in_memory("havenmessenger.com").unwrap();
        let dir = p.directory();
        assert_eq!(
            dir["keyMaterial"],
            "https://havenmessenger.com/mimi/pl/keyMaterial/{targetUser}"
        );
        assert_eq!(
            dir["submitMessage"],
            "https://havenmessenger.com/mimi/pl/submitMessage/{roomId}"
        );
        assert_eq!(
            dir["notify"],
            "https://havenmessenger.com/mimi/pl/notify/{roomId}"
        );
        assert_eq!(
            dir["identifierQuery"],
            "https://havenmessenger.com/mimi/pl/identifierQuery/{domain}"
        );
        assert_eq!(
            dir["requestConsent"],
            "https://havenmessenger.com/mimi/pl/requestConsent/{targetDomain}"
        );
        assert_eq!(
            dir["updateConsent"],
            "https://havenmessenger.com/mimi/pl/updateConsent/{requesterDomain}"
        );
        assert_eq!(
            dir["reportAbuse"],
            "https://havenmessenger.com/mimi/pl/reportAbuse/{roomId}"
        );
        assert_eq!(
            dir["update"],
            "https://havenmessenger.com/mimi/pl/update/{roomId}"
        );
        assert_eq!(
            dir["groupInfo"],
            "https://havenmessenger.com/mimi/pl/groupInfo/{roomId}"
        );
        // the draft key nothing here serves must NOT appear at the top level - advertise
        // only what's actually wire-routed.
        assert!(dir.get("proxyDownload").is_none());
    }

    #[test]
    fn directory_flat_keys_use_the_public_base_url() {
        let p = Provider::in_memory("havenmessenger.com")
            .unwrap()
            .with_public_base_url("https://mimi.havenmessenger.com:8443/")
            .unwrap();
        let dir = p.directory();
        assert_eq!(
            dir["keyMaterial"],
            "https://mimi.havenmessenger.com:8443/mimi/pl/keyMaterial/{targetUser}"
        );
        assert_eq!(
            dir["update"],
            "https://mimi.havenmessenger.com:8443/mimi/pl/update/{roomId}"
        );
        // Identifiers and the relative-path nestings are unaffected.
        assert_eq!(dir["provider"], "havenmessenger.com");
        assert_eq!(
            dir["wireEndpoints"]["keyMaterial"],
            "/mimi/pl/keyMaterial/{targetUser}"
        );
    }

    #[test]
    fn public_base_url_must_be_https_with_a_host() {
        for bad in [
            "http://mimi.example.com",
            "https://",
            "https:///mimi",
            "https://mimi.example.com?x=1",
            "https://mimi.example.com/#top",
            "https://mimi example.com",
            "mimi.example.com",
        ] {
            assert!(
                Provider::in_memory("example.com")
                    .unwrap()
                    .with_public_base_url(bad)
                    .is_err(),
                "{bad}"
            );
        }
        let p = Provider::in_memory("example.com")
            .unwrap()
            .with_public_base_url("https://proxy.example.com/hub")
            .unwrap();
        assert_eq!(
            p.directory()["notify"],
            "https://proxy.example.com/hub/mimi/pl/notify/{roomId}"
        );
    }

    #[test]
    fn identifier_query_is_optin_only() {
        let p = Provider::in_memory("havenmessenger.com").unwrap();
        assert_eq!(
            p.identifier_query("alice", 0).unwrap(),
            IdentifierQueryResult::NotFound
        );
        p.enroll("alice").unwrap();
        assert_eq!(
            p.identifier_query("alice", 0).unwrap(),
            IdentifierQueryResult::Found
        );
        assert_eq!(
            p.identifier_query("bob", 0).unwrap(),
            IdentifierQueryResult::NotFound
        );
    }

    #[test]
    fn key_material_serves_once_then_empty() {
        let p = Provider::in_memory("havenmessenger.com").unwrap();
        let now = 1000;
        p.add_key_package("alice", b"kp1", now + 100).unwrap();
        assert_eq!(
            p.serve_key_material("alice", now).unwrap(),
            Some(b"kp1".to_vec())
        );
        assert_eq!(
            p.serve_key_material("alice", now).unwrap(),
            None,
            "KP is one-time (K1)"
        );
        assert_eq!(p.serve_key_material("nobody", now).unwrap(), None);
    }

    #[test]
    fn notify_is_idempotent() {
        let p = Provider::in_memory("havenmessenger.com").unwrap();
        let source = notify_source::VerifiedNotifySource::for_tests();
        assert_eq!(
            p.submit_notify(&source, b"fanout-1", 1_000).unwrap(),
            NotifyOutcome::Process
        );
        assert_eq!(
            p.submit_notify(&source, b"fanout-1", 1_000).unwrap(),
            NotifyOutcome::DuplicateIgnored
        );
        assert_eq!(
            p.submit_notify(&source, b"fanout-2", 1_000).unwrap(),
            NotifyOutcome::Process
        );
    }

    #[test]
    fn foreign_garbage_is_gated_not_panicked() {
        let p = Provider::in_memory("havenmessenger.com").unwrap();
        assert!(p.ingest_foreign_keypackage(b"not a keypackage").is_err());
        assert!(p.ingest_foreign_welcome(b"\xff\xff\xff").is_err());
    }

    #[test]
    fn hub_fanout_partitions_local_vs_foreign_and_excludes_sender() {
        // Hub A hosts the room; members are an A-user (local), a B-user (foreign), and the sender.
        // Authority is DERIVED from each member URI - not passed in.
        let hub = Provider::in_memory("mimi.havenmessenger.com").unwrap();
        let room = "mimi://mimi.havenmessenger.com/r/demo";
        let now = 1000;
        hub.add_participant(room, "mimi://mimi.havenmessenger.com/u/alice", now)
            .unwrap();
        hub.add_participant(room, "mimi://mimi-b.havenmessenger.com/u/bob", now)
            .unwrap();
        hub.add_participant(room, "mimi://mimi.havenmessenger.com/u/sender", now)
            .unwrap();

        let plan = hub
            .fanout_targets(room, "mimi://mimi.havenmessenger.com/u/sender")
            .unwrap();
        assert_eq!(
            plan.local,
            vec!["mimi://mimi.havenmessenger.com/u/alice"],
            "A-user is local"
        );
        assert_eq!(
            plan.foreign,
            vec![(
                "mimi-b.havenmessenger.com".to_string(),
                "mimi://mimi-b.havenmessenger.com/u/bob".to_string()
            )],
            "B-user is forwarded to its OWN provider (derived from its URI)"
        );
        assert!(
            !plan
                .local
                .contains(&"mimi://mimi.havenmessenger.com/u/sender".to_string()),
            "sender excluded"
        );
    }

    #[test]
    fn hub_fanout_is_n_way_across_multiple_foreign_providers() {
        // M3 routing decision for the N-way case: a room with members on TWO distinct foreign providers
        // plus two locals. The plan must forward to BOTH foreign providers (each to its OWN authority,
        // derived from the member URI) and enqueue both locals - sender excluded. (The forward TRANSPORT
        // is live-proven single-foreign; this proves the partition is correct for N>1 foreign targets.)
        let hub = Provider::in_memory("mimi.havenmessenger.com").unwrap();
        let room = "mimi://mimi.havenmessenger.com/r/multi";
        let now = 1000;
        hub.add_participant(room, "mimi://mimi.havenmessenger.com/u/alice", now)
            .unwrap();
        hub.add_participant(room, "mimi://mimi.havenmessenger.com/u/carol", now)
            .unwrap();
        hub.add_participant(room, "mimi://mimi-b.havenmessenger.com/u/bob", now)
            .unwrap();
        hub.add_participant(room, "mimi://mimi-c.example.org/u/dave", now)
            .unwrap();
        hub.add_participant(room, "mimi://mimi.havenmessenger.com/u/sender", now)
            .unwrap();

        let mut plan = hub
            .fanout_targets(room, "mimi://mimi.havenmessenger.com/u/sender")
            .unwrap();
        plan.local.sort();
        plan.foreign.sort();
        assert_eq!(
            plan.local,
            vec![
                "mimi://mimi.havenmessenger.com/u/alice".to_string(),
                "mimi://mimi.havenmessenger.com/u/carol".to_string(),
            ],
            "both locals enqueued"
        );
        assert_eq!(
            plan.foreign,
            vec![
                (
                    "mimi-b.havenmessenger.com".to_string(),
                    "mimi://mimi-b.havenmessenger.com/u/bob".to_string()
                ),
                (
                    "mimi-c.example.org".to_string(),
                    "mimi://mimi-c.example.org/u/dave".to_string()
                ),
            ],
            "each foreign member forwarded to ITS OWN provider authority (N-way)"
        );
    }

    #[test]
    fn participant_remove_drops_from_fanout() {
        let hub = Provider::in_memory("mimi.havenmessenger.com").unwrap();
        let room = "mimi://mimi.havenmessenger.com/r/x";
        hub.add_participant(room, "mimi://mimi-b.havenmessenger.com/u/bob", 1)
            .unwrap();
        assert_eq!(hub.fanout_targets(room, "").unwrap().foreign.len(), 1);
        assert!(hub
            .remove_participant(room, "mimi://mimi-b.havenmessenger.com/u/bob")
            .unwrap());
        assert!(
            hub.fanout_targets(room, "").unwrap().foreign.is_empty(),
            "removed member gets no fan-out"
        );
    }

    #[test]
    fn participant_cap_is_enforced() {
        let hub = Provider::in_memory("mimi.havenmessenger.com").unwrap();
        let room = "mimi://mimi.havenmessenger.com/r/big";
        for i in 0..crate::store::MAX_PARTICIPANTS_PER_ROOM {
            hub.add_participant(room, &format!("mimi://mimi.havenmessenger.com/u/u{i}"), 1)
                .unwrap();
        }
        assert!(
            hub.add_participant(room, "mimi://mimi.havenmessenger.com/u/overflow", 1)
                .is_err(),
            "cap enforced"
        );
        // an EXISTING member can still refresh past the cap.
        assert!(hub
            .add_participant(room, "mimi://mimi.havenmessenger.com/u/u0", 2)
            .is_ok());
    }

    #[test]
    fn participant_list_update_batch_is_all_or_nothing_on_a_mid_sequence_cap_failure() {
        // A batch that adds TWO new participants where the room is one below capacity: the first
        // addition succeeds (brings the room to exactly the cap), the second fails (now over the
        // cap). The whole batch is one transaction, so a failure on the second addition must
        // leave the room at its PRE-batch participant count, not one-more-than-that - a partial
        // application (one added, one rejected) would mean the room's real state and the caller's
        // understanding of it have silently diverged.
        let hub = Provider::in_memory("mimi.havenmessenger.com").unwrap();
        let room = "mimi://mimi.havenmessenger.com/r/batch-cap";
        for i in 0..crate::store::MAX_PARTICIPANTS_PER_ROOM - 1 {
            hub.add_participant(
                room,
                &format!("mimi://mimi.havenmessenger.com/u/seed{i}"),
                1,
            )
            .unwrap();
        }
        let pre_batch_count = hub.list_participants(room).unwrap().len();
        assert_eq!(
            pre_batch_count,
            (crate::store::MAX_PARTICIPANTS_PER_ROOM - 1) as usize
        );

        let update = ParticipantListUpdate {
            added_participants: vec![
                UserRolePair {
                    user_uri: "mimi://mimi.havenmessenger.com/u/batch-a".into(),
                    role_index: 1,
                },
                UserRolePair {
                    user_uri: "mimi://mimi.havenmessenger.com/u/batch-b".into(),
                    role_index: 1,
                },
            ],
            ..Default::default()
        };
        let result = hub.apply_participant_list_update(room, &update, 1);
        assert!(
            result.is_err(),
            "the batch must fail once the 2nd addition exceeds the cap"
        );

        let post_batch_count = hub.list_participants(room).unwrap().len();
        assert_eq!(
            post_batch_count, pre_batch_count,
            "a failed batch must leave the room's participant count UNCHANGED - a partial \
             application (one added, one rejected) is exactly the bug this fix closes"
        );
    }

    // ---- SECURITY regression tests ----

    #[test]
    fn authority_is_derived_from_uri_not_spoofable() {
        // The routing key for a B-user is mimi-b... derived from its URI - there is no way to make the
        // hub route a B-user's ciphertext to an attacker-chosen provider, because authority isn't an input.
        let hub = Provider::in_memory("mimi.havenmessenger.com").unwrap();
        let room = "mimi://mimi.havenmessenger.com/r/x";
        hub.add_participant(room, "mimi://mimi-b.havenmessenger.com/u/bob", 1)
            .unwrap();
        let (_member, authority) = hub
            .list_participants(room)
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        assert_eq!(
            authority, "mimi-b.havenmessenger.com",
            "authority is the member URI host, derived"
        );
    }

    #[test]
    fn re_add_cannot_flip_authority() {
        // A member exists as a B-user; a re-add with the SAME member URI but it now parses to a different
        // host would be a different member URI entirely - so the real attack is impossible by construction.
        // Guard the store-level invariant directly: same (room, member) cannot change authority.
        let hub = Provider::in_memory("mimi.havenmessenger.com").unwrap();
        let room = "mimi://mimi.havenmessenger.com/r/x";
        let member = "mimi://mimi-b.havenmessenger.com/u/bob";
        hub.add_participant(room, member, 1).unwrap();
        // direct store call simulating a key-flip attempt → must be rejected.
        assert!(
            hub.store
                .add_participant(room, member, "evil.example", 2)
                .is_err(),
            "re-add must not silently flip the routing authority"
        );
        assert_eq!(
            hub.list_participants(room).unwrap()[0].1,
            "mimi-b.havenmessenger.com"
        );
    }

    #[test]
    fn membership_ops_gated_on_hub_of_record() {
        // A provider may NOT mutate/serve membership for a room it does not host (no cross-room IDOR).
        let p = Provider::in_memory("mimi.havenmessenger.com").unwrap();
        let foreign_room = "mimi://mimi-b.havenmessenger.com/r/notours";
        assert!(p
            .add_participant(foreign_room, "mimi://mimi.havenmessenger.com/u/a", 1)
            .is_err());
        assert!(p.remove_participant(foreign_room, "mimi://x/u/a").is_err());
        assert!(p.fanout_targets(foreign_room, "").is_err());
        assert!(p.list_participants(foreign_room).is_err());
    }

    #[test]
    fn malformed_room_or_member_uri_rejected() {
        let hub = Provider::in_memory("mimi.havenmessenger.com").unwrap();
        let room = "mimi://mimi.havenmessenger.com/r/x";
        // room must be a room URI
        assert!(hub
            .add_participant(
                "mimi://mimi.havenmessenger.com/u/notaroom",
                "mimi://mimi.havenmessenger.com/u/a",
                1
            )
            .is_err());
        // member must be a user URI, well-formed
        assert!(hub.add_participant(room, "https://evil/u/a", 1).is_err());
        assert!(hub
            .add_participant(room, "mimi://mimi.havenmessenger.com/r/room", 1)
            .is_err());
        // over-long URI rejected
        let long = format!("mimi://mimi.havenmessenger.com/u/{}", "a".repeat(600));
        assert!(hub.add_participant(room, &long, 1).is_err());
    }
}
