//! The lane's bodies. A request type refuses a field it does not know, as the hub does; an answer type ignores one, so
//! a client keeps working when the hub adds a field.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};

/// What an event of the provider stream carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EventKind {
    /// A Welcome, with the room it joins when the hub knew it.
    Welcome,
    /// An MLSMessage for a room: a Commit, a proposal or an application message, as the hub took it.
    Message,
    /// A change to a consent record that concerns the user.
    Consent,
    /// A room's messages the user was not handed ([`Missed`]).
    Missed,
    /// A room's messages another provider's users were not handed ([`MissedElsewhere`]). The user it is for misses nothing.
    #[serde(rename = "missed_elsewhere")]
    MissedElsewhere,
    /// A kind this version of the lane does not know, from a newer hub. The rest of the event (user, room, bytes,
    /// consent) reads as for any event, so a client keeps it and hands it on whole rather than dropping it or reading
    /// it as another kind; one such event never fails the batch it comes in. A hub never writes one.
    #[serde(other)]
    Unrecognised,
}

/// A consent change: the directional record and its new state. `room` is the room of a room-scoped record. `state` is
/// `requested` (for the target), `granted` or `revoked` (for the requester), or `withdrawn` (a pending request its
/// requester took back, for the target).
///
/// Two more states tell a user how their own message to another provider ended, when the answer to the call that made it
/// could not say so yet: `delivered` (the other provider took it) and `undelivered` (it is given up). `message` names
/// which one: `request`, `cancel`, `grant` or `revoke`. `reason` is there for `undelivered`: [`reason::NO_PROVIDER`],
/// [`reason::REFUSED`] or [`reason::NO_ANSWER`]. A client that does not know a state leaves the event alone: neither
/// of the two changes a consent record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentChange {
    pub requester: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room: Option<String>,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// What a user was not handed of a room, because their queue refused it. The hub says it in place of what it could not hand
/// out, so a client that waits for a Commit learns that it will not come. With no `commits` and no `welcome`, only messages
/// or proposals were missed.
///
/// A hub keeps at most two of these per user and room. While both wait, what is missed next is folded into the later one, which moves to the end of the stream (or of the inbox's list): one that was already read keeps what it said
/// when it was read, and an acknowledgement never takes away what was not read.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Missed {
    /// The Commits missed, when any was. A client still at or below [`MissedCommits::last_epoch`] cannot go on in the room
    /// with what this hub holds for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commits: Option<MissedCommits>,
    /// Whether a Welcome into the room was missed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub welcome: bool,
}

/// What the users of another provider were not handed of a room, because that provider refused it for good or this hub's
/// operator dropped the queue it waited in. It is said to the room's participants on this provider, who miss nothing by
/// it: a client goes on in the room, and may tell its user.
/// What the user misses themselves is only ever a [`Missed`] of their own.
///
/// A hub keeps at most two of these per user, room and provider, in the way it does for [`Missed`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissedElsewhere {
    /// The domain of the provider whose users were not handed it.
    pub provider: String,
    pub missed: Missed,
}

/// The Commits of a room a user was not handed: the lowest and the highest epoch one of them was sent in, which are the
/// epochs they end. Commits between the two may have been handed out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissedCommits {
    pub first_epoch: u64,
    pub last_epoch: u64,
    /// The SHA-256 of the MLSMessage that ends `last_epoch`, base64 (standard alphabet).
    pub last_digest: String,
}

impl Missed {
    /// This and what was missed after it, as one.
    #[must_use]
    pub fn and(self, later: Self) -> Self {
        let commits = match (self.commits, later.commits) {
            (Some(first), Some(then)) => {
                let last = if then.last_epoch >= first.last_epoch {
                    &then
                } else {
                    &first
                };
                Some(MissedCommits {
                    first_epoch: first.first_epoch.min(then.first_epoch),
                    last_epoch: last.last_epoch,
                    last_digest: last.last_digest.clone(),
                })
            }
            (first, then) => first.or(then),
        };
        Self {
            commits,
            welcome: self.welcome || later.welcome,
        }
    }
}

/// Why a consent message is not with the other provider. A reader takes a value it does not know as no reason given.
pub mod reason {
    /// It waits for a later attempt; an event of the provider stream says how it ends.
    pub const QUEUED: &str = "queued";
    /// No MIMI provider answers at the address: its directory is not there.
    pub const NO_PROVIDER: &str = "no-provider";
    /// The provider answered that it does not take this message.
    pub const REFUSED: &str = "refused";
    /// The provider did not take it in all the time it was tried.
    pub const NO_ANSWER: &str = "no-answer";
}

/// One event of the provider stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    /// Its place in the stream, higher than that of every event before it, across every user and room. A number may be
    /// missing: an event of kind [`EventKind::Missed`] or [`EventKind::MissedElsewhere`] that takes in more moves to the
    /// end and leaves its old one unused.
    pub seq: i64,
    pub kind: EventKind,
    /// The user it is for, as a URI on the provider's domain.
    pub user: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room: Option<String>,
    /// The MLS object, base64 (standard alphabet), for a Welcome or a message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<String>,
    /// For a Welcome, the `RatchetTreeOption` (draft-ietf-mls-ratchet-tree-options §3) that came with it, base64: the
    /// tree to join with when the Welcome's GroupInfo carries none. Left out when none came.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ratchet_tree_option: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consent: Option<ConsentChange>,
    /// For [`EventKind::Missed`], what the user was not handed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub missed: Option<Missed>,
    /// For [`EventKind::MissedElsewhere`], what another provider's users were not handed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub missed_elsewhere: Option<MissedElsewhere>,
    /// When the hub took it, in Unix seconds.
    pub received_at: i64,
    /// For a room message, when the room's hub accepted it, in milliseconds from the UNIX epoch (protocol-07 §5.5, the
    /// FanoutMessage `timestamp`). Left out when the hub did not keep it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_timestamp: Option<u64>,
    /// For an application message, the encoded `Frank` (protocol-07 §5.4) the room's hub sent with it, base64, the bytes
    /// as sent: the client verifies it. Left out when none came.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frank: Option<String>,
}

impl Event {
    /// The MLS object it carries, decoded; `None` when it carries none or it does not decode.
    pub fn mls_bytes(&self) -> Option<Vec<u8>> {
        self.bytes.as_deref().and_then(|b| STANDARD.decode(b).ok())
    }
}

/// A page of the stream: what `events/fetch` answers and what a push posts. `more` says further events were waiting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventBatch {
    pub events: Vec<Event>,
    pub more: bool,
}

/// `events/wait`: held until an event past `after_seq` exists, or `timeout_ms` (at most 25000).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WaitRequest {
    #[serde(default)]
    pub after_seq: i64,
    #[serde(default = "WaitRequest::default_timeout_ms")]
    pub timeout_ms: u64,
}

impl WaitRequest {
    /// The longest the hub holds a wait.
    pub const MAX_TIMEOUT_MS: u64 = 25_000;

    fn default_timeout_ms() -> u64 {
        Self::MAX_TIMEOUT_MS
    }
}

/// What `events/wait` answers: the last `seq` written, and the users with events past the caller's cursor (empty when
/// the wait timed out).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaitAnswer {
    pub latest_seq: i64,
    pub users: Vec<String>,
}

/// `events/fetch`: the events past `after_seq`, at most `limit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FetchRequest {
    #[serde(default)]
    pub after_seq: i64,
    #[serde(default = "FetchRequest::default_limit")]
    pub limit: usize,
}

impl FetchRequest {
    /// The most events one page carries.
    pub const MAX_LIMIT: usize = 256;

    fn default_limit() -> usize {
        Self::MAX_LIMIT
    }
}

/// `events/ack`: every event up to `up_to_seq` was handled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AckRequest {
    pub up_to_seq: i64,
}

/// What `events/ack` answers: the hub's cursor afterwards.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AckAnswer {
    pub acked_through: i64,
}

/// Where the stream stands: the last `seq` written and the last acknowledged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamCursor {
    pub last_seq: i64,
    pub acked_through: i64,
}

/// How a push stands: enough to see one that is stuck, and why, without any event's content.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushStatus {
    /// The last `seq` the provider's server acknowledged by push.
    pub acked_through: i64,
    /// Failed attempts since the last one that went through.
    pub failures: u32,
    /// Why the last attempt failed, while the push is failing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// When the last attempt was made, in Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_attempt_at: Option<i64>,
}

/// How the hub hands the provider's users what it holds for them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Delivery {
    /// Per-user, legacy: a queue per user, read with `inboxFetch` and `inboxAck`.
    Inbox,
    /// The provider stream.
    Events,
}

/// What `info` answers (its request is `{}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Info {
    pub lane_version: u32,
    pub delivery: Delivery,
    /// Whether the hub pushes the event stream to the provider's server.
    pub push: bool,
    /// Where the stream stands, for a hub delivering through it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream: Option<StreamCursor>,
    /// How the push stands, for a hub that pushes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub push_status: Option<PushStatus>,
    /// Whether the hub keeps a pool of KeyPackages per client of a user ([`KeyPackageScope`]). A hub without it counts
    /// and withdraws every package of the user whatever a request names, so a client sends a tag only when this says.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub key_package_clients: bool,
}

/// What `createRoom` answers (its request is `{}`): the room, the role its creator holds, and the app data components
/// the creator's group starts with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreatedRoom {
    pub room: String,
    pub creator_role: u32,
    #[serde(default)]
    pub components: Vec<Component>,
}

/// One app data component: its id and its data, base64.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Component {
    pub id: u16,
    pub data: String,
}

/// `submitMessage`: an application message into a room, base64.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmitMessageRequest {
    pub room: String,
    pub message: String,
}

/// `roomEpoch`: the epoch of a room this provider's hub hosts and the user takes part in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoomEpochRequest {
    pub room: String,
}

/// What `roomEpoch` answers: the epoch the room's next Commit must be sent in. `None` before the hub took a Commit for the
/// room, or when it does not know: it proves nothing about a Commit whose answer was lost. An epoch past the one a Commit
/// was sent in says that a Commit ended that epoch, and that every user here who takes part has it waiting, or is told
/// they missed it ([`Missed`]); it does not say whose Commit it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoomEpochAnswer {
    pub epoch: Option<u64>,
}

/// `update`: an UpdateRequest as the wire carries it (a Commit bundle, or a leave's proposals), base64. Its answer is
/// the wire's (`success` with `epoch`, `wrongEpoch` with `current_epoch`, `notAllowed`, `invalidProposal` with a
/// `description`), read as JSON. `invalidProposal` has `proposals` too when the hub names those at fault, each by its
/// `ProposalRef` in base64: one the Commit names is not held any more, and one it doesn't name is held and left out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateRequest {
    pub room: String,
    pub update: String,
}

/// `publishKeyPackages`: KeyPackages for the user, base64. Its answer is a [`Count`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishRequest {
    pub key_packages: Vec<String>,
    /// The client of the user's they are published for (see [`KeyPackageScope`]); left out, they are untagged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
}

/// The most bytes a client tag holds.
pub const MAX_CLIENT_TAG: usize = 64;

/// Whether `tag` is a client tag a hub takes: 1 to [`MAX_CLIENT_TAG`] ASCII letters, digits, `-` or `_`.
pub fn is_client_tag(tag: &str) -> bool {
    (1..=MAX_CLIENT_TAG).contains(&tag.len())
        && tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// `keyPackageCount` and `withdrawKeyPackages`: which of the user's KeyPackages, `{}` for all of them. `client` is a tag
/// the user's client chose when it published its own ([`PublishRequest::client`]), so each of a user's clients keeps
/// its own pool: it counts and withdraws those alone and leaves the others'. The tag is opaque to the hub. A hub that
/// takes it says so in [`Info::key_package_clients`]; one that does not ignores it, and acts on every package of the user.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyPackageScope {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
}

/// A count of what a call took or removed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Count {
    pub count: usize,
}

/// `keyMaterial`: the client's `KeyMaterialRequest`, signed with its MLS key, base64. The lane answers it for a room
/// hosted at this hub and sends it to the room's hub otherwise. Its answer is a [`KeyMaterialLaneAnswer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyMaterialLaneRequest {
    pub request: String,
}

/// The `KeyMaterialResponse` the room's hub answered, base64.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyMaterialLaneAnswer {
    pub response: String,
}

/// `consent`: the user's decision on who may fetch their KeyPackages. It names one requesting user (`requester`) or,
/// where the hub's policy allows it, every user of a provider (`provider`), optionally for one room; `decision` is
/// `grant` or `revoke`. Its answer is a [`Notified`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecideConsentRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requester: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room: Option<String>,
    pub decision: String,
}

/// Whether the requester's provider took the decision; false when nothing was sent. `reason` says why it was not taken
/// yet, or will not be, when there was something to send ([`reason`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notified {
    pub notified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// `requestConsent`: the user asks `target` for consent to fetch the target's KeyPackages, optionally for one room;
/// `cancel` withdraws an earlier request. Its answer is a [`Delivered`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestConsentRequest {
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room: Option<String>,
    #[serde(default)]
    pub cancel: bool,
}

/// Whether the target's provider took the request: true for a target of this provider, where it is recorded. `reason`
/// says why it was not taken yet, or will not be ([`reason`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Delivered {
    pub delivered: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// `consentRequests`: a page of the requests made of the user and still pending, after `after`, oldest first. Its
/// answer is a [`ConsentRequests`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentRequestsQuery {
    #[serde(default)]
    pub after: i64,
    #[serde(default = "ConsentRequestsQuery::default_limit")]
    pub limit: usize,
}

impl ConsentRequestsQuery {
    /// The most requests one answer lists.
    // LIMIT-REASON: page: one answer stays small; the client pages on with `after`
    pub const MAX_LIMIT: usize = 100;

    fn default_limit() -> usize {
        Self::MAX_LIMIT
    }
}

/// The requests made of the user and still pending.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentRequests {
    pub requests: Vec<ConsentRequestItem>,
}

/// One pending request: its sequence, who asked, the room it is for when it names one, and when it was made.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentRequestItem {
    pub seq: i64,
    pub requester: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room: Option<String>,
    pub at: u64,
}

/// The body of a call that takes no arguments (`consentReceived`, `optOut`): an empty object.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmptyRequest {}

/// `consentReceived`'s answer: the grants the user holds from users of other providers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentGrants {
    pub grants: Vec<ConsentGrantItem>,
}

/// One grant the user holds: who granted it, the room it is for when it names one, and when it was granted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentGrantItem {
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room: Option<String>,
    pub at: u64,
}

/// `optOut`'s answer: the KeyPackages withdrawn and the consent decisions and requests cleared.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OptedOut {
    pub count: usize,
    pub cleared: usize,
}

#[cfg(test)]
#[path = "wire_tests.rs"]
mod tests;
