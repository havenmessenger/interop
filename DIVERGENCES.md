# Divergences from the drafts

`mimihubd`'s v1 implements a subset of `draft-ietf-mimi-protocol`, `draft-ietf-mimi-content`,
and `draft-ietf-mimi-room-policy`. The authoritative source is the hub's own `directory`
endpoint `unsupported` block (`mimihubd/src/lib.rs`); this file explains the reasoning.

This file lists only what is not built yet, and the points where the drafts are open and this hub
takes a reading the working group may settle otherwise. What a deployment chooses (which
ciphersuites it accepts, who `identifierQuery` finds) is a setting, described in
`mimihubd/README.md`, not a divergence. An entry marked CLOSED is kept for its reasoning. Each open entry says, in its
title, whether it is a part not built yet or a reading of a point the drafts leave open; a strict implementation of
the affected endpoints may not interoperate with this hub on those points until they close.

<a id="div-1"></a>

## DIV-1 - GroupInfo and external-commit join: built for rooms whose tree the hub keeps

A client can join a room by external Commit (protocol-07 §5.6), as the drafts describe and as mimid does it
(`mimihubd/src/external_join.rs`, `group_info_endpoint.rs`):

- **Whether the room allows it**: its `mls_operational_policy` component's `external_commit_allowed` (DIV-18). A room
  with no such component follows MLS, where an external join is possible; a deployment can refuse those rooms instead
  (`external_commit_when_unset = "deny"` in the hub policy).
- **Who may join**: a listed participant whose role holds `canAddOwnClient` (a new client of its user), or an unlisted
  user when role 0 holds `canOpenJoin`, whose external Commit then adds that user, and only that user, to the
  participant list, into a role role 0 offers (DIV-26). A room with no roles has no role checks (room-policy PR #52: "A room that has no `roles_list` has no role-based restrictions."). Preauthorized users are not read and
  joining codes are refused: not built yet.
- **`POST /groupInfo/{roomId}`**: the request's `SignWithLabel` must verify, its BasicCredential must name a user of
  the provider the request's proof authenticates, and the user must be one who may join. The answer is the room's last
  Full GroupInfo, its tree as a `full` RatchetTreeOption and the proposals held for the epoch with the time each was
  accepted, `EncryptWithLabel`ed to the request's key with the room ID as context, and signed by the hub's own MLS key
  (`MIMI_HUB_MLS_KEY`) as `hub_sender`, credential `mimi://<hub domain>`. Every refusal is `notAuthorized`, the code
  §5.6 has; a room this hub does not host is `404`, as mimid answers `noSuchRoom`. A hub with no MLS key answers every
  request `notAuthorized`. Mark's proposed `externalJoinNotAllowed` code is not used until a draft defines it.
- **The GroupInfo kept** is the Full one the room's last accepted Commit (or the bundle that seeded it) carried, and
  only while the room allows external Commits. After a Commit with a Partial GroupInfo or none, none is kept until the
  next Full one: a Partial one is rebuilt to check the Commit (DIV-12), not kept.
- **An external Commit on `update`** is verified against the room's tree like any other (openmls `PublicGroup`), and is
  refused (`notAllowed`, with the reason) when the user its new leaf names is not of the provider whose proof came with
  the request (the leaf is signed by the joiner's own key, so nothing else ties that user to a provider), when the
  room does not allow it, when its joiner may not join, when it changes
  anything but its joiner's own entry in the list, when proposals are held for the epoch, or when the hub keeps no tree
  for the room (an untracked room refuses every external Commit, since nothing could verify it).
- **No `externalProposals` staple**: §5.5 lets the hub re-issue, as its own external proposals, the held proposals an
  external Commit invalidates. That needs the hub listed in each group's `external_senders`, which groups do not do, so
  this hub refuses an external Commit while proposals are held instead, as mimid does, and its `externalProposals` is
  always empty.

<a id="div-2"></a>

## DIV-2 - CLOSED: the accepted ciphersuites are a setting

The accept-gates refuse a KeyPackage, Welcome or GroupInfo in a ciphersuite outside the accepted
list before the bytes reach openmls. The list is the deployment's (`mls_ciphersuites` in the
policy file, `mimihubd/README.md`); by default it is every suite the crypto provider implements,
and the directory lists the same suites.

<a id="div-3"></a>

## DIV-3 - Assets and OHTTP transport

Not supported. v1 is messaging-only: text content over the wire and JSON lanes, no binary
asset transfer, no OHTTP relay path (`§5.10`).

<a id="div-4"></a>

## DIV-4 - `identifierQuery` answers a single Handle or Nick query only: other identifier types not built yet

Who a query can find is the deployment's setting (`identifier_discovery`, `mimihubd/README.md`). On the TLS-PL wire
lane the answer is an `IdentifierResponse`, as §5.8 has it, always HTTP 200 (notFound means the request was acceptable
and nothing matched, so the code in the body says the outcome): a user the hub answers for is `success` with the
user's URI on this provider; every other answer is the same `notFound` body, byte for byte, whether the user is
outside the setting, does not exist, or the request could not be decoded or evaluated. The JSON lane answers 200 with no
body, or 404 with the one `not-found` problem body (docs/problems.md).

The hub cannot honor the draft's implied AND-across-elements semantics for a
multi-element `IdentifierRequest`: v1 has no data model for `email`/`phone`/`oidcStdClaim`/
`vcardField`/etc. lookups, only usernames. A request is answered only when it carries exactly
one query element of type `Handle` or `Nick`; a request with zero elements, more than one
element, or any other element type is treated as unanswerable and always returns not-found,
rather than silently evaluating just the first element regardless of its type or what else was
asked.

As §5.8 has it, a `Nick` search is the bare user name (`alice`), and a `Handle` search is the
entire handle URI. The handle URI forms this hub takes for one of its users are
`mimi://<this hub's domain>/u/<name>`, compared in canonical form (RFC 3986 §6.2.2: case in the
scheme and host, percent-encoded unreserved characters; a name written as an IRI is mapped to its
URI, RFC 3987 §3.1, so `zoë` and `zo%C3%AB` are one name), and `im:<name>@<this hub's domain>`,
the form of the draft's own example. A found user is answered as a URI, the name percent-encoded
from its UTF-8. A handle on another provider, a room or device URI, a bare name searched as a
handle, or a name that does not decode to UTF-8 is not-found.

<a id="div-5"></a>

## DIV-5 - fan-out to other providers, and what is not delivered yet

For a room it hosts, the hub fans out what it accepts (protocol-07 §5.5; `mimihubd/src/fanout.rs`): each local
participant gets the message in its queue, and each other provider with a participant gets one FanoutMessage in the
outbox, which a worker posts to that provider's `notify`.

- **A Commit** goes to the participants before and after it, so a member it removes is told (§5.5 SHOULD), with an
  empty `externalProposals`: the hub takes no external Commit while proposals are held (DIV-1), so none is invalidated
  and it has nothing to staple.
- **A Welcome** in the Commit's bundle goes with the bundle's `RatchetTreeOption`, to the provider the hub recorded
  for each `KeyPackageRef` in its secrets when it claimed that KeyPackage, and, for a ref it has no record of, to the
  providers of the users the Commit adds (mimid routes every Welcome that way). The submitter's provider is not left
  out (§5.5). A new member of this provider gets it in its own queue.
- **Held leave proposals** go when they are held, the first with the rest as `moreProposals`, as the bundle carried
  them (§5.5 MUST).
- **An application message** goes to every participant but its sender, with the hub's `frank` in a room that names its
  franking agent (DIV-9) and none in any other.
- The sender's provider is not skipped for its own message: §5.5 does not require the hub to send it back, and asks
  the client and its provider to be ready for one.
- What is handed out is stored in the same write as the change it follows. When the store fails, none of it is kept and
  the sender is told so, and the same request is taken again afterwards.
- **A member whose queue has no room.** The draft does not say what a hub does then. This one keeps the change and tells
  the member what they were not handed: the epochs of the Commits they missed and the last one's digest
  (`mimihubd/README.md`, "What a user was not handed"). Commits and proposals have bounds of their own, per user and room,
  that application messages do not use up. A Commit, Welcome or proposal above 1 MiB is refused before anything is
  written, since every queue holds an item to the same size; from another hub, whose room it cannot refuse a change of,
  this hub tells its members that they missed it.
- **A new member whose Welcome queue has no room** refuses the Commit that adds them (`notAllowed`), so the room gains no
  leaf that can never read it.

The outbox follows §5.5 as mimid's does, where the draft leaves it open: one FIFO queue per room and destination
provider, of which only the head is attempted, its bytes fixed so a retry is a byte-identical duplicate; `201`
delivers it; a `4xx` other than `408` and `429` drops it and logs it, and unless it is an application message the room's
participants here are told that the provider's users missed it; anything else retries after a backoff of 1 s
doubling to 5 min, or the `Retry-After` asked for, up to a day. A room's fan-out never expires while a provider is down; the operator
sees each queue (`GET /mimi/v1/outbox`), with its head's last outcome, and can drop one (`dropOutbox`), of which the
room's participants here are told in the same way. A request the
outbound client refuses (a peer whose name resolves into a refused range, or a directory naming another host) is
retried like any failure, so that room's queue to that provider does not move until the operator changes the
configuration or drops the queue; its last outcome is the refusal's reason. A provider's endpoints come from its
directory at `https://<domain>/.well-known/mimi-protocol-directory`, or under the base the operator's `MIMI_PEERS`
gives it. Every request goes through the hub's one outbound client (`mimihubd/src/outbound.rs`; SECURITY-INVARIANTS
says what it refuses). Two of its rules are this hub's, not the draft's. A URL it sends to must name the peer's own
domain or a subdomain of it as its host, so a directory that points an endpoint at another host is refused, where
protocol-07 §5.1 takes a directory's URLs as given. And the peer's server certificate is checked for the host
connected to, by the same `dNSName` test DIV-16 applies inbound; for an endpoint on a subdomain that is the subdomain,
not the provider domain §4.1 names.

**Consent messages** (`requestConsent`, `updateConsent`, §5.7) have one queue per provider, with the same answers and
backoff, and each is queued before it is first sent, so a request and the cancel after it arrive in that order. The draft
says nothing about one that cannot be delivered. This hub ends it: a request at once when the user is still waiting and
the provider's directory is not there (`404` or `410`), any other message, or a request that had to wait, after a day at
such an address, and each after
`consent_request_days` when no attempt was taken. After the first day the attempts are an hour apart. The user it was sent
for is told how it ended (`mimihubd/src/consent_delivery.rs`).

**keyMaterial for a user of another provider** (`mimihubd/src/key_material_proxy.rs`), chosen by the request's
`targetUser`: the hub forwards it only for a room it hosts and only from a participant whose role may add
participants (`canAddParticipant`; any participant of a room with no roles), as mimid does. Any other such request is
answered `noConsent`, which is what §5.2 has for a refusal, and nothing is forwarded. The request goes as received to
the target provider's directory `keyMaterial` URL; a `200` answer must decode as a `KeyMaterialResponse`, and the
`KeyPackageRef` of each KeyPackage in it is recorded against that provider for 30 days, so the Welcome that adds it is
routed there. The answer is returned as received. A peer that fails or answers anything else is `502`. The hub does not
check the request's signature before forwarding: the target provider does (DIV-6).

**A room on another hub**, as this provider's users see it (`mimihubd/src/follower.rs`): a Welcome its hub sends is
queued for each user here whose published KeyPackage it names and makes that user a member of the room here; what
the hub sends after that (Commits, proposals, application messages) is queued, as its MLSMessage, for every member
here, in arrival order. The proposals in a FanoutMessage's tail follow it, each as a message of its own: a proposal's
`moreProposals`, and a Commit's `externalProposals`, which are of the epoch the Commit begins. A member gets the whole
set or none of it. A list that does not read, or holds anything but proposals, is refused with `400` and nothing of
the request is delivered. A message for a room with no member here is refused
with `404` and the problem `no-local-member` (DIV-16). A FanoutMessage already delivered for the room is answered
`201` and not delivered again, whether the hub resends the same body (§5.5) or the same message with another
timestamp.

**A message from an earlier epoch** is accepted and fanned out: one sent just before a Commit the hub took first is still
one the room's members can read, though a member that Commit adds cannot. protocol-07 §5.4 has the answer
`epochTooOld` for it ("the hub provider is using a new MLS epoch for the group"), and the reference implementation's hub
gives it. For a room on such a hub the client lane passes the answer on by name (`epoch-too-old`), so a client encrypts
the message again. This hub will give the answer in its own rooms once the clients it serves do that.

Not built yet:

- **A member's removal, on this side.** A user stays a member of a room on another hub, and keeps getting what its
  hub sends, after a Commit removes them: this provider holds neither the room's participant list nor its tree, so it
  cannot tell which user a list index or a leaf is. mimid's follower does the same, until an explicit leave.
- **Several FanoutMessages in one `notify` body**: §5.5 allows them. This hub sends one per request; it reads a body
  of several (below).

`submitMessage` checks the sender first (`authorize_sender`: an active, unremoved participant whose role may send).
The JSON compatibility lane's `submit_message` is the older unauthenticated path (`?recipient=` takes any opaque
string, with no room semantics) and does not fan out.

<a id="div-6"></a>

## DIV-6 - client-asserted identity is not bound to an authenticated channel

This reference hub authenticates the transport peer via mTLS (an allowlisted certificate), never
the individual end-user identity inside a request body. The three wire routes that carry a claimed
identity have different answers, not one shared gap:

- **`submitMessage`**: `sendingUri` is unverified by this hub, and that is not a gap. RFC 9420's own
  delivery-service trust model does not expect the DS to verify a message's signature or hold group
  state - that is the receiving member's responsibility, checked against the sender's leaf
  credential inside the actual MLS group. This hub relaying an unverified `sendingUri` claim matches
  the spec's own DS posture rather than diverging from it.
- **`keyMaterial`**: the requester is bound to the peer. The provider path takes a `KeyMaterialRequest` only from a
  peer whose proof authenticates the provider of its `requestingUser` (never this provider: a peer does not speak for
  this provider's users), or the provider hosting the room the request names, the room's hub, through which §5.2 sends
  every request ("MUST be sent via the hub provider of whatever room they will be used in"); otherwise `403
  not-permitted`. The path's user and the body's `targetUser` must be the same user, since the KeyPackage is taken for
  the one and consent is read for the other; otherwise `400 malformed-request`. What stays open is the room clause, at
  its full width: any authenticated peer can name any requester by naming a room on its own domain, since the target's
  provider cannot tell whether that room exists. It follows from §5.2, which has the target's provider hear the request
  from the room's hub, and from a BasicCredential, which binds the request's signature key to no one; there is no fix
  inside protocol-07. A consent scoped to a room narrows it, and that is the granting user's choice. What the binding
  does close is a peer naming a requester of another provider for a room on that provider or on a third one. The
  provider-path rate limit is therefore counted on what is proven, the peer's domain, as well as on the requester
  (DIV-23). Unlike `submitMessage`, the draft's own `KeyMaterialRequest` (§5.2) carries a self-signed identity claim (`requesterSignatureKey`/`requesterCredential`/
  `keyMaterialRequestSignature`). This hub checks the
  credential's embedded identity against the claimed `requestingUser` and logs the outcome, but
  never refuses a request over a mismatch, and does not verify the signature itself (the exact
  signed-content scope isn't confirmed against primary source, and this check is diagnostic only -
  nothing gates on it). This is a choice for the testing phase, not a production posture. A self-signed credential has no external trust root without a persistent
  identity registry, and this hub's `KeyPackage` store is a one-time-claim object for the add flow,
  not one - there is nothing durable here to pin a claimed identity's key against.
  Requiring a match before serving would functionally refuse any identity this hub has not already
  interacted with, defeating the point of testing interop with new peers. A production/GA
  federation policy (rate-limiting repeated unverified claims, or a persistent identity-key
  registry) should be revisited before general availability. A request for another provider's user is forwarded as
  received (DIV-5): this hub does not check its signature and cannot sign one, so the target provider checks it, and
  a KeyPackage is claimed from another provider only for a requester whose client signs the request.
- **`consent`**: `ConsentEntry` (§5.7) carries no signature field at all in the draft - no
  self-signed mechanism exists here for this hub to check. This may be a gap in the draft itself;
  it is a question for the working group, and this hub adds no private signing convention.

<a id="div-7"></a>

## DIV-7 - the directory document - CLOSED

§5.1 defines a directory whose top-level keys are the endpoint URLs. This hub's `directory()`
now publishes those flat, draft-shaped keys (absolute HTTPS URLs) for the nine endpoints it
wire-routes, alongside the pre-existing `endpoints` (JSON compat lane) and
`wireEndpoints` (TLS-PL lane, relative paths) nesting, kept as additive non-standard keys for
existing consumers. A client that looks for a root-level `keyMaterial` key per the draft now
finds one.

<a id="div-8"></a>

## DIV-8 - `reportAbuse` reads an attached message as MIMI content only and keeps none of it; asset download is not implemented

`reportAbuse` (§5.9) has a v1 wire handler (`POST /mimi/pl/reportAbuse/{roomId}`) that accepts and
stores `reportingUser`/`allegedAbuserUri`/`reasonCode`/`note` in the configured provider store.

A report may attach up to 16 `AbusiveMessage` entries. In a room this hub franks (one whose GroupContext names its
franking agent), the hub validates each as §5.9 describes before it accepts the report: it decodes `message_content` as MIMI content and takes its salt and its `senderUri` and `roomUri`
extensions, recomputes `franking_tag = HMAC_SHA256(salt, message_content)`, and checks the `Frank` is the one it makes
for that tag, sender, room and `accepted_timestamp` with the hub key in effect then, signed by one of its franking
agents (DIV-9). Two checks go beyond the draft's text: the content's room must be the room the report is about, and its
sender must be the report's `allegedAbuserUri`, so a frank on one member's message cannot back a report against
another. URIs compare in canonical form. A report with any message that fails is refused whole (422
`abusive-message-unverified`) and nothing is stored.

In any other room, or at a hub without franking keys, no message was franked here and none can be checked: the report
is accepted, its messages are dropped, and the stored row counts them as unverified, the reporter's word rather than
proof. The row of a report from a franking room counts its messages as verified. mimid (github.com/MarkAtwood/mimid)
does the same by room, with the same 422; it does not make the two checks above, and it also carries unfranked
messages in an `abuse_extensions` component of its own, which this hub, reading `abuse_extensions` as opaque, skips.
The draft fixes neither the success code nor the problem names: this hub answers an accepted report 201 where mimid
answers 200, and each names its own problem types (this hub's `abusive-message-unverified` is mimid's
`unverified-abusive-message`; both use 422).

Who may report is settled first, before any attached message is read, so a reporter who may not report learns nothing
of the franks: the room must be one this hub hosts, a named `reportingUser` must be a user of a provider the peer's
proof authenticates, and in a room with a policy the reporter's role must hold `canReportAbuse` (room-policy-04 §8.3).
The role is the one the room's participant list gives the reporter, 0 when it is unnamed or not listed. A room with no
policy has no role checks, as for sending. Any refusal answers 403 `report-not-allowed`, as mimid's does, and nothing
is stored. Lane rooms give `canReportAbuse` to every member role. A room whose roles were set before the capability was
read, or whose creator gave it to no role, cannot be reported in until its roles change. A hub's own users have no
`reportAbuse` route: the provider-wire route names a reporter only through a peer provider, and a user local to this
hub's domain is not one. A client-lane route that names the lane-authenticated user and runs the same role check is owed
before any client offers Report.

The draft lets `message_content` be the whole application data, an `ApplicationFraming` (the media type of the content
advertisement in draft-ietf-mls-extensions §6.2) included. This hub reads it as MIMI content alone, so a message behind
a framing is refused; the clients this hub serves do not frame. The content is read in memory to validate it and is not
kept or logged: the stored report is its metadata, and no reviewer can read the reported messages from the store.
Reading what a reporter chose to hand over decrypts nothing, so the hub still holds no message-decryption capability
and is never a group member. Keeping the content for review would make the hub hold plaintext, a custody change this
hub does not make.

This hub takes no automated action on an accepted report - it is a stored record only, matching the draft's own text
("the response code only indicates if the abuse report was accepted, not if any specific automated or human action was
taken").

Asset download (§5.10) has no v1 handler, wire or JSON.

<a id="div-9"></a>

## DIV-9 - CLOSED for rooms hosted here that name this hub's franking agent; the agent is published on the client lane only

**Franking (§5.4.1.2).** With franking keys (`MIMI_FRANKING_KEYS`, `mimihubd/README.md`), the hub franks every
application message it accepts in a room it hosts whose GroupContext names one of its franking agents: it reads the
sender's `franking_tag` from the `frank_aad` item of the message's Safe AAD, which travels in the clear, and computes
`server_frank = HMAC_SHA256(hub_key, franking_tag || ServerFrankingContext)` and the `franking_integrity_signature`
over `FrankingIntegrityTBS`, signed with the agent's key. `sender_uri` is the sender the hub authenticated (the lane
user, or the user a peer names), `room_uri` the room, and `accepted_timestamp` the one acceptance time the sender's
answer and every copy carry. The sender's `SubmitMessageResponse` (and the lane's answer) carries the `Frank`, and so
does every copy, local and fanned out. No message is decrypted, and neither key decrypts anything.

The hub reads a room's GroupContext only in a room whose tree it keeps; a room whose tree it does not keep never franks.
Three readings of points the draft leaves open:
- **An untagged message in a franking room is refused** (`notAllowed` on the wire, `franking-tag-missing` on the
  lane), as the reference implementation's hub does: a frank is not optional in such a room, and every member would
  find the message unverified.
- **A room names only this hub's own agent.** A seeding GroupInfo whose GroupContext names a franking agent that is not
  one of this hub's (another key, a credential naming another domain, a suite that does not sign with Ed25519), or one
  of this hub's without `frank_aad` in its `safe_aad`, is refused; a hub with no franking keys refuses every agent. An
  agent the hub did not make could only sign franks the hub never made.
- **A room's agent is set when its tree is seeded, and never after.** A Commit carrying an AppDataUpdate for
  `franking_agent` is refused as a component the hub does not read. The draft recommends AppDataUpdate for adding an
  agent to an existing room, and ReInit (a new group) for changing one; this hub franks only rooms founded with its agent.

A room the hub took before it refused other agents, naming an agent it holds no key for, passes its messages unfranked.

**Publishing the agent.** protocol-07 leaves open how a founding client learns the hub's `FrankingAgentData`. This hub
serves it on the client lane (`frankingAgent`), for its own users' founding clients. It is not in the directory
document: a founder on another provider has no way to learn it here yet, and the directory entry waits until one needs
it. A room the lane creates names it from the start: on a hub with franking keys, `createRoom` answers the agent as the
room's `franking_agent`, `frank_aad` in its `safe_aad`, and both franking components in its `app_components`, so a
client founding the room from the answer founds it franked. A hub without franking keys answers as before.

**Abuse reports.** `reportAbuse` validates an attached `AbusiveMessage` against the frank this hub made for it,
recomputing its `server_frank` from the content's salt, sender and room and the hub key in effect at its
`accepted_timestamp`, and verifying the signature (DIV-8).

A frank another hub makes is carried to this hub's users, never interpreted. When the lane relays a user's message to
the hub of a room on another provider and that hub answers `success` with a `Frank`, the user is told the message was
accepted, and the answer carries that Frank (`submitMessage`'s `frank`). When a room's hub `notify`s an application
message whose tail carries a `Frank`, the Frank is queued beside the message with the FanoutMessage `timestamp`, and the
lane hands both to the user (`frank` and `accepted_timestamp` on `inboxFetch`'s items and on the event stream). In each
case the Frank is the bytes the room's hub sent: this hub does not decode their meaning, verify them or rebuild them,
and the client verifies them.

<a id="div-10"></a>

## DIV-10 - CLOSED for room updates by Commit; four operations have no wire route of their own

`update` (§5.3) applies a Commit carrying participant-list changes, room-policy changes, or both (one change per
policy component; a roles_list never beside a participant-list change), with or without `Add` and `Remove` proposals, and a member's leave through proposals the next Commit includes by reference.
`roomPolicy`, `memberRole`, `addParticipant` and `authorizeSender` have no wire route of their own: on the wire they
are what an `update` does.

`POST /mimi/pl/update/{roomId}` (§5.3) takes an `UpdateRequest`, a `HandshakeBundle` whose
`PublicMessage`-wrapped MLS Commit carries participant-list changes, room-policy changes, or both (and, since
the rewrite below, any `Add` and `Remove` proposals beside them). `mimi_core::commit_wire::decode_commit_proposals` reads
each change's type and payload and the Adds and Removes - independent of openmls's own (crate-private) `Commit` type,
hand-coded the same way every other MIMI-specific structure in this codebase is. For a room whose ratchet tree the hub
keeps (the tracked rooms, below) the Commit is also verified against the tree with openmls before anything changes. A
room hosted here that the hub keeps no tree for takes no change the hub cannot authorize, by default (below). Commits on this hub's groups travel as `PublicMessage`, so the proposal bytes are visible
on the wire.

- **Tracked rooms: the hub keeps the room's ratchet tree once a bundle gives it one.** A room is tracked from the first
  accepted Commit whose bundle carries a Full GroupInfo and a full ratchet tree (ratchet-tree-options `full`). From then
  on the hub moves the tree on from every Commit it accepts, so any `RatchetTreeOption` will do (a `distributionService`
  hub, from the room's second Commit). A Welcome keeps the `RatchetTreeOption` its Commit came with, as sent
  (`mimihubd/src/queued_welcome.rs`). One sent with `distributionService` ("the ratchet_tree is reconstructed by the
  Distribution Service (DS) from the handshake in the group", ratchet-tree-options-02 §3) or `outOfBand` reaches the
  joiner with no tree, even in a tracked room whose tree this hub holds. The joiner fetches the tree itself, from the
  room's `groupInfo`. The reference implementation's hub attaches its own tree to the Welcomes it fans out; this hub
  does not yet. A Full GroupInfo that embeds a `ratchet_tree` extension is taken as it is, though protocol-07's
  `HandshakeBundle` says "Both the Welcome and GroupInfo omit the ratchet_tree"; only a Partial GroupInfo is refused for
  carrying one (`src/partial_group_info.rs`). The reference implementation's hub refuses such a GroupInfo. Seeding is trust on first use: a member that already holds the room's next epoch can seed a tree of its own
  making. It is narrowed by what the hub checks first: the GroupInfo is for the epoch after the Commit, signed by a
  member of the tree it comes with; that member's provider is the peer that sent the bundle; and every client in the
  tree is a client of a user the room lists. A listed user need not have a client in the tree: protocol-07 §7.5 lets a
  room list a participant none of whose clients is a member. The hub records the group's id and which provider seeded the room,
  and logs it. A room's creator is in its group's participant list from the group's creation, which no Commit carries,
  so for a room the hub has seen no Commit or participant for (one another provider's client made here), the list
  before its first Commit is the creator alone, the GroupInfo's signer.
- **A room the hub hosts but keeps no tree for takes no change it cannot authorize** (`untracked_rooms = "refuse"` in
  the hub's policy, the default). Protocol-07 §5.3 lets the client choose what the bundle carries and gives the hub no
  way to ask, but the hub is the one that enforces the room's policy (§9), and without the tree it cannot tell who
  proposed a change. So the room's first Commit is taken only when its bundle seeds the tree, and a room with Commits
  but no tree (one from before the hub kept trees, or after `untrackRoom`) takes a participant-list or room-policy change
  by value only when its bundle seeds the tree: without the GroupContext the hub cannot tell whether the group has a
  `roles_list`, so every such change is one that needs it. Anything else is refused `notAllowed`, saying a Full
  GroupInfo and the full tree are needed, and logged with the room. A seed this needs is checked before anything
  changes, and a bundle that fails a check refuses the Commit. The seeding Commit's changes are authorized for its
  committer like a tracked room's (DIV-15): the GroupInfo's signer, which must be the leaf that sent the Commit, against
  the room's policy before the Commit (the hub's; for a room it holds none for, the group's, and then a room-policy
  change in that Commit is refused) and its list before it. A Commit that commits only held leaves (bound to the
  requester when held, below) or changes only room metadata is taken as before. `untracked_rooms = "accept"` is the
  other choice: **the hub applies changes it cannot authorize**, trusting the members to have checked them (RFC 9420's
  delivery service is not required to), until a bundle gives it the tree.
- **A tracked room's Commit the tree cannot take is refused, not relayed.** Its sender must be a member whose signature
  verifies, it must be for the room's group and epoch (`wrongEpoch` naming the room's otherwise), its proposals must
  apply to the tree, and a GroupInfo beside it (a Partial one rebuilt first, DIV-12) must describe the group after it. A refused Commit changes nothing
  and is logged with the room and the sender's provider. Relaying it and dropping the room's tracking instead would let
  one bad Commit switch the tree's checks off. The cost is that a tree the hub models wrong would stall the room; the
  operator's `untrackRoom` (on the loopback listener) drops the tree, and the room's next full bundle seeds it again.
  Proposals held for a member's leave are verified against the tree and queued in the group too, so the Commit that
  names them stages. The membership tag of a `PublicMessage` is not checked: it needs the epoch's secret, which a
  delivery service does not hold.

- A `mimiParticipantList` proposal's payload is applied to this room's `room_participants`/
  `member_role` tables. Indices in the payload count the room's participants vector in the order
  participants joined, as protocol-07 §7.5 has it: they refer to the vector as it stood before the
  update, removing one entry does not shift the others, and added participants are appended. The
  update is applied by `mimi_core::participant_list::apply_update`, and the room is written from
  its result. An update is refused as `invalidProposal` when an index is out of range, appears
  twice in one list, or appears in both lists, and when a user in `addedParticipants` is already
  listed. The list an update is checked against is the one before it, so removing a user and
  adding the same user in one update is refused too; that is this hub's reading of §7.5, which
  gives no example. §7.5 also has the indices hold across more than one `ParticipantListUpdate` in
  a Commit; this hub accepts one change per Commit (below), so that case is refused
  rather than applied.
- A room-policy change is an AppDataUpdate for `roles_list` or `base_room_policy` (DIV-15); the policy it
  produces is validated (`RoomPolicy::validate`) before it is stored, the same as one set through the
  JSON-compat `roomPolicy` route.
- **Which changes one Commit may carry together** (`mimi_core::commit_wire::check_changes`). At most one change of each
  kind. A participant-list change and a `base_room_policy` change may share a Commit (room-policy-04 §5 sets no rule
  against it), as may `roles_list` and `base_room_policy`. A `roles_list` change beside a participant-list change is
  refused (room-policy-04 §3). `preauth_list` is not a change this hub reads. Still stricter than -07 §7.5: one
  participant-list update per Commit. Everything is decoded and checked before anything is written; the participant
  change is written first and the policy second, so only a store failure between the two writes could split them.
- **A Commit with `Add` and `Remove` beside the change is read.** A Commit may carry its changes in any order with any
  number of `Add` and `Remove` proposals (-07 §3.2: "Alice adds Bob to the Room"). Each `Add`
  is read by openmls's own KeyPackage decoder, which says where it ends, and its KeyPackage goes through the same gate as
  any other (the suite, the signature); one the gate refuses refuses the whole Commit, answered `notAllowed`. A `Remove` is
  a leaf index. When the Commit has either, §7.5 is checked against what it says, against the list the room holds now:
  every user the change adds has an `Add` for one of its clients; no `Add` is for a user who is neither listed nor added
  by the change; and a change that removes users has a `Remove` beside it. Otherwise the Commit is `invalidProposal` and
  nothing changes. Two limits stay: for an untracked room the hub holds no ratchet tree, so a `Remove` is a number and never a user (a `Remove`
  with no user removed from the list is read as one device leaving, and an `Add` for a listed user as a second device), and
  the credential-to-user binding is open, so for a `BasicCredential` the identity bytes are read as the user URI, and a
  credential of another type names no user (DIV-24). A Commit with the change alone is read as it always was, so a participant can be listed
  before any client is added. A Commit that carries a `GroupContextExtensions`, `Update` (by value; one held by
  reference is below), `PreSharedKey`, `ReInit`, `ExternalInit`, `SelfRemove`, changes it may not carry together, or no
  change is still refused, whichever order it is in. An external Commit is the exception for `ExternalInit`, which it
  must carry once (DIV-1).
- **A member renewing its own leaf.** An `update` whose bundle is one `Update` proposal, alone, is held for
  the next Commit at its epoch to name by reference, and only in a room whose tree the hub keeps: the hub must tell whose
  leaf it replaces. It verifies against the sender's leaf in that tree, the requester must speak for the
  sender's user, and the new leaf must be a valid successor of the old one: the same user, and for a `did_webvh`
  credential the same member log carried forward under the same `mimi:` URI (`credential::is_successor`). It must be one
  a Commit can carry: its encryption key is new in the group, its signature key is no other member's, and the leaf supports
  what the group requires (RFC 9420 §7.3, `leaf_support.rs`). A room without a tree, a renamed user, or a requester for another provider is refused. The
  next Commit may leave a held Update out: -07 §3.5 has the hub require the proposals of a leave, and RFC 9420 §12.4 has a
  committer include (SHOULD) what it received. When a Commit that names held Updates does not apply to the group, it is
  `invalidProposal` with their `ProposalRef`s, so its committer can make it again without them. The Commit that takes it in changes no
  list, and is accepted for it only when every proposal it carries is an Update the hub held, by reference: one that also
  adds or removes a client by value, or carries any other change, goes through the rules for a change.
- **A member leaving (-07 §3.5).** A leaving client cannot remove its own devices, so it sends its proposals to the hub:
  an `update` whose bundle is proposals (`proposalOrCommit` and `moreProposals`) is a leave. The hub takes one
  participant-list change that only removes participants, with `Remove`s, all member-sent `PublicMessage`s. In a room
  whose tree it keeps, the `Remove`s name exactly the clients of the users the change takes off, as -07 §3.5 has a leaving
  client propose; any other leave is `notAllowed`. It holds them, each named by its `ProposalRef` (RFC 9420 §5.2, SHA-256 under 0x0001) and kept as sent. The change may arrive as
  the AppDataUpdate for `0x0022` or as `0xF7A0`. The next Commit at that epoch must include every proposal of a held leave by
  reference (RFC 9420 §12.4: a proposal from another member is included by reference). A reference to nothing held for
  the Commit's epoch, a reference named twice, or a proposal of a held leave left out is `invalidProposal`, with those
  `ProposalRef`s in `invalidProposals`; nothing changes. A held `Remove` joins the Commit's `Remove`s and the held change
  becomes one of its changes, and §7.5 is checked as above, so a committer's own participant-list change beside a held one
  is a second participant-list update and is refused.
  - **What one Commit cannot carry is not held.** -07 §3.5 has the next Commit include a leave the hub holds, and says
    nothing of several about one leaf or one user, while RFC 9420 §12.2 makes a Commit with two Remove proposals for one
    leaf invalid and -07 §7.5 lets a Commit touch a user once. A leave of users whose leave is held already, from another
    of their devices or sent again, is answered `success` and neither held nor fanned out, but for a `Remove` of a leaf no
    held one names. Of several `Remove`s for one leaf in one leave the first is held. One that removes a user whose leave
    is held together with one whose is not is `invalidProposal`.
  - **For an untracked room signatures are not verified, and what that costs is bounded by who may ask.** The hub holds
    no group state for it, so it verifies neither a proposal's signature nor its membership tag, as for a Commit (a
    tracked room's proposals are verified against its tree, above). A held proposal that the next
    Commit must include would otherwise let any peer have the hub require someone's removal from the participant list.
    So every user the change removes must be one whose provider the peer's mTLS certificate authenticates (no
    certificate, or another provider's user, is `notAllowed`): a provider can have the hub require the removal of its own
    users only. The hub does not check that the change removes the sender's own user rather than another user of the
    same provider, which that provider vouches for in any case. A `Remove` is a leaf index, and the hub holds no ratchet
    tree to tell whose leaf it is, so `Remove`s are not bound to a provider: -07 §3.5 has the leaving client propose the
    removal of every device of its user, itself included, and the hub takes them as sent. The room's bounds on what it
    holds and their expiry (below) bound what a leave can make the next Commit carry. Members verify each proposal
    before committing it, so one they cannot verify, or will not commit, holds the room's Commits at that epoch until it
    expires.
  - **Epoch, expiry and bounds.** The hub learns a room's epoch from the Commits it accepts: one past the latest, kept in
    the store with the room, so it survives a restart. A leave of another epoch is `wrongEpoch` naming the current one,
    so proposals sent again after their Commit are refused. A room the hub has not yet seen a Commit for (one founded
    before the hub learned its epoch) takes a leave at the leave's own epoch, which binds only a Commit at that epoch. A
    held proposal expires after 15 minutes, and an expired one is neither required nor resolvable. One message is at most
    4 KiB, and a room holds at most its participant bound plus one proposals and 64 KiB of them; past any of these the
    leave is `notAllowed` saying which, and nothing is held. The checks run in this order: what the messages are, that
    the peer presented a certificate, the epoch, whose provider the removed users are, then the bounds. So a leave
    replayed after its Commit is `wrongEpoch` whatever its indices name in the room now, any peer the transport trusts
    can learn the room's current epoch from that answer (an epoch every member's handshake messages carry), and only the
    provider of a participant a leave removes learns what the room holds. A Commit is checked the same way: one sent at
    another epoch than the room's (a replay of one already accepted, for instance) is `wrongEpoch` and changes nothing;
    the epoch it is sent in is also the one its references are read at.
  - Refused as a leave (`invalidProposal`, nothing held): a change that adds a participant or changes a role, a
    room-policy change, two changes, proposals of more than one epoch, or `Remove`s with no change (a Commit of
    `Remove`s alone is one this hub does not read, so holding those would hold the room). Held proposals are fanned
    out when they are held (DIV-5).
  - **Open: the peer of a Commit is not bound.** `update` takes a Commit from any peer the transport trusts, whatever
    room it names, as before, so a peer can send a Commit for a room it has no participant in; the leave is bound to the
    removed users' provider, the Commit is not. Binding the peer to a provider of the room on every `update` is the fix.
- **openmls and this path.** For a tracked room the hub processes each Commit with openmls's `PublicGroup` (with
  `extensions-draft`, so AppDataUpdates apply to the GroupContext), at the revision this crate pins. Group-processing
  fixes in later openmls revisions (external AppDataUpdate proposals, the order of AppDataUpdate before
  GroupContextExtensions, an `app_data_dictionary` kept in place on update) reach the hub only when the pin moves.
- **Framing.** The request body is the draft's `UpdateRequest { HandshakeBundle }` and the answer
  is an `UpdateRoomResponse` in a 200: `success` with the hub's acceptance time in milliseconds;
  `notAllowed` for a room this hub does not host, a bundle whose Welcome or GroupInfo is under
  another ciphersuite, or a store limit (the participant cap), with the same bytes for each, so a
  refusal does not say which of them applied; `notAllowed` with the reason in its description when
  the room's policy refuses the change (protocol-07 §5.3: "some type of policy or authorization prevented" it): a
  role the policy does not define, a role list or base policy that does not validate, a base policy before any roles,
  or a role list beside a participant-list change (room-policy-04 §3); `invalidProposal` for a body that is not an
  `UpdateRequest`, a bundle of proposals that is not a leave, an unrecognized proposal type, a proposal that does not
  decode, or an update that does not fit the room, with an empty `invalidProposals` list except where a
  Commit's references are at fault (above), which it names. The list stays empty for a proposal the Commit carries by
  value: `invalidProposals` lists `ProposalRef`s, and RFC 9420 §5.2 computes a `ProposalRef` only for a proposal sent
  as its own message, so an inline proposal has none to name. Protocol-07 §5.3 does not say what to answer then. `success` for a bundle of proposals
  means they are held for the next Commit. The hub checks that the room URI is under its own
  domain, not that the room exists, and answers `invalidProposal` or `success` for a room it
  hosts, so a peer on the allowlist can learn a room's participant count from those answers.
  `wrongEpoch` is answered to a leave, or a Commit, of another epoch than the one the hub learned
  from the room's latest accepted Commit (above). A leave past a bound is `notAllowed` saying which bound; it reaches
  that answer only from the provider of a participant it removes. A SQLite failure is a 500 with no body. The Welcome,
  `GroupInfoOption` and `RatchetTreeOption` of a Commit bundle are read and suite-gated; a Full GroupInfo and full tree
  seed an untracked room, and a Full GroupInfo is checked against a tracked room's group. `success` means the change
  was applied; the Commit, with its Welcome and `RatchetTreeOption`, is then fanned out to the room's providers (DIV-5),
  and a failure to queue it does not undo the change. A body that is only
  the Commit, without the bundle around it, is refused.
- `roomPolicy`, `memberRole` and `addParticipant` are the operator's, on the loopback listener (DIV-16), and
  `authorizeSender` is a JSON-lane query. `update` is the wire-lane mechanism for the two operations it carries
  (roster and policy changes); it is not a wire framing of those routes.

Verified against a captured real `openmls` Commit, freshly re-encoded ones each test run, an
end-to-end participant-list apply, an end-to-end room-policy apply, and rejection cases for an
unrecognized proposal type and an undecodable body. The leave is verified end to end (held, then
included by reference), against openmls's own `ProposalRef` for a proposal it committed by reference,
one client leaving for two devices of its user, a room the hub saw no Commit for, the learned epoch
across a reopened store, and against each bound: another provider's user, no certificate, a wrong
epoch and a replay after the Commit, the count, size and byte bounds, and expiry.

<a id="div-11"></a>

## DIV-11 - CLOSED for `consent_extensions`; `update`'s fields stay opaque

`ConsentEntry.consent_extensions` (§5.7) is decoded into the real `draft-ietf-mls-extensions` §4.6
`AppDataDictionary` shape: a run of `ComponentData { uint16 component_id; opaque data<V>; }`
entries, sorted and unique by `component_id` (the draft's own MUST), wrapped in one outer
length-prefixed window. `id_request_extensions`/`id_response_extensions` (§5.8) and
`abuse_extensions` (§5.9, the same `AppDataDictionary` type) stay opaque length-prefixed blobs - the
decoder consumes these fields without interpreting or retaining their contents, since nothing here
produces or consumes those specific fields.
`update`'s `RatchetTreeOption` (§5.3) is read: a `full` tree seeds an untracked room's tree (DIV-10), and a tracked
room takes any option, since the hub moves its own tree on. The wire vectors carry a valid option (DIV-12), so a
decoder that reads it is not thrown by them. A `Full` `GroupInfoOption` is read raw and
suite-gated; a `Partial` one is read raw too (DIV-12).

<a id="div-12"></a>

## DIV-12 - a `Partial` GroupInfo is rebuilt at the hub, its tree tried at each place in the list

§5.3 writes the `GroupInfoOption` payload raw: a `GroupInfo` for `full`, a `PartialGroupInfo`
for `partial`, each ending where its own structure ends, with `ratchetTreeOption` following. Both are written and read
that way here. A `Full` payload's end is found by decoding it as an openmls `VerifiableGroupInfo`, and it is
suite-gated at decode; a `Partial` payload's by decoding it with `mimi_core::partial_group_info`
(draft-ietf-mls-ratchet-tree-options §4), and it is not suite-gated, since it carries no ciphersuite.

A tracked room's Commit with a `Partial` GroupInfo is checked as one with a `Full` GroupInfo is: the hub rebuilds the
GroupInfo from its group after the Commit and checks its signature, signer and GroupContext. Two departures from the
draft's letter:

- The draft has a GroupInfo sent as a Partial put its `ratchet_tree` extension last. Implementations differ: openmls
  writes it first, before `external_pub`; mls-rs writes it after `external_pub`, and with its GREASE feature puts a
  GREASE extension after it, so the tree is neither first nor last. A Partial is the signed list with the tree taken
  out and the rest in order, so the hub puts its own tree after the Commit back at each place in that list (last, then
  first, then the places between), and the committer's signature decides which, if any, was signed. Each place
  is one GroupInfo built and one signature checked, made one at a time and stopped at the first that verifies, so a
  GroupInfo with the tree at either end costs what it did before. Past 16 extensions only the two ends are tried
  (`MAX_TREE_PLACES_EXTENSIONS`), so one Commit costs at most 17 checks. The work comes after the Commit itself has
  staged: only a member of the room, with a Commit for the current epoch, reaches it.
- `ratchet_tree_presence` says whether the GroupInfo before the Commit carried the tree, too (`removed`, `added`). The
  hub does not keep whether the last GroupInfo did, so it reads only whether this one does.

The protocol-07 wire vectors (`tests/vectors/protocol07-vectors.json`) are written so another implementation can decode
them: every `HandshakeBundle` carries a one-byte `RatchetTreeOption` naming `distributionService`
(draft-ietf-mls-ratchet-tree-options §3), and every `UpdateRequest` carries a `Full` GroupInfoOption with the committing
group's GroupInfo, except `hb-03-partial-group-info`, which carries the `PartialGroupInfo` of `hb-01`'s GroupInfo.

<a id="div-13"></a>

## DIV-13 - an exhausted client is answered with `partialSuccess`

When a user has no key material left (no unexpired one-time KeyPackage, and no last-resort one, which by default is
handed out once, DIV-23), the
`keyMaterial` response carries user status `partialSuccess` with one client entry whose status is
`keyMaterialExhausted`. §5.2 defines
`partialSuccess` as key material for at least one client, so a response with no successful
client does not fit it, and the draft gives no user code for "known user, nothing left to
issue": `noCompatibleMaterial` is defined as no client able to supply material compatible with
the request's required capabilities, which is a different condition. `partialSuccess` is used
because the user is known and a client was enumerated; the choice is a judgment call on a
point the draft leaves open, and is not treated as settled. The decoder accepts the response
as sent. It refuses the combinations §5.2 rules out: `success` with a client that is not
`success`, `success` or `partialSuccess` with no client, and a client list under any user
status other than `success`, `partialSuccess` and `noCompatibleMaterial`. Every other
combination of user and client statuses is read and written back unchanged.

The point is open as mimi-protocol issue 184, which names this choice and the reading of another
implementation, `noCompatibleMaterial` with the clients listed, and proposes either a user code of its
own or a wider `noCompatibleMaterial`. This crate reads that other form: a test holds
`noCompatibleMaterial` with every client `keyMaterialExhausted` (one client, or several) and checks it
is read and written back unchanged. The hub still sends `partialSuccess`, until the issue is settled.

Each `ClientKeyMaterial` this hub sends names its client with the user's URI: `clientUri` equals `userUri`. §5.2
gives each client entry a `clientUri` of its own and does not define one further. This hub keeps a user's KeyPackages
per user, not per client, and has no client URI to give, so a requester cannot tell two of a user's clients apart by
`clientUri`. The decoder reads any `clientUri` (one entry or several), and keeps the shapes this hub sends as their
own variants only when `clientUri` equals `userUri` and the bytes would be written back the same.

<a id="div-15"></a>

## DIV-15 - three room-policy components are read; the other ten are refused

`update` reads a participant-list change from either of two carriers: an AppDataUpdate
(mls-extensions-11 §4.7, proposal type `0x0008` as its §7.2.1 suggests) addressed to
component `0x0022` (`participant_list`, protocol-07 §10.3), or the custom proposal of the
private type `0xF7A0` (`mimiParticipantList`). Both carry the draft's `ParticipantListUpdate`
encoding and are applied the same way. `0xF7A0` is a compatibility carrier for clients that do not
yet send the change as an AppDataUpdate, and is to be removed once they do. `mimi-core` builds openmls (pinned at a
git revision) without its `extensions-draft` feature, so `commit_wire` reads the proposals window itself and rewrites
an AppDataUpdate to the `0xF7A0` form for reading only; the bytes of the Commit are never changed. `mimihubd` builds
openmls with the feature, for the tracked rooms' `PublicGroup` (DIV-10).

Protocol-07 §5.3 sends a room-policy change as an AppDataUpdate for the room policy components of
room-policy-04, with values `0x0024` to `0x0030` suggested and not yet registered. This hub reads two:

- `roles_list` (`0x0025`, §3): the `update` is a `RoleData`, and it replaces the room's roles.
- `base_room_policy` (`0x0027`, §5): the `update` is a `BaseRoomPolicy`, and it replaces the room's base policy.

They are read the way the participant-list update is, as the private types `0xF7A3` and `0xF7A4`
while the message is being read. The private JSON carrier `0xF7A1` that earlier versions read is
gone. A base policy applies to roles, so a base update for a room that has no roles is refused until a
role list has been sent; room-policy-04 has no such rule. Room-policy PR
[#52](https://github.com/ietf-wg-mimi/mimi-room-policy/pull/52), still open, makes it the opposite rule: "An update to
the `base_room_policy` component is valid in a room that has no `roles_list`", and such a room "has no role-based
restrictions". If it merges, this hub takes a base policy before any role list and applies no role rule until a role
list arrives; the reason that follows would no longer hold. This hub keeps base and roles as one policy and, once a room
has a policy, enforces `canSendMessage` by role, so a base policy with no roles would leave nobody able to send. A role
list sent first sets the roles and leaves the base policy at the draft's defaults. A role list whose index 1 is not
named `banned` is refused: room-policy-04 says the banned role "always has role_index = 1 and role_name = banned" and
that it "does not have to exist", and this hub reads that as fixing the name of whatever role holds index 1.

What the hub keeps of them: of a role, its index, its name, its `authorized_role_changes`, and the capabilities
`canAddParticipant` (`0x0000`), `canRemoveParticipant` (`0x0001`), `canAddOwnClient` (`0x0002`), `canOpenJoin`
(`0x0004`), `canRemoveSelf` (`0x0006`), `canBan` (`0x000a`), `canKick` (`0x000c`), `canChangeUserRole` (`0x000f`),
`canSendMessage` (`0x0100`), `canReportAbuse` (`0x0103`), `canChangeRoomMembershipStyle` (`0x0502`), `canChangeRoleDefinitions` (`0x0503`) and
`canChangeMlsOperationalPolicies` (`0x0600`, DIV-18). On every Commit, each role a
participant-list change puts a user in must be one the room's policy defines (or 0, out of the room), so a ban into
role 1 is refused while the list does not define role 1. A room with no policy is not checked at all.

**Who may change the room's policy**, on a tracked room: a change to the `roles_list` needs the proposer's role to hold
`canChangeRoleDefinitions` (`0x0503`), to the `base_room_policy` `canChangeRoomMembershipStyle` (`0x0502`), and to the
operational policy `canChangeMlsOperationalPolicies` (`0x0600`, DIV-18) (room-policy-04 §8.6). These changes arrive by
value, so the proposer is the committer. A room with no roles has no role checks, and its first `roles_list` by Commit
is refused (room-policy PR #52: "A Commit that adds a `roles_list` to a group that has none is invalid.", below). On an untracked room the proposer is not known: by default such a change is taken only in the Commit that gives the hub the tree, and authorized there (DIV-10); on `untracked_rooms = "accept"` none of this is checked.

**Who made a change is checked for a tracked room only** (one whose ratchet tree the hub keeps, DIV-10). There the
sender's leaf maps to a member, and room-policy-04 §8.1 authorizes each change for its proposer: the committer for a
change the Commit carries by value, and the proposal's own sender for a change held by reference (a leave). The
proposer must be listed, and its role is the one the room's list gives it, as the list and policy stand before the
Commit. A change to another user needs the capability its transition needs (`canAddParticipant` from 0,
`canRemoveParticipant` to 0, `canBan` to 1, `canChangeUserRole` otherwise) and an entry in the proposer's own
`authorized_role_changes`. Those capabilities exclude the holder itself, so a proposer's own leaving needs
`canRemoveSelf` and an entry from its role to 0. Any other change to the proposer's own role is `canChangeOwnRole`,
which works through the Preauthorized users component this hub does not read yet: such a change is refused until that
is built. In a tracked room an Add or a Remove with no participant-list change is checked against the tree: an added
client of a listed user is the committer's own (`canAddOwnClient`), a removed one is the proposer's own
(`canRemoveOwnClient`) or a kick (`canKick`), and no client's new leaf names another user (`mimihubd/src/list_leaves.rs`,
DIV-25). Not checked yet: the participant-count constraints, except on an open join (DIV-26). An untracked room's Commit sender is a leaf index the hub cannot map to
a member: by default its changes that need a proposer are taken only in the Commit that gives the hub the tree, whose
committer is the GroupInfo's signer (DIV-10); on `untracked_rooms = "accept"` none of this is checked.

A tracked room's policy and list are its group's. When the room is seeded, the GroupContext's `roles_list`,
`base_room_policy` and `participant_list` replace what the hub stored (a GroupContext with no `roles_list` leaves the
room with no policy), every participant it lists must be in the tree, and every client in the tree must be a client of
a participant it lists. Room-policy PR
[#52](https://github.com/ietf-wg-mimi/mimi-room-policy/pull/52), still open, sets a `roles_list` when the MLS group is
created, in its change "Set the roles_list at group creation" (its title and description name only its other change,
the `base_room_policy` one in DIV-15): a Commit that adds a `roles_list` to a group that has none is invalid, and a room with no `roles_list` has no
role-based restrictions. Room-policy-04 as written does not say whether a first `roles_list` may arrive by Commit;
this reading is the PR's, not -04's. The hub follows it for tracked rooms and refuses such a Commit; an untracked room
takes its first role list by Commit only on `untracked_rooms = "accept"`. The operator's `roomPolicy`, `memberRole` and `addParticipant` answer 409 for
a tracked room.
`canSendMessage` is enforced where the hub sees the sender, on `submitMessage`, by the sender's role (§8.3), and
`canReportAbuse` where it receives a report, on `reportAbuse`, by the reporter's (DIV-8). The other capability values (uploads, calls, room attributes
and the rest of the registry, which is open to additions) are read for their shape and not carried, so a
role that lists them is accepted. The two maximum participant-count constraints are kept and read on an open join
(DIV-26); the description and the two minimum constraints are read and not kept. Of a base policy: `fixed_membership`, `parent_dependant`, `max_clients`,
`max_users` and `discoverable`; the rest is read and not kept. **Kept is not enforced for the membership limits:** a
Commit that grows a `fixed_membership` room, or takes a room past `max_clients` or `max_users`, is not refused; the
hub checks only that a fixed-membership room's roles hold no `canAddParticipant` (room-policy-04 §5). A value is refused when it does not end
where its length says, when a length or a count passes a bound (256 roles, 512 capabilities, 1 KiB of
text), when a flag is neither 0 nor 1, when a role index repeats, when a minimum participant count is
above its maximum, when a parent-dependent room names no parent or any other names one, or when the
resulting policy does not validate (the reserved roles 0 and 1, a transition that names an undefined
role, a fixed-membership room whose role may add participants).

`room_metadata` (`0x0023`, protocol-07 §10.4) is read and kept: a `RoomMetaData` that decodes within bounds (16 KiB
in all, 1 KiB a text, 4 KiB a description, 16 descriptions, UTF-8 without NUL, an `https` avatar or none) and names
this room is stored as sent, replacing the last one, alone or beside the changes above. It is display data and the hub
enforces nothing from it; who may change it is not checked, since no capability for it is kept. The `room_metadata` a
GroupContext carries when the room is seeded is held to the same rule: a seed whose `RoomMetaData` does not decode
within those bounds, or names another room, is refused like a seed with a bad `roles_list`. A seed that passes keeps
it as the room's metadata, as sent, and a GroupContext with none leaves the room with none.

`mls_operational_policy` (`0x0024`) is read and kept (DIV-18). The other ten components are refused as an unrecognized
proposal type, as are a removal of any component and an AppSync proposal, so a sender is told
the change was not applied and never that it was: `preauth_list`
(`0x0026`), `status_notification_policy` (`0x0028`), `join_link_policy` (`0x0029`), `join_links`
(`0x002a`), `link_preview_policy` (`0x002b`), `asset_policy` (`0x002c`), `logging_policy` (`0x002d`),
`chat_history_policy` (`0x002e`), `bot_policy` (`0x002f`) and `message_expiration_policy` (`0x0030`).
They govern what clients and the operator do and are not state this hub enforces.

Where room-policy-04 leaves a rule open, this is what the hub does. The issues are in
`ietf-wg-mimi/mimi-room-policy`.

- [#33](https://github.com/ietf-wg-mimi/mimi-room-policy/issues/33), rules for a valid role list: a repeated
  `role_index`, a transition that names a role outside the list, and a minimum above its maximum are refused.
  A list may name role 1, the banned role, without defining it: it "does not have to exist"
  ([#51](https://github.com/ietf-wg-mimi/mimi-room-policy/pull/51)). Banning into it needs it defined ("to use the
  canBan and canUnban capabilities, a role with role_index = 1 needs to exist"), so a ban into an undefined role 1,
  or any change into a role the list does not define, is refused while the list itself is accepted. A capability listed twice counts once. Two `authorized_role_changes`
  entries with the same `from_role_index` are both honoured: a change is authorized when any entry permits it.
- [#31](https://github.com/ietf-wg-mimi/mimi-room-policy/issues/31), when role constraints are checked: the hub reads
  the two maximum constraints only when an open join adds a user to a role (DIV-26), and enforces no count at any other
  point in a commit.
- [#37](https://github.com/ietf-wg-mimi/mimi-room-policy/issues/37),
  [#40](https://github.com/ietf-wg-mimi/mimi-room-policy/issues/40) and
  [#41](https://github.com/ietf-wg-mimi/mimi-room-policy/issues/41), fixed-membership and parent-dependent
  rooms: a fixed-membership room refuses a role that holds `canAddParticipant`, as §5 says, and accepts a role
  that holds a removal capability. `parent_dependant` is kept as a flag; the parent is not followed, no subset
  rule is checked, and the hub does not limit a participant set to one fixed-membership room.
- [#28](https://github.com/ietf-wg-mimi/mimi-room-policy/issues/28),
  [#29](https://github.com/ietf-wg-mimi/mimi-room-policy/issues/29),
  [#32](https://github.com/ietf-wg-mimi/mimi-room-policy/issues/32),
  [#35](https://github.com/ietf-wg-mimi/mimi-room-policy/issues/35),
  [#36](https://github.com/ietf-wg-mimi/mimi-room-policy/issues/36),
  [#38](https://github.com/ietf-wg-mimi/mimi-room-policy/issues/38) and
  [#46](https://github.com/ietf-wg-mimi/mimi-room-policy/issues/46) concern `preauth_list`, the operational
  policy and the logging policy, which the hub does not read.

A roles update that drops a role some member still holds leaves that member with an index the policy
does not define; the hub treats an undefined role as unable to do anything, so the member cannot send
until a role list that defines the index is sent. The hub does not check the sender of an update against
the room's roles (see the room-admin principal in the README), as for the participant list.

Protocol-06 described the carrier two ways (AppSync in §2 to §5.3 and AppDataUpdate in §9 and
§10.3); protocol-07 says AppDataUpdate throughout and no longer mentions AppSync.

<a id="div-16"></a>

## DIV-16 - a certificate names the provider domains it carries; a CA names only the domains it is bound to, when bound

Protocol-07 §4.1 has the TLS certificates presented in the handshake authenticate the source and
target provider domains (RFC 6125). This hub's mTLS listener accepts a client certificate only if it
chains to a CA in `MIMI_CLIENT_CA`; the request handlers then see the end-entity certificate, and
`/notify/{roomId}` (§5.5) is accepted only when that certificate is valid for the room's hub, the
domain in the authority of the room URI. A certificate is valid for a domain when a `dNSName`
subject alternative name matches it, exactly or by a leftmost wildcard label; the common name is not
read. The same question gates the JSON-lane `/mimi/v1/notify`, which takes a `room` query for it.

What a `/notify` delivers: a Welcome is queued for each local user whose published KeyPackage it names (this provider
records each KeyPackage's `KeyPackageRef` when it is published, so the recipient comes from its own map and never from
the peer), and makes that user a member of the room here. The Welcome is queued with the `RatchetTreeOption` that came
beside it (a hub may send the tree there rather than in the Welcome's GroupInfo), and the lane hands the client both:
the inbox item and the event carry the Welcome as `bytes` and the option as `ratchet_tree_option`. The client joins
with that tree and checks it against the Welcome's GroupInfo; the hub vouches for nothing in it. The JSON compatibility
lane's `/mimi/v1/welcome` still hands out the Welcome alone. Anything else (an application message, a Commit, a
proposal) is queued for the room's members here (DIV-5). For a room with no member here it is refused with `404` and
the RFC 9457 problem `no-local-member` ([docs/problems.md](docs/problems.md#no-local-member)) rather than answered 201
and delivered to nobody, and the sender should drop the delivery rather than retry it. The refusal is decided before
the dedup ledger records the body, so a resend of a refused message is refused again; §5.5's "MUST return 201" for a
duplicate covers a duplicate of what was accepted.

A `/notify` body may carry several FanoutMessages, concatenated (§5.5). Each ends where the tail its message selects
ends (an application message's `optional Frank`, a proposal's `moreProposals`, a commit's `externalProposals`, a
Welcome's `RatchetTreeOption`), so the hub reads them all before it delivers any: a body that is not exactly whole
FanoutMessages is refused `400` and nothing in it is delivered. The messages are then delivered in order, each on its
own bytes as if sent alone. A message that cannot be delivered (a room with no member here) stops the body there and is
answered as it would be alone; the ones before it stay delivered, and are answered as duplicates when the hub sends the
body again, so a resend loses and repeats nothing. The JSON compatibility lane `/mimi/v1/notify` still records any body it is sent and
answers 201; it delivers nothing.

- **Which names a CA may issue: `MIMI_CLIENT_CA_DOMAINS`.** The certificate check says which names a certificate
  carries, not which names the CA that signed it may issue. Unbound, every CA in the client bundle can issue a
  certificate for any provider domain, and that reaches further than `/notify`: on the JSON lane a peer whose
  certificate names a provider passes the user check (`peer_serves_user`) for that provider's users, so whoever holds
  any bundled CA's key can pull the messages and Welcomes this hub has queued for any other provider's users
  (`GET /mimi/v1/message`, `/mimi/v1/welcome`, deliver-once). This hub's own users are not reachable that way: the
  check refuses a user on this hub's domain whatever the certificate names. With
  `MIMI_CLIENT_CA_DOMAINS` set (a TOML file: per CA, by the SHA-256 of its DER, the domains it may name, exact or by a
  leftmost `*.` label), the acceptor finds which CA of the bundle anchors the presented chain, and a certificate
  authenticates a domain only when that CA is bound to it. A CA the file does not list names nothing; a binding for a
  CA not in the bundle, an empty list or a malformed name stops the start. The start log says what each CA may name.
  Unset, nothing is bound and the start log says so for every CA. This is a configured list per CA rather than an
  X.509 name-constraints extension, so it binds CAs that carry none, which outside providers' CAs usually don't. It
  binds the inbound listener only; the bundle's use as trust anchors for this hub's own outbound connections
  (`MIMI_PEER_TRUST`) is unchanged.
- **`From`.** §4.1 says a request MUST identify its source provider in a `From` header (`mimi@<provider domain>`),
  and the draft's own note asks whether `From` is the right field. This hub requires it on every peer request but the
  directory, whatever the proof: a signature covers it (draft-atwood-mimi-provider-auth §5), and a certificate must
  carry the domain it names. A request with no `From`, one not of that form, or one naming a domain its proof does not
  authenticate is refused (403). That follows the direction Mark gave for provider-auth -01 (what the proof binds to
  cannot be optional); if the WG moves the source provider to another field, the check moves with it. The `Host`
  header, which names the target provider, is not compared with this hub's domain.
- **Signatures and nonces.** The hub signs every request it sends with its provider's DNS-published key when one is
  configured (`MIMI_SIGNING_KEY`, `MIMI_SIGNING_SELECTOR`), as mimid does: `@method`, `@target-uri`, `content-digest`
  (sent on every request) and `from`, with `created`, a random `nonce`, `keyid` and `tag="mimi"`. A client certificate
  is then presented only when `MIMI_CLIENT_CERT` names one. Of a signature it receives, it remembers the nonce for the
  signature's window and refuses a second use by the same key (provider-auth §13.2, as Mark described it for -01: a
  replayed keyMaterial request takes another KeyPackage). The ledger is in memory, as mimid's is, so a restart forgets
  at most one window. A signed keyMaterial request with no nonce is accepted by default, since -00 has no nonce; the
  policy setting `require_nonce_on_key_material` refuses it.
- **The operator's routes.** `roomPolicy`, `memberRole` and `addParticipant` set a room's policy, roles and
  participants. They are not MIMI routes, and no peer reaches them: they are served only on a listener bound to a
  loopback address (`MIMI_ADMIN_BIND_ADDR`; the hub does not start with any other address), with no client
  certificate, so the caller is whoever can reach that address on the hub's host, the same person who can run
  `mimihubd enroll` or open the hub's store. Unset, there is no such listener. That listener is safe without a
  credential only while nothing a peer sends can make the hub connect to it: every request the hub sends is https and
  goes only to an address its outbound client checked, which refuses loopback unless the operator allowlists it, and
  this plain-HTTP listener does not answer TLS.
- **`authorizeSender`.** It changes nothing. It checks that the caller completed the handshake and that the room is one
  this hub hosts, and nothing about who the caller is; any certificate in the client CA bundle can ask it, which is
  part of what trusting a CA means. The hub prints the fingerprint of each CA in the bundle at startup, so the list can
  be read and compared.
- **`submitMessage`, `update` and the rest.** Only `/notify` is bound to the room's hub. A peer that
  passes mTLS is not otherwise tied to the provider domain in its certificate on the other routes,
  as DIV-6 says for the identities inside a request body.

<a id="div-17"></a>

## DIV-17 - content-10: what `mimi-core` reads and writes against content-09 peers

The content codec follows draft-ietf-mimi-content-10. Its examples are the instance documents already held for -09: the
draft's text caught up with them (the reaction's heart is U+2764 and its in-reply-to ID is the one in the table), so there
is no new vector to add and every one still reads and writes byte for byte.

- **URLs.** `url` in an external part is written as an untagged text string (-10 `url: tstr`). A -09 peer's CDDL said
  `uri`, which is tag 32 over text; the reader takes both and writes the untagged form, so a -09 peer that re-reads our
  document gets a text string where its own CDDL names a URI. Any other tag, or tag 32 over a non-text value, is refused.
- **Extension values.** There is no 4095-byte limit on a `mimiExtensions` value (it is gone from the CDDL); the codec never
  enforced one, and a test now reads a 5000-byte value.
- **`senderUri` and `roomUri` extensions.** `validate_extension_uris` refuses a document whose extension 1 or 2 does not
  match the URI the enclosing protocol gave. It takes both URIs as arguments: the caller (the MLS layer) owns them, so
  the codec's `from_content08_cbor` does not call it.
- **Indefinite-length CBOR.** `from_content08_cbor` first walks the document by its heads and refuses any indefinite-length
  string, array or map, or break byte, before a general decoder sees it.
- **`contentHash`.** `external_content_hash_matches` hashes the bytes as stored (the ciphertext when `encAlg` is not zero)
  under the part's `hashAlg`; only SHA-256 (1) is computed here, and any other value is an error, never a match.
- **Thread order.** `sort_thread` prefers the hub accepted timestamp where the receiver has it, else the sender's, and
  breaks a tie by the lowest message ID.
- **Not built.** The three `MsgUri` fields of `MessageDerivedValues` (`senderClientUrl`, `senderUserUrl`, `roomUrl`) have no
  type in this crate, so there is nothing to change for them.

<a id="div-18"></a>

## DIV-18 - the operational policy component: kept, two flags enforced

`mls_operational_policy` (`0x0024`, room-policy-04 §7.1, `OperationalParameters`) is read whole
(`mimi-core/src/operational_parameters.rs`) and kept per room whose tree the hub keeps: from the GroupContext when the
room is seeded, and from an AppDataUpdate in a Commit. Where -04 leaves a type undefined it is read as MLS defines the
name: `WireFormats` as a `WireFormat` (`uint16`), `ContentType` as MLS's (`uint8`), `ComponentID` as mls-extensions-11
has it (`uint16`), `MediaType` as its §6.2.2 struct, and `unit64` as `uint64`. `PendingProposalPolicy`'s `extension` arm
names no enum value, so only `unspecified`, `immediate_commit` and `random_delay` are read.

Enforced: `external_commit_allowed` (DIV-1). `external_proposal_allowed` can only narrow what the hub takes, since it
accepts no external proposal from a peer; it is kept and not otherwise acted on. Every other field is
kept and not enforced. A change to the component needs the proposer's role to hold `canChangeMlsOperationalPolicies`
(`0x0600`), which -04 lists as reserved: this hub reads it as the draft's own capability for the change, pending the
draft's answer, and a room with no roles has no role checks (room-policy PR #52: "A room that has no `roles_list` has no role-based restrictions.").

<a id="div-19"></a>

## DIV-19 - the client lane is a local extension

MIMI specifies provider-to-provider traffic and leaves how a provider's own clients reach it to the provider. This hub
serves one such path, the client lane (`mimihubd/README.md`, "The client lane"), on its own listener, for a provider
whose client-facing service authenticates its users and signs each request for one of them. Nothing on it is a MIMI
route or changes one: rooms, Commits, proposals and application messages it carries go through the same checks as on
the provider path, with the user as the requester. A peer cannot reach it, and the operator's routes stay on their own
loopback listener.

A room message the lane hands its user carries what the room's hub said when it accepted it: `accepted_timestamp`, and
for an application message from a hub that franks, that hub's `frank`, as it sent it (DIV-9). protocol-07 leaves how a
provider hands these to its own client open; the lane passes them on as they came.

A Welcome the lane hands its user names the room it joins (`inboxFetch`'s `room`), as the hub queued it: the room it fanned the Welcome out for, or the room a hub's `notify` named. A Welcome alone does not say which room it is for, and protocol-07 leaves how a provider hands one to its own client open. A Welcome relayed through the JSON compatibility lane (`POST /mimi/v1/welcome/ingest?recipient=`) names no room, so it is queued without one and its item carries no `room`; that route is not for the lane's clients, and a lane client that needs the room to know what it joins can refuse such a Welcome. Welcomes queued before the hub kept rooms read back the same way.

For a room on another hub, the lane sends the user's message, update or keyMaterial request to that hub as this
provider (protocol-07 §3.4, §5.2). The hosting hub judges it as it judges any peer's request, against the room it
holds; it can tell that the request comes from a user of this provider, not which one. This hub vouches for that: a
relayed message names the lane user as its sender, and a keyMaterial request must name the lane user as requester, under
the lane user's credential, with a signature that verifies. A relayed Commit or leave carries the MLS signatures that
bind it to its sender's leaf, which the hosting hub and the room's members check; this hub holds neither the room's list
nor its tree (DIV-5), so it does not check what a relayed update changes.

The lane's consent routes (`consent`, `requestConsent`, `consentRequests`, `consentReceived`, `optOut`) let a user of
this provider make the decisions §8 leaves to the target user, and only that user makes them: a decision gating a user's
KeyPackages is recorded only from that user's lane, never from a peer (`updateConsent` is taken only for a requester of
this provider). A decision's scope is §8's `ConsentScope`, one requesting user and optionally one room. What the draft
leaves to the provider is a policy setting: deciding for every user of a provider (`consent_provider_grants`, off; a
provider grant is read against the requester URI's domain, which any peer naming a room on its own domain can choose
(DIV-6), so on it admits any authenticated peer, and it is for a deployment where every peer is trusted), telling the
requester of a no to an open request (`consent_denial_notifies`) or of any other revoke (`consent_revoke_notifies`; both
off: "typically not communicated"), keeping decisions when a user opts
out (`consent_kept_at_opt_out`, off), and how long a request stays pending (`consent_request_days`, 30).

A KeyPackage served for one room puts its user only in rooms the user's consent covers. protocol-07 §5.2 has a
keyMaterial request name the room the KeyPackage is intended for, "as the target may have only granted consent for a
specific room", and says nothing about the Welcome that spends it. This hub records each KeyPackage it serves with its
requester and the room the request named, and checks the room again wherever a Welcome for that KeyPackage reaches the
user: a Commit to a room this hub hosts that adds the user's client is refused ("a client is added to a room its user's
consent does not cover"), a Welcome another hub's `notify` brings is dropped for that user (the others it names still
get theirs), and this hub's own fan-out checks again. Consent is read at that moment, so a revoke between the fetch and
the Welcome drops it. A client its own user adds needs no consent where the Commit is seen; elsewhere a user's own
further client fetches its KeyPackage through keyMaterial for the user itself, which covers any room. A KeyPackage this
hub never served through keyMaterial has no requester to check, so its Welcome is dropped and logged. When a Welcome is
dropped for a room another hub hosts, the Commit still stands there: the user's client never joins, and the room keeps a
leaf nobody uses until a member removes it.

How the lane hands a user what the hub holds for them is the provider's choice too, and the lane offers two (`mimihubd/README.md`, "Delivering to your server: push or pull"). Per-user inboxes, the default, are read with `inboxFetch` and `inboxAck`. The provider event stream is one sequence of Welcomes, room messages and consent changes for every user of the provider, each with a `seq`. The provider's server reads it by pull (`events/wait`, `events/fetch`, `events/ack`, signed for the provider rather than a user) or has the hub push it to the server's URL. Push and pull carry the same events in the same order and share one cursor, and the hub's tests play one scenario through both and require the same events from each. Neither is a MIMI route: protocol-07 has a hub notify another provider's hub, and leaves how a provider's own server receives what is for its users to that provider.

A known gap in the hub's framing check. In a room whose ratchet tree the hub keeps, `submitMessage` refuses a message
whose MLS framing names another group, or an epoch the room has not reached. A room whose tree the hub does not keep
has no group to compare with, so its messages are not checked: a lane room is such a room from `createRoom` until its
creator's first Commit seeds the tree. In that window a participant could submit bytes framed for another group, and a
member who routes by group id would read them as that group's. Recording the group a room is created for would close
it; the hub does not do that yet.

<a id="div-21"></a>

## DIV-21 - several participant-list updates in one Commit: the order their additions are appended in

protocol-07 §7.5 says every `ParticipantListUpdate` in a Commit indexes the list as it stood before the Commit ("This
holds even when a commit contains more than one ParticipantListUpdate. Removing one entry does not shift the indices of
the other removals."), and that a Commit whose updates touch one user twice is not valid. It does not say in which order
two updates' added participants are appended. This hub, and `mimi_core::participant_list::merge_updates`, which a client
of this repository uses too, append them in the order the Commit's AppDataUpdate proposals for the participant list
come in, the order draft-ietf-mls-extensions §4.7 hands a component's updates to the application. A client that appends
them in another order computes another list, and so a GroupContext that differs from the Commit's.

<a id="div-22"></a>

## DIV-22 - the neutral lane profile's admins cannot leave; a deployment's profile may let them

room-policy-04 §8.1.2 authorizes `canRemoveSelf` by the holder's role's `authorized_role_changes` "entry where
from_role_index matches its current role", whose targets contain zero, and `canRemoveParticipant` by the entry whose
from_role_index matches the removed user's role. Both read the same entry, so a role that may leave from role 2 may also
remove other holders of role 2 when it holds `canRemoveParticipant`. The neutral profile (`client_lane_rooms.rs`) lets a
member leave (role 3 has an entry 3 → 0 and no `canRemoveParticipant`) and does not give the admin role an entry 2 → 0,
so under it an admin cannot remove another admin and cannot leave either: an admin leaves by first being changed to a
member by another admin (the entry 2 → 3), and the room's last admin cannot. A deployment whose admins should leave
writes the entry 2 → 0 in its own profile (`MIMI_LANE_ROOM_POLICY`), and with it its admins may also remove one another,
as §8.1.2 reads; the neutral profile keeps the narrower rule as its default.

<a id="div-23"></a>

## DIV-23 - with `MIMI_LAST_RESORT_REUSE=true`, a last-resort KeyPackage is handed out more than once

protocol-07 §5.2 says of the key material a `keyMaterial` request claims: "The keying material is designed for use in a
single room and may not be reused", and, normatively, "Keying material provided from one response MUST NOT be provided in
any other response." By default this hub follows it: a last-resort KeyPackage is handed out once and deleted, like any
other. A deployment may set `MIMI_LAST_RESORT_REUSE=true` (off by default), and then the hub hands a user's last-resort
KeyPackage out more than once, so two `keyMaterial` responses, for two rooms or two requesters, carry the same
KeyPackage. That breaks §5.2's MUST NOT, which makes no exception for a last-resort KeyPackage; the setting is a
deployment's choice of RFC 9420 §16.8's MAY over it.

What reuse rests on. RFC 9420 §16.8: "KeyPackages are intended to be used only once", and "An application MAY allow
for reuse of a 'last resort' KeyPackage in order to prevent denial-of-service attacks. Since a KeyPackage is needed to
add a client to a new group, an attacker could prevent a client from being added to new groups by exhausting all
available KeyPackages." draft-ietf-mls-extensions-11 §6.4 gives the marker RFC 9420 lacks, the
`last_resort_key_package` component, "to specifically mark KeyPackages as KeyPackages of last resort that MAY be used
more than once in scenarios where all other KeyPackages have already been used". The hub reuses only a KeyPackage its
client marked so: it reads the mark when the KeyPackage is published (openmls `KeyPackage::last_resort`, which
recognizes the component and the obsolete `last_resort` extension `0x000a`), and every other KeyPackage is handed out
once and deleted, whatever the setting. The trade-off is reachability: with reuse off, a user whose one-time
KeyPackages are spent, and whose last-resort one has been handed out, cannot be added to a room until its client
publishes more.

What the hub does with a last-resort KeyPackage, either way:

- **Served last.** A claim takes the oldest unexpired one-time KeyPackage that meets it, and the last-resort one only
  when none does. It answers `success` with it, like any other; a requester that wants to know reads the mark in the
  KeyPackage itself, as extensions-11 §6.4 has a client processing the Add do.
- **One per user.** Publishing a new last-resort KeyPackage replaces the old one. A user's one-time and last-resort
  KeyPackages share the per-user cap of 64; the cap evicts the oldest one-time KeyPackages and never the last-resort
  one. An expired last-resort KeyPackage is not served.
- **The client can see it.** The client lane's `keyPackageCount` says how many one-time KeyPackages are left and
  whether a last-resort one is, so a client knows when to publish more.

With reuse on, a claimed last-resort KeyPackage stays stored to be handed out again, and its `KeyPackageRef` stays
mapped to its user, so every Welcome sent for it reaches the user (protocol-07 §5.2's association of the ref with the
target client is kept, not deleted after the first Welcome). With it off, the KeyPackage is deleted when it is claimed,
and the ref still routes the one Welcome sent for it.

With reuse on, a reused last-resort KeyPackage has several serve records, and any of them whose requester's consent
covers the room covers the Welcome (DIV-19): the hub cannot tell which requester made the Commit.

Limits of reuse. It is what RFC 9420 §16.8 warns "can lead to replay attacks": every group that adds the user through
the last-resort KeyPackage encrypts its Welcome to the same init key, and the client holds that private key until it
replaces the KeyPackage. The hub narrows how often that happens; it does not remove it. §16.8 also has the publication
system "rate-limit KeyPackage requests, especially if not authenticated". Every `keyMaterial` request from a peer or a
client is authenticated (the peer's proof on the provider path, the user's signature on the client lane) and passes the
consent gate. The client lane takes at most 5 requests an hour from one user for one target user, and 30 a minute from
one user (429 `client-rate-limited`). The provider path takes at most 5 an hour per requesting provider and target user,
the provider being the domain the peer proved (429 `key-material-rate-limited`). The requester a request names is not
counted: a peer can name any requester by naming a room on its own domain (DIV-6), so a count on it would let one peer
spend the budget of another provider's users. A refused request is not counted. The operator's loopback route that serves a KeyPackage (DIV-16, "The operator's
routes") is the operator's, and is neither gated nor limited.

<a id="div-24"></a>

## DIV-24 - a member's user is read from the credential types this hub supports; any other names no user

RFC 9420 leaves which identifiers a credential presents for a member to the application ("The application using MLS
is responsible for specifying which identifiers it finds acceptable for each member in a group", §5.3.1), and MIMI has
not settled how a credential names a user. The hub needs the user of each member's leaf: to check a Commit's
participant-list change against the clients it adds and removes (protocol-07 §7.5), to bind a published KeyPackage to
the user it is published for, and to know which provider a client belongs to. It reads two credential types:

- **Basic**: the identity bytes are the user's URI.
- **`did_webvh`** (draft-atwood-mls-didwebvh-credential): the credential's log is verified, offline, by the
  reference implementation's `mls-didwebvh` crate, and must authorize the leaf's signature key (§Binding to the
  LeafNode). The user is the one entry of the head DID document's `alsoKnownAs` whose scheme is `mimi`, in any case;
  none, or more than one, names no user. This reading is the reference implementation's (its `mimi_user_uri`), kept
  exactly so a hub and the members using it bind the same leaf to the same user; the draft itself makes the log's SCID
  the credential's identity and says nothing of a MIMI URI. The DID's own domain is not compared with the URI's
  provider: the draft lets a portable DID move ("The DID string can change if the controller moves the DID, but the
  SCID cannot"), and "a moved DID lists its previous DID in `alsoKnownAs`", which the log verification checks.

  The draft's code points contradict each other until IANA assigns them. Its IANA table asks for "TBD1 (suggested value
  0x0008)" for the credential type, and the next paragraph says "Until IANA assigns a value, implementations use the
  suggested value 0xF013"; 0xF013 is also the suggested value of the `did_webvh_heads` component. Implementations of
  both readings run, so the hub reads the credential under either type, 0x0008 and 0xF013, and the record under the
  component 0xF013. Members under different types may share a room, held to the same rules; MLS then asks that every
  member list each type in use (RFC 9420 §7.2), which is for the clients to do. A deployment sets other values, or turns
  the credential off, in its policy's `[did_webvh]` table.

  A keyMaterial request that requires a `did_webvh` credential type is answered only with a KeyPackage whose leaf
  names the record in its `app_components`, as the draft says a provider "SHOULD return only KeyPackages whose LeafNode
  lists both". When the leaf carries a `did_webvh` credential itself, it must be under a type the request names, whatever
  its capabilities list: a room whose members list only the other type could not take it, and a one-time KeyPackage would
  be used up for nothing. A room that lists the type in its `required_capabilities` requires every member to support it,
  as RFC 9420 §7.2 has it; the draft's "rejecting other credential types" is the room's policy, which no room policy
  component expresses yet, so the hub takes a member of any credential type it reads in such a room.

  A tracked room is held to the draft's group rules (`mimihubd/src/didwebvh_rules.rs`). The record is the
  `did_webvh_heads` component of the GroupContext's `app_data_dictionary`, and a Commit's AppDataUpdates to it are
  resolved as the draft says ("each entry replaces the entry with the same `scid`, or is inserted at its place in the
  sort order"; a `remove` is invalid). Every tracked Commit where the record exists or the tree after it holds a
  `did_webvh` leaf is checked on the tree openmls gives after it: Expected Heads, Record matches, Consistency with the
  reference entry, Authorization, with the `mls-didwebvh` crate's implementation of them. A seed is checked as a joiner
  checks its Welcome. A group with `did_webvh` members must name the record in its GroupContext `app_components`, and
  no `did_webvh` credential may be an external sender. A Commit refused by a rule is answered `invalidProposal`, a seed
  refused by one `notAllowed`, each naming the rule; `docs/reasons.toml` quotes the draft for each.

  Through `update`: the Commit decoder every update passes through first (`mimi_core::commit_wire`) reads an Add of
  any credential type, and hands back the AppDataUpdates it does not read. The hub takes the record's, and refuses
  any other component it has no rule for. A room whose tree the hub does not keep takes a `did_webvh` client or the
  record only in the Commit that seeds it, with the seed verified first, whatever the deployment's policy for
  untracked rooms; without the tree to seed from, it is refused. Under the default policy (`untracked_rooms = "refuse"`) a
  room's first Commit already had to seed with its seed verified; the rule matters to a deployment that accepts
  untracked rooms, where a Commit is otherwise applied first and its seed tried after.

A credential of any other type names no user, whatever its content: it is never read as if it were one of these. Where
the hub must know the user (a published KeyPackage, a client a Commit adds, an external Commit's joiner, a renewed
leaf), it is refused; a published KeyPackage is answered `credential-not-supported`. A renewed leaf's new credential
must be "valid as a successor" to the old one "according to the application's policy" (RFC 9420 §5.3.1); for a Basic
credential the hub's policy is exactly the same identity bytes, and for a `did_webvh` credential the same SCID with the
old log a prefix of the new (the draft's §Successor Credentials) and the same `mimi:` URI. That last condition is
stricter than the credential's own successor rule, and it is a MIMI rule: the participant list is keyed by user URI, and
protocol-07 §7.5 has "the identifier for each user in participants.user ... the same across all that user's clients in
the room", so a leaf whose URI changes under an unchanged list entry breaks that for every member. A user renamed in its
log (same SCID, new URI) therefore leaves the room and joins again under its new URI. A leaf whose credential type
changes (Basic to `did_webvh`, or back) is never a successor either, even when both name the same user: the two
credentials bind a user to a key in different ways, and nothing in RFC 9420 or the draft carries one into the other. The
same holds between the two types a `did_webvh` credential is read under, for the same log: a client that takes no change
of type would refuse the Commit, and be left behind in a room whose hub took it. Such a leaf is refused with its own
reason ("carries another credential type"), not as a change of user; a client that moves to a `did_webvh` credential
leaves and joins again. The reference implementation's hub refuses the same change (any Update or update path that
changes a leaf's user). All of this is read in one module, `mimihubd/src/credential.rs`, so a further credential type is
added there.

<a id="div-25"></a>

## DIV-25 - CLOSED: a client added or removed without a list change is judged by its user's capabilities

room-policy-04 §8.1.1 and §8.1.2 let a member change the room's clients without changing its participant list.
`canAddOwnClient`: the holder "can add its own client (via an external commit or external proposal); and can add other
clients that share the same user identity (via Add proposals) if the holder's client is already a member of the
corresponding MLS group". `canRemoveOwnClient`: the holder "can propose to remove its own client using an MLS Remove or
SelfRemove proposal without changing the Participant list". `canKick`: the holder "can propose removal of another
participant's clients, without changing the Participant List". No capability lets a member add a client of another
user who is already listed.

In a room whose tree the hub keeps, a member's Commit that adds or removes clients and changes no list, no policy and
no metadata is taken when every client in it is allowed (`mimihubd/src/list_leaves.rs`). Beside its clients it may
carry the `did_webvh_heads` record (DIV-24), held to the group rules: a did_webvh member's Add raises the record to the
head that authorizes the device it adds. A Commit that adds and removes no client and changes no list, policy or
metadata is taken too, as the committer renewing its own path: "A member of the group MAY send a Commit that
references no proposals at all … Such a Commit resets the sender's leaf and the nodes along its direct path, and
provides forward secrecy and post-compromise security with regard to the sender of the Commit" (RFC 9420 §12.4). It
may carry Updates this hub held, or the record, as a did_webvh member's log move: the member's new credential in its
update path and the record raised to the new head, with no device added or removed. The renewed leaf is held to the
successor rule (`mimihubd/src/list_leaves.rs`), and in a room with a did_webvh leaf or the record, to the group
rules. A room whose tree the hub does not keep refuses such a Commit as carrying no change, since nothing there names
its committer.

- an added client of a user listed before the Commit is the committer's own user's, and that user's role holds
  `canAddOwnClient` (refused `not-own-client` or `no-add-own-client`); a client of a user the same Commit lists is
  authorized with that addition (`canAddParticipant`, or an open or external join, DIV-1 and DIV-26);
- a removed client of a user who stays listed is the proposer's own, with `canRemoveOwnClient`, or the proposer's role
  holds `canKick`.

One client not allowed refuses the whole Commit. A room without roles checks only that an added or removed client is
the committer's or proposer's own.

What remains: in a room whose tree the hub does not keep, nothing names the committer, so such a Commit is refused
(`no-change-untracked`) rather than taken unchecked.

The neutral lane profile (`client_lane_rooms.rs`) gives `canAddOwnClient` to its admin and member roles, so in a room
the client lane creates a participant's second device joins by its user's Add. A room created before that keeps the
roles it was created with.

<a id="div-26"></a>

## DIV-26 - open joins: role 0, its targets, and the participant-count constraints

room-policy-04 §8.1.1 on `canOpenJoin`: "when this capability appears on role zero, any user who is not already in
the participant list can add itself externally, with certain conditions. The `authorized_role_changes` list MUST have
an entry with `from_role_index` equal to zero. The holder can add itself with any non-zero `target_role_indexes` from
that entry, if the action respects both the `maximum_participants_constraint` (if present) and
`maximum_active_participants_constraint` (if present) for the added user's target role. `canOpenJoin` MUST NOT appear
in any non-zero role."

What the hub does (`mimi_core::room_policy::RoomPolicy::validate`, `mimihubd/src/external_join.rs`):

- **Role 0 holds `canOpenJoin` and nothing else.** A policy with `canOpenJoin` on any other role is refused. One
  whose role 0 holds any other capability is refused too, which the draft does not require: this hub reads role 0 as
  the role of a user who is not in the room, and no capability it enforces other than `canOpenJoin` acts for such a
  user.
- **The entry from role 0 is required at the join, not when the policy is read.** A policy whose role 0 holds
  `canOpenJoin` with no entry from role 0 validates, and an open join into the room is refused, `open-join-no-target`: there is no role to take. The draft's MUST can be read either way;
  read at the join, no room is open without the entry and a policy that omits it is still taken.
- **The role taken** is the one the joiner's participant-list addition names. It must be a non-zero role named in role
  0's entry from role 0 and defined in the list (`role-not-offered`); an addition into role 0 is malformed before the
  policy is read.
- **`maximum_participants_constraint`** of that role is counted against the room's participant list as the hub keeps
  it: a role already held by that many users takes no open join (`room-full`).
- **`maximum_active_participants_constraint`**: the hub does not count which participants have a client in the group,
  so a role that carries this constraint takes no open join at all (`active-limit-unenforced`). Refusing keeps the
  constraint true; a hub that counts active participants would take the join below the limit.
- **Joining codes and preauthorized users** (`canUseJoinCode`, the `preauth_list` component) are not built: an unlisted
  user whose room's role 0 lacks `canOpenJoin` is refused, `no-open-join`, whatever else might have let it join.

A user who may join is the one who may fetch the room's GroupInfo (DIV-1): an unlisted user may fetch it when an open
join into some role role 0 offers would be taken now.

<a id="div-27"></a>

## DIV-27 - what the hub reads of `app_components`

draft-ietf-mls-extensions-11 §5: a GroupContext's `app_components` lists the components every member must support,
and it is invalid if its app data dictionary holds an entry for a component (other than `app_components` and
`safe_aad`) that the list does not name; a member's leaf must list every component the group requires.

createRoom answers an `app_components` naming the components a lane room starts with and room metadata (`0x0023`),
which a lane room may set later (DIV-19), and the `mls_lab` example names every component its rooms hold. The hub
does not yet check either rule on every Commit. A room whose GroupContext names fewer components than it holds, or
none, is taken and tracked as before, and a member whose leaf lists fewer than the group requires is added. There are
two exceptions:
- the did_webvh rules: a group with a did_webvh leaf must name the `did_webvh_heads` component in its `app_components`
  (`didwebvh_rules::check_context`);
- a Commit that changes `app_components` itself, below.

**A change to `app_components`.** -11 §5.1: "The update field of an update proposal contains the complete new value of
the entry, encoded as the entry itself is: a ComponentsList for app_components and safe_aad"; "If a Commit contains
several update proposals for one of these components, the value of the last one in the Commit becomes the new entry";
"A remove proposal deletes the entry." In a room whose tree it keeps, the hub takes such a Commit when:
- every update decodes as a ComponentsList, and the last one is the new entry;
- every member of the resulting tree lists each component the new entry names that the old one didn't (§5: "A Commit
  is invalid if the GroupContext of the resulting epoch requires a component that a member of the resulting epoch does
  not list");
- each component it drops leaves no state in the dictionary.

The hub reads updates to the participant list and the room-policy and metadata components, not removes of them: a
Commit that removes one is refused as unreadable. So today a component that holds state can't be dropped from
`app_components`; one the room names and holds nothing for can.

A room whose tree the hub does not keep refuses an `app_components` change, since the member check needs the tree.

**Who may change it.** The draft names no rule. Here, a component added together with its state in the same Commit is
authorized by that state's own rule (DIV-15), and a change that sets or removes no state with it needs
`canChangeRoomMembershipStyle`, the capability that governs the base policy: requiring a component narrows who may
join. The reference implementation's hub lets any member make the change.

The leaf rule reads, in -11 §5: "A LeafNode in a group is invalid if the app_components or safe_aad component in the
GroupContext lists a component that the corresponding component in the LeafNode does not list." The reference
implementation's hub refuses such a leaf. This hub will check it too: each new or renewed leaf against the resulting
GroupContext's `app_components` and `safe_aad`, every member when a Commit changes what the group requires, and every
leaf of a seed, using `mimi_core::app_components::unsupported_components`. It does not yet, because the clients this
project ships don't list everything such rooms require today. Their leaves list neither `frank_aad` (0x0020) and
`franking_agent` (0x0021) nor a `safe_aad` entry, which a franked room requires. Basic leaves don't list the
`did_webvh_heads` component, which a room with did_webvh members requires. Checking now would refuse those clients in
rooms they use. The check follows once their leaves list these components.

-11 §4.7 also has a GroupContextExtensions proposal leave the `app_data_dictionary` as it is. The hub refuses every
Commit that carries a GroupContextExtensions proposal (DIV-10), so the dictionary changes here by AppDataUpdate alone.
