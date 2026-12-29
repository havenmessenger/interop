# Changelog

This project uses 0.x semantic versions: a minor version changes the wire format or the public API, a patch changes
anything else. Each release names the drafts it implements and the divergences from them that remain open; the reasons
are in [DIVERGENCES.md](DIVERGENCES.md).

## Unreleased

### Added
- mimihubd: the client lane's `invalidProposal` answer names the proposals at fault in `proposals`, as the wire's does. A
  client learns which one its Commit left out, or which one the hub no longer holds. A client that reads only
  `description` is unaffected.
- mimihubd: a `did_webvh` credential is read under both credential types in use until IANA assigns one, 0x0008 and
  0xF013. Members under either may share a room, and a client keeps the type it joined with: a new leaf that carries the
  same log under the other type is refused as a change of credential type. A keyMaterial request that names one type
  is not answered with a KeyPackage whose credential is under the other (DIV-24).
- mimi-core: `FanoutMessage::messages` gives every MLSMessage a client is to be handed.

### Changed
- mimihubd: the policy file's `[did_webvh]` table lists the credential types, `credential_types = [0x0008, 0xF013]`, in
  place of the one `credential_type`. **Before you upgrade:** a policy file with `credential_type` stops the start until
  the line is replaced or taken out; without it both types are read.
- mimihubd: as a library, `configure_did_webvh` takes the new `DidWebvhPoints`, a list of credential types and the
  record's component, and `DidWebvhPolicy::code_points` returns it.

### Fixed
- mimihubd: a user in a room on another hub gets every proposal the room's hub sends in one message. Of a leave, which is
  two proposals, only the first was handed on, so the user's client could not follow the Commit that takes the leave in.
  The proposals a hub staples to an external Commit are handed on too, after the Commit. A `notify` whose list of
  proposals does not read, or holds anything else, is refused.
- mimihubd: a room takes its next Commit when more is held about one device or one user than one Commit can carry. Two
  devices of a user leaving at once, a leave sent twice, or a device that renewed its leaf and then left stopped every
  Commit in the room for up to 15 minutes (DIV-10).

## 0.2.0 - 2026-12-22

Implements draft-ietf-mimi-protocol-07, draft-ietf-mimi-content-10, draft-ietf-mimi-room-policy-04,
draft-ietf-mls-extensions-11 and draft-atwood-mimi-provider-auth-00, and reads the `did_webvh` credential of
draft-atwood-mls-didwebvh-credential beside Basic ones. The minor version is for what a peer and a caller of the crates
see change. mimihubd-api, the client lane as a library, is in a release for the first time, as 0.2.0.

### Before you upgrade from 0.1.0
A store written by 0.1.0 opens as it is, and every setting of 0.1.0, in the environment or in its file, is still read.
Queued Welcomes and messages, KeyPackages, consent, enrolled handles, room policies, roles and participants come
through. The first start rewrites the store once; it needs no step of yours.
- The daemon is `mimihubd`, not `mimi-hubd`: the binary, the package, its unit, user and paths, and the container
  image. The entry on the rename, under Changes, has the steps to carry the configuration and the store over.
- Copy the store first, with the hub stopped: for 0.1.0 that is the one database file. That copy is the way back.
  0.1.0 starts on a store 0.2.0 has used, but it cannot read a room policy with a newer capability, which every room
  created on the client lane has by default, and it refuses that room's senders.
- From the first start of 0.2.0 the store is three files, the database with `-wal` and `-shm` beside it. After a clean
  stop the database file alone is the whole store, and the hub's last line says so. While the hub runs, or after it was
  killed, the first alone lacks the latest changes and may not open at all: stop the hub and copy, copy all three after
  a kill, or let the running hub write whole copies (`MIMI_SNAPSHOT_DIR`).
- What is queued for this provider's own users is read on the client lane (`MIMI_LANE_BIND_ADDR`) or the operator's
  loopback listener. The peer listener answers 403 for them to every certificate, this provider's own included, so set
  one of the two up before you upgrade. With 0.1.0's settings alone nothing queued is lost and nothing is handed out.
  - On the lane a user is their URI, `mimi://<domain>/u/<name>`, and gets what was queued under the URI and under the
    bare name.
  - `operator/message` gives only what was queued under the name it is asked for: ask with the bare name and the URI.
- A room from 0.1.0 has no ratchet tree at the hub. Messages go on in it, but its first Commit, and any change to its
  participants or policy, is refused (`notAllowed`) until one brings a Full GroupInfo and the full ratchet tree. The
  group must also carry the policy the hub has for the room: where the operator set it with `roomPolicy` and the group
  has no `roles_list`, such a Commit is refused with the tree too. `untracked_rooms = "accept"` in the policy file
  takes changes in every room without a tree as 0.1.0 did, and checks no one.
- The hub now makes requests to other providers, with `MIMI_SERVER_CERT` as its client certificate unless
  `MIMI_CLIENT_CERT` names another or the hub signs its requests. A certificate that lists extended key usages needs
  `clientAuth` among them, or the hub does not start. A certificate from a public CA often has `serverAuth` only, so
  0.1.0's settings alone may no longer be enough: name another certificate in `MIMI_CLIENT_CERT` and `MIMI_CLIENT_KEY`,
  or have the hub sign its requests with `MIMI_SIGNING_KEY` and `MIMI_SIGNING_SELECTOR`. Check the certificate first:
  `openssl x509 -noout -ext extendedKeyUsage -in <file>`.
- Every peer request needs a `From` its proof authenticates, and a peer acts only for users of the domain it proved.
  `GET /mimi/v1/keyMaterial?user=` is gone from the peer listener: a peer asks with the draft's `keyMaterial`.

### API changes (mimi-core)
- `commit_wire`: `AddedClient::identity` is an `Option`, `UnreadAppData` carries `update`, and `ReadProposal` has
  `Update`.
- `FanoutMessage::decode` refuses a message without the tail its arm selects, and bytes after it.
- `SubmitMessageResponse::Accepted` has `frank`, `AbuseReport` has `messages`, and a room policy's `Role` keeps its two
  participant-count constraints.

### Open divergences
DIV-1 (GroupInfo and external-commit join only for rooms whose tree the hub keeps), DIV-3 (no assets or OHTTP), DIV-4
(identifierQuery answers a single Handle or Nick query), DIV-5 (what the outbox does where the draft is silent), DIV-6
(client identity not bound to the channel), DIV-8 (an attached message is read as MIMI content and not kept), DIV-10
(operations with no wire route), DIV-12 (a Partial GroupInfo is rebuilt at the hub), DIV-13 (an exhausted client is
answered partialSuccess), DIV-15 (three room-policy components are read), DIV-16 (a client CA names any provider domain
until it is bound), DIV-17 (content-10 against content-09 peers), DIV-18 (two flags of the operational policy), DIV-19
(the client lane), DIV-21 to DIV-24, DIV-26 and DIV-27. See DIVERGENCES.md for each.

### Changes
- mimihubd: what a room takes and what is handed out of it are one write. A hub stopped, or a store that fails, between
  the two could leave a room at an epoch its members never got the Commit for; now the sender hears that nothing was taken
  and the same request is taken again. The same holds for held proposals, application messages, and what another hub sends
  for its room.
- mimihubd: a Commit, a Welcome or a proposal may be up to 1 MiB in every local queue, and a larger one is refused when it
  is sent. A queue held each to 64 KiB before, and a member was left out of a larger Commit the room had taken. Commits
  and proposals no longer count against a user's 256 waiting messages: they have a bound per user and room, 1,024 and
  16 MiB. An `inboxFetch` answer stops at 4 MiB of each list past its first item.
- mimihubd: a user is told what they were not handed. When their queue refuses a room's message, Commit or proposal, or
  another hub's Welcome, a mark in the event stream (kind `missed`) or in `inboxFetch`'s new `missed` says which epochs'
  Commits they missed. When another provider refuses a Commit, Welcome or proposal for good, or the operator drops the
  queue it waits in (`dropOutbox`), the room's participants here are told, with that provider's name, in a kind and a
  list of its own (`missed_elsewhere`): they miss nothing and go on.
  `inboxFetch` takes `after_missed` and `after_missed_elsewhere`, and `inboxAck` takes `missed_up_to` and
  `missed_elsewhere_up_to`; all are optional. The stream's `seq` still only rises, and a number may now be missing.
- mimihubd: `Provider::sweep_expired` leaves the delivery queues alone, however old what waits in them is, and
  `SqliteStore::sweep_expired` is gone. It took Welcomes and messages out after a day and told no one.
- mimihubd: a Commit that adds a user of this hub whose Welcome queue is full is refused (`notAllowed`) instead of leaving
  a member in the room who can never read it.
- mimihubd: the lane gains `roomEpoch`: a user in a room hosted here asks which epoch its next Commit must be sent in,
  which tells a client whose `update` was not answered whether the room moved on. Anyone else is answered as for a room
  that does not exist.
- mimihubd: **before a downgrade**, let the provider's server acknowledge the stream to its end: a mimihubd without
  this change cannot read an event of kind `missed` or `missed_elsewhere`.
- mimihubd-api: `RoomEpochRequest` and `RoomEpochAnswer`.
- mimihubd-api: `EventKind::Missed` and `EventKind::MissedElsewhere`, `Missed`, `MissedCommits` and `MissedElsewhere`,
  `Event::missed` and `Event::missed_elsewhere` (an API change for code that builds an `Event` field by field or matches
  every kind).
- mimihubd: a consent message for another provider always ends, and its user hears how. A `requestConsent` or
  `updateConsent` is queued before it is first sent, so a caller that disconnects or a hub that restarts does not lose it,
  and a cancel cannot overtake the request it takes back. A request to an address with no provider behind it (its
  directory answers `404` or `410`) is said in the answer and not retried; any other message, and a request that had to
  wait, ends after a day at such an address and after
  the policy's `consent_request_days` at one that never takes it, where it was retried for good before. After the first
  day the attempts are an hour apart. The lane's `consent` and `requestConsent` answers gain an optional `reason`, and
  the provider event stream says `delivered` or `undelivered`, with the message and the reason, when the call that made
  the message could not. A grant its user takes back before it was sent leaves the queue when the revoke is not told. A
  room's fan-out is unchanged.
- mimihubd: a no to an open consent request has a setting of its own, `consent_denial_notifies` (off by default). On, the
  requester's provider is told of it with `updateConsent`, so the person who asked learns the answer.
  `consent_revoke_notifies` covers every other revoke: a grant taken back, or a no before anyone asked. It covered both
  before, so a deployment that has it on and wants open requests answered turns the new one on too.
- mimihubd: a `submitMessage` relayed to a room whose hub answers `epochTooOld` (protocol-07 §5.4) is answered with the new
  problem `epoch-too-old` (409), where it read as `not-permitted` before: the client encrypts the message again and
  sends it. DIVERGENCES DIV-5 says that this hub still takes such a message in its own rooms.
- mimihubd: the log names each provider once per start and proof when its first request is accepted: the domain, and the
  certificate's SHA-256 or the signing key's id. Until now only a refused request was logged.
- mimihubd-api: `Delivered` and `Notified` gain `reason`, `ConsentChange` gains `message` and `reason`, and the module
  `wire::reason` names the values (an API change for code that builds one of them field by field).
- mimihubd: on a hub with franking keys, `createRoom` answers the hub's published franking agent among the room's
  components: `franking_agent`, `safe_aad` listing `frank_aad`, and both franking components named in
  `app_components`. A client founding the room from the answer founds it franked from its first message. A hub without
  franking keys answers exactly as before.
- mimihubd: `reportAbuse` checks who may report before it reads any attached message: the room is one this hub hosts,
  a named `reportingUser` is a user of the provider that sends the report, and in a room with a policy the reporter's
  role (0 when unnamed or not listed) holds `canReportAbuse` (room-policy-04 §8.3). Otherwise it answers 403
  `report-not-allowed` and stores nothing. Lane rooms give the capability to every member role; a room whose roles
  grant it to no one cannot be reported in. The directory drops `reportAbuse_role_check`.
- mimi-core: `Capability::ReportAbuse` (`0x0103`) and `RoomPolicy::can_report_abuse`.

- mimihubd: `reportAbuse` validates attached messages only in a room this hub franks. In any other room, or at a hub
  without franking keys, the report is accepted and its messages are counted as unverified; each stored report counts
  its verified and unverified messages (two columns added to `abuse_reports`, 0 for earlier rows). A refused report
  answers 422 `abusive-message-unverified`, as mimid does, in place of 400. DIVERGENCES DIV-8 also records that
  `canReportAbuse` is not checked, and the directory lists it as `reportAbuse_role_check`.

- mimihubd: the hub franks (protocol-07 §5.4.1.2). With `MIMI_FRANKING_KEYS`, a TOML file readable by the hub alone
  holding dated HMAC keys and franking agents' Ed25519 seeds, every application message accepted in a room it hosts
  whose GroupContext names one of its agents is franked: the sender's answer (wire and lane) and every copy, local and
  fanned out, carry the same `Frank` and acceptance time. In such a room a message without a franking tag is refused
  (`notAllowed`, lane 400 `franking-tag-missing`). A seeding GroupInfo naming an agent that is not this hub's, or this
  hub's without `frank_aad` in `safe_aad`, is refused, and a hub without franking keys refuses every agent. The lane's
  new `frankingAgent` answers the agent a founding client names. No key is written to the store or a log, and a key
  file others can read stops the start. DIVERGENCES DIV-9 closes for these rooms; abuse-report validation (DIV-8)
  is still to come.
- mimihubd: `reportAbuse` takes attached `AbusiveMessage` entries (protocol-07 §5.9), up to 16, and validates each
  against the frank this hub made for it: the franking tag recomputed from the MIMI content's salt, the content's sender
  and room (which must be the report's alleged abuser and room), the hub key in effect at its acceptance time, and the
  agent's signature. A report with one that fails is refused whole with 400 `abusive-message-unverified` and nothing is
  stored; the content is never stored. DIVERGENCES DIV-8 narrows, and DIV-9's abuse-report gap closes. The directory's
  `unsupported` entry `reportAbuse_with_abusive_messages` is replaced by `reportAbuse_framed_content`.
- mimi-core: `AbuseReport` gains `messages` (an API change for code that builds one), with `AbusiveMessage` and
  `MAX_ABUSIVE_MESSAGES`; `content::extension_uri` reads a content's `senderUri` or `roomUri` extension.
- mimi-core: `franking` reads a message's franking tag from its Safe AAD and encodes `FrankingAgentData`,
  `ServerFrankingContext` and `FrankingIntegrityTBS`; `FanoutMessage::application_franked` carries a Frank.
- mimihubd: `fan_out_application` takes the room's agent and the message's tag, and `submit::Acceptance::Accepted`
  carries the frank (an API change for callers of either).

- mimihubd: a room message reaches the lane user with what the room's hub said when it accepted it. `inboxFetch`'s
  message items and the event stream's message events carry `accepted_timestamp`, the FanoutMessage `timestamp` in
  milliseconds, and, for an application message a franking hub `notify`d, `frank`, the encoded `Frank` as that hub sent
  it, base64. A `submitMessage` relayed to a room on another hub answers with that hub's `frank` too. Each is left out
  when absent, so a client that does not read them sees the answers it saw before. The hub carries a Frank and never
  interprets it, and still franks nothing of its own (DIVERGENCES DIV-9). The store's message queue and event stream gain
  two nullable columns; rows queued before them read with neither.
- mimi-core: `FanoutMessage::application_parts` splits an application message's FanoutMessage into its MLSMessage and
  the encoded `Frank` its tail carries, and `SubmitMessageResponse::frank_bytes` gives an accepted answer's `Frank` as
  sent. Neither decodes the Frank.
- mimihubd-api: `Event` gains `accepted_timestamp` and `frank` (an API change for code that builds an `Event` field by
  field).

- mimihubd: a KeyPackage served for one room puts its user only in rooms the user's consent covers. Each KeyPackage
  served through keyMaterial is recorded with its requester and the room the request named. A Commit to a room this hub
  hosts that adds the client of one of its users is refused unless that user's consent covers the room now; a Welcome
  another hub's `notify` brings is dropped for a user whose consent does not cover its room; the hub's own fan-out
  checks too. A KeyPackage never served through keyMaterial has its Welcome dropped. A client its own user adds is
  exempt where the Commit names its committer. DIVERGENCES DIV-19 and DIV-23 say so.
- DIVERGENCES: the tracked-room text says a Full GroupInfo that embeds a `ratchet_tree` extension is taken, though
  protocol-07's `HandshakeBundle` has the GroupInfo omit it, and that the reference implementation's hub refuses one.
- mimihubd: a room whose tree the hub keeps takes a Commit that changes `app_components` (mls-extensions-11 §5.1),
  which it refused before as unreadable. Every update must decode as a ComponentsList and the last one is the new
  entry; each component the new entry adds must be listed by every member's leaf after the Commit; each component it
  drops must leave no state behind. A change that sets or removes no state with it needs `canChangeRoomMembershipStyle`
  in a room with roles; one that comes with its component's state is authorized by that state's own rule. A room whose
  tree the hub does not keep refuses such a change, by name. DIVERGENCES DIV-27 and the directory's DIV-10 text say so.
- mimi-core: `app_data::resolve_component` resolves `app_components` updates whole (the last update wins, and a remove
  takes the entry out) and refuses a value that is not a ComponentsList (`AppDataError::ComponentsList`).
- mimihubd: createRoom's `app_components` names room metadata (`0x0023`) beside the components a lane room starts with,
  so a member may set the room's metadata later without changing which components the room requires.
- DIVERGENCES: DIV-27 says the hub does not yet check that a leaf lists every component its group requires
  (mls-extensions-11 §5), why (the clients this project ships don't list the franking components or the
  `did_webvh_heads` component yet), and that the check follows once they do. The tracked-room text says a
  `distributionService` or `outOfBand` Welcome reaches its joiner with no tree.
- mimihubd: a renewed leaf whose credential type changes (Basic to did_webvh, or back) is refused as
  "a client's new leaf carries another credential type than the client's", not as naming another user. DIVERGENCES
  states the rule beside the successor rule, and records that each `ClientKeyMaterial` this hub sends names its client
  with the user's URI.
- mimihubd: a did_webvh check that passes is logged, as a refusal already was: a seed or a Commit held to the group
  rules logs the room, the epoch, the sending provider and how many did_webvh leaves and recorded heads it checked. A
  room with no record and no did_webvh leaf logs nothing new.
- mimihubd: a room whose tree the hub keeps takes a member's Commit that references no proposals and renews only its
  own path (RFC 9420 §12.4: forward secrecy and post-compromise security for its sender), as it already took one
  carrying the `did_webvh_heads` record. Any Commit that adds and removes no client and changes no list, policy or
  metadata is now taken in such a room, held to the successor rule on the renewed leaf and the group rules; before, one
  with neither held Updates nor the record was refused as carrying no change. A room whose tree the hub does not keep
  still refuses it.
- mimihubd: a room whose tree the hub keeps takes a did_webvh member's log move: a Commit whose one change is the
  `did_webvh_heads` record, beside the committer's own update path or held Updates, with no client added or removed
  and no list, policy or metadata change. It is held to the group rules (`check_commit`) and the successor rule on
  every renewed leaf, as any Commit is; before, it was refused as carrying no change.
- mimihubd: every 429 carries `Retry-After`, the seconds until the window that refused ends: the provider path's
  `key-material-rate-limited` (the UTC hour) and the client lane's `client-rate-limited` (the UTC minute, or the UTC
  hour for keyMaterial requests for one target). The two problems' detail now says which window and points at
  `Retry-After`; the lane's said "retry after a minute" also for the hour-long per-target limit.
- mimihubd: a peer's `GET /mimi/v1/welcome` answers, to a request with `Accept: application/json`, the Welcome with the
  room and the `RatchetTreeOption` it was queued with, as the operator's `operator/welcome` does; without that header
  it answers the bytes, as before.
- mimihubd: the operator's `GET /mimi/v1/operator/welcome` answers, to a request with `Accept: application/json`, the
  Welcome with the room and the `RatchetTreeOption` it was queued with; the row and its tree are taken in one statement.
  Without that header it answers the bytes, as before. `GET /mimi/v1/operator/consentRequests?user=&after=` lists the
  pending consent requests made of a test user the policy lists in `operator_consent_test_users`.
- mimihubd: a consent decision made for a user of this hub, through the client lane or the operator's
  `operator/consent`, reaches the requester's provider with retry. The lane still sends it once at once; what a retry
  can fix (no connection, a 5xx, 408, 429) is queued, and a 4xx or a directory without the endpoint is final. The
  operator route queues every grant for another provider's user, and a revoke when `consent_revoke_notifies` is set.
  The queue is a `consent_outbox` table of its own, one FIFO per domain, delivered by the outbox worker with its backoff;
  a consent route's `2xx` delivers. The operator lists and drops consent queues (`consentOutbox`,
  `dropConsentOutbox`). A fan-out to a provider whose directory lists no `notify` is now dropped, not retried.
- `mls_lab` example: `key_package` takes optional `components` and `safe_aad` lists of component ids. Its leaf then
  lists those components in `app_components` beside the lab's own, and names the `safe_aad` ones in a `safe_aad` entry,
  so a lab client can be added to a room that requires components the lab keeps no state for.
- `mls_lab` example: a member who joins from a Welcome holds the participant list of the group it joined, so its next
  Commit (an add, say) changes that list. It held an empty list before, and a hub refused such a Commit's GroupInfo.
- `mls_lab` example: a message with `"content": true` is sent as MIMI content (one rendered
  `text/plain;charset=utf-8` part, content-08 CBOR), and a received message that is MIMI content with one text part is
  answered with that part's text and `content_type`. Bare text is still sent and read as before.
- mimihubd: `MIMI_CLIENT_CA_DOMAINS` binds each client CA to the provider domains it may name. With it, a peer
  certificate authenticates a domain only when the CA its chain anchors to is bound to that domain, so a CA trusted for
  one provider can no longer name another, nor pull what this hub has queued for that other provider's users on the
  JSON lane. Without it, nothing changes, and the start log says each CA is unbound (DIVERGENCES.md, DIV-16).
- `mls_lab` example: a `receive` op reads what a member's provider delivered. An application message answers its text
  and sender; a Commit is merged, its AppDataUpdates resolved as the hub resolves them, and answers the new epoch and
  participant list; a Proposal is kept for the member's next Commit. A member's own message echoed back, a message of
  another group, and a message for a member with no group are refused by name. The example now lives in
  `examples/mls_lab/` and its tests run with the crate's.
- `mls_lab` example: a member can leave by proposal (`leave`: a Remove of its own leaf and a participant-list change
  removing its user, as the hub holds a leave), another member commits what the room holds (`commit_held`), and a user
  can join by external Commit (`group_info_request`, then `external_join` with the hub's signed, encrypted groupInfo
  answer; with a `role` the Commit adds the joiner's user to the participant list). `--list-did-webvh` keeps Basic
  credentials but lists the `did_webvh` type beside Basic, as a joiner of a room with `did_webvh` members must. In every
  mode a member verifies each `did_webvh` leaf it meets, in the tree it joins and in each leaf a Commit adds or updates,
  and refuses by name one whose log does not verify or does not authorize the leaf's key.
- `mimihubd`: **the store runs in write-ahead logging.** A store made in rollback-journal mode converts on its first open,
  with its data as it was, and keeps the mode from then on. A reader no longer holds up the hub's writes, so a copy of
  the store or an operator's read does not stall requests, and `mimihubd enroll` beside a running hub works as before.
  **For operators:** the store is now the database file with `-wal` and `-shm` files beside it. Never copy the file by
  itself while the hub runs: it is a whole copy only after a clean stop.
- `mimihubd`: a clean stop (SIGTERM or SIGINT) puts everything into the database file as its last act, so the file alone
  is the whole store while the hub is stopped. It waits up to 20 seconds for another connection that is using the store.
  If one still keeps changes in the `-wal` file, the hub says so as it stops, and nothing is lost: keep the three files
  together.
- `mimihubd`: **the hub does not start with a client certificate its peers refuse.** The certificate it presents to other
  providers, `MIMI_CLIENT_CERT` or else `MIMI_SERVER_CERT`, must have `clientAuth` if it lists extended key usages. The
  refusal names the setting and what to set instead. A hub that signs its requests and names no `MIMI_CLIENT_CERT`
  presents no certificate and is not affected.
- `mimihubd`: the hub can snapshot its own store, for a backup that never opens the live file. With
  `MIMI_SNAPSHOT_DIR` set, every `MIMI_SNAPSHOT_EVERY_SECS` (an hour) a read-only connection of the hub's own runs
  `VACUUM INTO` to write `<UTC stamp>.db`. The store runs in write-ahead logging, so requests go on while it reads.
  Beside the copy goes `<UTC stamp>.manifest.json`: how long the read took (`read_ms`), the copy's size, its
  `PRAGMA integrity_check` and a row count per table, read from the copy. Both are written as `.partial` files and
  renamed, the manifest last, so a manifest means the snapshot is finished; `.partial` files left by a crash are removed
  at the next run, and the newest `MIMI_SNAPSHOT_KEEP` (two) are kept. Unset, the hub is unchanged.
- `mimihubd`: `serde_json` is 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650). `mls-didwebvh` pins it exactly, so the
  workspace takes `mls-didwebvh` from a fork at one revision, the upstream revision with only that pin moved; the
  manifest-purity guard accepts that revision and no other, and has a self-test.
- `mimihubd`: the client lane's `submitMessage` answers `{accepted_timestamp}`, the room's hub's acceptance time in
  milliseconds (protocol-07 §5.4), where it answered `{}`; for a room on another hub, that hub's time. It is the time
  the copy each other provider gets carries, and the wire `submitMessage` answers the same value rather than a second
  clock read. A hub sends no copy of a message back to its sender, so a client that keeps its own messages does so
  from this answer, placed at the hub's time.
- `mimihubd`: the tree option a Welcome came with is kept in its own nullable column, `ratchet_tree_option`, on the
  `welcomes` and `events` tables (added on open to a store made before it), and a Welcome's `bytes` are the Welcome
  alone. A release before the column reads and writes a migrated store as before and serves a joinable Welcome.
- `mimihubd`, `mimihubd-api`: a Welcome reaches the lane client with the `RatchetTreeOption` that came beside it. A
  Welcome another hub fanned out with its tree beside it (protocol-07 §5.5) was queued without the tree, so a client
  could not join a room whose Welcome leaves the tree out of its GroupInfo. The inbox item and the event (`Event`)
  carry `ratchet_tree_option`, base64, when one came; the client joins with it and checks it against the Welcome. The
  JSON compatibility lane's Welcome fetch is unchanged. **Breaking for a caller that builds `mimihubd_api::wire::Event`
  as a struct literal**; reading one is unchanged (the field defaults to none).
- `mimihubd`: createRoom answers `app_components` with the components a lane room starts with, naming them and the
  participant list the client adds (0x0022, 0x0024, 0x0025, 0x0027). mls-extensions-11 §5 makes a GroupContext invalid
  when its app data dictionary holds a component its `app_components` does not list, so a strict client refused the
  Welcome of a room built from the answer. A client adds to the list any component of its own it puts in the
  GroupContext. The `mls_lab` example names every component its rooms hold, in both modes, and its leaves list the MIMI
  room components. `mimi-core`: `app_components` module, the list's codec and the two checks a strict client makes.
- `mimi-core`: `SubmitMessageResponse::Accepted` carries `frank: Option<Frank>`, and a success with a frank
  (protocol-07 §5.4: `server_frank[32]`, a `CipherSuite`, `franking_integrity_signature<V>`) decodes; it was refused, so
  the lane answered 502 for a message a franking hub had accepted. The frank is kept as sent, not verified (DIV-9).
  **Breaking for a caller that builds or matches `Accepted` with its fields.**
- `mimihubd`: `/notify` reads a body of several concatenated FanoutMessages (protocol-07 §5.5) and delivers every one,
  in order. It delivered only the first and answered 201, so the rest of a batch was lost. A body that is not exactly
  whole FanoutMessages is refused 400 and nothing in it is delivered. `mimi-core`: `FanoutMessage::decode_batch`;
  `FanoutMessage::decode` now reads each arm's tail by its framing and refuses bytes after it. **A FanoutMessage
  without the tail its arm selects (an empty `RatchetTreeOption`, a missing `frank` tag) no longer decodes.**
- `mimihubd`: a member's Commit that adds or removes clients without changing the list may also carry the
  `did_webvh_heads` record, as a did_webvh member's Add of its own device does when it raises the record to the head
  that authorizes the device. Such a Commit was refused as carrying no change. The record stays held to the group
  rules.
- `mimihubd`: in a room whose tree the hub keeps, a member's Commit that adds or removes clients and changes no list is
  taken when each client is allowed: a further client of the committer's own user with `canAddOwnClient`, its own
  client removed with `canRemoveOwnClient`, another participant's with `canKick` (room-policy-04 §8.1.1-§8.1.2). Such a
  Commit was refused as carrying no change, so none of these could be made. Refusals are named: `not-own-client`,
  `no-add-own-client`, and `no-change-untracked` for a room whose tree the hub does not keep. DIVERGENCES DIV-25 is
  closed: it said such an Add was taken without a role check, and none was taken.
- `mimi-core`: a room policy's role 0 may hold `canOpenJoin`; it was refused with any capability. `canOpenJoin` on any
  other role is refused, and role 0 holds no other capability. A role keeps its `maximum_participants` and
  `maximum_active_participants` constraints, read and written by the `RoleData` codec and kept in a policy's JSON (a
  policy kept before reads with neither); `Role::targets_from` gives the roles an entry offers. **Breaking for a caller
  that builds a `Role` literal.**
- `mimihubd`: an open join (an unlisted user's external Commit adding itself to the list) takes a non-zero role role 0
  offers from role 0, below that role's `maximum_participants_constraint`. Refusals are named: `no-open-join`,
  `open-join-no-target` (role 0 holds `canOpenJoin` and has no entry from role 0), `role-not-offered`, `room-full`, and
  `active-limit-unenforced` (the role carries a `maximum_active_participants_constraint`, which the hub does not count).
  An unlisted user may fetch the GroupInfo when such a join would be taken. DIVERGENCES DIV-26.
- `mimihubd`: the neutral lane profile gives `canAddOwnClient` to its admin and member roles, so in a room the client
  lane creates a participant may add a further client of its own user by Add (room-policy-04 §8.1.1). External Commits
  stay refused there. A room created before keeps its roles. DIVERGENCES DIV-25: the hub does not yet check who adds a
  further client of a listed user outside an external Commit.
- `mimihubd`, `mimihubd-api`: a user's KeyPackages are kept per client on the client lane. `publishKeyPackages` takes
  an optional `client` tag, and `keyPackageCount` and `withdrawKeyPackages` take `{"client": …}` to count or withdraw
  that client's alone; without one they act on every package of the user, as before. `info` says
  `key_package_clients: true`. A key-material claim takes any client's package. Stores gain a `client` column; rows
  written before it are untagged.
- `mls_lab` example: `create` takes an optional `group_id` (base64), so a lab walk can make a group whose id is not
  the room URI (opaque bytes, as some providers make theirs), and answers the id it used.
- `mimi-core`: `commit_wire::UnreadAppData` carries `update`, the AppDataUpdate's bytes as sent (empty for a remove), so
  a caller that reads the component has them. **Breaking for a caller that builds or destructures `UnreadAppData`.**
- `mimi-core`: `commit_wire::decode_proposal_message` reads an `Update` proposal, as `ReadProposal::Update` with the
  LeafNode as encoded. **Breaking for a caller matching `ReadProposal` exhaustively.**
- `mimihubd`: a lone `Update` proposal in an `update` is held for the room's next Commit, as a leave is, in a room whose
  tree the hub keeps, when the new leaf is a valid successor of the sender's (same user; `did_webvh`: same log carried
  forward under the same `mimi:` URI) and the requester speaks for the sender's user. The Commit that takes it in is
  accepted though it changes no list, and the directory's DIV-10 statement names held Updates beside held leaves.
- `mimihubd`: a room's seed no longer needs a client in the tree for every participant listed, by the hub or by the
  GroupContext: protocol-07 §7.5 lets a room list a participant none of whose clients is a member. Every client in the
  tree is still a listed user's, and a listed entry still names a provider.
- `mimihubd`: the operator's loopback listener gains `POST /mimi/v1/operator/consent`, recording a grant or revoke for
  a test user the policy lists in the new `operator_consent_test_users` (empty by default, so a hub's operator decides no
  one's consent); anyone else is refused (`operator-consent-not-a-test-user`), and every use is logged. A real user
  decides its own consent through its client. `examples/seed_table.sh` grants there, for users the policy lists: it sent
  the grant as a peer's `updateConsent`, which carries a decision from the target's provider to the requester's and
  records nothing for a local target, so a peer's key material request was still answered `noConsent`.
- `mimi-core`: `KeyMaterialRequest::for_requester` builds a request from its requester's signature key and a
  TLS-encoded `Credential`, for a client whose MLS key and credential live in another library. The credential is
  bounded and must decode whole; the room must be named. The caller signs `to_be_signed()` and checks
  `signature_verifies()`. Additive: no existing function changes.
- `mimihubd`: the peer listener no longer serves `GET /mimi/v1/keyMaterial?user=`. It handed any authenticated peer a
  local user's KeyPackage with no consent on record, let it use up the one-time KeyPackages, and its 200 or 404 said
  whether the user had any. A peer takes key material only by the draft's `POST /mimi/pl/keyMaterial/{targetUser}`,
  which answers `noConsent` and takes nothing until the user has consented. The directory's `endpoints` map no longer
  names `keyMaterial`; `wireEndpoints` and the flat `keyMaterial` URL are unchanged. A request for the old route gets
  the answer any unknown route gets.
- **Breaking for `mimihubd-api` (0.2.0):** `EventKind` gains `Unrecognised`, which an event of a kind this version does
  not know reads as (`#[serde(other)]`), so one event of a newer hub's kind no longer fails the whole batch. A client
  that matches `EventKind` exhaustively needs an arm for it, and should hand such an event on whole rather than drop it.
  The hub never writes one: its event store refuses the kind.
- Docs for the did_webvh credential: `docs/reasons.toml` has a row for each did_webvh refusal, quoting the draft's
  rule; README and ARCHITECTURE name the credential types the hub reads and where its rules are checked; DIV-24 says
  which answer a refusal is.
- `mimihubd`'s lab MLS client (`examples/mls_lab.rs`) takes `--did-webvh`: its members carry did_webvh credentials, its
  rooms the did_webvh_heads record and `app_components`, and each add the record update (or leaves it out with
  `"record": false`), so a lab walk can run with did_webvh members end to end.
- `mimihubd`'s tests read the did_webvh credential's interop vectors from its reference implementation (generated
  independently of its Rust code) and the DIF did:webvh test suite's logs, `tests/vectors/didwebvh/` with their
  provenance, through the hub's own credential and group-rule code: every log, binding, Commit and join vector gets the
  draft's answer, and the hub takes no successor the draft refuses.
- `mimihubd`'s policy file gains a `[did_webvh]` table: `enabled` (default true), `credential_type` (default 0x0008)
  and `heads_component` (default 0xF013), checked against the values the credential may not take; the startup log
  shows them. A keyMaterial request that requires the `did_webvh` credential type is answered only with a KeyPackage
  whose leaf names `did_webvh_heads` in its `app_components` (draft-atwood-mls-didwebvh-credential).
- **Breaking, `mimi-core`:** `commit_wire::AddedClient::identity` is now `Option<Vec<u8>>`, the identity of a Basic
  credential and `None` for any other type, and `decode_commit_proposals` decodes an Add of any credential type
  instead of refusing it. `DecodedCommit` gains `unread_app_data`, the AppDataUpdates for components this crate does
  not read, handed back as `UnreadAppData { component, remove }` instead of refused. `gate::keypackage_credential`
  returns the leaf's `CredentialWithKey`.
- `mimihubd` takes a `did_webvh` client and the `did_webvh_heads` record through `update`, on the wire and the client
  lane. It reads an added client's user from its KeyPackage's credential, refuses an AppDataUpdate for any other
  component it has no rule for (as before), and takes either in a room whose tree it does not keep only in the Commit
  that seeds it, verified first, whatever the policy for untracked rooms; without a tree to seed from, such a Commit is
  refused.
- `mimihubd` reads a member's user from a `did_webvh` credential (draft-atwood-mls-didwebvh-credential): the log is
  verified with `mls-didwebvh` and must authorize the leaf's signature key, and the user is the one `mimi:` URI in its
  head DID document's `alsoKnownAs`, as the reference implementation reads it. A portable DID that has moved names the
  same user. A renewed `did_webvh` leaf must carry the same log extended, naming the same URI. The credential type is
  0x0008 and the record component 0xF013, the crate's defaults (the draft's own text gives two values; DIV-24). A
  verified log is remembered by its bytes (64 MiB, 4096 logs at most).
- `mimihubd` holds a tracked room to the `did_webvh` credential's group rules (draft-atwood-mls-didwebvh-credential
  §Group Consistency Rules): the `did_webvh_heads` record (component 0xF013) is resolved by the draft's update rule, a
  removal refused; every Commit where the record exists or a `did_webvh` leaf is in the tree after it is checked on that
  tree (Expected Heads, Record matches, Consistency, Authorization), a seed as a joiner checks its Welcome; a group with
  `did_webvh` members names the record in `app_components`, and no `did_webvh` credential is an external sender. A
  refusal is `invalidProposal`. Rooms with no record and no `did_webvh` leaf are not affected, but for one change: an
  AppDataUpdate creating the record in such a room, refused before as a component the hub does not read, is refused
  now as one that does not hold the expected (empty) record.
- `mimihubd` links `mls-didwebvh`, the did_webvh credential's log verification and group rules from its reference
  implementation (draft-atwood-mls-didwebvh-credential), at one revision of its repository until it is on crates.io;
  its did:webvh verifier, jmap-did-types, comes from crates.io. Nothing reads it yet. The manifest-purity check allows
  that one crate from that one repository at an exact revision. RUSTSEC-2026-0387 (crypto-bigint 0.5, under
  jmap-did-types' did:plc verifier, which the hub never calls) is ignored with its reason and condition.
- CI: the advisory check (`cargo deny`) reads every workspace member's dependencies, mimihubd's and mimihubd-api's
  included; it had read mimi-core's only. Two advisories it then found are fixed: tokio moves to 1.54.1
  (RUSTSEC-2026-0386, `AsyncFd::new`), and rustls-pemfile, unmaintained (RUSTSEC-2025-0134), is no longer used:
  axum-server moves to 0.8, which dropped it, and mimihubd reads its PEM files with rustls-pki-types.
- `mimihubd`: a member's user is read from its credential in one module (`credential.rs`), by credential type. A Basic
  credential's identity is the user URI, as before; a credential of any other type names no user, where before its
  content was read as a URI whatever its type. A published KeyPackage with such a credential is answered 400
  `credential-not-supported` (it was `material-not-accepted`). Basic credentials are handled exactly as they were
  (DIV-24). `mimi-core` adds `gate::keypackage_credential`, the leaf credential and signature key of a KeyPackage after the
  gate's checks.
- `mimihubd`: a Commit is fanned out to the providers and local members of the room's participants before it, no longer
  also to those it adds. protocol-07 §5.5 sends a Commit to "providers with active participants", and its Figures 3 and 5
  send the provider of a user being added only the Welcome; that provider has no member of the room until the Welcome,
  so it refused the Commit (404 `no-local-member`) and the hub dropped it. A provider with a member before the Commit
  still gets it, then the Welcome; the provider of a member the Commit removes is still told.
- `mimihubd`: `submitMessage`, on the wire and on the client lane, takes only an application message as RFC 9420 §6
  has one, a PrivateMessage whose content type is `application`, read from its framing without decrypting. A
  PublicMessage, a Commit or a proposal, or bytes that are no MLS message are refused and reach no one (`notAllowed` on
  the wire, 400 `not-an-application-message` on the lane), in every room, its tree kept or not.
- `mimihubd/examples/mls_lab.rs`: an MLS client for lab walks against a hub, driven over stdin/stdout one JSON line at
  a time. It creates a room's group from a lane `createRoom` answer, makes a Commit that adds a member to the group and
  the participant list together (with a Full GroupInfo and the tree, as a room's first Commit needs), lets the joiner
  join from its Welcome, and makes application messages. A walk submits them through its own lane client, for example
  to see a room's policy refuse an add from a member whose role may not add. For a member of another provider it also
  makes a KeyPackage to publish there, a signed keyMaterial request (protocol-07 §5.2), and the join from the Welcome
  that provider delivers. Handshake messages go out as PublicMessage, application messages as PrivateMessage.
- `mimihubd-api`, a new library crate: the client lane, version 1, for a provider's own server. It has the request and
  answer types (the event stream's among them), the request signatures of both lane profiles and of the provider (RFC
  9421, Ed25519), and the check of an event batch the hub pushed. It is synchronous and links no HTTP stack or
  runtime. mimihubd uses it for its own side: its request signer, its lane profiles and its event stream types are
  the library's, so both ends of the lane share one implementation.
- `mimihubd`: the provider event stream, a second way for the client lane to deliver (`MIMI_LANE_DELIVERY=events`;
  per-user inboxes stay the default and are unchanged). Welcomes, room messages and consent changes for every user of
  the provider go into one sequence, numbered by `seq` without gaps. The modes are `inbox` (per-user, legacy) and
  `events` (provider stream). The provider's server reads it by pull
  (`events/wait`, `events/fetch`, `events/ack` on the lane, signed for the provider with the tag
  `mimi-client-lane-provider`) or has the hub push it (`MIMI_EVENTS_PUSH_URL`: signed batches, one in flight, retried
  until a `2xx`, resumed from the acknowledged cursor after a restart; its destination has an address allowlist of its
  own, `MIMI_EVENTS_PUSH_ALLOW`, which never applies to a peer, and its state, failures included, is in `info`). Both
  transports share one cursor, so an operator
  can switch between them without losing or repeating an event. A test plays one scenario through both and requires the
  same events from each. The lane's `info` states its contract version (`1`) and how the hub delivers. Two new problem
  types: `delivery-mode` and `ack-past-end`. The store gains the `events` and `event_cursor` tables, created when any
  store is opened, an `inbox` hub's included (additive; nothing is written to them in `inbox` mode).
- `mimihubd`: in a room whose tree the hub keeps, `submitMessage` refuses a message whose MLS framing names another
  group, or an epoch the room has not reached (`group-mismatch` on the lane, `notAllowed` on the provider path). Members
  route an incoming message by its group id, and read a later epoch as a missed Commit, so such a message reaches no
  one. A message from an earlier epoch is still taken.
- `mimihubd`: a Welcome in the client lane's inbox names the room it joins (`inboxFetch`'s `room`): the room this hub
  fanned it out for, or the room a hub's `notify` named. A Welcome queued before this, or by the compatibility lane's
  relay, names none. The `welcomes` table gains a `room` column, added when an older store is opened.
- A site for mimihubd, published from this repository with GitHub Pages at mimihubd.havenmessenger.com
  (`site/build.py`, `.github/workflows/pages.yml`). Every page but the home page is a file of this repository rendered
  as it is at the revision the site was built from, and each page names that revision; it is rebuilt on every push to
  main and once a day. A live-status page shows the revision Haven's hub runs, as its deploy reports it, and the
  hub's directory as each build reads it, with the deployment report of `scripts/render_status_page.py` for that
  revision. `docs/INTEROP.md` is now the guide to testing against Haven's hub: what a provider needs to connect, how
  to ask to be added, and what that deployment does. Issue forms for a peering request, an interop result, and a bug
  or question.
- `mimihubd`: a tracked room's Commit is checked against the room's tree as well as its list (room-policy-04
  §8.1.2). Each client it adds is a client of a user listed after it; a user it takes off the list keeps no client in
  the group; a client of a user who stays listed is removed by that user, as its own client (`canRemoveOwnClient`),
  by a Remove it commits or proposes or a SelfRemove, or by a member whose role holds `canKick`; and a client's new
  leaf (an Update, or the committer's) names the same user as its old one. A seeding bundle's tree holds only clients
  of the users the room lists after its Commit. A listed user with no client stays valid.
- `mimi-core`: the room policy decode carries `canRemoveOwnClient` (room-policy-04 §8.1.2, registry value
  0x0003). A role that lists it may remove a client of its own without changing the participant list.
- The hub daemon is renamed from `mimi-hubd` to `mimihubd`: the crate and binary, the Debian package with its
  systemd unit, user and paths (`/etc/mimihubd`, `/var/lib/mimihubd`), the release assets and the container image
  (`ghcr.io/havenmessenger/mimihubd`; the old image keeps its tags). The `mimihubd` package replaces `mimi-hubd`:
  apt removes the old one and leaves its configuration and state in place. To carry them over, move `/etc/mimi-hubd`
  to `/etc/mimihubd` and `/var/lib/mimi-hubd` to `/var/lib/mimihubd`, rename `mimi-hubd.toml` and `mimi-hubd.env`
  to `mimihubd.*`, update the paths the configuration names, give the files to the `mimihubd` user
  (`/etc/mimihubd` stays `root:mimihubd` 0750), then `systemctl enable --now mimihubd`.
- Packaging: the container image and the `.deb` bring the system CA roots (`ca-certificates`), which the hub checks
  other providers' certificates against. The image is built with the features of the released binary, and its startup
  line names the commit it was built from. The arm64 `.deb` asks for the libc its binary needs, not the build
  machine's, so it installs on Debian 12 and later. Nothing is published from a tag whose tests fail, the image
  included.
- `mimihubd`: `MIMI_OUTBOUND_PROXY` takes credentials, `http://user:secret@host:port`, for a `CONNECT` proxy that
  requires them. They are sent as `Proxy-Authorization: Basic` on each `CONNECT`, and never appear in `Debug`, a
  configuration error or the startup line; an error about the setting no longer quotes its value.
- `mimihubd`: through `MIMI_OUTBOUND_PROXY` the hub no longer resolves a peer's name. The `CONNECT` names the host and
  port, and the proxy resolves it and checks the addresses, so a hub with no resolver of its own can reach peers. The
  peer's certificate is still checked against the host. Without a proxy nothing changes.
- `mimihubd`: a room's seed is stored all or nothing. Its group, tracking record, room policy, participant list,
  operational policy, room metadata and kept GroupInfo are written as one SQLite transaction, so a store failure partway
  no longer leaves a tracked room missing its policy or list. Store writes that must be atomic run inside a savepoint
  (`SqliteStore::atomically`), which nests: the participant list keeps its own all-or-nothing and now composes into
  the seed's.
- `mimihubd`: a room's seed checks the `room_metadata` its GroupContext carries as an update's is checked: it must
  decode within bounds and name the room being seeded, and is then kept as the room's metadata, as the room's policy
  and participant list are. Before, an update's RoomMetaData naming another room was refused but a seed's was not read
  at all, and a seeded room had no metadata until an update set it. DIV-15 has the rule.
- `mimihubd`: a Partial GroupInfo whose GroupInfo had the ratchet tree between two other extensions is rebuilt and
  checked. mls-rs with its GREASE feature signs `external_pub`, the tree, then a GREASE extension, and the hub tried
  the tree only at the two ends, so such a Commit was refused. The hub now tries every place in the list, the ends
  first, one at a time, up to 16 extensions (only the ends past that). `mimi-core`: `TreeAt::Before(index)` and
  `PartialGroupInfo::extension_count`. DIV-12 has the rule.
- `mimihubd`: consent on the client lane (protocol-07 §8). A user grants or revokes a requesting user's access to
  their KeyPackages (`consent`), asks a user for theirs or cancels (`requestConsent`), lists the requests made of them
  (`consentRequests`) and the grants they hold (`consentReceived`), and opts out (`optOut`: their KeyPackages withdrawn
  and their consent cleared). A grant to a user of another provider is sent to it as `updateConsent`. Four policy
  settings cover what the draft leaves to the provider: `consent_provider_grants`, `consent_revoke_notifies`,
  `consent_kept_at_opt_out` (all off) and `consent_request_days` (30). DIV-19 has the rule.
- `mimihubd`: a room hosted here that the hub keeps no ratchet tree for no longer takes changes the hub cannot
  authorize. Its first Commit, and any participant-list or room-policy change to it, is taken only with a bundle
  carrying a Full GroupInfo and the full ratchet tree, which seed the tree; otherwise it is refused (`notAllowed`, saying
  what is needed). A seed such a Commit needs is checked before anything changes, and the Commit's changes are
  authorized for its committer, the GroupInfo's signer, which must be the member that sent it. Before, such a room
  applied every change with no check of who made it. The policy's new `untracked_rooms` setting keeps that behaviour
  as `"accept"`; the default is `"refuse"`. DIV-10 has the rule.
- `mimihubd`: a room created by another provider's client could not be seeded: the group lists its creator from its
  creation, which no Commit carries, so the hub's list and the group's never matched and the Commit carrying the tree
  was refused. The list before a new room's first Commit is now its creator.
- `mimihubd`: `keyMaterial` on the provider path is taken only from a peer whose proof authenticates the requester's
  provider, or the provider hosting the room the request names (the room's hub, protocol-07 §5.2); otherwise `403
  not-permitted`. Before, any peer could name any requester, and a request passed the consent gate for any requester
  ever granted. The path's user and the body's `targetUser` must now be the same user (`400 malformed-request`
  otherwise): consent was read for the body's and the KeyPackage taken for the path's. The provider path's hourly
  limit of 5 for one target user is now counted per requesting provider (the domain the peer proved), not per the
  requester a request names, which is the peer's choice; a refused request is not counted. DIV-6 has what stays open: any peer can name any requester by naming
  a room on its own domain.
- `mimi-core`: `partial_group_info`, the `PartialGroupInfo` of draft-ietf-mls-ratchet-tree-options §4: read, written,
  split from a GroupInfo by its committer, and rebuilt into the GroupInfo it stands for from the GroupContext,
  confirmation tag, signer leaf and tree its receiver holds.
- `mimihubd`: a tracked room's Commit with a Partial GroupInfo is checked as one with a Full GroupInfo is. The hub
  rebuilds the GroupInfo from its group after the Commit (with the tree after it, when the Partial says the GroupInfo
  carries one) and refuses the Commit (`invalidProposal`) unless the committer signed it. Before, a Partial GroupInfo
  was taken unchecked. DIV-12 has where the rebuild departs from the draft's letter.
- `mimi-core`: a `Partial` `GroupInfoOption` payload is written and read raw, as protocol-07 §5.3 writes it, its end found
  by decoding the `PartialGroupInfo`; it no longer carries a `<V>` length prefix, and one that does not decode is
  refused. This changes the wire: a bundle written with the prefix does not decode. The `hb-03-partial-group-info`
  vector now carries the `PartialGroupInfo` of `hb-01`'s GroupInfo.
- `mimihubd`: the client lane serves `keyMaterial` (a client's signed `KeyMaterialRequest`, checked to be the user's
  own) and acts on rooms on another hub: `submitMessage`, `update` and `keyMaterial` for such a room are sent to the
  room's hub as this provider, as protocol-07 §3.4 and §5.2 have a member provider do. keyMaterial on the lane is
  limited per user and per user and target. On the provider path, a keyMaterial request whose `{targetUser}` is the URI
  of a user here (as this hub's own forwarding sends it) now finds the KeyPackages published for that user.
- `mimi-core`: `KeyMaterialRequest::sign` and `signature_verifies`, for its §5.2 signature over
  `KeyMaterialRequestTBS`.
- `mimihubd`: a last-resort KeyPackage (draft-ietf-mls-extensions §6.4, marked by its client) is handed out only when
  no one-time KeyPackage is left, and by default once, then deleted like any other, as protocol-07 §5.2 has it ("Keying
  material provided from one response MUST NOT be provided in any other response"). `MIMI_LAST_RESORT_REUSE=true` keeps it to be handed out again, with its
  `KeyPackageRef` still routing every Welcome sent for it (DIV-23). A user has one, the newest replacing the one before,
  and the per-user cap never evicts it. The client lane's `keyPackageCount` says how many one-time KeyPackages are left
  and whether a last-resort one is.
- `mimihubd`: on the provider path, one requester may make at most 5 `keyMaterial` requests an hour for one target
  user, as on the client lane; past that the hub answers 429 with the new problem type `key-material-rate-limited`.
- `mimihubd`: a user of this provider has one KeyPackage pool, whether published for or claimed by name or by URI;
  a store that kept some under the URI joins them to the name when it opens.
- `mimihubd`: `updateConsent` is recorded only from the provider of its target user and for a requester of this
  provider, and `requestConsent` only from the provider of its requester and for a target of this provider, as
  protocol-07 §5.7 has them. Before, any peer could send a grant naming one of this hub's users as the target, which
  the KeyPackage consent gate then honoured. Every answer is unchanged (201 / 202), so none says what was recorded.
- `mimihubd`: a Commit that would seed a room's tree may not change what the hub holds for the room. Its GroupInfo's
  GroupContext must carry the room's policy (roles_list and base room policy), its operational policy, and its
  participant list as the hub's list after the Commit; otherwise it is refused and nothing changes. Before, a seed took
  the group's components as the room's state and cleared those the group lacked, so a lane room's creator could drop
  the deployment's role checks and external-Commit refusal by creating its group without them. The client lane's
  `createRoom` now answers the room's `creator_role` and `components` for the client to start its group with. The
  neutral lane profile's member role may now leave (its own change to 0, which RemoveSelf alone does not grant).
- `browser-js` now builds the library for wasm32-unknown-unknown: it also turns on getrandom's `js` feature, which the
  virtual clients' reuse guard needs in a browser. CI checks that build.
- openmls moves to its main branch as of 2026-11-18, the commit `Cargo.toml` pins. With `extensions-draft` (`mimihubd`), commit staging
  now enforces every AppDataUpdate list rule of draft-ietf-mls-extensions-10 §4.7: one Remove per component, no Remove
  together with an Update, and no Remove of a component with no data; Update, Remove and SelfRemove proposals are
  listed in ascending leaf order; and the component operation label is "MLS Component" (§4.1), which only
  SafeEncrypt/SafeDecrypt use and nothing here calls. The VC-01 cross-check reruns at the new commit with the same
  values.
- A script, `scripts/render_status_page.py`, renders a deployment's status page when the hub is deployed: the
  revision it runs and the one before, the changelog entries and commits between them, the drafts and per-section
  status from `docs/mimi/CONFORMANCE.md`, the divergences, the problem types, the deployment's own settings files, and
  the test vectors with their SHA-256 for download, plus the same facts as JSON. It reads only the checkout, which
  must be at the named revision with no local changes, and writes a static page with no script. `--self-test` runs
  in CI.
- `docs/reasons.toml`: why each refusal is given. One row per problem type, per refusal a protocol answer carries
  (`notAllowed`, `notAuthorized`, `noConsent`, ...) and per MLS check a client in a room reports, each naming the
  specification and section it rests on with that section's sentence quoted, or saying the behaviour is this code's
  own and naming the divergence. The status page renders it and fails when a problem type has no row.
- An example, `mimihubd/examples/probe_bodies.rs`, makes the bodies a peer probe sends to a live hub, fresh each run:
  a `SubmitMessageRequest` from a named sender, a KeyPackage for a named user, and the notify `FanoutMessage` carrying
  a Welcome that adds that KeyPackage's holder. Each is an openmls object encoded with the types the hub decodes.
- A room takes every message its members may send, however many arrive within the delivery lifetime. An accepted
  application message is no longer also queued under the room's own URI, a queue nothing read: it filled to its cap of
  256 within the delivery lifetime and then refused every sender in the room, though each member read their own queue.
  Fan-out alone queues the message, for each other local member and each other provider with a participant. A message
  that is empty or larger than one queued item is still refused (`notAllowed`) and reaches no one. A message whose
  fan-out fails on a store error is answered as the hub's own failure (500 `internal-error`, on the wire and on the
  client lane; `SubmitMessageResponse` has no code for it), never as accepted.
- A client lane (`MIMI_LANE_BIND_ADDR`, off by default): a separate TLS listener on which a provider's client-facing
  service acts for one of this hub's users at a time, by an RFC 9421 signature tagged `mimi-client-lane`. The user
  publishes and withdraws their KeyPackages, reads and acknowledges their queued Welcomes and messages, creates rooms
  hosted here, sends messages and sends updates to them. What a created room starts with (its room policy, the
  creator's role, whether it allows external Commits) is the deployment's, from `MIMI_LANE_ROOM_POLICY`, by default a
  neutral profile that refuses external Commits; the client names none of it. On the lane a user speaks only for themself: a leave removes
  only them, an external Commit joins only them, and a GroupInfo that seeds a room's tree is signed by them. On the
  provider path a peer no longer speaks for a user of this hub in a room change, even when its proof names this hub's
  domain: a leave removing one, an external Commit joining one, or a seeding GroupInfo signed by one is refused. A local extension, not a MIMI route (DIV-19).
- One local member whose queue refuses an item (full: 256 messages or 32 Welcomes, or the item out of bounds) no
  longer stops fan-out to the others: that member is skipped and logged, and every other local member still gets
  the Commit, Welcome, held proposal, application message or followed room's message. A member's items (a held
  proposal and the ones beside it) are queued all or none, so no member holds part of a bundle. Only a queue's refusal
  skips a member; any other store error still fails the fan-out. The fan-out log line counts the members skipped.
- `submitMessage` (`/mimi/pl/submitMessage/{roomId}`) takes a message only from a peer submitting as a user of a
  domain its proof authenticates: never as a user of this provider, and not as a third provider's user. A refused
  message is answered `notAllowed` and is neither stored nor fanned out.
- The JSON lane's deposits, `/mimi/v1/submitMessage?recipient=` and `/mimi/v1/welcome/ingest?recipient=`, take an
  item only for a user of a domain the peer's proof authenticates (403 otherwise). A user of this provider's queues are
  filled only by this hub's own fan-out and its operator.
- On the provider path a peer acts only for users of the provider its proof names: it publishes KeyPackages only for
  them (`/mimi/v1/keyMaterial/ingest?user=`), and pulls only what is queued for them (`/mimi/v1/welcome` and
  `/mimi/v1/message`). A user of this provider, by bare name or by URI, takes KeyPackages from no peer, and what is
  queued for one is read by no peer. The operator's loopback listener gains `operator/keyMaterial`,
  `operator/welcome` and `operator/message` for this provider's users; `examples/seed_table.sh` publishes there.
- mimihubd can export traces and metrics over OTLP/HTTP to an OpenTelemetry collector: per peer provider, how many
  requests each way, with what status or failure and how long they took. Built with the `otlp` feature (off in a source
  build, on in the release binary, .deb and container image) and on only when `MIMI_OTLP_ENDPOINT` names a collector, which must be
  `https` or loopback `http`. A record carries the route template, never a path value, user or room. Besides the
  outbound client, the exporter is the one connection the hub opens, and only to the operator's collector.
- Every refusal mimihubd answers with an HTTP error status carries an RFC 9457 problem body
  (`application/problem+json`) on each of its listeners: a type named by its anchor in `docs/problems.md` for each
  condition a peer can act on, and `http-error` for any other status. Error bodies were empty or text written for a
  log; the text is gone from the answers, and no problem body names a user, a client or a room.
- mimihubd keeps a room's ratchet tree once a Commit's bundle gives it one (a Full GroupInfo and a full ratchet tree),
  after checking who sent it; a tracked room's Commits are verified against the tree with openmls and refused when they
  do not apply, and its held proposals are queued in the group. The hub records which provider seeded each room and
  logs every Commit the tree refuses. The operator's listener gains `untrackRoom`. mimihubd depends on openmls with
  `extensions-draft`.
- For a tracked room, mimihubd authorizes each participant-list change for its proposer (room-policy-04 §8.1): the
  committer for a change carried by value, the leaving member for a held leave. One's own leave needs `canRemoveSelf`;
  any other change to one's own role is refused until `canChangeOwnRole` is built. A tracked room's policy and list are
  taken from its GroupContext when it is seeded, a Commit adding a first `roles_list` is refused (room-policy PR #52),
  and the operator's `roomPolicy`, `memberRole` and `addParticipant` answer 409 for it.
- mimi-core: `Capability::RemoveSelf` (`canRemoveSelf`, `0x0006`) and `RoomPolicy::authorize_self_removal`.
- mimihubd has an outbound client for requests to other providers: https only, to the peer's domain or
  a subdomain; the hub's certificate as the client certificate; every resolved address checked against the special
  ranges before connecting, and the connection made to that address. New settings `MIMI_OUTBOUND_ALLOW`,
  `MIMI_OUTBOUND_PROXY` and `MIMI_PEER_TRUST`. `MIMI_SERVER_CERT` needs the `clientAuth` extended key usage for it.
- mimihubd has an outbox for fan-out to other providers, delivered by a worker in order per room and provider, with
  retries and no expiry, and a peer directory lookup (`MIMI_PEERS` for a peer's base). The operator's listener gains
  `outbox` and `dropOutbox`. `MIMI_CLIENT_CERT` / `MIMI_CLIENT_KEY` set the outbound client certificate apart from the
  server's.
- mimihubd fans out what it accepts for a room it hosts to the other providers with a participant: Commits (to the
  participants before and after), the Welcome in a Commit's bundle (by the provider recorded for its KeyPackageRef, else
  the added user's), held leave proposals with their `moreProposals`, and application messages. Local members now get
  a room's Commits and held proposals in their queue too. mimi-core's `FanoutMessage` gains a constructor per kind.
- mimihubd forwards keyMaterial for another provider's user to that provider, for a room it hosts and from a
  participant who may add participants, and records each returned KeyPackage's provider for routing its Welcome.
  Any other such request is answered `noConsent`; a failing peer is `502`.
- mimihubd delivers what another hub fans out for a room it hosts to this provider's members of that room: a Welcome
  makes the users it names members here, and the Commits, proposals and application messages that follow are queued
  for them, each message once. A message for a room with no member here is answered `404` with the new problem
  `no-local-member`; `remote-room-not-delivered` (422) is retired.
- mimihubd signs every request it sends with the provider's DNS-published key when `MIMI_SIGNING_KEY` and
  `MIMI_SIGNING_SELECTOR` are set (RFC 9421, as draft-atwood-mimi-provider-auth §5 profiles it, with a nonce), and then
  presents a client certificate only when `MIMI_CLIENT_CERT` names one. Inbound, `From` is required on every peer
  request and must name a domain its proof authenticates; a signature's nonce is refused the second time within its
  window; the policy setting `require_nonce_on_key_material` refuses a signed keyMaterial request without one.
- A client can join a room by external Commit where the room allows it (protocol-07 §5.6): mimihubd keeps each
  tracked room's `mls_operational_policy` (mimi-core reads the whole component) and its last Full GroupInfo, serves
  `POST /groupInfo/{roomId}` (the answer encrypted to the requester and signed with the hub's own MLS key,
  `MIMI_HUB_MLS_KEY`), and accepts an external Commit from a joiner the room's roles admit (`canAddOwnClient`,
  `canOpenJoin`), never while proposals are held. A change to the operational policy needs
  `canChangeMlsOperationalPolicies`. The hub policy gains `external_commit_when_unset`. mimi-core reads an external
  Commit (`new_member_commit`, its `ExternalInit`) and gains the groupInfo wire types.
- For a tracked room, a change to the `roles_list` needs `canChangeRoleDefinitions` and a change to the
  `base_room_policy` `canChangeRoomMembershipStyle`, in the committer's role (room-policy-04 §8.6); until now any
  participant could make them.

## 0.1.0 - 2026-11-16

Implements draft-ietf-mimi-protocol-07, draft-ietf-mimi-content-10, draft-ietf-mimi-room-policy-04,
draft-ietf-mls-extensions-10 and draft-atwood-mimi-provider-auth-00, as 0.0.2 does. The minor version is for the API
change in mimi-core below.

### API change (mimi-core)
- Each accept-gate (`mimi_gate_keypackage`, `mimi_gate_welcome`, `mimi_gate_welcome_bare`, `mimi_gate_group_info`,
  `keypackage_ref`) takes the ciphersuites it accepts as a list, and so do the decoders that gate what they carry
  (`decode_consent_entry`, `KeyMaterialResponse::decode`, `HandshakeBundle::decode`). `default_mls_ciphersuites()` is
  every suite the crypto provider implements; a refusal names the accepted suites. `HAVEN_MLS_CIPHERSUITE_U16` is gone;
  `MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519` names 0x0001.

### The deployment's settings
- mimi-hubd reads a policy file named by `MIMI_POLICY` (`policy`): `mls_ciphersuites` (default: every implemented suite;
  the directory advertises exactly the list) and `identifier_discovery` (default `all`: every user the hub can answer
  for, one it has enrolled or holds an unexpired KeyPackage for; `enrolled` keeps it to enrolled users). A named file
  that cannot be read or is not a valid policy stops the start; the hub logs the policy it runs. A deployment that
  wants 0.0.2's behaviour sets `mls_ciphersuites = [0x0001]` and `identifier_discovery = "enrolled"`.
- `roomPolicy`, `memberRole` and `addParticipant` are the operator's: they are served only on a loopback listener of
  their own, `MIMI_ADMIN_BIND_ADDR` (`admin_bind_addr`), with no client certificate, and the peer listener answers 404
  for them. The hub does not start if that address is not loopback. Unset, there is no such listener.
  `examples/seed_table.sh` sets up its room through it, on the hub's host.

### Protocol
- `notify` refuses an application message, a Commit or a proposal for a room hosted on another hub with 422 and the
  RFC 9457 problem `remote-room-not-delivered`, instead of answering 201 for a message it does not deliver. A Welcome
  is still queued and answered 201. `docs/problems.md` names the problem types mimi-hubd answers with.
- A Commit's participant-list change is checked against the room's policy: every role it puts a user in must be one
  the policy defines. A ban into role 1 is refused unless the room's role list defines role 1 (room-policy #51); a list
  that names role 1 without defining it is still valid. Who made a role change is not checked yet (DIV-15).
- An update the room's policy refuses is answered `notAllowed` with the reason, no longer `invalidProposal` with an
  empty list: a role the policy does not define, a role list or base policy that does not validate, a base policy before
  any roles, or a role list beside a participant-list change. Malformed proposals stay `invalidProposal`. The recorded
  answer of vector `up-x6-base-room-policy-before-roles` is now `notAllowed`.
- The hub reads and keeps `room_metadata` (`0x0023`, protocol-07 §10) instead of refusing it: a room's name,
  descriptions, avatar, subject and mood are stored as the last accepted update sent them, within bounds.
- The directory's `unsupported` block no longer lists other ciphersuites, and says the GroupInfo join is not built yet.

### Operating the hub
- Every answer from mimi-hubd carries `Server: mimi-hubd/<version>`.
- Releases are signed: `SHA256SUMS` and a detached signature by the Haven Releases key on each release, signed tags,
  and the public key in `RELEASE-KEY.asc`. The README says how to verify one.

### Documentation
- `SECURITY-INVARIANTS.md` states the hub's own security properties and the code that holds each.
  `docs/mimi/CONFORMANCE.md` is this repository's own table, by draft section.
- DIVERGENCES lists only what is not built yet and where the drafts are open. DIV-2 is closed (a setting). The base
  policy's membership limits (`fixed_membership` growth, `max_clients`, `max_users`) are kept but not enforced on a
  Commit (DIV-15). `0xF7A0` is described as a compatibility carrier to be removed once clients send an AppDataUpdate.

### Tooling
- A joint vector set from the IETF 127 MIMI table, recorded against mimid and this hub
  (`tests/vectors/joint-ietf127-*.json`), with replay tests.

### Open divergences
DIV-1 (GroupInfo and external-commit join not built yet), DIV-3 (no assets or OHTTP), DIV-4 (identifierQuery answers a
single Handle or Nick query), DIV-5 (no relay to other providers), DIV-6 (client identity not bound to the channel),
DIV-8 (metadata-only abuse reports), DIV-9 (no franking), DIV-10 (no wire route for the operator's routes), DIV-11
(update fields read as opaque), DIV-12 (a Partial GroupInfo payload carries a length prefix), DIV-13 (an exhausted
client is answered partialSuccess), DIV-15 (two room-policy components are read; who made a role change is not checked),
DIV-16 (any client CA may name any provider domain), DIV-17 (content-10 against content-09 peers). See DIVERGENCES.md
for each.

## 0.0.2 - 2026-11-15

Implements draft-ietf-mimi-protocol-07, draft-ietf-mimi-content-10, draft-ietf-mimi-room-policy-04,
draft-ietf-mls-extensions-10 (AppDataUpdate, the app data dictionary, app components and safe AAD) and
draft-atwood-mimi-provider-auth-00 (DNS-published keys).

### Protocol
- The hub follows protocol-07: wire answers carry the protocol media type; `update` takes an `UpdateRequest` and answers
  with an `UpdateRoomResponse`; a Commit may carry a participant-list change, a room-policy change, or one of each, with
  Add and Remove proposals beside it, and a member may leave through proposals the next Commit includes by reference.
- A Commit's epoch is checked, and a Commit refused for its changes says which rule refused it.
- Participant-list updates apply in the room's own order (protocol-07 §7.5).
- Room policy is read from `roles_list` and `base_room_policy` AppDataUpdates (room-policy-04).
- `identifierQuery` answers with an `IdentifierResponse`: a handle search takes the whole handle URI
  (`mimi://<domain>/u/<name>` or `im:<name>@<domain>`), a nick search the bare name, and every miss is the same
  `notFound` with HTTP 200.
- `keyMaterial` serves a KeyPackage that meets the request's ciphersuites and capabilities; KeyPackages are published
  only for this hub's own users or by the provider that holds them.
- A notify is accepted only from the hub of its room; a fanned-out Welcome is queued for the local user it names.
- content-10 is read and written; `content_check` decodes another implementation's content documents and compares the
  re-encoding.

### Identity and URIs
- URIs are compared in their canonical form (RFC 3986 §6.2.2), and a path written as an IRI is mapped to its URI
  (RFC 3987 §3.1), so a name written raw and the same name percent-encoded are one user. A found user is answered with
  the name percent-encoded. An existing store is rewritten to this form once, at its next start.
- An authority outside ASCII is refused.

### Provider authentication
- A peer is authenticated by a client certificate that chains to the configured CA, or, with no certificate, by an
  RFC 9421 signature from a key its provider publishes in DNS (draft-atwood-mimi-provider-auth §5). One gate decides
  this for every route but the directory; a request with neither is answered 403. Peer keys are read from a file
  (`MIMI_PEER_KEYS`) the operator keeps current from DNS; this release does not query DNS itself.
- The fingerprint of each client CA is printed at startup.

### Operating the hub
- `mimi-hubd enroll` lets the operator enroll a handle for `identifierQuery` from the hub's host.
- An optional listener serves the directory and nothing else; an optional activity line logs each peer request's
  method, route template and status.
- The startup line names the version and the git commit it was built from.

### Tooling
- Protocol-07 test vectors another implementation can replay; `seed_fixtures` seeds a hub for a visiting
  implementation.
- Dependencies: openmls on a main revision (GREASE KeyPackages pass the gate), rusqlite 0.41, rustls 0.23.46,
  rustls-webpki 0.103.16 (RUSTSEC-2026-0382).

### Open divergences
DIV-1 (no external commits, by design), DIV-2 (one ciphersuite), DIV-3 (no assets or OHTTP), DIV-4 (identifierQuery
by opt-in only), DIV-5 (no relay to other providers), DIV-6 (client identity not bound to the channel), DIV-8
(metadata-only abuse reports), DIV-9 (no franking), DIV-10 (role checks on a Commit's sender), DIV-11 (update fields
read as opaque), DIV-12 (a Partial GroupInfo payload carries a length prefix), DIV-13 (an exhausted client is answered
partialSuccess), DIV-15 (two room-policy components are read; role 1 is named "banned"), DIV-16 (any client CA may name
any provider domain), DIV-17 (content-10 against content-09 peers). See DIVERGENCES.md for each.

## 0.0.1 - 2026-07-16

First release: the mimi-core library (protocol-06 wire codecs, consent, participant lists, room policy, content
codec) and the mimi-hubd reference hub over mutually authenticated TLS, with binaries, `.deb` packages and a container
image.
