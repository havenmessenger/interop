//! The hub's franking keys, and the franks it makes with them (protocol-07 §5.4.1.2).
//!
//! Two kinds of key, both read at start from one file (`MIMI_FRANKING_KEYS`) that only the hub's own account may read,
//! and never written to the store, a log or an answer:
//!
//! - **hub keys**, the HMAC keys of `server_frank`. Each takes effect on a date; a message is franked with the newest
//!   key in effect when the hub accepts it, and an abuse report about it is checked with the key that was in effect at
//!   its `accepted_timestamp`. A key stays in the file while reports about the messages it franked may still come.
//! - **signing keys**, Ed25519 seeds. Each is a franking agent: its public key and a Basic credential naming this hub
//!   (`mimi://<domain>`) make the `FrankingAgentData` a room's GroupContext carries. The last one listed is the one this
//!   hub publishes for new rooms; every one listed signs franks for the rooms that name it, so an older agent keeps
//!   working for its rooms until they move to a new group (the draft rotates a room's agent by ReInit).
//!
//! The file is TOML:
//!
//! ```toml
//! [[hub_key]]
//! id = "2027-01"
//! since = "2027-01-01"   # UTC date it takes effect
//! key = "<base64 of 32 random bytes>"
//!
//! [[signing_key]]
//! id = "2027-01"
//! seed = "<base64 of a 32-byte Ed25519 seed>"
//! ```
//!
//! Neither key decrypts anything: the hub still holds no message's content.

use std::fmt;
use std::path::Path;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use mimi_core::franking::{
    franking_integrity_tbs, server_franking_context, FrankingAgentData, FRANKING_AGENT,
    FRANKING_TAG_BYTES, FRANK_AAD, INTEGRITY_TBS_LABEL,
};
use mimi_core::protocol_wire::Frank;
use openmls::group::{GroupContext, PublicGroup};
use openmls::prelude::tls_codec::VLBytes;
use openmls::prelude::{BasicCredential, Ciphersuite, GroupId, SignatureScheme};
use serde::Deserialize;

/// One HMAC key of `server_frank`, and the time it takes effect.
struct HubKey {
    id: String,
    since_ms: u64,
    key: ring::hmac::Key,
}

/// One franking agent: its signing seed, and the `FrankingAgentData` it is named by.
struct Agent {
    id: String,
    seed: Vec<u8>,
    public_key: Vec<u8>,
    data: Vec<u8>,
}

/// The hub's franking keys. Its `Debug` names the keys by id and nothing else.
pub struct FrankingKeys {
    domain: String,
    /// In the order they take effect.
    hub_keys: Vec<HubKey>,
    /// In the order the file lists them; the last is the one published.
    agents: Vec<Agent>,
}

impl fmt::Debug for FrankingKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FrankingKeys")
            .field("domain", &self.domain)
            .field(
                "hub_keys",
                &self
                    .hub_keys
                    .iter()
                    .map(|k| (&k.id, k.since_ms))
                    .collect::<Vec<_>>(),
            )
            .field(
                "agents",
                &self.agents.iter().map(|a| &a.id).collect::<Vec<_>>(),
            )
            .finish()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyFile {
    #[serde(default)]
    hub_key: Vec<HubKeyEntry>,
    #[serde(default)]
    signing_key: Vec<SigningKeyEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HubKeyEntry {
    id: String,
    since: String,
    key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SigningKeyEntry {
    id: String,
    seed: String,
}

/// A room's franking agent, as this hub knows it: one of its own agents, and the room's ciphersuite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoomAgent {
    agent: usize,
    suite: u16,
}

/// Why a GroupContext may not name the franking agent it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentRefusal {
    /// The agent's key is not one of this hub's signing keys, or this hub franks nothing.
    NotOurs,
    /// The agent names one of this hub's keys under a credential that does not name this hub, which every receiver
    /// would refuse.
    WrongCredential,
    /// The room's ciphersuite does not sign with Ed25519, the only algorithm this hub's agents sign with.
    WrongSuite,
    /// The value does not decode as a `FrankingAgentData`.
    Malformed,
    /// The room names a franking agent and its `safe_aad` does not list `frank_aad`, so no message there can carry a
    /// franking tag.
    NoFrankAad,
}

impl AgentRefusal {
    pub fn why(self) -> &'static str {
        match self {
            Self::NotOurs => "the room names a franking agent that is not this hub's",
            Self::WrongCredential => {
                "the room's franking agent does not name this hub in its credential"
            }
            Self::WrongSuite => {
                "this hub's franking agents sign with Ed25519, and the room's ciphersuite does not"
            }
            Self::Malformed => "the room's franking_agent does not decode as a FrankingAgentData",
            Self::NoFrankAad => {
                "the room names a franking agent and its safe_aad does not list frank_aad"
            }
        }
    }
}

impl FrankingKeys {
    /// The keys in the file at `path`, for the hub of `domain`. Refused when the file can be read by anyone but its
    /// owner, does not parse, or holds no hub key or no signing key. No error carries a key or a line of the file.
    pub fn load(path: &Path, domain: &str) -> anyhow::Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(path)
                .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?
                .permissions()
                .mode();
            if mode & 0o077 != 0 {
                anyhow::bail!(
                    "{} can be read by others (mode {:o}); the franking keys must be readable by the hub alone (0600)",
                    path.display(),
                    mode & 0o777
                );
            }
        }
        let text = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
        Self::parse(&text, domain).map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))
    }

    /// The keys `text` holds, for the hub of `domain`.
    pub fn parse(text: &str, domain: &str) -> anyhow::Result<Self> {
        let file: KeyFile = toml::from_str(text).map_err(|e| {
            // The parser's own message quotes the line it stopped at, which may hold a key: name the line only.
            let line = e
                .span()
                .map(|span| text[..span.start.min(text.len())].lines().count().max(1));
            match line {
                Some(line) => anyhow::anyhow!("the franking key file does not parse (line {line})"),
                None => anyhow::anyhow!("the franking key file does not parse"),
            }
        })?;
        if file.hub_key.is_empty() || file.signing_key.is_empty() {
            anyhow::bail!("the franking key file needs at least one hub_key and one signing_key");
        }
        let mut hub_keys = Vec::new();
        for entry in file.hub_key {
            let bytes = key_bytes(&entry.key).ok_or_else(|| {
                anyhow::anyhow!("hub_key {}: key is not 32 bytes of base64", entry.id)
            })?;
            let since_ms = date_ms(&entry.since).ok_or_else(|| {
                anyhow::anyhow!("hub_key {}: since is not a YYYY-MM-DD date", entry.id)
            })?;
            if hub_keys
                .iter()
                .any(|k: &HubKey| k.id == entry.id || k.since_ms == since_ms)
            {
                anyhow::bail!(
                    "hub_key {}: another hub_key has its id or its date",
                    entry.id
                );
            }
            hub_keys.push(HubKey {
                id: entry.id,
                since_ms,
                key: ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &bytes),
            });
        }
        hub_keys.sort_by_key(|k| k.since_ms);
        let mut agents: Vec<Agent> = Vec::new();
        for entry in file.signing_key {
            let seed = key_bytes(&entry.seed).ok_or_else(|| {
                anyhow::anyhow!("signing_key {}: seed is not 32 bytes of base64", entry.id)
            })?;
            let pair = ring::signature::Ed25519KeyPair::from_seed_unchecked(&seed)
                .map_err(|_| anyhow::anyhow!("signing_key {}: the seed is not usable", entry.id))?;
            let public_key = ring::signature::KeyPair::public_key(&pair)
                .as_ref()
                .to_vec();
            if agents
                .iter()
                .any(|a| a.id == entry.id || a.public_key == public_key)
            {
                anyhow::bail!(
                    "signing_key {}: another signing_key has its id or its key",
                    entry.id
                );
            }
            let data = FrankingAgentData {
                franking_signature_key: VLBytes::new(public_key.clone()),
                credential: BasicCredential::new(format!("mimi://{domain}").into_bytes()).into(),
            }
            .encode()
            .map_err(|_| {
                anyhow::anyhow!(
                    "signing_key {}: FrankingAgentData does not encode",
                    entry.id
                )
            })?;
            agents.push(Agent {
                id: entry.id,
                seed: seed.to_vec(),
                public_key,
                data,
            });
        }
        Ok(Self {
            domain: domain.to_owned(),
            hub_keys,
            agents,
        })
    }

    /// The `FrankingAgentData` this hub publishes for rooms founded from now on, TLS-encoded.
    pub fn published_agent(&self) -> &[u8] {
        // `parse` refuses a file with no signing key.
        self.agents
            .last()
            .map_or(&[], |agent| agent.data.as_slice())
    }

    /// One line naming the keys by id, for the start log.
    pub fn summary(&self) -> String {
        let hub: Vec<&str> = self.hub_keys.iter().map(|k| k.id.as_str()).collect();
        let agents: Vec<&str> = self.agents.iter().map(|a| a.id.as_str()).collect();
        format!(
            "hub keys {}; franking agents {} (publishing {})",
            hub.join(", "),
            agents.join(", "),
            agents.last().copied().unwrap_or("none")
        )
    }

    /// The agent a room's `franking_agent` value names, when it is one of this hub's and the room can use it: its key
    /// is one of this hub's, its credential names this hub, and the room's ciphersuite (`suite`) signs with Ed25519.
    pub fn room_agent(&self, value: &[u8], suite: Ciphersuite) -> Result<RoomAgent, AgentRefusal> {
        let named = FrankingAgentData::decode(value).map_err(|_| AgentRefusal::Malformed)?;
        let agent = self
            .agents
            .iter()
            .position(|agent| agent.public_key == named.franking_signature_key.as_slice())
            .ok_or(AgentRefusal::NotOurs)?;
        if !crate::credential::names_hub(&named.credential, &self.domain) {
            return Err(AgentRefusal::WrongCredential);
        }
        if suite.signature_algorithm() != SignatureScheme::ED25519 {
            return Err(AgentRefusal::WrongSuite);
        }
        Ok(RoomAgent {
            agent,
            suite: u16::from(suite),
        })
    }

    /// The hub key in effect at `at_ms`: the newest whose date has come.
    fn hub_key_at(&self, at_ms: u64) -> Option<&HubKey> {
        self.hub_keys.iter().rev().find(|key| key.since_ms <= at_ms)
    }

    /// `server_frank = HMAC_SHA256(hub_key, franking_tag || context)` under `key`.
    fn server_frank(key: &HubKey, tag: &[u8; FRANKING_TAG_BYTES], context: &[u8]) -> [u8; 32] {
        let mut mac = ring::hmac::Context::with_key(&key.key);
        mac.update(tag);
        mac.update(context);
        let mut out = [0u8; 32];
        out.copy_from_slice(mac.sign().as_ref());
        out
    }

    /// The frank of a message carrying `tag`, sent by `sender_uri` in `room_uri` and accepted at `accepted_ms`, signed
    /// by the room's agent (§5.4.1.2). Refused when no hub key is in effect yet.
    pub fn frank(
        &self,
        room: RoomAgent,
        tag: &[u8; FRANKING_TAG_BYTES],
        sender_uri: &str,
        room_uri: &str,
        accepted_ms: u64,
    ) -> anyhow::Result<Frank> {
        let key = self
            .hub_key_at(accepted_ms)
            .ok_or_else(|| anyhow::anyhow!("no hub key is in effect yet"))?;
        let agent = self
            .agents
            .get(room.agent)
            .ok_or_else(|| anyhow::anyhow!("the room's agent is not in the keyring"))?;
        let context = server_franking_context(sender_uri, room_uri, accepted_ms)
            .map_err(|e| anyhow::anyhow!("ServerFrankingContext does not encode: {e}"))?;
        let server_frank = Self::server_frank(key, tag, &context);
        let tbs = franking_integrity_tbs(&server_frank, room.suite, &context);
        let signature =
            mimi_core::group_info_wire::sign_with_label(&agent.seed, INTEGRITY_TBS_LABEL, &tbs)
                .map_err(|e| anyhow::anyhow!("signing the frank: {e}"))?;
        Ok(Frank {
            server_frank,
            franking_signature_ciphersuite: room.suite,
            franking_integrity_signature: signature,
        })
    }

    /// Whether `frank` is one this hub made for a message carrying `tag`, from `sender_uri` in `room_uri`, accepted at
    /// `accepted_ms` (§5.9): its `server_frank` is the one the hub key in effect then gives, compared in constant time,
    /// and its signature verifies under one of this hub's agents.
    pub fn validates(
        &self,
        frank: &Frank,
        tag: &[u8; FRANKING_TAG_BYTES],
        sender_uri: &str,
        room_uri: &str,
        accepted_ms: u64,
    ) -> bool {
        let Some(key) = self.hub_key_at(accepted_ms) else {
            return false;
        };
        let Ok(context) = server_franking_context(sender_uri, room_uri, accepted_ms) else {
            return false;
        };
        // ring's verify compares the tag it computes with the one given in constant time.
        if ring::hmac::verify(
            &key.key,
            &[tag.as_slice(), &context].concat(),
            &frank.server_frank,
        )
        .is_err()
        {
            return false;
        }
        let tbs = franking_integrity_tbs(
            &frank.server_frank,
            frank.franking_signature_ciphersuite,
            &context,
        );
        self.agents.iter().any(|agent| {
            mimi_core::group_info_wire::verify_with_label(
                &agent.public_key,
                INTEGRITY_TBS_LABEL,
                &tbs,
                &frank.franking_integrity_signature,
            )
            .is_ok()
        })
    }
}

impl crate::Provider {
    /// Frank messages in the rooms that name one of `keys`' agents, and publish the newest agent on the client lane.
    pub fn with_franking(mut self, keys: std::sync::Arc<FrankingKeys>) -> Self {
        self.franking = Some(keys);
        self
    }

    /// The `FrankingAgentData` this hub publishes for new rooms, TLS-encoded, when it franks.
    pub fn published_franking_agent(&self) -> Option<&[u8]> {
        self.franking.as_deref().map(FrankingKeys::published_agent)
    }

    /// Whether a room whose GroupContext is `context` may name the franking agent it names: none at all, or one of this
    /// hub's that the room can use, with `frank_aad` in its `safe_aad`. A hub without franking keys refuses every agent:
    /// a room naming one would expect franks this hub never makes. A room's agent is set when the room's tree is seeded
    /// and never after: a Commit changing `franking_agent` is refused as a component this hub does not read, so a room
    /// moves to another agent only with a new group, as the draft has it (ReInit).
    pub(crate) fn check_franking_agent(
        &self,
        context: &GroupContext,
    ) -> Result<Option<RoomAgent>, AgentRefusal> {
        let Some(value) = crate::room_tree::app_data(context, FRANKING_AGENT) else {
            return Ok(None);
        };
        let keys = self.franking.as_deref().ok_or(AgentRefusal::NotOurs)?;
        let agent = keys.room_agent(value, context.ciphersuite())?;
        let lists_frank_aad =
            crate::room_tree::app_data(context, mimi_core::app_components::SAFE_AAD)
                .and_then(mimi_core::app_components::decode_component_ids)
                .is_some_and(|ids| ids.contains(&FRANK_AAD));
        if !lists_frank_aad {
            return Err(AgentRefusal::NoFrankAad);
        }
        Ok(Some(agent))
    }

    /// The agent `room_uri`'s messages are franked with: in a room whose tree the hub keeps, the agent its GroupContext
    /// names, when it is one of this hub's. `None` in a room that names none, a room whose tree the hub does not keep,
    /// and a room naming an agent the hub cannot frank with (one it took before it refused such rooms), where messages
    /// pass unfranked as before.
    pub(crate) fn room_franking(&self, room_uri: &str) -> anyhow::Result<Option<RoomAgent>> {
        if self.franking.is_none() {
            return Ok(None);
        }
        let Some(tracking) = self.store.room_tree(room_uri)? else {
            return Ok(None);
        };
        let groups = self.store.groups();
        let Some(group) = PublicGroup::load(&groups, &GroupId::from_slice(&tracking.group_id))
            .map_err(|error| anyhow::anyhow!("the room's group: {error:?}"))?
        else {
            anyhow::bail!("a tracked room with no stored group");
        };
        match self.check_franking_agent(group.group_context()) {
            Ok(agent) => Ok(agent),
            Err(why) => {
                eprintln!(
                    "[mimihubd] {room_uri}: messages pass unfranked: {}",
                    why.why()
                );
                Ok(None)
            }
        }
    }
}

/// 32 bytes from `text`'s base64.
fn key_bytes(text: &str) -> Option<[u8; 32]> {
    STANDARD.decode(text.trim()).ok()?.try_into().ok()
}

/// Milliseconds from the UNIX epoch to the start (00:00 UTC) of the date `YYYY-MM-DD`.
fn date_ms(text: &str) -> Option<u64> {
    let mut parts = text.split('-');
    let (year, month, day) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || year.len() != 4 || month.len() != 2 || day.len() != 2 {
        return None;
    }
    let (year, month, day): (i64, u32, u32) =
        (year.parse().ok()?, month.parse().ok()?, day.parse().ok()?);
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days_in_month = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if !(1..=12).contains(&month) || day == 0 || day > days_in_month[month as usize - 1] {
        return None;
    }
    // Days from 1970-01-01 (the civil-from-days inverse, in March-based years).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from(days).ok().map(|days| days * 86_400_000)
}

#[cfg(test)]
#[path = "franking_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "franking_room_tests.rs"]
mod room_tests;

#[cfg(test)]
#[path = "franking_vector_tests.rs"]
mod vector_tests;
