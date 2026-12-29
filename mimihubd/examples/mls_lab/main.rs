//! An MLS client for lab walks against a hub: the members of one room, each with its own keys and group state, making
//! the Commits and messages a walk submits through a provider's server. It reads one JSON request per line on stdin and
//! answers one JSON line on stdout, so a walk written in any language drives it as a child process.
//!
//! ```text
//! {"op":"create","room":"<room URI>","creator":"<user URI>","creator_role":2,"components":[{"id":1,"data":"<b64>"}],
//!  "group_id":"<b64>"}   -> {"ok":true,"group_id":"<b64>"}: the room URI's bytes unless the request gives an id
//! {"op":"add","by":"<user URI>","joiner":"<user URI>","role":3}   -> {"ok":true,"bytes":"<UpdateRequest, b64>",
//!                                                                     "commit":"<the Commit alone, b64>"}
//! {"op":"accepted","by":"<user URI>"}   the hub took by's pending Commit: merge it, and let its joiner join
//! {"op":"refused","by":"<user URI>"}    the hub refused it: clear it
//! {"op":"message","by":"<user URI>","text":"...","content":true}  -> {"ok":true,"bytes":"<MLSMessage, b64>"}
//! {"op":"key_package","user":"<user URI>"}                          -> {"ok":true,"bytes":"<KeyPackage, b64>"}
//! {"op":"km_request","by":"<user URI>","target":"<user URI>","room":"<room URI>"} -> a signed KeyMaterialRequest
//! {"op":"km_response","joiner":"<user URI>","response":"<b64>"}    the KeyPackage a keyMaterial answer gave, for an add
//! {"op":"join","user":"<user URI>","welcome":"<b64>","ratchet_tree_option":"<b64>"}
//!                                       join from a Welcome a member's provider delivered, with the tree its inbox gave
//! {"op":"receive","user":"<user URI>","message":"<MLSMessage, b64>"}  read what a member's provider delivered:
//!     an application message -> {"ok":true,"kind":"application","leaf":N,"sender":"...","text":"...","bytes":"<b64>",
//!                                 "content_type":"..."}
//!     a Commit               -> {"ok":true,"kind":"commit","epoch":N,"active":bool,"listed":[["<user URI>",role],...]}
//!     a Proposal             -> {"ok":true,"kind":"proposal"}: kept for the member's next Commit
//! {"op":"leave","by":"<user URI>"}   -> {"ok":true,"bytes":"<UpdateRequest, b64>","proposals":["<b64>",...]}
//! {"op":"commit_held","by":"<user URI>"}   -> {"ok":true,"bytes":"<UpdateRequest, b64>","commit":"<b64>","epoch":N}
//! {"op":"group_info_request","user":"<user URI>"}   -> {"ok":true,"bytes":"<GroupInfoRequest, b64>"}
//! {"op":"external_join","user":"<user URI>","room":"<room URI>","response":"<GroupInfoResponse, b64>","role":N}
//! {"op":"group_info_open","user":"<user URI>","room":"<room URI>","response":"<GroupInfoResponse, b64>"}
//!     -> {"ok":true,"group_info":..,"tree":..,"held":N,"hub_key":..,"own_tree":..|null,"matches_own_tree":bool|null}
//!     -> {"ok":true,"bytes":"<UpdateRequest, b64>","commit":"<b64>","epoch":N,"hub_key":"<b64>"}
//! ```
//!
//! A message with `"content": true` is sent as MIMI content (`content.rs`): one rendered text part, as a Détente fleet's
//! members write one; without it, as the text's bytes. A received message that is MIMI content with one text part is
//! answered with that part's text and `content_type`; any other is answered with its bytes read as UTF-8 and no
//! `content_type`. `bytes` is always the message as it came.
//!
//! `leave`, `commit_held` and `external_join` are in `ops.rs`: a member leaving by proposal, another member committing
//! what the room holds, and a user joining by external Commit from the room's GroupInfo (protocol-07 §3.5 and §5.6).
//! A `commit_held` or `external_join` is settled with `accepted` or `refused` as an `add` is.
//!
//! A `receive` takes another member's message in the member's group as RFC 9420 §6 says a client does. A Commit's
//! AppDataUpdates are resolved as the hub resolves them (the participant list's updates applied together, whole-value
//! components replaced, the `did_webvh_heads` record merged), its result merged, and the lab's list becomes the one the
//! group now holds. A member cannot read its own messages back: openmls keeps no key to open them, so the hub's echo of
//! one is refused by name, as is a message for a member with no group, another group's message, and a Welcome (read
//! with `join`).
//!
//! The lab keeps every member's keys and groups in memory only: a walk that receives keeps one `mls_lab` process for
//! its whole run.
//!
//! `mls_lab --did-webvh` gives every member a `did_webvh` credential (draft-atwood-mls-didwebvh-credential) in place of
//! a Basic one: a one-entry did:webvh log authorizing the member's MLS signature key and naming its user URI in
//! `alsoKnownAs`. Its leaves then list both `did_webvh` credential types and name the `did_webvh_heads` record in their
//! `app_components`; `create` adds `app_components` and a record holding the creator's head to the components it is
//! given; an `add` carries the record update with the joiner's head, or leaves it out with `"record": false`.
//!
//! `mls_lab --list-did-webvh` keeps Basic credentials but has every leaf list both `did_webvh` credential types and the
//! heads record beside Basic, as a client of another provider joining a room whose members carry `did_webvh` credentials
//! must (RFC 9420 §7.2). Listing a credential type claims the ability to validate it (RFC 9420 §5.3), so in every mode a
//! member verifies each `did_webvh` leaf it meets (`verify.rs`): every leaf of the tree it joins, and every leaf a Commit
//! adds or updates. One whose log does not verify, or does not authorize the leaf's key, is refused by name and the
//! member stays where it was.
//!
//! An `accepted` with `"remote": true` settles an add whose joiner is a member of another provider: it joins later, from
//! the Welcome its own provider delivers (`join`). The group carries its ratchet tree in the Welcome, so a joiner needs
//! nothing else.
//!
//! The room's group starts as the hub's `createRoom` answer says: its app data components, and a participant list
//! naming the creator in `creator_role`. An `add` is one Commit adding the joiner's client and the joiner to the
//! participant list together, sent with a Full GroupInfo and the full ratchet tree, as a room's first Commit must be to
//! give the hub its tree. A member who is not in the group yet joins from the Welcome of the Commit that added it. A
//! refused Commit's committer is dropped from the lab, since it applied its Commit before the hub answered.
//!
//! Wire formats (RFC 9420 §6): handshake messages go out as PublicMessage, so the hub can read a Commit's changes, and
//! application messages as PrivateMessage, which openmls's `create_message` always produces; a member takes either in.
//! The groups' policy is openmls's `MIXED_PLAINTEXT_WIRE_FORMAT_POLICY` for that reason.

use std::collections::HashMap;
use std::io::{BufRead, Write};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use mimi_core::app_data::{resolve_component, ComponentChange};
use mimi_core::participant_list::{
    decode_participant_list_data, encode_participant_list_data, encode_participant_list_update,
    ParticipantListData, ParticipantListUpdate, UserRolePair,
};
use mimi_core::protocol_wire::{GroupInfoOption, GroupInfoRepresentation, HandshakeBundle};
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::random::OpenMlsRand;
use openmls_traits::signatures::{Signer, SignerError};
use openmls_traits::OpenMlsProvider;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const SUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
/// The participant list's app data component (protocol-07 §7.5).
const PARTICIPANT_LIST_COMPONENT: u16 = 0x0022;
/// The `app_components` component (mls-extensions §7.5): the components a group's members implement.
const APP_COMPONENTS: u16 = 0x0001;
/// The `safe_aad` component (mls-extensions §5): the components a member protects as safe AAD.
const SAFE_AAD: u16 = 0x0002;
/// The credential types a `did_webvh` credential is read under, the hub's defaults: every lab client that lists the
/// credential lists both, and a lab `did_webvh` member carries the first.
const DID_WEBVH_TYPES: [u16; 2] = [0x0008, 0xF013];
/// The component of the `did_webvh_heads` record, the hub's default.
const DID_WEBVH_HEADS: u16 = 0xF013;

/// Whether `credential` is a `did_webvh` credential, under either type.
fn is_did_webvh(credential: &Credential) -> bool {
    matches!(credential.credential_type(), CredentialType::Other(code) if DID_WEBVH_TYPES.contains(&code))
}

/// An `app_components` value naming `ids`: `ComponentID component_ids<V>`.
fn app_components(ids: &[u16]) -> Vec<u8> {
    mimi_core::app_components::encode_component_ids(ids)
}

/// The MIMI room components a lab client's leaf supports: the participant list, the room metadata, the operational
/// policy, the roles list and the base room policy (mls-extensions §5: a member's leaf lists every component its group
/// requires), and the heads record for a client that lists the `did_webvh` credential type.
fn supported_components(lists_did_webvh: bool) -> Vec<u16> {
    let mut ids = vec![0x0022, 0x0023, 0x0024, 0x0025, 0x0027];
    if lists_did_webvh {
        ids.push(DID_WEBVH_HEADS);
    }
    ids
}

/// The leaf extensions of a lab client's leaf: an app data dictionary whose `app_components` lists what it supports.
fn leaf_extensions(lists_did_webvh: bool) -> Result<Extensions<LeafNode>, String> {
    leaf_extensions_with(lists_did_webvh, &[], &[])
}

/// [`leaf_extensions`] that also lists `more` in `app_components` and, when `safe_aad` names any, carries a `safe_aad`
/// entry naming them: a leaf that meets a room requiring components the lab does not keep state for itself.
fn leaf_extensions_with(
    lists_did_webvh: bool,
    more: &[u16],
    safe_aad: &[u16],
) -> Result<Extensions<LeafNode>, String> {
    let mut ids = supported_components(lists_did_webvh);
    for id in more {
        if *id != APP_COMPONENTS && !ids.contains(id) {
            ids.push(*id);
        }
    }
    ids.sort_unstable();
    let mut dictionary = AppDataDictionary::new();
    let _ = dictionary.insert(APP_COMPONENTS, app_components(&ids));
    if !safe_aad.is_empty() {
        let _ = dictionary.insert(SAFE_AAD, app_components(safe_aad));
    }
    Extensions::single(Extension::AppDataDictionary(
        AppDataDictionaryExtension::new(dictionary),
    ))
    .map_err(|e| format!("{e:?}"))
}

/// A `did_webvh` credential for `uri` authorizing `signature_key`: a one-entry log at the URI's host, its path the URI's
/// last segment, written under an update key derived from the URI.
fn did_webvh_credential(uri: &str, signature_key: &[u8]) -> Result<Credential, String> {
    use mls_didwebvh::controller::{DidLog, Parameters, UpdateKey};
    let rest = uri.strip_prefix("mimi://").ok_or("not a mimi: URI")?;
    let host = rest.split('/').next().unwrap_or_default();
    let path = rest.rsplit('/').next().unwrap_or_default();
    let key = UpdateKey::from_seed(&Sha256::digest(uri.as_bytes()).into());
    let device: mls_didwebvh::PublicKey = signature_key
        .try_into()
        .map_err(|_| "an Ed25519 signature key")?;
    let log = DidLog::create_also_known_as(
        host,
        path,
        "2026-11-26T10:00:00Z",
        &Parameters {
            update_keys: Some(vec![key.multikey()]),
            next_key_hashes: None,
        },
        &key,
        &[device],
        &[uri.to_string()],
    )
    .map_err(|e| format!("{e}"))?;
    let credential = log.credential().map_err(|e| format!("{e}"))?;
    Ok(Credential::new(
        CredentialType::Other(DID_WEBVH_TYPES[0]),
        credential.encode().map_err(|e| format!("{e}"))?,
    ))
}

/// The head a `did_webvh` credential's log verifies to, as the record holds it; `None` for any other credential.
fn head_of(credential: &Credential) -> Result<Option<mls_didwebvh::DidWebvhHead>, String> {
    if !is_did_webvh(credential) {
        return Ok(None);
    }
    let decoded = mls_didwebvh::DidWebvhCredential::decode(credential.serialized_content())
        .map_err(|e| format!("{e}"))?;
    let log = mls_didwebvh::verify_credential(&decoded).map_err(|e| format!("{e:?}"))?;
    Ok(Some(mls_didwebvh::DidWebvhHead::from_log(&log)))
}

struct KeySigner(Vec<u8>);

impl Signer for KeySigner {
    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        OpenMlsRustCrypto::default()
            .crypto()
            .sign(SignatureScheme::ED25519, payload, &self.0)
            .map_err(|_| SignerError::SigningError)
    }
    fn signature_scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

/// One member's client: its keys, its credential naming the user URI, and its group once it is in one.
struct Member {
    provider: OpenMlsRustCrypto,
    signer: KeySigner,
    credential: CredentialWithKey,
    group: Option<MlsGroup>,
    /// This member's Commit the hub has not answered yet.
    pending: Option<Pending>,
    /// Whether its leaves list the `did_webvh` credential type: a `did_webvh` member, or `--list-did-webvh`.
    lists_did_webvh: bool,
    /// The HPKE key pair of this member's last GroupInfoRequest, to open the answer with.
    group_info_key: Option<openmls_traits::types::HpkeKeyPair>,
}

/// A member's Commit the hub has not answered yet. The committer's group already holds it.
enum Pending {
    /// An add: the Welcome, the joiner, its role and the record after it.
    Add(Welcome, String, u32, Option<mls_didwebvh::DidWebvhHeads>),
    /// A Commit of held proposals, or an external join: once accepted, the lab's list and record are the group's.
    Commit,
}

impl Member {
    fn new(uri: &str, did_webvh: bool, lists_did_webvh: bool) -> Result<Self, String> {
        let provider = OpenMlsRustCrypto::default();
        let (private, public) = provider
            .crypto()
            .signature_key_gen(SignatureScheme::ED25519)
            .map_err(|e| format!("{e:?}"))?;
        let credential = if did_webvh {
            did_webvh_credential(uri, &public)?
        } else {
            BasicCredential::new(uri.as_bytes().to_vec()).into()
        };
        Ok(Self {
            provider,
            signer: KeySigner(private),
            credential: CredentialWithKey {
                credential,
                signature_key: SignaturePublicKey::from(public),
            },
            group: None,
            pending: None,
            lists_did_webvh: did_webvh || lists_did_webvh,
            group_info_key: None,
        })
    }

    fn key_package(&self, more: &[u16], safe_aad: &[u16]) -> Result<KeyPackage, String> {
        let builder = KeyPackage::builder()
            .leaf_node_capabilities(capabilities(self.lists_did_webvh))
            .leaf_node_extensions(leaf_extensions_with(self.lists_did_webvh, more, safe_aad)?);
        Ok(builder
            .build(SUITE, &self.provider, &self.signer, self.credential.clone())
            .map_err(|e| format!("{e:?}"))?
            .key_package()
            .clone())
    }
}

/// What every leaf advertises: the suite, the app data dictionary and AppDataUpdate, Basic credentials, and the
/// `did_webvh` credential types too for a client that lists them.
fn capabilities(lists_did_webvh: bool) -> Capabilities {
    let types = [
        CredentialType::Basic,
        CredentialType::Other(DID_WEBVH_TYPES[0]),
        CredentialType::Other(DID_WEBVH_TYPES[1]),
    ];
    Capabilities::new(
        None,
        Some(&[SUITE]),
        Some(&[ExtensionType::AppDataDictionary]),
        Some(&[ProposalType::AppDataUpdate]),
        Some(if lists_did_webvh {
            &types[..]
        } else {
            &types[..1]
        }),
    )
}

pub(crate) fn list(pairs: &[(String, u32)]) -> Result<Vec<u8>, String> {
    encode_participant_list_data(&ParticipantListData {
        participants: pairs
            .iter()
            .map(|(user, role)| UserRolePair {
                user_uri: user.clone(),
                role_index: *role,
            })
            .collect(),
    })
    .map_err(|e| format!("{e:?}"))
}

/// The lab's members, and the participant list as the room's group holds it.
struct Lab {
    members: HashMap<String, Member>,
    listed: Vec<(String, u32)>,
    /// KeyPackages a keyMaterial answer gave, by the user they are for, for that user's add.
    fetched: HashMap<String, KeyPackage>,
    /// Whether members carry `did_webvh` credentials (`--did-webvh`).
    did_webvh: bool,
    /// Whether Basic members list the `did_webvh` credential type (`--list-did-webvh`).
    list_did_webvh: bool,
    /// The room's `did_webvh_heads` record, as its group holds it (did_webvh mode).
    heads: mls_didwebvh::DidWebvhHeads,
}

impl Lab {
    fn new(did_webvh: bool) -> Self {
        Self {
            members: HashMap::new(),
            listed: Vec::new(),
            fetched: HashMap::new(),
            did_webvh,
            list_did_webvh: false,
            heads: mls_didwebvh::DidWebvhHeads::new(),
        }
    }

    /// A lab whose Basic members list the `did_webvh` credential type (`--list-did-webvh`).
    fn listing_did_webvh() -> Self {
        Self {
            list_did_webvh: true,
            ..Self::new(false)
        }
    }

    /// One request line in, one answer out.
    fn answer(&mut self, line: &str) -> Value {
        match serde_json::from_str::<Value>(line) {
            Ok(request) => match request["op"].as_str() {
                Some("create") => self.create(&request),
                Some("add") => self.add(&request),
                Some("accepted") => self.accepted(&request),
                Some("refused") => self.refused(&request),
                Some("message") => self.message(&request),
                Some("key_package") => self.key_package(&request),
                Some("km_request") => self.km_request(&request),
                Some("km_response") => self.km_response(&request),
                Some("join") => self.join(&request),
                Some("receive") => self.receive(&request),
                Some("leave") => self.leave(&request),
                Some("commit_held") => self.commit_held(&request),
                Some("remove") => self.remove(&request),
                Some("group_info_request") => self.group_info_request(&request),
                Some("external_join") => self.external_join(&request),
                Some("group_info_open") => self.group_info_open(&request),
                other => Err(format!("unknown op {other:?}")),
            },
            Err(error) => Err(error.to_string()),
        }
        .unwrap_or_else(|error| json!({"ok": false, "error": error}))
    }

    fn member(&mut self, uri: &str) -> Result<&mut Member, String> {
        if !self.members.contains_key(uri) {
            self.members.insert(
                uri.to_string(),
                Member::new(uri, self.did_webvh, self.list_did_webvh)?,
            );
        }
        self.members
            .get_mut(uri)
            .ok_or_else(|| "no member".to_string())
    }

    fn create(&mut self, request: &Value) -> Result<Value, String> {
        let room = text(request, "room")?;
        let creator = text(request, "creator")?;
        let role = u32::try_from(request["creator_role"].as_u64().ok_or("creator_role")?)
            .map_err(|e| e.to_string())?;
        let mut dictionary = AppDataDictionary::new();
        for component in request["components"].as_array().ok_or("components")? {
            let id = u16::try_from(component["id"].as_u64().ok_or("component id")?)
                .map_err(|e| e.to_string())?;
            let data = STANDARD
                .decode(component["data"].as_str().ok_or("component data")?)
                .map_err(|e| e.to_string())?;
            let _ = dictionary.insert(id, data);
        }
        self.listed = vec![(creator.clone(), role)];
        let _ = dictionary.insert(PARTICIPANT_LIST_COMPONENT, list(&self.listed)?);
        let did_webvh = self.did_webvh;
        if did_webvh {
            let head = head_of(&self.member(&creator)?.credential.credential)?.ok_or("no head")?;
            self.heads = mls_didwebvh::DidWebvhHeads::new();
            self.heads.insert(head);
            let _ = dictionary.insert(
                DID_WEBVH_HEADS,
                self.heads.encode().map_err(|e| format!("{e}"))?,
            );
        }
        // `app_components` names every component the GroupContext holds state for (mls-extensions §5), those createRoom
        // answered and those added here.
        let held: Vec<u16> = dictionary
            .entries()
            .map(|entry| entry.id())
            .filter(|id| *id != APP_COMPONENTS)
            .collect();
        // A creator that lists did_webvh names the record too, so the room can take a did_webvh member: an add cannot
        // change app_components, and a group with did_webvh members must name did_webvh_heads there.
        let mut held = held;
        if self.list_did_webvh && !held.contains(&DID_WEBVH_HEADS) {
            held.push(DID_WEBVH_HEADS);
            held.sort_unstable();
        }
        let _ = dictionary.insert(APP_COMPONENTS, app_components(&held));
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(SUITE)
            .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
            .use_ratchet_tree_extension(true)
            .capabilities(capabilities(did_webvh || self.list_did_webvh))
            .with_leaf_node_extensions(leaf_extensions(did_webvh || self.list_did_webvh)?)
            .map_err(|e| format!("{e:?}"))?
            .with_group_context_extensions(
                Extensions::single(Extension::AppDataDictionary(
                    AppDataDictionaryExtension::new(dictionary),
                ))
                .map_err(|e| format!("{e:?}"))?,
            )
            .build();
        // The group's id is the creator's choice; a provider may make it anything (opaque bytes, say), so a walk can
        // give one in place of the room URI's bytes.
        let group_id = match request.get("group_id") {
            Some(id) => STANDARD
                .decode(id.as_str().ok_or("group_id")?)
                .map_err(|e| e.to_string())?,
            None => room.as_bytes().to_vec(),
        };
        let member = self.member(&creator)?;
        let group = MlsGroup::new_with_group_id(
            &member.provider,
            &member.signer,
            &config,
            GroupId::from_slice(&group_id),
            member.credential.clone(),
        )
        .map_err(|e| format!("{e:?}"))?;
        member.group = Some(group);
        Ok(json!({"ok": true, "group_id": STANDARD.encode(&group_id)}))
    }

    fn add(&mut self, request: &Value) -> Result<Value, String> {
        let by = text(request, "by")?;
        let joiner = text(request, "joiner")?;
        let role =
            u32::try_from(request["role"].as_u64().ok_or("role")?).map_err(|e| e.to_string())?;
        let key_package = match self.fetched.remove(&joiner) {
            Some(fetched) => fetched,
            None => self.member(&joiner)?.key_package(&[], &[])?,
        };
        // The record after the add: the joiner's head beside the members', unless the request leaves it out.
        let record = match head_of(key_package.leaf_node().credential())? {
            Some(head) if request["record"].as_bool() != Some(false) => {
                let mut after = self.heads.clone();
                after.insert(head);
                Some(after)
            }
            _ => None,
        };
        let mut after = self.listed.clone();
        after.push((joiner.clone(), role));
        let list_after = list(&after)?;
        let update = encode_participant_list_update(&ParticipantListUpdate {
            added_participants: vec![UserRolePair {
                user_uri: joiner.clone(),
                role_index: role,
            }],
            ..ParticipantListUpdate::default()
        })
        .map_err(|e| format!("{e:?}"))?;
        let member = self.member(&by)?;
        let group = member.group.as_mut().ok_or("not in the group")?;
        let record_bytes = record
            .as_ref()
            .map(|record| record.encode().map_err(|e| format!("{e}")))
            .transpose()?;
        let mut proposals = vec![Proposal::AppDataUpdate(Box::new(
            AppDataUpdateProposal::update(PARTICIPANT_LIST_COMPONENT, update),
        ))];
        if let Some(bytes) = &record_bytes {
            proposals.push(Proposal::AppDataUpdate(Box::new(
                AppDataUpdateProposal::update(DID_WEBVH_HEADS, bytes.clone()),
            )));
        }
        let mut stage = group
            .commit_builder()
            .propose_adds([key_package])
            .add_proposals(proposals)
            .load_psks(member.provider.storage())
            .map_err(|e| format!("{e:?}"))?;
        let mut updater = stage.app_data_dictionary_updater();
        updater.set(openmls::component::ComponentData::from_parts(
            PARTICIPANT_LIST_COMPONENT,
            list_after.into(),
        ));
        if let Some(bytes) = record_bytes {
            updater.set(openmls::component::ComponentData::from_parts(
                DID_WEBVH_HEADS,
                bytes.into(),
            ));
        }
        stage.with_app_data_dictionary_updates(updater.changes());
        let (commit, welcome, _) = stage
            .build(
                member.provider.rand(),
                member.provider.crypto(),
                &member.signer,
                |_| true,
            )
            .map_err(|e| format!("{e:?}"))?
            .stage_commit(&member.provider)
            .map_err(|e| format!("{e:?}"))?
            .into_contents();
        let welcome = welcome.ok_or("an add has a Welcome")?;
        group
            .merge_pending_commit(&member.provider)
            .map_err(|e| format!("{e:?}"))?;
        let bundle = commit_bundle(
            group,
            &member.provider,
            &member.signer,
            &commit,
            Some(&welcome),
        )?;
        member.pending = Some(Pending::Add(welcome, joiner, role, record));
        Ok(
            json!({"ok": true, "bytes": STANDARD.encode(bundle), "commit": STANDARD.encode(
                commit.tls_serialize_detached().map_err(|e| format!("{e:?}"))?
            )}),
        )
    }

    /// The hub took `by`'s Commit: its group is already at the new epoch; the joiner joins from the Welcome.
    fn accepted(&mut self, request: &Value) -> Result<Value, String> {
        let by = text(request, "by")?;
        let member = self.member(&by)?;
        let (welcome, joiner, role, record) = match member.pending.take() {
            Some(Pending::Add(welcome, joiner, role, record)) => (welcome, joiner, role, record),
            Some(Pending::Commit) => {
                let group = member.group.as_ref().ok_or("not in the group")?;
                let (listed, heads) = (listed_in(group)?, heads_in(group)?);
                self.listed = listed;
                if let Some(heads) = heads {
                    self.heads = heads;
                }
                return Ok(json!({"ok": true, "listed": self.listed.len()}));
            }
            None => return Err("nothing pending".into()),
        };
        let tree = member
            .group
            .as_ref()
            .ok_or("not in the group")?
            .export_ratchet_tree();
        if let Some(record) = record {
            self.heads = record;
        }
        if request["remote"].as_bool() == Some(true) {
            self.listed.push((joiner, role));
            return Ok(json!({"ok": true, "listed": self.listed.len()}));
        }
        let joining = self.member(&joiner)?;
        let group = StagedWelcome::new_from_welcome(
            &joining.provider,
            &MlsGroupJoinConfig::builder()
                .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
                .build(),
            welcome,
            Some(tree.into()),
        )
        .map_err(|e| format!("{e:?}"))?
        .into_group(&joining.provider)
        .map_err(|e| format!("{e:?}"))?;
        verify::every_leaf(&group)?;
        joining.group = Some(group);
        self.listed.push((joiner, role));
        Ok(json!({"ok": true, "listed": self.listed.len()}))
    }

    fn refused(&mut self, request: &Value) -> Result<Value, String> {
        let by = text(request, "by")?;
        let member = self.member(&by)?;
        // The committer applied its Commit to read the GroupInfo after it; the hub did not, so that group is ahead of
        // the room's and is dropped.
        member.pending = None;
        member.group = None;
        Ok(
            json!({"ok": true, "note": "the committer's group is dropped: it moved on without the hub"}),
        )
    }

    /// A KeyPackage for `user`, its private keys kept here for the join, to publish through its provider. `components`
    /// and `safe_aad` (component ids, optional) are listed in its leaf as well.
    fn key_package(&mut self, request: &Value) -> Result<Value, String> {
        let user = text(request, "user")?;
        let more = component_ids(request, "components")?;
        let safe_aad = component_ids(request, "safe_aad")?;
        let key_package = self.member(&user)?.key_package(&more, &safe_aad)?;
        Ok(json!({"ok": true, "bytes": STANDARD.encode(
            key_package.tls_serialize_detached().map_err(|e| format!("{e:?}"))?
        )}))
    }

    /// `by`'s keyMaterial request for `target` in `room` (protocol-07 §5.2), signed with `by`'s MLS key.
    fn km_request(&mut self, request: &Value) -> Result<Value, String> {
        let by = text(request, "by")?;
        let target = text(request, "target")?;
        let room = text(request, "room")?;
        let member = self.member(&by)?;
        let mut km = mimi_core::protocol_wire::KeyMaterialRequest::minimal(&by, &target)
            .map_err(|e| format!("{e:?}"))?;
        km.room_id = mimi_core::protocol_wire::IdentifierUri(room);
        km.requester_signature_key = member.credential.signature_key.clone();
        km.requester_credential = member.credential.credential.clone();
        km.sign(&member.signer).map_err(|e| format!("{e:?}"))?;
        Ok(
            json!({"ok": true, "bytes": STANDARD.encode(km.encode().map_err(|e| format!("{e:?}"))?)}),
        )
    }

    /// Read a keyMaterial answer: keep the KeyPackage it gave for `joiner`'s add.
    fn km_response(&mut self, request: &Value) -> Result<Value, String> {
        let joiner = text(request, "joiner")?;
        let bytes = STANDARD
            .decode(text(request, "response")?)
            .map_err(|e| e.to_string())?;
        let response = mimi_core::protocol_wire::KeyMaterialResponse::decode(&bytes, &[0x0001])
            .map_err(|e| format!("{e:?}"))?;
        let key_package = match response {
            mimi_core::protocol_wire::KeyMaterialResponse::Success { key_package, .. } => {
                key_package
            }
            // A provider may name the client by its own URI, which decodes to `Clients`: take the first
            // client that answered success with a KeyPackage.
            mimi_core::protocol_wire::KeyMaterialResponse::Clients { ref clients, .. } => {
                match clients.iter().find(|c| {
                    c.status == mimi_core::protocol_wire::KeyMaterialClientCode::Success
                        && c.key_package.is_some()
                }) {
                    Some(client) => client.key_package.clone().unwrap_or_default(),
                    None => return Err(format!("no KeyPackage: {response:?}")),
                }
            }
            other => return Err(format!("no KeyPackage: {other:?}")),
        };
        let key_package_in = KeyPackageIn::tls_deserialize_exact(key_package.as_slice())
            .map_err(|e| format!("{e:?}"))?;
        let validated = key_package_in
            .validate(
                OpenMlsRustCrypto::default().crypto(),
                ProtocolVersion::Mls10,
            )
            .map_err(|e| format!("{e:?}"))?;
        self.fetched.insert(joiner, validated);
        Ok(json!({"ok": true}))
    }

    /// `user` joins from a Welcome its provider delivered (bare, or as an MLSMessage).
    fn join(&mut self, request: &Value) -> Result<Value, String> {
        let user = text(request, "user")?;
        let bytes = STANDARD
            .decode(text(request, "welcome")?)
            .map_err(|e| e.to_string())?;
        let welcome = match MlsMessageIn::tls_deserialize_exact(bytes.as_slice()) {
            Ok(message) => match message.extract() {
                MlsMessageBodyIn::Welcome(welcome) => welcome,
                _ => return Err("not a Welcome".into()),
            },
            Err(_) => {
                Welcome::tls_deserialize_exact(bytes.as_slice()).map_err(|e| format!("{e:?}"))?
            }
        };
        // A hub's inbox gives a Welcome's `RatchetTreeOption` beside it: a full tree (representation 1) is joined with.
        let tree = match request.get("ratchet_tree_option").and_then(Value::as_str) {
            Some(option) => {
                let option = STANDARD.decode(option).map_err(|e| e.to_string())?;
                match option.split_first() {
                    Some((1, tree)) => Some(
                        RatchetTreeIn::tls_deserialize_exact(tree)
                            .map_err(|e| format!("the ratchet tree: {e:?}"))?,
                    ),
                    _ => None,
                }
            }
            None => None,
        };
        let joining = self.member(&user)?;
        let group = StagedWelcome::new_from_welcome(
            &joining.provider,
            &MlsGroupJoinConfig::builder()
                .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
                .build(),
            welcome,
            tree,
        )
        .map_err(|e| format!("{e:?}"))?
        .into_group(&joining.provider)
        .map_err(|e| format!("{e:?}"))?;
        verify::every_leaf(&group)?;
        let epoch = group.epoch().as_u64();
        // The list a joiner's next Commit changes is the one the group it joined holds.
        let listed = listed_in(&group)?;
        joining.group = Some(group);
        self.listed = listed;
        Ok(json!({"ok": true, "epoch": epoch}))
    }

    fn message(&mut self, request: &Value) -> Result<Value, String> {
        let by = text(request, "by")?;
        let body = text(request, "text")?;
        let member = self.member(&by)?;
        let body = if request["content"].as_bool() == Some(true) {
            let salt = member
                .provider
                .rand()
                .random_array()
                .map_err(|e| format!("{e:?}"))?;
            content::encode(&body, salt)?
        } else {
            body.into_bytes()
        };
        let group = member.group.as_mut().ok_or("not in the group")?;
        let message = group
            .create_message(&member.provider, &member.signer, &body)
            .map_err(|e| format!("{e:?}"))?;
        Ok(
            json!({"ok": true, "bytes": STANDARD.encode(message.tls_serialize_detached().map_err(|e| format!("{e:?}"))?)}),
        )
    }
}

fn text(request: &Value, field: &str) -> Result<String, String> {
    request[field]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| format!("{field} missing"))
}

/// The `did_webvh_heads` record after a Commit's updates to it: each update's heads merged into the record before it.
/// The record is never removed. The hub resolves it the same way.
fn resolve_heads(
    before: Option<&[u8]>,
    changes: &[ComponentChange<'_>],
) -> Result<Vec<u8>, String> {
    let mut record = match before {
        Some(bytes) => mls_didwebvh::DidWebvhHeads::decode(bytes).map_err(|e| format!("{e}"))?,
        None => mls_didwebvh::DidWebvhHeads::new(),
    };
    for change in changes {
        let ComponentChange::Update(update) = change else {
            return Err("the did_webvh_heads record is never removed".into());
        };
        let update = mls_didwebvh::DidWebvhHeads::decode(update).map_err(|e| format!("{e}"))?;
        for head in update.heads() {
            record.insert(head.clone());
        }
    }
    record.encode().map_err(|e| format!("{e}"))
}

/// The component ids `request` names under `field`: none when it names none, refused when one is not a u16.
fn component_ids(request: &Value, field: &str) -> Result<Vec<u16>, String> {
    match request.get(field) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(ids)) => ids
            .iter()
            .map(|id| {
                id.as_u64()
                    .and_then(|id| u16::try_from(id).ok())
                    .ok_or_else(|| format!("{field}: {id} is not a component id"))
            })
            .collect(),
        Some(other) => Err(format!("{field}: {other} is not a list of component ids")),
    }
}

/// The participant list a group holds, as (user URI, role) pairs.
fn listed_in(group: &MlsGroup) -> Result<Vec<(String, u32)>, String> {
    let Some(bytes) = group
        .extensions()
        .app_data_dictionary()
        .and_then(|extension| extension.dictionary().get(&PARTICIPANT_LIST_COMPONENT))
    else {
        return Ok(Vec::new());
    };
    Ok(decode_participant_list_data(bytes)
        .map_err(|e| format!("{e:?}"))?
        .participants
        .into_iter()
        .map(|pair| (pair.user_uri, pair.role_index))
        .collect())
}

/// The `did_webvh_heads` record a group holds, if it holds one.
fn heads_in(group: &MlsGroup) -> Result<Option<mls_didwebvh::DidWebvhHeads>, String> {
    group
        .extensions()
        .app_data_dictionary()
        .and_then(|extension| extension.dictionary().get(&DID_WEBVH_HEADS))
        .map(mls_didwebvh::DidWebvhHeads::decode)
        .transpose()
        .map_err(|e| format!("{e}"))
}

/// Set in `updater` the value each component takes after `proposals`, resolved as the hub resolves them: the
/// participant list's updates applied together, whole-value components replaced, the `did_webvh_heads` record merged.
fn resolve_app_data<'p>(
    updater: &mut openmls::group::AppDataDictionaryUpdater<'_>,
    proposals: impl Iterator<Item = &'p AppDataUpdateProposal>,
) -> Result<(), String> {
    let mut by_component: Vec<(u16, Vec<ComponentChange<'p>>)> = Vec::new();
    for proposal in proposals {
        let change = match proposal.operation() {
            AppDataUpdateOperation::Remove => ComponentChange::Remove,
            AppDataUpdateOperation::Update(data) => ComponentChange::Update(data.as_slice()),
        };
        match by_component
            .iter_mut()
            .find(|(id, _)| *id == proposal.component_id())
        {
            Some((_, changes)) => changes.push(change),
            None => by_component.push((proposal.component_id(), vec![change])),
        }
    }
    for (component, changes) in &by_component {
        let before = updater.old_value(*component);
        let value = if *component == DID_WEBVH_HEADS {
            Some(resolve_heads(before, changes)?)
        } else {
            resolve_component(*component, before, changes).map_err(|e| format!("{e:?}"))?
        };
        match value {
            Some(value) => updater.set(openmls::component::ComponentData::from_parts(
                *component,
                value.into(),
            )),
            None => updater.remove(component),
        }
    }
    Ok(())
}

/// The UpdateRequest for a Commit the committer's group already holds: the Commit, its Welcome if it has one, and the
/// Full GroupInfo and full ratchet tree after it, as a tracked room's Commit must carry them.
fn commit_bundle(
    group: &MlsGroup,
    provider: &OpenMlsRustCrypto,
    signer: &KeySigner,
    commit: &MlsMessageOut,
    welcome: Option<&Welcome>,
) -> Result<Vec<u8>, String> {
    let info: MlsMessageIn = group
        .export_group_info(provider.crypto(), signer, false)
        .map_err(|e| format!("{e:?}"))?
        .into();
    let info = match info.extract() {
        MlsMessageBodyIn::GroupInfo(info) => info
            .tls_serialize_detached()
            .map_err(|e| format!("{e:?}"))?,
        _ => return Err("not a GroupInfo".into()),
    };
    let tree = group
        .export_ratchet_tree()
        .tls_serialize_detached()
        .map_err(|e| format!("{e:?}"))?;
    HandshakeBundle::Commit {
        proposal_or_commit: commit
            .tls_serialize_detached()
            .map_err(|e| format!("{e:?}"))?,
        welcome: welcome
            .map(|welcome| welcome.tls_serialize_detached())
            .transpose()
            .map_err(|e| format!("{e:?}"))?,
        group_info_option: GroupInfoOption {
            representation: GroupInfoRepresentation::Full,
            payload: info,
        },
        ratchet_tree_option: [&[1u8][..], &tree].concat(),
    }
    .encode()
    .map_err(|e| format!("{e:?}"))
}

/// A sender's name: the identity of a Basic credential, the empty string for any other.
fn sender_name(credential: &Credential) -> String {
    if credential.credential_type() == CredentialType::Basic {
        String::from_utf8_lossy(credential.serialized_content()).into_owned()
    } else {
        String::new()
    }
}

impl Lab {
    /// `user` reads an MLSMessage its provider delivered: an application message, a Commit, or a Proposal.
    fn receive(&mut self, request: &Value) -> Result<Value, String> {
        let user = text(request, "user")?;
        let bytes = STANDARD
            .decode(text(request, "message")?)
            .map_err(|e| e.to_string())?;
        let message = MlsMessageIn::tls_deserialize_exact(bytes.as_slice())
            .map_err(|e| format!("not an MLSMessage: {e:?}"))?
            .try_into_protocol_message()
            .map_err(|_| "not a PublicMessage or PrivateMessage (a Welcome is read with join)")?;
        let member = self.members.get_mut(&user).ok_or("no such member")?;
        let group = member.group.as_mut().ok_or("not in the group")?;
        if message.group_id() != group.group_id() {
            return Err("another group's message".into());
        }
        let processed = group
            .process_message(&member.provider, message)
            .map_err(|e| format!("{e:?}"))?;
        let leaf = match processed.sender() {
            Sender::Member(index) => Some(index.u32()),
            _ => None,
        };
        let sender = sender_name(processed.credential());
        let staged = match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(message) => {
                let bytes = message.into_bytes();
                let (text, content_type) = content::read(&bytes);
                return Ok(
                    json!({"ok": true, "kind": "application", "leaf": leaf, "sender": sender,
                    "text": text, "content_type": content_type, "bytes": STANDARD.encode(&bytes)}),
                );
            }
            ProcessedMessageContent::ProposalMessage(proposal) => {
                group
                    .store_pending_proposal(member.provider.storage(), *proposal)
                    .map_err(|e| format!("{e:?}"))?;
                return Ok(json!({"ok": true, "kind": "proposal", "leaf": leaf, "sender": sender}));
            }
            ProcessedMessageContent::StagedCommitMessage(staged) => *staged,
            ProcessedMessageContent::UnresolvedAppDataCommit(unresolved) => {
                let mut updater = group.app_data_dictionary_updater();
                resolve_app_data(&mut updater, unresolved.app_data_update_proposals())?;
                let changes = updater.changes();
                group
                    .stage_app_data_commit(&member.provider, *unresolved, changes)
                    .map_err(|e| format!("{e:?}"))?
            }
            ProcessedMessageContent::OwnPrivateMessage
            | ProcessedMessageContent::OwnPendingCommit => {
                return Err("the member's own message: it cannot read it back".into());
            }
            ProcessedMessageContent::ExternalJoinProposalMessage(_) => {
                return Err("an external join proposal: the lab takes none".into());
            }
        };
        verify::what_a_commit_brings(&staged)?;
        group
            .merge_staged_commit(&member.provider, staged)
            .map_err(|e| format!("{e:?}"))?;
        let epoch = group.epoch().as_u64();
        let active = group.is_active();
        let listed = listed_in(group)?;
        let heads = heads_in(group)?;
        if active {
            self.listed.clone_from(&listed);
            if let Some(heads) = heads {
                self.heads = heads;
            }
        }
        Ok(
            json!({"ok": true, "kind": "commit", "leaf": leaf, "sender": sender, "epoch": epoch,
            "active": active, "listed": listed}),
        )
    }
}

fn main() {
    let mut lab = if std::env::args().any(|arg| arg == "--list-did-webvh") {
        Lab::listing_did_webvh()
    } else {
        Lab::new(std::env::args().any(|arg| arg == "--did-webvh"))
    };
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let answer = lab.answer(&line);
        let _ = writeln!(stdout, "{answer}");
        let _ = stdout.flush();
    }
}

mod content;
mod ops;
mod verify;

#[cfg(test)]
mod tests;
