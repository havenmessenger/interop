//! The ops a walk needs beyond adds: a member leaving by proposal, another member committing what the room holds, and a
//! user joining by external Commit (protocol-07 §3.5 and §5.6).
//!
//! A leave is two PublicMessage proposals of one epoch, as the hub takes a leave: a Remove of the leaver's own leaf and
//! a participant-list change removing the leaver's user. The hub holds them by reference, and the room's next Commit
//! must include them; a member that has read them (`receive`) commits them with `commit_held`.
//!
//! An external join reads what the hub's groupInfo endpoint answers: the joiner signs a GroupInfoRequest
//! (`group_info_request`, with an HPKE key the lab keeps), the walk posts it, and `external_join` takes the signed
//! GroupInfoResponse, opens it with that key, and commits the joiner in from the GroupInfo, the full ratchet tree and the
//! proposals the hub holds for the epoch. With a `role`, the Commit also adds the joiner's user to the participant list
//! in that role (an open join, room-policy-04 §8.1.1); without one, the joiner's user is already listed and adds a
//! client of its own. A `did_webvh` joiner adds its head to the room's record too, unless the request says
//! `"record": false`.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use mimi_core::group_info_wire::{verify_group_info_response, GroupInfoRequest};
use mimi_core::participant_list::{encode_participant_list_update, ParticipantListUpdate};
use mimi_core::protocol_wire::HandshakeBundle;
use openmls::messages::group_info::VerifiableGroupInfo;
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _, VLBytes};
use openmls::prelude::*;
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::random::OpenMlsRand;
use openmls_traits::OpenMlsProvider;
use serde_json::{json, Value};

use crate::{
    capabilities, commit_bundle, head_of, leaf_extensions, listed_in, resolve_app_data, text,
    verify, Lab, Pending, DID_WEBVH, PARTICIPANT_LIST_COMPONENT, SUITE,
};

/// The label the groupInfo answer's payload is encrypted under (protocol-07 §5.6, RFC 9420 §5.1.3).
const GROUP_INFO_ENCRYPT_LABEL: &str = "MLS 1.0 GroupInfo and ratchet_tree encryption";

fn wire(error: impl std::fmt::Debug) -> String {
    format!("{error:?}")
}

impl Lab {
    /// `by` leaves the room: a Remove of its own leaf and a participant-list change removing its user, as one
    /// UpdateRequest of proposals for the hub to hold.
    pub(crate) fn leave(&mut self, request: &Value) -> Result<Value, String> {
        let by = text(request, "by")?;
        let member = self.members.get_mut(&by).ok_or("no such member")?;
        let group = member.group.as_mut().ok_or("not in the group")?;
        let index = listed_in(group)?
            .iter()
            .position(|(user, _)| *user == by)
            .ok_or("the member's user is not in the room's participant list")?;
        let update = encode_participant_list_update(&ParticipantListUpdate {
            removed_indices: vec![u32::try_from(index).map_err(wire)?],
            ..ParticipantListUpdate::default()
        })
        .map_err(wire)?;
        let remove = group
            .leave_group(&member.provider, &member.signer)
            .map_err(wire)?
            .tls_serialize_detached()
            .map_err(wire)?;
        let (change, _) = group
            .propose_app_data_update(
                &member.provider,
                &member.signer,
                PARTICIPANT_LIST_COMPONENT,
                AppDataUpdateOperation::Update(update.into()),
            )
            .map_err(wire)?;
        let change = change.tls_serialize_detached().map_err(wire)?;
        let bundle = HandshakeBundle::Proposal {
            proposal_or_commit: remove.clone(),
            more_proposals: vec![change.clone()],
        }
        .encode()
        .map_err(wire)?;
        Ok(json!({"ok": true, "bytes": STANDARD.encode(bundle),
            "proposals": [STANDARD.encode(remove), STANDARD.encode(change)]}))
    }

    /// `by` removes `user` from the room in one Commit: a Remove of each of the user's leaves (the Basic leaves naming
    /// it, or the `leaves` the request lists) and a participant-list change removing the user.
    pub(crate) fn remove(&mut self, request: &Value) -> Result<Value, String> {
        let by = text(request, "by")?;
        let user = text(request, "user")?;
        let member = self.members.get_mut(&by).ok_or("no such member")?;
        let group = member.group.as_mut().ok_or("not in the group")?;
        let listed = listed_in(group)?;
        let index = listed
            .iter()
            .position(|(listed_user, _)| *listed_user == user)
            .ok_or("the user is not in the room's participant list")?;
        let leaves: Vec<LeafNodeIndex> = match request["leaves"].as_array() {
            Some(given) => given
                .iter()
                .map(|v| {
                    v.as_u64()
                        .map(|n| LeafNodeIndex::new(n as u32))
                        .ok_or("leaves")
                })
                .collect::<Result<_, _>>()?,
            None => group
                .members()
                .filter(|m| {
                    BasicCredential::try_from(m.credential.clone())
                        .map(|basic| basic.identity() == user.as_bytes())
                        .unwrap_or(false)
                })
                .map(|m| m.index)
                .collect(),
        };
        if leaves.is_empty() {
            return Err("no leaf of the user found (pass leaves)".into());
        }
        let mut after = listed.clone();
        after.remove(index);
        let list_after = crate::list(&after)?;
        let update = encode_participant_list_update(&ParticipantListUpdate {
            removed_indices: vec![u32::try_from(index).map_err(wire)?],
            ..ParticipantListUpdate::default()
        })
        .map_err(wire)?;
        let mut stage = group
            .commit_builder()
            .propose_removals(leaves.clone())
            .add_proposals(vec![Proposal::AppDataUpdate(Box::new(
                AppDataUpdateProposal::update(PARTICIPANT_LIST_COMPONENT, update),
            ))])
            .load_psks(member.provider.storage())
            .map_err(wire)?;
        let mut updater = stage.app_data_dictionary_updater();
        updater.set(openmls::component::ComponentData::from_parts(
            PARTICIPANT_LIST_COMPONENT,
            list_after.into(),
        ));
        stage.with_app_data_dictionary_updates(updater.changes());
        let (commit, welcome, _) = stage
            .build(
                member.provider.rand(),
                member.provider.crypto(),
                &member.signer,
                |_| true,
            )
            .map_err(wire)?
            .stage_commit(&member.provider)
            .map_err(wire)?
            .into_contents();
        group.merge_pending_commit(&member.provider).map_err(wire)?;
        let bundle = commit_bundle(
            group,
            &member.provider,
            &member.signer,
            &commit,
            welcome.as_ref(),
        )?;
        let epoch = group.epoch().as_u64();
        member.pending = Some(Pending::Commit);
        Ok(json!({"ok": true, "bytes": STANDARD.encode(bundle),
            "commit": STANDARD.encode(commit.tls_serialize_detached().map_err(wire)?), "epoch": epoch,
            "removed_leaves": leaves.iter().map(|l| l.u32()).collect::<Vec<_>>()}))
    }

    /// `by` commits every proposal it has read for the epoch, by reference, as the hub requires of the room's next
    /// Commit. Its AppDataUpdates are resolved as the hub resolves them.
    pub(crate) fn commit_held(&mut self, request: &Value) -> Result<Value, String> {
        let by = text(request, "by")?;
        let member = self.members.get_mut(&by).ok_or("no such member")?;
        let group = member.group.as_mut().ok_or("not in the group")?;
        if group.pending_proposals().next().is_none() {
            return Err(
                "no proposals held: the member has read none for this epoch (receive them first)"
                    .into(),
            );
        }
        let mut stage = group
            .commit_builder()
            .load_psks(member.provider.storage())
            .map_err(wire)?;
        let mut updater = stage.app_data_dictionary_updater();
        resolve_app_data(&mut updater, stage.app_data_update_proposals())?;
        let changes = updater.changes();
        stage.with_app_data_dictionary_updates(changes);
        let (commit, welcome, _) = stage
            .build(
                member.provider.rand(),
                member.provider.crypto(),
                &member.signer,
                |_| true,
            )
            .map_err(wire)?
            .stage_commit(&member.provider)
            .map_err(wire)?
            .into_contents();
        group.merge_pending_commit(&member.provider).map_err(wire)?;
        let bundle = commit_bundle(
            group,
            &member.provider,
            &member.signer,
            &commit,
            welcome.as_ref(),
        )?;
        let epoch = group.epoch().as_u64();
        member.pending = Some(Pending::Commit);
        Ok(json!({"ok": true, "bytes": STANDARD.encode(bundle),
            "commit": STANDARD.encode(commit.tls_serialize_detached().map_err(wire)?), "epoch": epoch}))
    }

    /// A GroupInfoRequest from `user`'s client, signed with its MLS key. Its credential is a BasicCredential naming the
    /// user, the one the hub reads; its `groupInfoPublicKey` is a new HPKE key the lab keeps to open the answer.
    pub(crate) fn group_info_request(&mut self, request: &Value) -> Result<Value, String> {
        let user = text(request, "user")?;
        let member = self.member(&user)?;
        let seed: [u8; 32] = member.provider.rand().random_array().map_err(wire)?;
        let key = member
            .provider
            .crypto()
            .derive_hpke_keypair(SUITE.hpke_config(), &seed)
            .map_err(wire)?;
        let bytes = GroupInfoRequest::sign(
            &member.signer.0,
            member.credential.signature_key.as_slice(),
            BasicCredential::new(user.as_bytes().to_vec()).into(),
            &key.public,
            None,
        )
        .map_err(wire)?;
        member.group_info_key = Some(key);
        Ok(json!({"ok": true, "bytes": STANDARD.encode(bytes)}))
    }

    /// `user` joins by external Commit from the hub's GroupInfoResponse for `room`.
    pub(crate) fn external_join(&mut self, request: &Value) -> Result<Value, String> {
        let user = text(request, "user")?;
        let room = text(request, "room")?;
        let role = request
            .get("role")
            .and_then(Value::as_u64)
            .map(u32::try_from)
            .transpose()
            .map_err(wire)?;
        let response = STANDARD.decode(text(request, "response")?).map_err(wire)?;
        let with_record = request["record"].as_bool() != Some(false);
        let member = self.member(&user)?;
        if member.group.is_some() {
            return Err("the member is already in the group".into());
        }
        let (hub_key, opened) = open_answer(member, &room, &response)?;
        let (group_info, tree, _tree_bytes, held) = read_answer(&opened)?;

        let mut proposals = Vec::new();
        if let Some(role) = role {
            let update = encode_participant_list_update(&ParticipantListUpdate {
                added_participants: vec![mimi_core::participant_list::UserRolePair {
                    user_uri: user.clone(),
                    role_index: role,
                }],
                ..ParticipantListUpdate::default()
            })
            .map_err(wire)?;
            proposals.push(AppDataUpdateProposal::update(
                PARTICIPANT_LIST_COMPONENT,
                update,
            ));
        }
        if let Some(head) = head_of(&member.credential.credential)?.filter(|_| with_record) {
            let mut record = mls_didwebvh::DidWebvhHeads::new();
            record.insert(head);
            proposals.push(AppDataUpdateProposal::update(
                DID_WEBVH.heads_component(),
                record.encode().map_err(|e| format!("{e}"))?,
            ));
        }
        let mut stage = MlsGroup::external_commit_builder()
            .with_config(
                MlsGroupJoinConfig::builder()
                    .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
                    .build(),
            )
            .with_ratchet_tree(tree)
            .with_proposals(held)
            .build_group(&member.provider, group_info, member.credential.clone())
            .map_err(wire)?
            .leaf_node_parameters(
                LeafNodeParameters::builder()
                    .with_capabilities(capabilities(member.lists_did_webvh))
                    .with_extensions(leaf_extensions(member.lists_did_webvh)?)
                    .build(),
            )
            .add_proposals(
                proposals
                    .into_iter()
                    .map(|proposal| Proposal::AppDataUpdate(Box::new(proposal))),
            )
            .load_psks(member.provider.storage())
            .map_err(wire)?;
        let mut updater = stage.app_data_dictionary_updater();
        resolve_app_data(&mut updater, stage.app_data_update_proposals())?;
        let changes = updater.changes();
        stage.with_app_data_dictionary_updates(changes);
        let (group, commit) = stage
            .build(
                member.provider.rand(),
                member.provider.crypto(),
                &member.signer,
                |_| true,
            )
            .map_err(wire)?
            .finalize(&member.provider)
            .map_err(wire)?;
        verify::every_leaf(&group)?;
        let commit = commit.into_commit();
        let bundle = commit_bundle(&group, &member.provider, &member.signer, &commit, None)?;
        let epoch = group.epoch().as_u64();
        member.group = Some(group);
        member.pending = Some(Pending::Commit);
        Ok(json!({"ok": true, "bytes": STANDARD.encode(bundle),
            "commit": STANDARD.encode(commit.tls_serialize_detached().map_err(wire)?), "epoch": epoch,
            "hub_key": STANDARD.encode(hub_key)}))
    }

    /// `user` opens the hub's GroupInfoResponse for `room` and reports what it holds, without joining or committing:
    /// the GroupInfo, the ratchet tree as the hub sent it, the held proposals, and, when `user` is already in a group,
    /// whether that tree is byte-identical to the member's own.
    pub(crate) fn group_info_open(&mut self, request: &Value) -> Result<Value, String> {
        let user = text(request, "user")?;
        let room = text(request, "room")?;
        let response = STANDARD.decode(text(request, "response")?).map_err(wire)?;
        let member = self.member(&user)?;
        let (hub_key, opened) = open_answer(member, &room, &response)?;
        let (group_info, _tree, tree_bytes, held) = read_answer(&opened)?;
        let group_info_bytes = group_info.tls_serialize_detached().map_err(wire)?;
        let own_tree = match member.group.as_ref() {
            Some(group) => Some(
                group
                    .export_ratchet_tree()
                    .tls_serialize_detached()
                    .map_err(wire)?,
            ),
            None => None,
        };
        Ok(json!({"ok": true, "hub_key": STANDARD.encode(hub_key),
            "group_info": STANDARD.encode(group_info_bytes), "tree": STANDARD.encode(&tree_bytes),
            "held": held.len(),
            "own_tree": own_tree.as_ref().map(|t| STANDARD.encode(t)),
            "matches_own_tree": own_tree.map(|t| t == tree_bytes)}))
    }
}

/// Verify a GroupInfoResponse's signature and open its payload with the HPKE key `member`'s last GroupInfoRequest
/// kept, under the room's encryption context. Returns the hub's signing key and the opened payload.
fn open_answer(
    member: &crate::Member,
    room: &str,
    response: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let (hub_key, encrypted) = verify_group_info_response(response)
        .map_err(|e| format!("the GroupInfoResponse does not verify: {e:?}"))?;
    let key = member
        .group_info_key
        .as_ref()
        .ok_or("no GroupInfoRequest of this member's to answer (group_info_request first)")?;
    let mut info = Vec::new();
    VLBytes::new(GROUP_INFO_ENCRYPT_LABEL.as_bytes().to_vec())
        .tls_serialize(&mut info)
        .map_err(wire)?;
    VLBytes::new(room.as_bytes().to_vec())
        .tls_serialize(&mut info)
        .map_err(wire)?;
    let opened = member
        .provider
        .crypto()
        .hpke_open(
            SUITE.hpke_config(),
            &encrypted,
            key.private.as_ref(),
            &info,
            &[],
        )
        .map_err(|_| "the answer does not open with this member's GroupInfoRequest key")?;
    Ok((hub_key, opened))
}

/// The groupInfo answer's payload (`GroupInfoRatchetTreeTBE`): the GroupInfo, the full `RatchetTreeOption`, and the
/// proposals the hub holds for the epoch, each an MLSMessage followed by the time the hub accepted it.
fn read_answer(
    opened: &[u8],
) -> Result<
    (
        VerifiableGroupInfo,
        RatchetTreeIn,
        Vec<u8>,
        Vec<PublicMessageIn>,
    ),
    String,
> {
    let mut rest = opened;
    let group_info = VerifiableGroupInfo::tls_deserialize(&mut rest)
        .map_err(|e| format!("the answer's GroupInfo: {e:?}"))?;
    let (&representation, after) = rest.split_first().ok_or("the answer has no tree")?;
    if representation != 1 {
        return Err(format!(
            "the answer's RatchetTreeOption is representation {representation}, not a full tree"
        ));
    }
    rest = after;
    let before_tree = rest;
    let tree = RatchetTreeIn::tls_deserialize(&mut rest)
        .map_err(|e| format!("the answer's ratchet tree: {e:?}"))?;
    let tree_bytes = before_tree[..before_tree.len() - rest.len()].to_vec();
    let pending = VLBytes::tls_deserialize(&mut rest)
        .map_err(|e| format!("the answer's held proposals: {e:?}"))?;
    if !rest.is_empty() {
        return Err("bytes follow the answer's held proposals".into());
    }
    let mut proposals = pending.as_slice();
    let mut held = Vec::new();
    while !proposals.is_empty() {
        let message = MlsMessageIn::tls_deserialize(&mut proposals)
            .map_err(|e| format!("a held proposal: {e:?}"))?;
        let _accepted_ms = u64::tls_deserialize(&mut proposals)
            .map_err(|e| format!("a held proposal's time: {e:?}"))?;
        match message.extract() {
            MlsMessageBodyIn::PublicMessage(message) => held.push(message),
            _ => return Err("a held proposal is not a PublicMessage".into()),
        }
    }
    Ok((group_info, tree, tree_bytes, held))
}

#[cfg(test)]
#[path = "ops_tests.rs"]
mod tests;
