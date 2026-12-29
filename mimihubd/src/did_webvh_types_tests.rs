//! A did_webvh credential is read under two credential types until IANA assigns one (DIV-24): 0x0008, which the draft
//! suggests, and 0xF013, the private-use value it has implementations use. A room takes members under either and holds
//! both to the same group rules; the type a client joined with is the type its leaf keeps.

use mimi_core::participant_list::{
    encode_participant_list_data, encode_participant_list_update, ParticipantListData,
    ParticipantListUpdate, UserRolePair,
};
use mimi_core::protocol_wire::{GroupInfoOption, GroupInfoRepresentation, HandshakeBundle};
use openmls::prelude::tls_codec::Serialize as _;
use openmls::prelude::{
    Credential, CredentialType, CredentialWithKey, LeafNodeParameters, MlsGroup,
};

use crate::credential::{changes_type, is_successor};
use crate::didwebvh_fixtures::{
    app_components, commit, commit_welcoming, group_with, head_of, heads, join, record, Change,
    APP_COMPONENTS, PRIVATE_USE, SUGGESTED,
};
use crate::mls_fixtures::Member;
use crate::peer::PeerIdentity;
use crate::room_tree::PARTICIPANT_LIST_COMPONENT;
use crate::{Provider, UpdateRefusal};

const ROOM: &str = "mimi://hub.example/r/peer-room";
const ALICE: &str = "mimi://member.example/u/alice";
const BOB: &str = "mimi://member.example/u/bob";
const CAROL: &str = "mimi://member.example/u/carol";
const NOW: u64 = 1_700_000_000;

fn peer() -> PeerIdentity {
    PeerIdentity::signed("member.example")
}

fn pair(user: &str) -> UserRolePair {
    UserRolePair {
        user_uri: user.to_string(),
        role_index: 1,
    }
}

fn list(users: &[&str]) -> Vec<u8> {
    encode_participant_list_data(&ParticipantListData {
        participants: users.iter().map(|user| pair(user)).collect(),
    })
    .unwrap()
}

/// The participant-list AppDataUpdate adding `user`, with the list's value after it.
fn listing(user: &str, after: &[&str]) -> (u16, Vec<u8>, Vec<u8>) {
    let update = ParticipantListUpdate {
        added_participants: vec![pair(user)],
        ..ParticipantListUpdate::default()
    };
    (
        PARTICIPANT_LIST_COMPONENT,
        encode_participant_list_update(&update).unwrap(),
        list(after),
    )
}

/// `credential`'s log as it is, under `credential_type`.
fn under(credential_type: u16, credential: &Credential) -> Credential {
    Credential::new(
        CredentialType::Other(credential_type),
        credential.serialized_content().to_vec(),
    )
}

struct Room {
    p: Provider,
    alice: Member,
    alices: MlsGroup,
    bob: Member,
    bobs: MlsGroup,
}

impl Room {
    /// Alice's room, her credential under `alices_type`, seeded on the hub by her first Commit through `update`, which
    /// adds Bob under `bobs_type`; Bob has joined.
    fn seeded(alices_type: u16, bobs_type: u16) -> Self {
        let p = Provider::in_memory("hub.example").unwrap();
        let alice = Member::did_webvh_under(alices_type, ALICE, "alice");
        let bob = Member::did_webvh_under(bobs_type, BOB, "bob");
        let mut alices = group_with(
            &alice,
            ROOM.as_bytes(),
            &[
                (APP_COMPONENTS, app_components(&[heads()])),
                (heads(), record([head_of(&alice)])),
                (PARTICIPANT_LIST_COMPONENT, list(&[ALICE])),
            ],
        );
        let (commit, group_info, tree, welcome) = commit_welcoming(
            &mut alices,
            &alice,
            Change {
                adds: vec![&bob],
                record: Some(record([head_of(&alice), head_of(&bob)])),
                updates: vec![listing(BOB, &[ALICE, BOB])],
                ..Change::default()
            },
        );
        let bobs = join(&bob, welcome.unwrap(), &tree);
        let mut room = Self {
            p,
            alice,
            alices,
            bob,
            bobs,
        };
        let answer = room.update((commit, group_info, tree));
        assert_eq!(
            answer,
            Ok(()),
            "PLANT-DIDWEBVH-TYPES-SEED: a room of did_webvh members under 0x{alices_type:04x} and 0x{bobs_type:04x} was refused"
        );
        assert!(
            room.p.room_tracking(ROOM).unwrap().is_some(),
            "the room is tracked"
        );
        room
    }

    /// A Commit, its GroupInfo and its tree, sent through `update` from the members' provider.
    fn update(
        &mut self,
        (commit, group_info, tree): (Vec<u8>, Vec<u8>, Vec<u8>),
    ) -> Result<(), UpdateRefusal> {
        let request = HandshakeBundle::Commit {
            proposal_or_commit: commit,
            welcome: None,
            group_info_option: GroupInfoOption {
                representation: GroupInfoRepresentation::Full,
                payload: group_info,
            },
            ratchet_tree_option: [&[1u8][..], &tree].concat(),
        }
        .encode()
        .unwrap();
        self.p
            .apply_update_request(ROOM, &request, Some(&peer()), NOW)
    }

    /// Alice adds Carol, her credential under `carols_type`, with the record raised to her head when `recorded`.
    fn add_carol(&mut self, carols_type: u16, recorded: bool) -> Result<(), UpdateRefusal> {
        let carol = Member::did_webvh_under(carols_type, CAROL, "carol");
        let raised = record([head_of(&self.alice), head_of(&self.bob), head_of(&carol)]);
        let sent = commit(
            &mut self.alices,
            &self.alice,
            Change {
                adds: vec![&carol],
                record: recorded.then_some(raised),
                updates: vec![listing(CAROL, &[ALICE, BOB, CAROL])],
                ..Change::default()
            },
        );
        self.update(sent)
    }
}

/// Members under either type, or one under each, share a room: it seeds, takes a further member under either, and holds
/// each to the group rules, so an Add under either type without its record update is refused. Revert check: hold the
/// members under one type only to the rules, and an Add beside a member under the other is refused for its record; skip the
/// rules on a Commit, and the Add without its record is taken.
#[test]
fn members_under_either_type_share_a_room_and_its_rules() {
    for (alices, bobs) in [
        (PRIVATE_USE, PRIVATE_USE),
        (SUGGESTED, PRIVATE_USE),
        (PRIVATE_USE, SUGGESTED),
    ] {
        for carols in [SUGGESTED, PRIVATE_USE] {
            let mut room = Room::seeded(alices, bobs);
            assert_eq!(
                room.add_carol(carols, true),
                Ok(()),
                "PLANT-DIDWEBVH-TYPES-ADD: 0x{alices:04x}, 0x{bobs:04x}, and Carol under 0x{carols:04x}"
            );
            assert_eq!(room.p.list_participants(ROOM).unwrap().len(), 3);

            let mut room = Room::seeded(alices, bobs);
            let refused = room.add_carol(carols, false);
            assert!(
                matches!(&refused, Err(UpdateRefusal::Invalid(why)) if why.contains("Record matches")),
                "PLANT-DIDWEBVH-TYPES-RULES: Carol under 0x{carols:04x} without her record: {refused:?}"
            );
        }
    }
}

/// The same log under the other did_webvh type is not a successor, though it names the same user for the same key, and
/// the hub calls it a change of type; under its own type it is. Revert check: compare what the credentials are read as
/// and not their types, and the change is a successor.
#[test]
fn a_credential_keeps_its_type() {
    let member = Member::did_webvh(BOB, "bob");
    let key = member.credential.signature_key.as_slice();
    let suggested = &member.credential.credential;
    let private_use = &under(PRIVATE_USE, suggested);
    for (old, new) in [(suggested, private_use), (private_use, suggested)] {
        assert!(
            !is_successor((old, key), (new, key)),
            "PLANT-DIDWEBVH-TYPES-SUCCESSOR: a leaf changed its credential type"
        );
        assert!(changes_type(old, new), "PLANT-DIDWEBVH-TYPES-CHANGE");
    }
    for same in [suggested, private_use] {
        assert!(is_successor((same, key), (same, key)));
        assert!(!changes_type(same, same));
    }
}

/// A member's Commit whose update path carries its own log under the other did_webvh type is refused by name, both ways,
/// and the room stays as it was; the same Commit under the type its leaf has is taken.
#[test]
fn a_commit_that_changes_a_leafs_did_webvh_type_is_refused_by_name() {
    for (had, other) in [(SUGGESTED, PRIVATE_USE), (PRIVATE_USE, SUGGESTED)] {
        let renewed = |credential_type: u16| {
            let mut room = Room::seeded(had, had);
            let credential = under(credential_type, &room.bob.credential.credential);
            let sent = commit(
                &mut room.bobs,
                &room.bob,
                Change {
                    credential: Some(credential),
                    ..Change::default()
                },
            );
            room.update(sent)
        };
        let refused = renewed(other);
        assert!(
            matches!(&refused, Err(UpdateRefusal::Invalid(why)) if *why == crate::list_leaves::CLIENT_CHANGES_CREDENTIAL_TYPE),
            "PLANT-DIDWEBVH-TYPES-COMMIT: from 0x{had:04x} to 0x{other:04x}: {refused:?}"
        );
        assert_eq!(renewed(had), Ok(()), "0x{had:04x} renewed as it was");
    }
}

/// An Update proposal that puts the sender's log under the other did_webvh type is not held, both ways; one that keeps
/// the type is.
#[test]
fn an_update_that_changes_a_leafs_did_webvh_type_is_not_held() {
    for (had, other) in [(SUGGESTED, PRIVATE_USE), (PRIVATE_USE, SUGGESTED)] {
        let held = |credential_type: u16| {
            let mut room = Room::seeded(had, had);
            let parameters = LeafNodeParameters::builder()
                .with_credential_with_key(CredentialWithKey {
                    credential: under(credential_type, &room.bob.credential.credential),
                    signature_key: room.bob.credential.signature_key.clone(),
                })
                .build();
            let (update, _) = room
                .bobs
                .propose_self_update(&room.bob.provider, &room.bob.signer, parameters)
                .unwrap();
            let update = update.tls_serialize_detached().unwrap();
            room.p
                .hold_update_proposal(ROOM, Some(&peer()), &update, NOW)
        };
        let refused = held(other);
        assert!(
            matches!(&refused, Err(UpdateRefusal::Invalid(_))),
            "PLANT-DIDWEBVH-TYPES-UPDATE: from 0x{had:04x} to 0x{other:04x}: {refused:?}"
        );
        assert!(held(had).is_ok(), "0x{had:04x} renewed as it was");
    }
}
