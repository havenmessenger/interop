//! A lane room on a hub that franks starts franked: what createRoom answers names the hub's published agent as the
//! room's `franking_agent`, lists `frank_aad` in its `safe_aad` and names both franking components, so a group founded
//! from the answer is one this hub's seed check takes as franked by it. A hub that franks nothing answers as before.

use std::sync::Arc;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use mimi_core::app_components::{
    decode_component_ids, encode_component_ids, unnamed_components, APP_COMPONENTS, SAFE_AAD,
};
use mimi_core::franking::{FRANKING_AGENT, FRANK_AAD};
use mimi_core::participant_list::{
    encode_participant_list_data, ParticipantListData, UserRolePair,
};
use openmls::prelude::MlsGroup;

use super::{LaneRoomProfile, FRANKING_COMPONENT_IDS, LANE_ROOM_NAMED_COMPONENT_IDS};
use crate::franking::FrankingKeys;
use crate::mls_fixtures::{add_and_join, Member};
use crate::room_tree::PARTICIPANT_LIST_COMPONENT;
use crate::Provider;

const HUB: &str = "hub.example";
const ALICE: &str = "mimi://hub.example/u/alice";
const BOB: &str = "mimi://hub.example/u/bob";

/// A hub of `HUB` that franks, with one hub key and one signing key.
fn franking_hub() -> Provider {
    let keys = FrankingKeys::parse(
        &format!(
            "[[hub_key]]\nid = \"h\"\nsince = \"2020-01-01\"\nkey = \"{}\"\n[[signing_key]]\nid = \"a\"\nseed = \"{}\"\n",
            STANDARD.encode([0x21; 32]),
            STANDARD.encode([0x43; 32])
        ),
        HUB,
    )
    .unwrap();
    Provider::in_memory(HUB)
        .unwrap()
        .with_franking(Arc::new(keys))
}

/// Alice's room founded from `answered` and the participant list a lane client adds, her leaf listing the franking
/// components as every current leaf does, and Bob's group from its Welcome.
fn bobs_group(answered: Vec<(u16, Vec<u8>)>) -> MlsGroup {
    let alice = Member::new(ALICE);
    let bob = Member::new(BOB);
    let mut components = answered;
    components.push((
        PARTICIPANT_LIST_COMPONENT,
        encode_participant_list_data(&ParticipantListData {
            participants: vec![UserRolePair {
                user_uri: ALICE.into(),
                role_index: 2,
            }],
        })
        .unwrap(),
    ));
    let mut group = alice.create_group_listing(
        b"mimi://hub.example/r/lounge",
        &components,
        Some(&FRANKING_COMPONENT_IDS),
    );
    add_and_join(&mut group, &alice, &bob)
}

fn value(components: &[(u16, Vec<u8>)], id: u16) -> Option<&[u8]> {
    components
        .iter()
        .find(|(held, _)| *held == id)
        .map(|(_, value)| value.as_slice())
}

/// On a hub that franks, the answer names the hub's published agent, lists `frank_aad` in `safe_aad` and names both
/// franking components; the group a member receives from it names every component it holds, and the hub's own seed check
/// reads it as a room this hub franks. Revert checks: answer the room's components alone on a hub that franks, and the
/// room names no agent (PLANT-LANE-ROOM-FRANK-AGENT); leave `franking_agent` out of `app_components`, and the room holds
/// a component it does not name (PLANT-LANE-ROOM-FRANK-NAMED).
#[test]
fn a_room_on_a_hub_that_franks_names_its_agent() {
    let hub = franking_hub();
    let agent = hub.published_franking_agent().unwrap().to_vec();
    let answered = LaneRoomProfile::neutral().components_franked_by(Some(&agent));
    assert_eq!(
        value(&answered, FRANKING_AGENT),
        Some(agent.as_slice()),
        "PLANT-LANE-ROOM-FRANK-AGENT: the room does not name the hub's published agent"
    );
    assert_eq!(
        value(&answered, SAFE_AAD).and_then(decode_component_ids),
        Some(vec![FRANK_AAD]),
        "the room's safe_aad lists frank_aad alone"
    );
    let named = value(&answered, APP_COMPONENTS)
        .and_then(decode_component_ids)
        .unwrap();
    assert!(
        FRANKING_COMPONENT_IDS.iter().all(|id| named.contains(id)),
        "PLANT-LANE-ROOM-FRANK-NAMED: app_components does not name both franking components: {named:04x?}"
    );
    let bob = bobs_group(answered);
    let dictionary = bob
        .extensions()
        .app_data_dictionary()
        .expect("a lane room carries an app data dictionary")
        .dictionary();
    let ids: Vec<u16> = dictionary.entries().map(|entry| entry.id()).collect();
    assert!(
        unnamed_components(&ids, dictionary.get(&APP_COMPONENTS)).is_empty(),
        "PLANT-LANE-ROOM-FRANK-NAMED: the room's GroupContext holds a component it does not name"
    );
    assert!(
        matches!(
            hub.check_franking_agent(bob.public_group().group_context()),
            Ok(Some(_))
        ),
        "the hub's seed check reads the room as franked by this hub"
    );
}

/// On a hub that franks nothing, the answer is the room's components alone: no agent, no `safe_aad`, and
/// `app_components` naming exactly what it named before. Revert check: add the Safe AAD list whatever the hub holds, and
/// the answer changes (PLANT-LANE-ROOM-UNFRANKED-SAME).
#[test]
fn a_room_on_a_hub_that_franks_nothing_is_answered_as_before() {
    let profile = LaneRoomProfile::neutral();
    let answered = profile.components_franked_by(None);
    assert_eq!(answered, profile.components());
    assert_eq!(
        answered.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
        vec![
            APP_COMPONENTS,
            crate::room_tree::ROLES_LIST_COMPONENT,
            crate::room_tree::BASE_ROOM_POLICY_COMPONENT,
            mimi_core::operational_parameters::OPERATIONAL_POLICY_COMPONENT_ID,
        ],
        "PLANT-LANE-ROOM-UNFRANKED-SAME: a hub that franks nothing answers other components"
    );
    assert_eq!(
        value(&answered, APP_COMPONENTS),
        Some(encode_component_ids(&LANE_ROOM_NAMED_COMPONENT_IDS).as_slice())
    );
}
