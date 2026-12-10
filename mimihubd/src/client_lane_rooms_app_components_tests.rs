//! A lane room built from what createRoom answers names every component its GroupContext holds (mls-extensions §5), so
//! a strict client takes the Welcome; built from the answer without `app_components`, it does not.

use mimi_core::app_components::{unnamed_components, APP_COMPONENTS};
use mimi_core::participant_list::{
    encode_participant_list_data, ParticipantListData, UserRolePair,
};
use openmls::prelude::MlsGroup;

use super::LaneRoomProfile;
use crate::mls_fixtures::{add_and_join, Member};
use crate::room_tree::PARTICIPANT_LIST_COMPONENT;

const ALICE: &str = "mimi://hub.example/u/alice";
const BOB: &str = "mimi://hub.example/u/bob";

/// Alice's room from `components` and the participant list a lane client adds, and Bob's group from its Welcome.
fn bobs_group(components: Vec<(u16, Vec<u8>)>) -> MlsGroup {
    let alice = Member::new(ALICE);
    let bob = Member::new(BOB);
    let list = ParticipantListData {
        participants: vec![UserRolePair {
            user_uri: ALICE.into(),
            role_index: 2,
        }],
    };
    let mut components = components;
    components.push((
        PARTICIPANT_LIST_COMPONENT,
        encode_participant_list_data(&list).unwrap(),
    ));
    let mut group = alice.create_group_exactly(b"mimi://hub.example/r/lounge", &components);
    add_and_join(&mut group, &alice, &bob)
}

/// The components the GroupContext a member received holds state for that its `app_components` does not list.
fn unnamed(group: &MlsGroup) -> Vec<u16> {
    let dictionary = group
        .extensions()
        .app_data_dictionary()
        .expect("a lane room carries an app data dictionary")
        .dictionary();
    let ids: Vec<u16> = dictionary.entries().map(|entry| entry.id()).collect();
    unnamed_components(&ids, dictionary.get(&APP_COMPONENTS))
}

/// The GroupContext Bob receives in his Welcome lists every component it holds: the policy components createRoom
/// answered and the participant list the client added. Built from the answer without its `app_components`, it leaves
/// all four unnamed, which a strict client refuses. Revert check: drop `app_components` from createRoom's answer, and
/// the room's components are unnamed.
#[test]
fn a_lane_room_names_every_component_it_holds() {
    let answered = LaneRoomProfile::neutral().components();
    assert!(
        unnamed(&bobs_group(answered.clone())).is_empty(),
        "PLANT-LANE-ROOM-NAMES: the room's GroupContext leaves a component unnamed"
    );
    let without: Vec<_> = answered
        .into_iter()
        .filter(|(id, _)| *id != APP_COMPONENTS)
        .collect();
    assert_eq!(
        unnamed(&bobs_group(without)),
        super::LANE_ROOM_COMPONENT_IDS,
        "the old shape names nothing"
    );
}

/// createRoom's `app_components` names room metadata (`0x0023`) beside the components a lane room holds from creation,
/// so a member may set the room's metadata later without changing which components the room requires. Revert check:
/// answer only the components the room starts with, and room metadata is not named.
#[test]
fn a_lane_room_names_room_metadata_from_the_start() {
    let answered = LaneRoomProfile::neutral().components();
    let named = answered
        .iter()
        .find(|(id, _)| *id == APP_COMPONENTS)
        .and_then(|(_, value)| mimi_core::app_components::decode_component_ids(value))
        .expect("createRoom answers app_components");
    assert!(
        named.contains(&mimi_core::room_metadata::ROOM_METADATA_COMPONENT_ID),
        "PLANT-LANE-ROOM-METADATA: createRoom's app_components does not name room metadata: {named:04x?}"
    );
    assert!(
        !answered
            .iter()
            .any(|(id, _)| *id == mimi_core::room_metadata::ROOM_METADATA_COMPONENT_ID),
        "a lane room holds no metadata from creation"
    );
}
