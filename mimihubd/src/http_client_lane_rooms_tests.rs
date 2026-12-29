//! The client lane's room routes: createRoom, submitMessage and update, each acting as the verified user.

use axum::http::StatusCode;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;

use super::client_lane_tests::{call, lane, lane_over, lane_with, signed};
use super::tests::bundle_of;
use super::update_leave_tests::{
    bobs_leave, bundle, by_reference, by_value_change, commit_of, list_change,
};
use crate::client_lane_rooms::{LaneRoomProfile, ROLE_ADMIN, ROLE_MEMBER};

const ALICE: &str = "mimi://havenmessenger.com/u/alice";
const BOB: &str = "mimi://havenmessenger.com/u/bob";
const DAVE: &str = "mimi://havenmessenger.com/u/dave";

const CREATE: &str = "{}";

/// Alice's new room, through the lane.
async fn alices_room(l: &super::client_lane_tests::Lane) -> String {
    let (status, body) = call(&l.router, signed(&l.key, "createRoom", ALICE, CREATE)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body["room"].as_str().expect("room").to_string()
}

/// A room made through the lane with the neutral profile is hosted here, under a fresh URI, with its creator as the only
/// participant and its admin, and refuses external Commits. Revert check: leave external Commits allowed, and the room
/// takes them.
#[tokio::test]
async fn create_room_makes_the_user_its_admin_with_external_commits_refused() {
    let l = lane("create-room");
    let room = alices_room(&l).await;
    let id = room
        .strip_prefix("mimi://havenmessenger.com/r/")
        .expect("a room hosted here");
    assert!(
        id.len() == 32 && id.chars().all(|c| c.is_ascii_hexdigit()),
        "{room}"
    );
    let p = l.provider.lock().unwrap();
    assert_eq!(
        p.list_participants(&room).unwrap(),
        vec![(ALICE.to_string(), "havenmessenger.com".to_string())]
    );
    assert_eq!(p.store.member_role(&room, ALICE).unwrap(), Some(ROLE_ADMIN));
    assert!(
        !p.external_commits_allowed(&room).unwrap(),
        "PLANT-LANE-ROOM-EXTERNAL: a lane room allows external Commits"
    );
    drop(p);
    assert_ne!(alices_room(&l).await, room, "each room is new");
}

/// createRoom takes nothing from the client: a request naming a policy is refused.
#[tokio::test]
async fn create_room_takes_no_policy_from_the_client() {
    let l = lane("create-room-policy");
    for body in [
        r#"{"policy":"haven-default"}"#,
        r#"{"policy":"open"}"#,
        "not json",
    ] {
        let (status, _) = call(&l.router, signed(&l.key, "createRoom", ALICE, body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
}

/// The deployment's profile decides what a lane room starts with: under a profile whose creator is a member and whose
/// rooms allow external Commits, the room is so. Revert check: create every room from the neutral profile, and this
/// room refuses external Commits.
#[tokio::test]
async fn the_deployments_profile_decides_the_room() {
    let mut profile = LaneRoomProfile::neutral();
    profile.creator_role = ROLE_MEMBER;
    profile.external_commit_allowed = true;
    let l = lane_with("create-room-profile", profile);
    let room = alices_room(&l).await;
    let p = l.provider.lock().unwrap();
    assert_eq!(
        p.store.member_role(&room, ALICE).unwrap(),
        Some(ROLE_MEMBER)
    );
    assert!(
        p.external_commits_allowed(&room).unwrap(),
        "PLANT-LANE-PROFILE: the room ignored the deployment's profile"
    );
}

/// The components createRoom answered, as (id, data).
fn answered_components(created: &serde_json::Value) -> Vec<(u16, Vec<u8>)> {
    created["components"]
        .as_array()
        .expect("components")
        .iter()
        .map(|component| {
            (
                u16::try_from(component["id"].as_u64().unwrap()).unwrap(),
                STANDARD
                    .decode(component["data"].as_str().unwrap())
                    .unwrap(),
            )
        })
        .collect()
}

/// On a hub with franking keys, createRoom answers the hub's published agent as the room's `franking_agent`, with
/// `frank_aad` in its `safe_aad` and both franking components named, so the room is franked from its first message; on a
/// hub with none, neither. Revert check: answer the room's components alone whatever the hub holds, and the franking
/// hub's room names no agent (PLANT-CREATE-ROOM-FRANKS).
#[tokio::test]
async fn create_room_names_the_hubs_franking_agent_when_it_franks() {
    use mimi_core::app_components::{decode_component_ids, APP_COMPONENTS, SAFE_AAD};
    use mimi_core::franking::{FRANKING_AGENT, FRANK_AAD};
    let keys = crate::franking::FrankingKeys::parse(
        &format!(
            "[[hub_key]]\nid = \"h\"\nsince = \"2020-01-01\"\nkey = \"{}\"\n[[signing_key]]\nid = \"a\"\nseed = \"{}\"\n",
            STANDARD.encode([0x21; 32]),
            STANDARD.encode([0x43; 32])
        ),
        "havenmessenger.com",
    )
    .unwrap();
    let hub = crate::Provider::in_memory("havenmessenger.com")
        .unwrap()
        .with_franking(std::sync::Arc::new(keys));
    let agent = hub.published_franking_agent().unwrap().to_vec();
    let l = lane_over("create-room-franks", hub, LaneRoomProfile::neutral());
    let (status, created) = call(&l.router, signed(&l.key, "createRoom", ALICE, CREATE)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let components = answered_components(&created);
    let value = |id: u16| {
        components
            .iter()
            .find(|(held, _)| *held == id)
            .map(|(_, value)| value.clone())
    };
    assert_eq!(
        value(FRANKING_AGENT),
        Some(agent),
        "PLANT-CREATE-ROOM-FRANKS: a franking hub's room names no agent"
    );
    assert_eq!(
        value(SAFE_AAD).as_deref().and_then(decode_component_ids),
        Some(vec![FRANK_AAD])
    );
    let named = value(APP_COMPONENTS)
        .as_deref()
        .and_then(decode_component_ids)
        .unwrap();
    assert!(
        named.contains(&FRANK_AAD) && named.contains(&FRANKING_AGENT),
        "{named:04x?}"
    );

    let plain = lane("create-room-unfranked");
    let (status, created) = call(
        &plain.router,
        signed(&plain.key, "createRoom", ALICE, CREATE),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(
        answered_components(&created),
        LaneRoomProfile::neutral().components(),
        "a hub that franks nothing answers the room's components alone"
    );
}

/// A participant's message reaches the room's other local member, and not its sender, and the answer carries the hub's
/// acceptance time in milliseconds; a user who is not a participant is refused and nothing is queued. Revert check:
/// skip the sender's authorization, and Dave's message reaches Bob.
#[tokio::test]
async fn a_participant_sends_and_a_non_participant_is_refused() {
    let l = lane("submit");
    let room = alices_room(&l).await;
    {
        let p = l.provider.lock().unwrap();
        p.add_participant(&room, BOB, 1).unwrap();
        p.set_member_role(&room, BOB, ROLE_MEMBER).unwrap();
    }
    let mut sender = crate::mls_fixtures::Sender::new();
    let (one, two) = (sender.message(b"one"), sender.message(b"two"));
    let send = |message: &[u8]| {
        format!(
            r#"{{"room":"{room}","message":"{}"}}"#,
            STANDARD.encode(message)
        )
    };
    let before = crate::outbox::now_ms();
    let (status, body) = call(
        &l.router,
        signed(&l.key, "submitMessage", ALICE, &send(&one)),
    )
    .await;
    let after = crate::outbox::now_ms();
    assert_eq!(status, StatusCode::OK, "{body}");
    let accepted = body["accepted_timestamp"].as_u64();
    assert!(
        accepted.is_some_and(|at| (before..=after).contains(&at)),
        "PLANT-LANE-ACCEPTED-AT: the answer {body} does not carry the hub's acceptance time"
    );
    let (status, _) = call(
        &l.router,
        signed(&l.key, "submitMessage", DAVE, &send(&two)),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let p = l.provider.lock().unwrap();
    let bobs = p.lane_inbox(BOB, 0, 0, None, 10).unwrap().messages;
    let bobs: Vec<Vec<u8>> = bobs.into_iter().map(|item| item.bytes).collect();
    assert_eq!(
        bobs,
        vec![one.clone()],
        "PLANT-LANE-SUBMIT: a non-participant's message was delivered"
    );
    assert!(p
        .lane_inbox(ALICE, 0, 0, None, 10)
        .unwrap()
        .messages
        .is_empty());
}

/// An update sent on the lane goes through the same checks as on the wire and answers with the wire's answers: a Commit
/// at the room's epoch is applied, the same Commit again is of a past epoch, and bytes that are no UpdateRequest are an
/// invalid proposal.
#[tokio::test]
async fn an_update_from_the_lane_applies_and_answers_like_the_wire() {
    let l = lane("update");
    // Alice's Commits here are hand-built: no tree could take them.
    l.provider.lock().unwrap().policy.untracked_rooms = crate::policy::UntrackedRooms::Accept;
    let room = alices_room(&l).await;
    let commit = bundle_of(commit_of(0, &[by_value_change(&list_change(&[BOB], &[]))]));
    let update = |bytes: &[u8]| {
        format!(
            r#"{{"room":"{room}","update":"{}"}}"#,
            STANDARD.encode(bytes)
        )
    };
    let (status, body) = call(&l.router, signed(&l.key, "update", ALICE, &update(&commit))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, serde_json::json!({"answer": "success", "epoch": 1}));
    assert_eq!(
        l.provider
            .lock()
            .unwrap()
            .list_participants(&room)
            .unwrap()
            .len(),
        2
    );
    let (_, body) = call(&l.router, signed(&l.key, "update", ALICE, &update(&commit))).await;
    assert_eq!(
        body,
        serde_json::json!({"answer": "wrongEpoch", "current_epoch": 1})
    );
    let (_, body) = call(
        &l.router,
        signed(&l.key, "update", ALICE, &update(b"not one")),
    )
    .await;
    assert_eq!(body["answer"], "invalidProposal", "{body}");
}

/// The lane's update acts as its user: Bob's leave, carried in Alice's request, is refused; in Bob's own, it is held.
/// Revert check: send lane updates as an anonymous peer, and Bob's own leave is refused too.
#[tokio::test]
async fn a_leave_on_the_lane_is_its_senders_own() {
    let l = lane("leave");
    // Alice's Commits here are hand-built: no tree could take them.
    l.provider.lock().unwrap().policy.untracked_rooms = crate::policy::UntrackedRooms::Accept;
    let room = alices_room(&l).await;
    let update = |bytes: &[u8]| {
        format!(
            r#"{{"room":"{room}","update":"{}"}}"#,
            STANDARD.encode(bytes)
        )
    };
    let add_bob = bundle_of(commit_of(0, &[by_value_change(&list_change(&[BOB], &[]))]));
    let (_, body) = call(
        &l.router,
        signed(&l.key, "update", ALICE, &update(&add_bob)),
    )
    .await;
    assert_eq!(body["answer"], "success", "{body}");
    let (messages, _, _) = bobs_leave();
    let leave = bundle(&messages);
    let (_, body) = call(&l.router, signed(&l.key, "update", ALICE, &update(&leave))).await;
    assert_eq!(body["answer"], "notAllowed", "{body}");
    let (_, body) = call(&l.router, signed(&l.key, "update", BOB, &update(&leave))).await;
    assert_eq!(
        body["answer"], "success",
        "PLANT-LANE-UPDATE-REQUESTER: Bob's own leave on the lane was refused: {body}"
    );
}

/// A Commit the hub refuses for its proposals is answered with their names, so the client knows what to do: take in the one
/// it left out, or let go of the one the hub doesn't hold.
///
/// Revert check: answer with the words alone, and a client that lacks a proposal can't tell which (PLANT-LANE-NAMES-NONE).
#[tokio::test]
async fn a_commit_refused_for_its_proposals_is_told_which() {
    let l = lane("named");
    // Alice's Commits here are hand-built: no tree could take them.
    l.provider.lock().unwrap().policy.untracked_rooms = crate::policy::UntrackedRooms::Accept;
    let room = alices_room(&l).await;
    let update = |bytes: &[u8]| {
        format!(
            r#"{{"room":"{room}","update":"{}"}}"#,
            STANDARD.encode(bytes)
        )
    };
    let adds = |epoch: u64, user: &str| {
        bundle_of(commit_of(
            epoch,
            &[by_value_change(&list_change(&[user], &[]))],
        ))
    };
    let (_, body) = call(
        &l.router,
        signed(&l.key, "update", ALICE, &update(&adds(0, BOB))),
    )
    .await;
    assert_eq!(body["answer"], "success", "{body}");
    let (messages, _, _) = bobs_leave();
    let leave = update(&bundle(&messages));
    let (_, body) = call(&l.router, signed(&l.key, "update", BOB, &leave)).await;
    assert_eq!(body["answer"], "success", "{body}");

    let names = |messages: &[Vec<u8>]| -> Vec<serde_json::Value> {
        messages
            .iter()
            .map(|message| {
                let read = mimi_core::commit_wire::decode_proposal_message(message).unwrap();
                STANDARD.encode(read.reference).into()
            })
            .collect()
    };
    let (_, body) = call(
        &l.router,
        signed(&l.key, "update", ALICE, &update(&adds(1, DAVE))),
    )
    .await;
    assert_eq!(body["answer"], "invalidProposal", "{body}");
    assert_eq!(
        body["proposals"].as_array(),
        Some(&names(&messages)),
        "PLANT-LANE-NAMES-NONE: what the Commit leaves out"
    );
    let unknown = [7; 32];
    let naming = bundle_of(commit_of(1, &[by_reference(&unknown)]));
    let (_, body) = call(&l.router, signed(&l.key, "update", ALICE, &update(&naming))).await;
    assert_eq!(
        body["proposals"],
        serde_json::json!([STANDARD.encode(unknown)]),
        "PLANT-LANE-NAMES-NONE: what the hub doesn't hold: {body}"
    );
}

/// A did_webvh room through the lane's own HTTP `update`: Alice's group starts with the components `createRoom` gave,
/// the list naming her in the creator's role, and the did_webvh record and `app_components`; her first Commit adds Bob,
/// a did_webvh client, with his head and his listing. The lane answers `success` and the room is tracked. Revert check:
/// let the Commit decoder refuse a non-Basic Add, and the lane answers `invalidProposal`.
#[tokio::test]
async fn a_did_webvh_room_seeds_through_the_lanes_update() {
    use crate::didwebvh_fixtures::{
        app_components, commit, group_with, head_of, heads, record, Change, APP_COMPONENTS,
    };
    use crate::mls_fixtures::Member;
    use crate::room_tree::PARTICIPANT_LIST_COMPONENT;
    use mimi_core::participant_list::{
        encode_participant_list_data, encode_participant_list_update, ParticipantListData,
        ParticipantListUpdate, UserRolePair,
    };
    use mimi_core::protocol_wire::{GroupInfoOption, GroupInfoRepresentation, HandshakeBundle};
    let list = |pairs: &[(&str, u32)]| {
        encode_participant_list_data(&ParticipantListData {
            participants: pairs
                .iter()
                .map(|(user, role)| UserRolePair {
                    user_uri: (*user).to_string(),
                    role_index: *role,
                })
                .collect(),
        })
        .unwrap()
    };
    let l = lane("did-webvh-update");
    let (status, created) = call(&l.router, signed(&l.key, "createRoom", ALICE, CREATE)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let room = created["room"].as_str().unwrap().to_string();
    let creator_role = u32::try_from(created["creator_role"].as_u64().unwrap()).unwrap();
    let mut components: Vec<(u16, Vec<u8>)> = created["components"]
        .as_array()
        .unwrap()
        .iter()
        .map(|component| {
            (
                u16::try_from(component["id"].as_u64().unwrap()).unwrap(),
                STANDARD
                    .decode(component["data"].as_str().unwrap())
                    .unwrap(),
            )
        })
        .collect();
    let alice = Member::did_webvh(ALICE, "alice");
    let bob = Member::did_webvh(BOB, "bob");
    components.push((PARTICIPANT_LIST_COMPONENT, list(&[(ALICE, creator_role)])));
    components.push((APP_COMPONENTS, app_components(&[heads()])));
    components.push((heads(), record([head_of(&alice)])));
    let mut group = group_with(&alice, room.as_bytes(), &components);
    let listing = ParticipantListUpdate {
        added_participants: vec![UserRolePair {
            user_uri: BOB.to_string(),
            role_index: ROLE_MEMBER,
        }],
        ..ParticipantListUpdate::default()
    };
    let (commit, group_info, tree) = commit(
        &mut group,
        &alice,
        Change {
            adds: vec![&bob],
            record: Some(record([head_of(&alice), head_of(&bob)])),
            updates: vec![(
                PARTICIPANT_LIST_COMPONENT,
                encode_participant_list_update(&listing).unwrap(),
                list(&[(ALICE, creator_role), (BOB, ROLE_MEMBER)]),
            )],
            ..Change::default()
        },
    );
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
    let body = format!(
        r#"{{"room":"{room}","update":"{}"}}"#,
        STANDARD.encode(&request)
    );
    let (status, answer) = call(&l.router, signed(&l.key, "update", ALICE, &body)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        answer["answer"], "success",
        "PLANT-LANE-HTTP-DIDWEBVH: {answer}"
    );
    let p = l.provider.lock().unwrap();
    assert!(
        p.room_tracking(&room).unwrap().is_some(),
        "the room is tracked"
    );
    assert_eq!(p.list_participants(&room).unwrap().len(), 2);
}
