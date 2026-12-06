//! Open joins (room-policy-04 §8.1.1): an unlisted user's external Commit adds that user to the participant list, into
//! a role role 0 offers from role 0, below that role's maximum; each refusal by its name. Carol, of example.com, is
//! not in Alice's room.

use mimi_core::participant_list::{encode_participant_list_update, ParticipantListUpdate};

use super::*;
use crate::mls_fixtures::external_commit_updating;

const CAROL: &str = "mimi://example.com/u/carol";
const MEMBER: u32 = 3;

/// Role 0 holding `canOpenJoin`, offering `offers` from role 0 (no entry when empty).
fn opener(offers: &[u32]) -> Role {
    Role {
        role_index: 0,
        role_name: "non-participant".into(),
        capabilities: vec![Capability::OpenJoin],
        authorized_role_changes: if offers.is_empty() {
            vec![]
        } else {
            vec![SingleSourceRoleChangeTargets {
                from_role_index: 0,
                target_role_indexes: offers.to_vec(),
            }]
        },
        maximum_participants: None,
        maximum_active_participants: None,
    }
}

/// [`roles`] (Alice in 2, Bob in 3) with `zero` as role 0 and role 3 carrying the two maximum constraints given.
fn open_roles(zero: Option<Role>, maximum: Option<u32>, maximum_active: Option<u32>) -> Vec<Role> {
    let mut list = roles(true);
    for role in &mut list {
        if role.role_index == MEMBER {
            role.maximum_participants = maximum;
            role.maximum_active_participants = maximum_active;
        }
    }
    list.extend(zero);
    list
}

/// Carol's external Commit joining Alice's room as `role_index`, adding herself to the participant list.
fn carols_join(room: &Room, role_index: u32) -> Vec<u8> {
    let carol = Member::new(CAROL);
    let info = group_info_after(&room.group, &room.alice);
    let joiner = UserRolePair {
        user_uri: CAROL.into(),
        role_index,
    };
    let update = encode_participant_list_update(&ParticipantListUpdate {
        added_participants: vec![joiner.clone()],
        ..Default::default()
    })
    .unwrap();
    let after = ParticipantListData {
        participants: vec![
            UserRolePair {
                user_uri: ALICE.into(),
                role_index: 2,
            },
            UserRolePair {
                user_uri: BOB.into(),
                role_index: MEMBER,
            },
            joiner,
        ],
    };
    external_commit_updating(
        &info,
        room.group.export_ratchet_tree().into(),
        &carol,
        &[(
            PARTICIPANT_LIST_COMPONENT,
            update,
            encode_participant_list_data(&after).unwrap(),
        )],
    )
}

/// The room in `p` with `roles`, open to external Commits.
fn open_room(p: &Provider, roles: &[Role]) -> Room {
    room(p, roles, Some(&operational(true)), true)
}

fn refused_as(result: &Result<(), UpdateRefusal>, name: &str) -> bool {
    matches!(result, Err(UpdateRefusal::Policy(why)) if why.starts_with(name))
}

/// Carol's role in the hub's participant list, if she is in it.
fn carols_role(p: &Provider) -> Option<Option<u32>> {
    p.store
        .list_participant_rows(ROOM)
        .unwrap()
        .into_iter()
        .find(|row| row.member_uri == CAROL)
        .map(|row| row.role_index)
}

fn members(p: &Provider) -> usize {
    let tracking = p.room_tracking(ROOM).unwrap().unwrap();
    PublicGroup::load(&p.store.groups(), &GroupId::from_slice(&tracking.group_id))
        .unwrap()
        .unwrap()
        .members()
        .count()
}

/// The policy as reported to us: role 0 holds `canOpenJoin` and its `authorized_role_changes` has no entry from role 0.
/// The hub takes the room (the policy validates), and Carol's open join is refused as open-join-no-target. With an
/// entry from role 0 naming role 3, her join lands: she is listed in role 3 and her client is in the tree. Revert
/// check: skip the no-target check, and her join into role 3 is refused as role-not-offered instead.
#[test]
fn role_zero_without_an_entry_from_role_zero_takes_no_open_join() {
    let p = Provider::in_memory("hub.example").unwrap();
    let room_ = open_room(&p, &open_roles(Some(opener(&[])), None, None));
    assert!(
        p.room_policy(ROOM)
            .unwrap()
            .is_some_and(|policy| policy.role(0).is_some()),
        "the room's policy, role 0 included, was kept"
    );
    let result = apply(&p, &carols_join(&room_, MEMBER));
    assert!(
        refused_as(&result, "open-join-no-target"),
        "PLANT-OPEN-JOIN-NO-TARGET: {result:?}"
    );
    assert_eq!(carols_role(&p), None);
    assert_eq!(members(&p), 2);
    assert!(!p.may_fetch_group_info(ROOM, CAROL));

    let p = Provider::in_memory("hub.example").unwrap();
    let room_ = open_room(&p, &open_roles(Some(opener(&[MEMBER])), None, None));
    let may_fetch = p.may_fetch_group_info(ROOM, CAROL);
    let result = apply(&p, &carols_join(&room_, MEMBER));
    assert!(result.is_ok(), "PLANT-OPEN-JOIN-LANDS: {result:?}");
    assert!(
        may_fetch,
        "PLANT-OPEN-JOIN-FETCH: Carol could not fetch the GroupInfo"
    );
    assert_eq!(carols_role(&p), Some(Some(MEMBER)));
    assert_eq!(members(&p), 3);
}

/// An open join takes only a non-zero role role 0 offers from role 0: role 2, not offered, is refused as
/// role-not-offered. A Commit adding Carol into role 0 is refused before the policy is read (a participant list holds
/// no one in role 0), and the policy refuses that target too, were it to arrive, even when role 0 names it. Revert
/// check: skip the offered check, and Carol joins as an admin.
#[test]
fn an_open_join_takes_only_an_offered_role() {
    let p = Provider::in_memory("hub.example").unwrap();
    let room_ = open_room(&p, &open_roles(Some(opener(&[MEMBER])), None, None));
    let result = apply(&p, &carols_join(&room_, 2));
    assert!(
        refused_as(&result, "role-not-offered"),
        "PLANT-OPEN-JOIN-OFFERED: Carol joined as an admin: {result:?}"
    );
    assert_eq!(carols_role(&p), None);

    let result = apply(&p, &carols_join(&room_, 0));
    assert!(
        matches!(result, Err(UpdateRefusal::Invalid(_))),
        "{result:?}"
    );
    let into_zero = ParticipantListUpdate {
        added_participants: vec![UserRolePair {
            user_uri: CAROL.into(),
            role_index: 0,
        }],
        ..Default::default()
    };
    // Even a role 0 that names 0 among its targets gives no open join into role 0.
    let offers_zero = Provider::in_memory("hub.example").unwrap();
    let _room = open_room(
        &offers_zero,
        &open_roles(Some(opener(&[MEMBER, 0])), None, None),
    );
    let result = offers_zero.authorize_external_join(ROOM, CAROL, Some(&into_zero));
    assert!(
        refused_as(&result, "role-not-offered"),
        "PLANT-OPEN-JOIN-ZERO: {result:?}"
    );
    assert_eq!(carols_role(&p), None);
    assert_eq!(members(&p), 2);
}

/// A role at its maximum_participants_constraint takes no open join (room-full): Bob alone holds role 3, so a maximum
/// of 1 refuses Carol and a maximum of 2 takes her. Revert check: skip the count, and Carol joins a full role.
#[test]
fn a_full_role_takes_no_open_join() {
    let p = Provider::in_memory("hub.example").unwrap();
    let room_ = open_room(&p, &open_roles(Some(opener(&[MEMBER])), Some(1), None));
    let result = apply(&p, &carols_join(&room_, MEMBER));
    assert!(
        refused_as(&result, "room-full"),
        "PLANT-OPEN-JOIN-FULL: {result:?}"
    );
    assert!(!p.may_fetch_group_info(ROOM, CAROL));

    let p = Provider::in_memory("hub.example").unwrap();
    let room_ = open_room(&p, &open_roles(Some(opener(&[MEMBER])), Some(2), None));
    let result = apply(&p, &carols_join(&room_, MEMBER));
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(carols_role(&p), Some(Some(MEMBER)));
}

/// This hub does not count active participants, so a role carrying a maximum_active_participants_constraint takes no
/// open join (active-limit-unenforced), whatever the limit. Revert check: ignore that constraint, and Carol joins.
#[test]
fn a_role_with_an_active_limit_takes_no_open_join() {
    let p = Provider::in_memory("hub.example").unwrap();
    let room_ = open_room(&p, &open_roles(Some(opener(&[MEMBER])), None, Some(100)));
    let result = apply(&p, &carols_join(&room_, MEMBER));
    assert!(
        refused_as(&result, "active-limit-unenforced"),
        "PLANT-OPEN-JOIN-ACTIVE: {result:?}"
    );
    assert_eq!(carols_role(&p), None);
}

/// Without `canOpenJoin` on role 0 (role 0 defined without it, or not defined), an unlisted user's join is refused as
/// no-open-join: this hub reads neither joining codes nor preauthorized users. Revert check: skip the capability check,
/// and Carol joins a room that is not open.
#[test]
fn a_room_whose_role_zero_lacks_open_join_takes_no_open_join() {
    let closed_zero = Role {
        capabilities: vec![],
        ..opener(&[MEMBER])
    };
    for zero in [Some(closed_zero), None] {
        let p = Provider::in_memory("hub.example").unwrap();
        let room_ = open_room(&p, &open_roles(zero.clone(), None, None));
        let result = apply(&p, &carols_join(&room_, MEMBER));
        assert!(
            refused_as(&result, "no-open-join"),
            "PLANT-OPEN-JOIN-CAPABILITY: {zero:?}: {result:?}"
        );
        assert!(!p.may_fetch_group_info(ROOM, CAROL));
    }
}
