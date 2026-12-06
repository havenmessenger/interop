//! `canOpenJoin` in policy validation (room-policy-04 §8.1.1): it may sit on role 0 only, and role 0 holding it
//! without an entry from role 0 still validates (the join is what is refused then); the maximum constraints in the
//! JSON a hub keeps a policy as.

use super::*;

fn role(index: u32, capabilities: Vec<Capability>, changes: Vec<(u32, Vec<u32>)>) -> Role {
    Role {
        role_index: index,
        role_name: format!("role {index}"),
        capabilities,
        authorized_role_changes: changes
            .into_iter()
            .map(
                |(from_role_index, target_role_indexes)| SingleSourceRoleChangeTargets {
                    from_role_index,
                    target_role_indexes,
                },
            )
            .collect(),
        maximum_participants: None,
        maximum_active_participants: None,
    }
}

fn policy(roles: Vec<Role>) -> RoomPolicy {
    RoomPolicy {
        base: BaseRoomPolicy::default(),
        roles,
    }
}

fn member() -> Role {
    role(3, vec![Capability::SendMessage], vec![(3, vec![0])])
}

/// Role 0 holding `canOpenJoin` validates with an entry from role 0 and without one; the draft's requirement for the
/// entry is applied when a user joins. Revert check: refuse role 0's `canOpenJoin` without the entry, and the policy
/// without it is refused.
#[test]
fn role_zero_may_hold_open_join_with_or_without_an_entry_from_role_zero() {
    let without_entry = policy(vec![role(0, vec![Capability::OpenJoin], vec![]), member()]);
    assert!(
        without_entry.validate().is_ok(),
        "PLANT-OPEN-JOIN-NO-ENTRY-VALIDATES: {:?}",
        without_entry.validate()
    );
    let with_entry = policy(vec![
        role(0, vec![Capability::OpenJoin], vec![(0, vec![3])]),
        member(),
    ]);
    assert!(with_entry.validate().is_ok());
}

/// `canOpenJoin` on any role but 0 is refused, and role 0 holds no capability but `canOpenJoin`. Revert check: drop
/// the non-zero check, and role 2 holding it validates.
#[test]
fn open_join_on_a_non_zero_role_is_refused() {
    for index in [2, 3] {
        let on_member = policy(vec![
            role(index, vec![Capability::OpenJoin], vec![]),
            role(4, vec![Capability::SendMessage], vec![]),
        ]);
        let refused = on_member.validate();
        assert!(
            matches!(&refused, Err(RoomPolicyError::RoleDefinition(why)) if why.contains("MUST NOT appear in a non-zero role")),
            "PLANT-OPEN-JOIN-NON-ZERO: role {index} holding canOpenJoin was {refused:?}"
        );
    }
    let banned = policy(vec![Role {
        role_name: "banned".into(),
        ..role(1, vec![Capability::OpenJoin], vec![])
    }]);
    assert!(banned.validate().is_err());
    let sends = policy(vec![
        role(
            0,
            vec![Capability::OpenJoin, Capability::SendMessage],
            vec![(0, vec![3])],
        ),
        member(),
    ]);
    assert!(sends.validate().is_err());
}

/// A policy kept as JSON before roles carried the maximum constraints reads with neither; one carrying them keeps
/// both, and a role without them writes no key for them.
#[test]
fn a_kept_policy_reads_with_or_without_the_maximum_constraints() {
    let before = r#"{"base":{"fixed_membership":false,"parent_dependant":false,"discoverable":false},"roles":[{"role_index":0,"role_name":"r0","capabilities":["OpenJoin"],"authorized_role_changes":[{"from_role_index":0,"target_role_indexes":[3]}]},{"role_index":3,"role_name":"member","capabilities":["SendMessage"]}]}"#;
    let read: RoomPolicy = serde_json::from_str(before).unwrap();
    assert!(read.validate().is_ok());
    assert!(read
        .roles
        .iter()
        .all(|role| role.maximum_participants.is_none()
            && role.maximum_active_participants.is_none()));
    assert_eq!(read.role(0).unwrap().targets_from(0), &[3]);
    assert_eq!(serde_json::to_string(&read).unwrap(), before);

    let mut limited = read.clone();
    limited.roles[1].maximum_participants = Some(20);
    limited.roles[1].maximum_active_participants = Some(5);
    let written = serde_json::to_string(&limited).unwrap();
    assert!(written.contains(r#""maximum_participants":20,"maximum_active_participants":5"#));
    assert_eq!(
        serde_json::from_str::<RoomPolicy>(&written).unwrap(),
        limited
    );
}
