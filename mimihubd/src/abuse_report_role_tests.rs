//! Who may report abuse in a room (room-policy-04 §8.3 `canReportAbuse`, protocol-07 §5.9).

use mimi_core::protocol_wire::{AbuseReport, IdentifierUri, ABUSE_TYPE_RESERVED};
use mimi_core::room_policy::{BaseRoomPolicy, Capability, Role, RoomPolicy};
use mimi_core::room_policy_wire::{decode_role_data, encode_role_data};

use super::ReportNotAllowed;
use crate::client_lane_rooms::LaneRoomProfile;
use crate::peer::PeerIdentity;
use crate::Provider;

const ROOM: &str = "mimi://hub.example/r/room";
const ALICE: &str = "mimi://a.example/u/alice";
const CAROL: &str = "mimi://a.example/u/carol";
const MALLORY: &str = "mimi://b.example/u/mallory";
/// A role whose holder may report.
const REPORTER: u32 = 2;
/// A role whose holder may send but not report.
const QUIET: u32 = 3;

fn role(role_index: u32, role_name: &str, capabilities: Vec<Capability>) -> Role {
    Role {
        role_index,
        role_name: role_name.into(),
        capabilities,
        authorized_role_changes: Vec::new(),
        maximum_participants: None,
        maximum_active_participants: None,
    }
}

fn policy(reporting: bool) -> RoomPolicy {
    let mut member = vec![Capability::SendMessage];
    if reporting {
        member.push(Capability::ReportAbuse);
    }
    RoomPolicy {
        base: BaseRoomPolicy::default(),
        roles: vec![
            role(1, "banned", Vec::new()),
            role(REPORTER, "member", member),
            role(QUIET, "quiet", vec![Capability::SendMessage]),
        ],
    }
}

/// A hub hosting `ROOM` with Alice (role `REPORTER`) and Carol (role `QUIET`) of a.example listed, under `policy` when
/// given.
fn hub(policy: Option<RoomPolicy>) -> Provider {
    let hub = Provider::in_memory("hub.example").unwrap();
    hub.add_participant(ROOM, ALICE, 1).unwrap();
    hub.add_participant(ROOM, CAROL, 1).unwrap();
    if let Some(policy) = policy {
        hub.set_room_policy(ROOM, &policy, 1).unwrap();
        hub.set_member_role(ROOM, ALICE, REPORTER).unwrap();
        hub.set_member_role(ROOM, CAROL, QUIET).unwrap();
    }
    hub
}

fn report(reporter: &str) -> AbuseReport {
    AbuseReport {
        reporting_user: IdentifierUri(reporter.into()),
        alleged_abuser_uri: IdentifierUri(MALLORY.into()),
        reason_code: ABUSE_TYPE_RESERVED,
        note: String::new(),
        messages: Vec::new(),
    }
}

/// Whether the report is taken from `provider` in `room`, with the store checked to agree.
fn taken(hub: &Provider, room: &str, reporter: &str, provider: &str) -> bool {
    let peer = PeerIdentity::signed(provider);
    let before = hub.abuse_report_count(room).unwrap_or(0);
    match hub.process_report_abuse(room, &report(reporter), Some(&peer), 1) {
        Ok(()) => {
            assert_eq!(hub.abuse_report_count(room).unwrap(), before + 1);
            true
        }
        Err(e) => {
            assert!(e.is::<ReportNotAllowed>(), "{e}");
            assert_eq!(
                hub.abuse_report_count(room).unwrap_or(0),
                before,
                "a refused report is not stored"
            );
            false
        }
    }
}

#[test]
fn a_member_whose_role_holds_it_may_report() {
    assert!(taken(&hub(Some(policy(true))), ROOM, ALICE, "a.example"));
}

#[test]
fn a_member_whose_role_lacks_it_is_refused() {
    assert!(!taken(&hub(Some(policy(true))), ROOM, CAROL, "a.example"));
}

#[test]
fn a_room_whose_roles_grant_it_to_no_one_refuses_a_listed_participant() {
    assert!(!taken(&hub(Some(policy(false))), ROOM, ALICE, "a.example"));
}

#[test]
fn an_unlisted_reporter_holds_role_zero_and_is_refused() {
    assert!(!taken(
        &hub(Some(policy(true))),
        ROOM,
        "mimi://a.example/u/dave",
        "a.example"
    ));
}

#[test]
fn an_unnamed_reporter_holds_role_zero() {
    assert!(!taken(&hub(Some(policy(true))), ROOM, "", "a.example"));
    assert!(
        taken(&hub(None), ROOM, "", "a.example"),
        "a room with no policy has no role checks"
    );
}

#[test]
fn a_room_with_no_policy_takes_a_user_of_the_sending_provider() {
    assert!(taken(
        &hub(None),
        ROOM,
        "mimi://a.example/u/dave",
        "a.example"
    ));
}

#[test]
fn a_reporter_must_be_a_user_of_the_sending_provider() {
    for policy in [Some(policy(true)), None] {
        assert!(!taken(&hub(policy), ROOM, ALICE, "b.example"));
    }
    // Nor of this hub's own provider, whose users do not report through a peer.
    assert!(!taken(
        &hub(None),
        ROOM,
        "mimi://hub.example/u/bob",
        "hub.example"
    ));
}

#[test]
fn a_room_this_hub_does_not_host_is_refused() {
    assert!(!taken(
        &hub(None),
        "mimi://elsewhere.example/r/room",
        ALICE,
        "a.example"
    ));
}

#[test]
fn every_member_role_of_a_lane_room_may_report_and_no_reserved_role_may() {
    let policy = LaneRoomProfile::neutral().room_policy;
    let mut reporting = Vec::new();
    for role in &policy.roles {
        if policy.can_report_abuse(role.role_index) {
            reporting.push(role.role_name.as_str());
        }
    }
    assert_eq!(reporting, ["admin", "member"]);
    assert!(!policy.can_report_abuse(0));
    assert!(!policy.can_report_abuse(1));
}

#[test]
fn the_capability_travels_as_0x0103() {
    let roles = vec![role(REPORTER, "member", vec![Capability::ReportAbuse])];
    let encoded = encode_role_data(&roles);
    assert!(
        encoded.windows(2).any(|w| w == [0x01, 0x03]),
        "canReportAbuse is 0x0103"
    );
    assert_eq!(decode_role_data(&encoded).unwrap(), roles);
}

#[test]
fn a_participant_who_left_holds_role_zero() {
    // A user removed from the room keeps no role there, whatever role it held while listed.
    let hub = hub(Some(policy(true)));
    hub.remove_participant(ROOM, ALICE).unwrap();
    assert!(!taken(&hub, ROOM, ALICE, "a.example"));
}
