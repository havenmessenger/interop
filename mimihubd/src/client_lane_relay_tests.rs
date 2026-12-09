//! A lane keyMaterial request must be the lane user's own and name a room; the caps hold per user and per target; a
//! room on another domain is another hub's.

use mimi_core::protocol_wire::{IdentifierUri, KeyMaterialRequest};

use super::*;
use crate::mls_fixtures::Member;

const ALICE: &str = "mimi://a.example/u/alice";
const BOB: &str = "mimi://b.example/u/bob";
const ROOM: &str = "mimi://c.example/r/room";

/// `by`'s request for Bob's KeyPackage for the room, signed with `by`'s key and naming `requesting`.
fn request(by: &Member, requesting: &str, room: &str) -> KeyMaterialRequest {
    let mut request = KeyMaterialRequest::minimal(requesting, BOB).unwrap();
    request.room_id = IdentifierUri(room.into());
    request.requester_signature_key = by.credential.signature_key.clone();
    request.requester_credential = by.credential.credential.clone();
    request.sign(&by.signer).unwrap();
    request
}

#[test]
fn the_users_own_signed_request_for_a_room_is_taken() {
    let alice = Member::new(ALICE);
    assert_eq!(
        check_key_material_request(&request(&alice, ALICE, ROOM), ALICE),
        Ok(())
    );
}

/// Revert check: skip the signature and the tampered request is taken.
#[test]
fn a_request_for_someone_else_or_unsigned_is_refused() {
    let alice = Member::new(ALICE);
    let carol = Member::new("mimi://a.example/u/carol");
    // Names Alice but is Carol's key and credential.
    assert_eq!(
        check_key_material_request(&request(&carol, ALICE, ROOM), ALICE),
        Err(KeyMaterialRefusal::NotTheUser)
    );
    // Alice's key and credential, naming Carol as the requester: KeyPackages would be reserved under Carol's name.
    assert_eq!(
        check_key_material_request(&request(&alice, "mimi://a.example/u/carol", ROOM), ALICE),
        Err(KeyMaterialRefusal::NotTheUser),
        "PLANT-LANE-KM-REQUESTER: a request naming another requester is refused"
    );
    // Alice's own, for another lane user.
    assert_eq!(
        check_key_material_request(&request(&alice, ALICE, ROOM), "mimi://a.example/u/carol"),
        Err(KeyMaterialRefusal::NotTheUser)
    );
    let mut tampered = request(&alice, ALICE, ROOM);
    tampered.target_user = IdentifierUri("mimi://b.example/u/dave".into());
    assert_eq!(
        check_key_material_request(&tampered, ALICE),
        Err(KeyMaterialRefusal::NotTheUser),
        "PLANT-LANE-KM-SIGNATURE: a request changed after signing is refused"
    );
    assert_eq!(
        check_key_material_request(&request(&alice, ALICE, ""), ALICE),
        Err(KeyMaterialRefusal::NoRoom)
    );
}

/// 1_700_000_000 is 20 s into its UTC minute and 800 s into its UTC hour.
const NOW: i64 = 1_700_000_000;
const MINUTE_LEFT: u64 = 40;
const HOUR_LEFT: u64 = 2_800;

/// Revert check: drop the per-target count and the sixth request for one target is admitted.
#[test]
fn the_caps_hold_per_user_and_per_target() {
    let cap = KeyMaterialCap::default();
    for _ in 0..KEY_MATERIAL_PER_TARGET_PER_HOUR {
        assert!(cap.admit(ALICE, BOB, NOW).is_ok());
    }
    assert!(
        cap.admit(ALICE, BOB, NOW).is_err(),
        "PLANT-LANE-KM-PER-TARGET: one user cannot spend another's KeyPackages past the cap"
    );
    assert!(
        cap.admit("mimi://a.example/u/carol", BOB, NOW).is_ok(),
        "another requester has its own count"
    );
    let cap = KeyMaterialCap::default();
    let admitted = (0..100)
        .filter(|at| {
            cap.admit(ALICE, &format!("mimi://b.example/u/user{at}"), NOW)
                .is_ok()
        })
        .count();
    assert_eq!(admitted, KEY_MATERIAL_PER_MINUTE as usize);
}

/// Each refusal says when its own window ends: the per-target limit the end of the UTC hour, the per-user limit the end
/// of the UTC minute, and both at once the later. Revert check: give the per-target refusal the minute's end, and a
/// client told 40 s is refused again for most of an hour.
#[test]
fn a_refusal_waits_for_the_window_that_refused() {
    let cap = KeyMaterialCap::default();
    for _ in 0..KEY_MATERIAL_PER_TARGET_PER_HOUR {
        assert!(cap.admit(ALICE, BOB, NOW).is_ok());
    }
    assert_eq!(
        cap.admit(ALICE, BOB, NOW),
        Err(HOUR_LEFT),
        "PLANT-LANE-KM-TARGET-WAIT: the per-target refusal is not told the end of the hour"
    );

    let cap = KeyMaterialCap::default();
    for at in 0..KEY_MATERIAL_PER_MINUTE {
        assert!(cap
            .admit(ALICE, &format!("mimi://b.example/u/user{at}"), NOW)
            .is_ok());
    }
    assert_eq!(
        cap.admit(ALICE, "mimi://b.example/u/one-more", NOW),
        Err(MINUTE_LEFT),
        "PLANT-LANE-KM-USER-WAIT: the per-user refusal is not told the end of the minute"
    );

    let cap = KeyMaterialCap::default();
    for _ in 0..KEY_MATERIAL_PER_TARGET_PER_HOUR {
        assert!(cap.admit(ALICE, BOB, NOW).is_ok());
    }
    for at in KEY_MATERIAL_PER_TARGET_PER_HOUR..KEY_MATERIAL_PER_MINUTE {
        let _ = cap.admit(ALICE, &format!("mimi://b.example/u/user{at}"), NOW);
    }
    assert_eq!(
        cap.admit(ALICE, BOB, NOW),
        Err(HOUR_LEFT),
        "both refused: the later end"
    );

    let peers = PeerKeyMaterialCap::default();
    for _ in 0..KEY_MATERIAL_PER_TARGET_PER_HOUR {
        assert!(peers.admit("a.example", BOB, NOW).is_ok());
    }
    assert_eq!(peers.admit("a.example", BOB, NOW), Err(HOUR_LEFT));
    assert_eq!(window_left(NOW + 2_799, 3600), 1, "never 0");
}

#[test]
fn a_room_on_another_domain_is_another_hubs() {
    assert_eq!(
        other_hub("mimi://B.example/r/room", "a.example"),
        Some("b.example".into())
    );
    assert_eq!(other_hub("mimi://a.example/r/room", "a.example"), None);
}

/// A requester with a did_webvh credential is the lane user when its log names the user and authorizes the key that
/// signed the request. Another key carrying a copy of the same credential is not: the log does not authorize it.
#[test]
fn a_did_webvh_requester_is_the_user_its_log_names_for_its_own_key() {
    let alice = Member::did_webvh(ALICE, "alice");
    assert_eq!(
        check_key_material_request(&request(&alice, ALICE, ROOM), ALICE),
        Ok(())
    );
    let mallory = Member::new("mimi://a.example/u/mallory");
    let mut copied = KeyMaterialRequest::minimal(ALICE, BOB).unwrap();
    copied.room_id = IdentifierUri(ROOM.into());
    copied.requester_signature_key = mallory.credential.signature_key.clone();
    copied.requester_credential = alice.credential.credential.clone();
    copied.sign(&mallory.signer).unwrap();
    assert_eq!(
        check_key_material_request(&copied, ALICE),
        Err(KeyMaterialRefusal::NotTheUser),
        "a key the log does not authorize does not speak for its user"
    );
}
