//! The lab's `leave`, `commit_held` and `external_join` ops, and the `did_webvh` leaves a member verifies, driven
//! through the same JSON lines a walk sends. The hub's part is played here: its read of a leave's proposals, and its
//! signed, encrypted groupInfo answer.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use mimi_core::commit_wire::{decode_proposal_message, ReadProposal};
use mimi_core::group_info_wire::{
    encrypt_group_info, group_info_response, GroupInfoCode, GroupInfoRequest, HubSigner,
};
use mimi_core::protocol_wire::HandshakeBundle;
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::OpenMlsProvider;
use serde_json::{json, Value};

use crate::tests::{bytes, ok, refusal, room_of_two, send, ALICE, BOB, CAROL, ROOM};
use crate::{did_webvh_credential, Lab, Member, APP_COMPONENTS, DID_WEBVH_HEADS, DID_WEBVH_TYPES};

const DAVE: &str = "mimi://d.example/u/dave";

fn bundle(answer: &Value) -> HandshakeBundle {
    let bytes = STANDARD.decode(bytes(answer, "bytes")).expect("b64");
    HandshakeBundle::decode(&bytes, &[0x0001]).expect("an UpdateRequest")
}

/// Bob leaves by proposal; Alice reads the proposals and commits them; Bob's group then ends and the room lists Alice
/// alone.
#[test]
fn a_member_leaves_by_proposal_and_another_commits_it() {
    let mut lab = Lab::new(false);
    room_of_two(&mut lab);

    let leave = ok(&mut lab, json!({"op": "leave", "by": BOB}));
    let HandshakeBundle::Proposal {
        proposal_or_commit,
        more_proposals,
    } = bundle(&leave)
    else {
        panic!("a leave is an UpdateRequest of proposals");
    };
    // The hub's read of what it holds: a Remove of Bob's leaf and a participant-list change, both of epoch 1.
    let read: Vec<_> = std::iter::once(&proposal_or_commit)
        .chain(&more_proposals)
        .map(|message| decode_proposal_message(message).expect("the hub reads each proposal"))
        .collect();
    assert!(read.iter().all(|proposal| proposal.epoch == 1));
    assert!(read
        .iter()
        .any(|proposal| proposal.proposal == ReadProposal::Remove(1)));
    assert!(
        read.iter()
            .any(|proposal| matches!(proposal.proposal, ReadProposal::Change(_))),
        "PLANT-LEAVE-WITHOUT-LIST-CHANGE: the hub holds a leave only with its participant-list change: {read:?}"
    );

    for proposal in leave["proposals"].as_array().expect("the proposals") {
        let read = ok(
            &mut lab,
            json!({"op": "receive", "user": ALICE, "message": proposal}),
        );
        assert_eq!(read["kind"], "proposal");
    }
    let commit = ok(&mut lab, json!({"op": "commit_held", "by": ALICE}));
    assert_eq!(commit["epoch"], 2);
    let HandshakeBundle::Commit { welcome, .. } = bundle(&commit) else {
        panic!("commit_held sends a Commit");
    };
    assert!(welcome.is_none(), "a leave's Commit welcomes no one");

    let read = ok(
        &mut lab,
        json!({"op": "receive", "user": BOB, "message": bytes(&commit, "commit")}),
    );
    assert_eq!(read["kind"], "commit");
    assert_eq!(
        read["active"], false,
        "PLANT-HELD-NOT-COMMITTED: the leaver is still in the group after the Commit: {read}"
    );
    ok(&mut lab, json!({"op": "accepted", "by": ALICE}));
    assert_eq!(lab.listed, vec![(ALICE.to_string(), 2)]);
}

#[test]
fn leave_and_commit_held_refuse_by_name() {
    let mut lab = Lab::new(false);
    room_of_two(&mut lab);
    let why = refusal(&mut lab, json!({"op": "commit_held", "by": ALICE}));
    assert!(why.contains("no proposals held"), "{why}");
    let why = refusal(&mut lab, json!({"op": "leave", "by": DAVE}));
    assert!(why.contains("no such member"), "{why}");
    ok(&mut lab, json!({"op": "key_package", "user": CAROL}));
    let why = refusal(&mut lab, json!({"op": "leave", "by": CAROL}));
    assert!(why.contains("not in the group"), "{why}");
}

/// The hub's groupInfo answer for `room` to `request`: Alice's GroupInfo and full tree, encrypted to the request's key
/// and signed by a hub key, which is returned beside it.
fn hub_answer(lab: &Lab, request: &str) -> (Vec<u8>, Vec<u8>) {
    let request =
        GroupInfoRequest::decode(&STANDARD.decode(request).expect("b64")).expect("a request");
    request.verify().expect("signed with the requester's key");
    let alice = &lab.members[ALICE];
    let group = alice.group.as_ref().expect("Alice's group");
    let info: MlsMessageIn = group
        .export_group_info(alice.provider.crypto(), &alice.signer, false)
        .expect("a GroupInfo")
        .into();
    let MlsMessageBodyIn::GroupInfo(info) = info.extract() else {
        panic!("a GroupInfo");
    };
    let tree = group
        .export_ratchet_tree()
        .tls_serialize_detached()
        .expect("the tree");
    let encrypted = encrypt_group_info(
        &request.group_info_public_key,
        ROOM.as_bytes(),
        &info.tls_serialize_detached().expect("the GroupInfo"),
        &[&[1u8][..], &tree].concat(),
        &[],
    )
    .expect("encrypted");
    let (private_key, public_key) = OpenMlsRustCrypto::default()
        .crypto()
        .signature_key_gen(SignatureScheme::ED25519)
        .expect("a hub key");
    let hub = HubSigner {
        private_key,
        public_key: public_key.clone(),
        credential: BasicCredential::new(b"mimi://hub.example".to_vec()).into(),
    };
    let answer = group_info_response(
        ROOM.as_bytes(),
        GroupInfoCode::Success,
        Some((&hub, &encrypted)),
    )
    .expect("an answer");
    (answer, public_key)
}

fn alice_alone(lab: &mut Lab) {
    ok(
        lab,
        json!({"op": "create", "room": ROOM, "creator": ALICE, "creator_role": 2, "components": []}),
    );
}

/// Dave asks for the room's GroupInfo, joins by external Commit adding himself in role 3, and Alice reads the Commit
/// and then Dave's message; Dave reads Alice's.
#[test]
fn a_user_joins_by_external_commit_and_the_room_reads_it() {
    let mut lab = Lab::new(false);
    alice_alone(&mut lab);
    let request = ok(&mut lab, json!({"op": "group_info_request", "user": DAVE}));
    let (answer, hub_key) = hub_answer(&lab, &bytes(&request, "bytes"));
    let joined = ok(
        &mut lab,
        json!({"op": "external_join", "user": DAVE, "room": ROOM, "response": STANDARD.encode(answer),
        "role": 3}),
    );
    assert_eq!(joined["epoch"], 1);
    assert_eq!(joined["hub_key"], STANDARD.encode(hub_key));
    assert!(matches!(
        bundle(&joined),
        HandshakeBundle::Commit { welcome: None, .. }
    ));

    let read = ok(
        &mut lab,
        json!({"op": "receive", "user": ALICE, "message": bytes(&joined, "commit")}),
    );
    assert_eq!(read["epoch"], 1);
    assert_eq!(
        read["listed"],
        json!([[ALICE, 2], [DAVE, 3]]),
        "PLANT-EXTERNAL-JOIN-NOT-LISTED: the external Commit left the joiner off the list: {read}"
    );
    ok(&mut lab, json!({"op": "accepted", "by": DAVE}));
    assert_eq!(lab.listed.len(), 2);

    let hello = send(&mut lab, DAVE, "joined from outside");
    let read = ok(
        &mut lab,
        json!({"op": "receive", "user": ALICE, "message": hello}),
    );
    assert_eq!(read["text"], "joined from outside");
    assert_eq!(read["sender"], DAVE);
    let reply = send(&mut lab, ALICE, "welcome dave");
    let read = ok(
        &mut lab,
        json!({"op": "receive", "user": DAVE, "message": reply}),
    );
    assert_eq!(read["text"], "welcome dave");
}

#[test]
fn external_join_refuses_by_name_an_answer_it_cannot_read() {
    let mut lab = Lab::new(false);
    alice_alone(&mut lab);
    let carol_request = ok(&mut lab, json!({"op": "group_info_request", "user": CAROL}));
    let (for_carol, _) = hub_answer(&lab, &bytes(&carol_request, "bytes"));
    let join = |response: &[u8]| {
        json!({"op": "external_join", "user": DAVE, "room": ROOM, "response": STANDARD.encode(response),
        "role": 3})
    };

    let why = refusal(&mut lab, join(&for_carol));
    assert!(why.contains("no GroupInfoRequest"), "{why}");
    ok(&mut lab, json!({"op": "group_info_request", "user": DAVE}));
    let why = refusal(&mut lab, join(&for_carol));
    assert!(why.contains("does not open"), "{why}");

    let not_authorized = group_info_response(ROOM.as_bytes(), GroupInfoCode::NotAuthorized, None)
        .expect("an answer");
    let why = refusal(&mut lab, join(&not_authorized));
    assert!(why.contains("does not verify"), "{why}");

    let mut forged = for_carol.clone();
    let last = forged.len() - 1;
    forged[last] ^= 1;
    let why = refusal(&mut lab, join(&forged));
    assert!(why.contains("does not verify"), "{why}");

    // Dave is in no group after the refusals.
    let why = refusal(&mut lab, json!({"op": "message", "by": DAVE, "text": "x"}));
    assert!(why.contains("not in the group"), "{why}");
}

/// A Basic member whose leaves list the `did_webvh` type (`--list-did-webvh`) is added to a room of `did_webvh` members
/// from its KeyPackage, joins from the Welcome after verifying their leaves, and reads the room.
#[test]
fn a_listing_member_joins_a_did_webvh_room_and_reads_it() {
    let mut fleet = Lab::new(true);
    alice_alone(&mut fleet);
    let mut other = Lab::listing_did_webvh();
    join_from_other_lab(&mut fleet, &mut other).expect("Bob joins");
    let hello = send(&mut fleet, ALICE, "hello from the fleet");
    let read = ok(
        &mut other,
        json!({"op": "receive", "user": BOB, "message": hello}),
    );
    assert_eq!(read["text"], "hello from the fleet");
}

/// A member who joined from a Welcome holds the room's list as the group it joined holds it, so its own next Commit
/// changes that list and not an empty one.
#[test]
fn a_joined_member_holds_the_list_of_the_group_it_joined() {
    let mut fleet = Lab::new(true);
    alice_alone(&mut fleet);
    let mut other = Lab::listing_did_webvh();
    join_from_other_lab(&mut fleet, &mut other).expect("Bob joins");
    assert_eq!(
        other.listed,
        vec![(ALICE.to_string(), 2), (BOB.to_string(), 3)],
        "PLANT-JOINED-LIST-EMPTY: a joiner's list is not the joined group's"
    );
}

/// A KeyPackage asked for with `components` and `safe_aad` lists those components in its leaf's `app_components` beside
/// the lab's own, and names the `safe_aad` ones in a `safe_aad` entry, as a room requiring them asks of a joiner; one asked
/// for without them lists the lab's own alone.
#[test]
fn a_key_package_lists_the_components_and_safe_aad_it_is_asked_for() {
    let mut lab = Lab::new(false);
    let listed = |answer: &Value| {
        let bytes = STANDARD.decode(bytes(answer, "bytes")).expect("b64");
        let key_package = KeyPackageIn::tls_deserialize_exact(bytes.as_slice())
            .expect("a KeyPackage")
            .validate(
                OpenMlsRustCrypto::default().crypto(),
                ProtocolVersion::Mls10,
            )
            .expect("valid");
        let dictionary = key_package
            .leaf_node()
            .extensions()
            .app_data_dictionary()
            .expect("a leaf app data dictionary")
            .dictionary()
            .clone();
        let ids = |id: u16| {
            dictionary
                .get(&id)
                .map(|value| mimi_core::app_components::decode_component_ids(value).expect("ids"))
        };
        (ids(0x0001), ids(0x0002))
    };
    let (components, safe_aad) = listed(&ok(
        &mut lab,
        json!({"op": "key_package", "user": BOB, "components": [0x0020, 0x0021], "safe_aad": [0x0020]}),
    ));
    let components = components.expect("app_components");
    for id in [0x0020, 0x0021, 0x0022, 0x0023, 0x0025, 0x0027] {
        assert!(
            components.contains(&id),
            "PLANT-KP-COMPONENTS-IGNORED: {id:#06x} missing from {components:?}"
        );
    }
    assert_eq!(
        safe_aad,
        Some(vec![0x0020]),
        "PLANT-KP-COMPONENTS-IGNORED: no safe_aad entry"
    );
    let (plain, plain_safe_aad) =
        listed(&ok(&mut lab, json!({"op": "key_package", "user": CAROL})));
    assert!(!plain.expect("app_components").contains(&0x0020));
    assert_eq!(plain_safe_aad, None);
    assert_eq!(
        refusal(
            &mut lab,
            json!({"op": "key_package", "user": CAROL, "components": [70000]})
        ),
        "components: 70000 is not a component id"
    );
}

/// Bob's KeyPackage from `other`, added by Alice in `fleet`; Bob joins in `other` from the add's Welcome and tree.
fn join_from_other_lab(fleet: &mut Lab, other: &mut Lab) -> Result<Value, String> {
    let key_package = bytes(
        &ok(other, json!({"op": "key_package", "user": BOB})),
        "bytes",
    );
    let key_package =
        KeyPackageIn::tls_deserialize_exact(STANDARD.decode(key_package).expect("b64").as_slice())
            .expect("a KeyPackage")
            .validate(
                OpenMlsRustCrypto::default().crypto(),
                ProtocolVersion::Mls10,
            )
            .expect("valid");
    let listed = key_package.leaf_node().capabilities().credentials();
    assert!(listed.contains(&CredentialType::Basic));
    assert!(DID_WEBVH_TYPES
        .iter()
        .all(|code| listed.contains(&CredentialType::Other(*code))));
    fleet.fetched.insert(BOB.to_string(), key_package);
    let add = ok(
        fleet,
        json!({"op": "add", "by": ALICE, "joiner": BOB, "role": 3}),
    );
    ok(
        fleet,
        json!({"op": "accepted", "by": ALICE, "remote": true}),
    );
    let HandshakeBundle::Commit {
        welcome,
        ratchet_tree_option,
        ..
    } = bundle(&add)
    else {
        panic!("an add is a Commit");
    };
    let answer = other.answer(
        &json!({"op": "join", "user": BOB, "welcome": STANDARD.encode(welcome.expect("a Welcome")),
        "ratchet_tree_option": STANDARD.encode(ratchet_tree_option)})
        .to_string(),
    );
    match answer["ok"].as_bool() {
        Some(true) => Ok(answer),
        _ => Err(answer["error"].as_str().unwrap_or_default().to_string()),
    }
}

/// Put Carol in `fleet` with a `did_webvh` credential whose log verifies but authorizes another key than her leaf's.
fn insert_forged_carol(fleet: &mut Lab) {
    let mut carol = Member::new(CAROL, true, false).expect("Carol");
    let (_, another_key) = OpenMlsRustCrypto::default()
        .crypto()
        .signature_key_gen(SignatureScheme::ED25519)
        .expect("a key");
    carol.credential.credential = did_webvh_credential(CAROL, &another_key).expect("a credential");
    fleet.members.insert(CAROL.to_string(), carol);
}

/// A `did_webvh` leaf whose log does not authorize its key is refused by name: in the tree a member joins, and in a
/// Commit a member reads. The member stays where it was.
#[test]
fn a_did_webvh_leaf_that_does_not_verify_is_refused_where_a_member_meets_it() {
    let mut fleet = Lab::new(true);
    alice_alone(&mut fleet);
    insert_forged_carol(&mut fleet);
    ok(
        &mut fleet,
        json!({"op": "add", "by": ALICE, "joiner": CAROL, "role": 3}),
    );
    ok(
        &mut fleet,
        json!({"op": "accepted", "by": ALICE, "remote": true}),
    );
    let mut other = Lab::listing_did_webvh();
    let why = match join_from_other_lab(&mut fleet, &mut other) {
        Ok(joined) => panic!(
            "PLANT-LIST-WITHOUT-VERIFY: a member joined a tree with a did_webvh leaf it did not verify: {joined}"
        ),
        Err(why) => why,
    };
    assert!(
        why.contains("does not authorize its key"),
        "PLANT-LIST-WITHOUT-VERIFY: a member joined a tree with a did_webvh leaf it did not verify: {why}"
    );
    assert!(other.members[BOB].group.is_none());

    let mut fleet = Lab::new(true);
    alice_alone(&mut fleet);
    let mut other = Lab::listing_did_webvh();
    join_from_other_lab(&mut fleet, &mut other).expect("Bob joins a room with no forged leaf");
    insert_forged_carol(&mut fleet);
    let add = ok(
        &mut fleet,
        json!({"op": "add", "by": ALICE, "joiner": CAROL, "role": 3}),
    );
    let why = refusal(
        &mut other,
        json!({"op": "receive", "user": BOB, "message": bytes(&add, "commit")}),
    );
    assert!(
        why.contains("does not authorize its key"),
        "PLANT-LIST-WITHOUT-VERIFY: a member took a Commit adding a did_webvh leaf it did not verify: {why}"
    );
    let epoch = other.members[BOB]
        .group
        .as_ref()
        .expect("Bob's group")
        .epoch()
        .as_u64();
    assert_eq!(epoch, 1, "the refused Commit left Bob where he was");
}

/// A member opens the hub's groupInfo answer without joining: the op reports the tree the hub sent, finds it
/// byte-identical to the member's own, and leaves the member's group where it was. A requester outside the group gets
/// the tree with nothing to compare.
#[test]
fn group_info_open_reports_the_tree_and_never_commits() {
    let mut lab = Lab::new(false);
    room_of_two(&mut lab);
    let epoch_before = lab.members[BOB]
        .group
        .as_ref()
        .expect("Bob's group")
        .epoch()
        .as_u64();
    let request = ok(&mut lab, json!({"op": "group_info_request", "user": BOB}));
    let (answer, hub_key) = hub_answer(&lab, &bytes(&request, "bytes"));
    let opened = ok(
        &mut lab,
        json!({"op": "group_info_open", "user": BOB, "room": ROOM, "response": STANDARD.encode(&answer)}),
    );
    assert_eq!(opened["hub_key"], STANDARD.encode(&hub_key));
    assert_eq!(opened["held"], 0);
    assert_eq!(
        opened["matches_own_tree"], true,
        "PLANT-OPEN-TREE-MISMATCH: the hub's tree differs from the member's own: {opened}"
    );
    assert_eq!(opened["tree"], opened["own_tree"]);
    let bob = &lab.members[BOB];
    assert_eq!(
        bob.group
            .as_ref()
            .expect("still in the group")
            .epoch()
            .as_u64(),
        epoch_before
    );
    assert!(
        bob.pending.is_none(),
        "PLANT-OPEN-COMMITS: group_info_open left a pending Commit"
    );

    let request = ok(&mut lab, json!({"op": "group_info_request", "user": DAVE}));
    let (answer, _) = hub_answer(&lab, &bytes(&request, "bytes"));
    let opened = ok(
        &mut lab,
        json!({"op": "group_info_open", "user": DAVE, "room": ROOM, "response": STANDARD.encode(&answer)}),
    );
    assert_eq!(opened["own_tree"], Value::Null);
    assert_eq!(opened["matches_own_tree"], Value::Null);
    assert!(!opened["tree"].as_str().unwrap_or("").is_empty());
}

#[test]
fn group_info_open_refuses_an_answer_to_another_request() {
    let mut lab = Lab::new(false);
    room_of_two(&mut lab);
    let carol = ok(&mut lab, json!({"op": "group_info_request", "user": CAROL}));
    ok(&mut lab, json!({"op": "group_info_request", "user": BOB}));
    let (answer, _) = hub_answer(&lab, &bytes(&carol, "bytes"));
    let why = refusal(
        &mut lab,
        json!({"op": "group_info_open", "user": BOB, "room": ROOM, "response": STANDARD.encode(answer)}),
    );
    assert!(why.contains("does not open"), "{why}");
}

/// Alice removes Bob in one Commit: a Remove of his leaf and a participant-list change. Bob reads the Commit and is out
/// of the group; Alice's list after the hub accepts it is hers alone.
#[test]
fn a_member_removes_another_in_one_commit() {
    let mut lab = Lab::new(false);
    room_of_two(&mut lab);
    let removed = ok(&mut lab, json!({"op": "remove", "by": ALICE, "user": BOB}));
    assert_eq!(removed["epoch"], 2);
    assert_eq!(removed["removed_leaves"], json!([1]));
    let read = ok(
        &mut lab,
        json!({"op": "receive", "user": BOB, "message": bytes(&removed, "commit")}),
    );
    assert_eq!(read["kind"], "commit");
    assert_eq!(
        read["active"], false,
        "PLANT-REMOVE-LEAF-KEPT: the removed member is still in the group: {read}"
    );
    ok(&mut lab, json!({"op": "accepted", "by": ALICE}));
    assert_eq!(
        lab.listed,
        vec![(ALICE.to_string(), 2)],
        "PLANT-REMOVE-LIST-KEPT: the removed user is still listed"
    );
}

#[test]
fn remove_refuses_by_name() {
    let mut lab = Lab::new(false);
    room_of_two(&mut lab);
    let why = refusal(
        &mut lab,
        json!({"op": "remove", "by": ALICE, "user": CAROL}),
    );
    assert!(why.contains("not in the room's participant list"), "{why}");
    let why = refusal(&mut lab, json!({"op": "remove", "by": DAVE, "user": BOB}));
    assert!(why.contains("no such member"), "{why}");
}

/// A room created by a lab that lists `did_webvh` names the `did_webvh_heads` record in its `app_components`, so a
/// `did_webvh` member can be added to it.
#[test]
fn a_room_made_by_a_listing_lab_takes_a_did_webvh_member() {
    let mut fleet = Lab::listing_did_webvh();
    alice_alone(&mut fleet);
    let named = |lab: &Lab| {
        let group = lab.members[ALICE].group.as_ref().expect("Alice's group");
        let value = group
            .extensions()
            .app_data_dictionary()
            .and_then(|extension| {
                extension
                    .dictionary()
                    .get(&APP_COMPONENTS)
                    .map(<[u8]>::to_vec)
            })
            .expect("the room's app_components");
        mimi_core::app_components::decode_component_ids(&value).expect("component ids")
    };
    assert!(
        named(&fleet).contains(&DID_WEBVH_HEADS),
        "PLANT-NO-HEADS-COMPONENT: the listing lab's room does not name did_webvh_heads: {:?}",
        named(&fleet)
    );
    let mut other = Lab::new(true);
    join_from_other_lab(&mut fleet, &mut other).expect("Bob joins");

    let mut plain = Lab::new(false);
    alice_alone(&mut plain);
    assert!(!named(&plain).contains(&DID_WEBVH_HEADS));
}
