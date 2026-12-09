//! A tracked room whose members carry did_webvh credentials: the hub reads each member's user from its credential and
//! leaf key, through the seed and a Commit, and holds the room to the draft's group rules
//! (draft-atwood-mls-didwebvh-credential §Group Consistency Rules).

use mimi_core::protocol_wire::{GroupInfoOption, GroupInfoRepresentation};
use openmls::prelude::{Extension, Extensions, ExternalSender, MlsGroup, SignaturePublicKey};

use super::*;
use crate::didwebvh_fixtures::{
    app_components, commit, commit_welcoming, dictionary, group, head_of, heads, join, log,
    mls_credential, record, required, Change, APP_COMPONENTS,
};
use crate::mls_fixtures::Member;
use crate::peer::PeerIdentity;

const ROOM: &str = "mimi://hub.example/r/room";
const GROUP: &[u8] = b"mimi://example.com/g/didwebvh";
const ALICE: &str = "mimi://example.com/u/alice";
const BOB: &str = "mimi://example.com/u/bob";
const CAROL: &str = "mimi://example.com/u/carol";

fn full(group_info: &[u8]) -> GroupInfoOption {
    GroupInfoOption {
        representation: GroupInfoRepresentation::Full,
        payload: group_info.to_vec(),
    }
}

struct Room {
    alice: Member,
    bob: Member,
    group: MlsGroup,
    group_info: Vec<u8>,
    tree: Vec<u8>,
}

/// Alice's group with Bob added in its first Commit, both with did_webvh credentials naming their URIs, the record
/// holding both heads.
fn room() -> Room {
    let alice = Member::did_webvh(ALICE, "alice");
    let bob = Member::did_webvh(BOB, "bob");
    let mut group = group(&alice, GROUP);
    let (_commit, group_info, tree) = commit(
        &mut group,
        &alice,
        Change {
            adds: vec![&bob],
            record: Some(record([head_of(&alice), head_of(&bob)])),
            ..Change::default()
        },
    );
    Room {
        alice,
        bob,
        group,
        group_info,
        tree,
    }
}

fn hub_listing(users: &[&str]) -> Provider {
    let p = Provider::in_memory("hub.example").unwrap();
    for user in users {
        p.add_participant(ROOM, user, 1).unwrap();
    }
    p
}

fn seed(p: &Provider, group_info: &[u8], tree: &[u8]) {
    p.seed_room_tree(
        ROOM,
        0,
        Some(&PeerIdentity::signed("example.com")),
        &full(group_info),
        &[&[1u8][..], tree].concat(),
    );
}

/// Seed a hub listing `listed` with `group_info` and `tree`, and stage on it the Commit `by` makes in `group` with
/// `change`: the hub's answer.
fn stage_on(
    listed: &[&str],
    (group_info, tree): (&[u8], &[u8]),
    group: &mut MlsGroup,
    by: &Member,
    change: Change<'_>,
) -> Result<StagedRoomCommit, UpdateRefusal> {
    let p = hub_listing(listed);
    seed(&p, group_info, tree);
    assert!(p.room_tracking(ROOM).unwrap().is_some(), "the room seeds");
    let (commit, group_info, _tree) = commit(group, by, change);
    let tracking = p.room_tracking(ROOM).unwrap().unwrap();
    p.stage_tracked_commit(ROOM, &tracking, &commit, Some(&full(&group_info)))
}

/// Alice's next Commit in `room`, with `change`, staged on a hub that seeded the room.
fn stage(room: &mut Room, change: Change<'_>) -> Result<StagedRoomCommit, UpdateRefusal> {
    let Room {
        alice,
        group,
        group_info,
        tree,
        ..
    } = room;
    stage_on(&[ALICE, BOB], (group_info, tree), group, alice, change)
}

/// The refusal's reason, when the answer is one.
fn refused_for(answer: &Result<StagedRoomCommit, UpdateRefusal>) -> Option<&'static str> {
    match answer {
        Err(UpdateRefusal::Invalid(why)) => Some(why),
        _ => None,
    }
}

/// A tree of did_webvh members seeds the room when the users their credentials name are the ones it lists and the
/// record holds their heads. Revert check: read no user from a did_webvh credential, and the room is not tracked.
#[test]
fn a_room_of_did_webvh_members_seeds_by_the_users_their_logs_name() {
    let p = hub_listing(&[ALICE, BOB]);
    let room = room();
    seed(&p, &room.group_info, &room.tree);
    assert!(
        p.room_tracking(ROOM).unwrap().is_some(),
        "PLANT-DIDWEBVH-ROOM: a tree of did_webvh members naming the listed users did not seed"
    );
}

/// A did_webvh member whose log names a user the room does not list keeps the room from seeding, as a Basic one would.
#[test]
fn a_did_webvh_member_of_an_unlisted_user_does_not_seed() {
    let p = hub_listing(&[ALICE, "mimi://example.com/u/robert"]);
    let room = room();
    seed(&p, &room.group_info, &room.tree);
    assert!(p.room_tracking(ROOM).unwrap().is_none());
}

/// A seed whose record has no entry for an SCID in its tree does not seed ("`did_webvh_heads` has an entry for each SCID
/// in the tree"). Revert check: skip the seed's rules, and it seeds.
#[test]
fn a_seed_whose_record_misses_a_member_does_not_seed() {
    let alice = Member::did_webvh(ALICE, "alice");
    let bob = Member::did_webvh(BOB, "bob");
    let mut group = group(&alice, GROUP);
    let (_commit, group_info, tree) = commit(
        &mut group,
        &alice,
        Change {
            adds: vec![&bob],
            ..Change::default()
        },
    );
    let p = hub_listing(&[ALICE, BOB]);
    seed(&p, &group_info, &tree);
    assert!(
        p.room_tracking(ROOM).unwrap().is_none(),
        "PLANT-DIDWEBVH-SEED: a seed whose record lacks a member's SCID seeded"
    );
}

/// A Commit adding a did_webvh member with the record raised to its head stages, and the hub reads the added client's
/// user from its KeyPackage's credential and key.
#[test]
fn a_commit_adding_a_did_webvh_member_with_its_head_is_taken() {
    let mut room = room();
    let carol = Member::did_webvh(CAROL, "carol");
    let raised = record([head_of(&room.alice), head_of(&room.bob), head_of(&carol)]);
    let staged = stage(
        &mut room,
        Change {
            adds: vec![&carol],
            record: Some(raised),
            ..Change::default()
        },
    )
    .expect("an Add with its record update is taken");
    let view = staged
        .list_and_leaves(
            vec![(ALICE.to_string(), 1), (BOB.to_string(), 1)],
            vec![ALICE.to_string(), BOB.to_string(), CAROL.to_string()],
        )
        .unwrap();
    assert_eq!(view.added, vec![Some(CAROL.to_string())]);
}

/// An Add of a did_webvh member that leaves the record as it was is refused: the record must hold exactly the expected
/// entries (§Rules, Record matches). openmls takes the Commit; the rule is the hub's to check. Revert check: skip the
/// rules, and it stages.
#[test]
fn an_add_without_its_record_update_is_refused() {
    let mut room = room();
    let carol = Member::did_webvh(CAROL, "carol");
    let answer = stage(
        &mut room,
        Change {
            adds: vec![&carol],
            ..Change::default()
        },
    );
    assert!(
        refused_for(&answer).is_some_and(|why| why.contains("Record matches")),
        "PLANT-DIDWEBVH-RECORD: {:?}",
        answer.err()
    );
}

/// An AppDataUpdate removing the record is refused: "an AppDataUpdate proposal for `did_webvh_heads` whose `op` is
/// `remove` is invalid". Revert check: let the resolver take a removal, and it is not refused for it.
#[test]
fn removing_the_record_is_refused() {
    let mut room = room();
    let answer = stage(
        &mut room,
        Change {
            remove_record: true,
            ..Change::default()
        },
    );
    assert!(
        refused_for(&answer).is_some_and(|why| why.contains("never removed")),
        "PLANT-DIDWEBVH-REMOVE: {:?}",
        answer.err()
    );
}

/// A group whose members implement the record but whose GroupContext `app_components` does not name it does not seed:
/// "A group whose tree contains a `did_webvh` credential MUST carry the component, and its GroupContext `app_components`
/// list MUST name it". (After the seed the list cannot lose it: the hub resolves no update to `app_components`, and
/// openmls refuses a GroupContextExtensions proposal that changes the dictionary.) Revert check: skip the check, and
/// the room seeds.
#[test]
fn a_seed_whose_app_components_do_not_name_the_record_does_not_seed() {
    let alice = Member::did_webvh(ALICE, "alice");
    let bob = Member::did_webvh(BOB, "bob");
    let mut group = crate::didwebvh_fixtures::group_with(
        &alice,
        GROUP,
        &[
            (APP_COMPONENTS, app_components(&[])),
            (heads(), record([head_of(&alice)])),
        ],
    );
    let (_commit, group_info, tree) = commit(
        &mut group,
        &alice,
        Change {
            adds: vec![&bob],
            record: Some(record([head_of(&alice), head_of(&bob)])),
            ..Change::default()
        },
    );
    let p = hub_listing(&[ALICE, BOB]);
    seed(&p, &group_info, &tree);
    assert!(
        p.room_tracking(ROOM).unwrap().is_none(),
        "PLANT-DIDWEBVH-APP-COMPONENTS: a seed whose app_components lack the record seeded"
    );
}

/// The record cannot be dropped or changed by a GroupContextExtensions proposal: openmls refuses one that changes the
/// app data dictionary (the dictionary changes by AppDataUpdate alone, mls-extensions §4.7), which is why the record's
/// removal is refused at the resolver instead.
#[test]
fn the_dictionary_is_not_changed_by_group_context_extensions() {
    use openmls_traits::OpenMlsProvider as _;
    let room = room();
    let mut group = room.group;
    let built = group
        .commit_builder()
        .propose_group_context_extensions(
            Extensions::from_vec(vec![
                required(),
                dictionary(&[(APP_COMPONENTS, app_components(&[heads()]))]),
            ])
            .unwrap(),
        )
        .unwrap()
        .load_psks(room.alice.provider.storage())
        .unwrap()
        .build(
            room.alice.provider.rand(),
            room.alice.provider.crypto(),
            &room.alice.signer,
            |_| true,
        );
    assert!(
        built.is_err(),
        "openmls built a Commit changing the dictionary by GroupContextExtensions"
    );
}

/// A did_webvh credential among the external senders is refused ("A `did_webvh` credential MUST NOT appear in the
/// `external_senders` GroupContext extension"). Revert check: skip the check, and the Commit stages.
#[test]
fn a_did_webvh_external_sender_is_refused() {
    let mut room = room();
    let outsider = log(
        "outsider",
        9,
        &[[0x33; 32]],
        &["mimi://example.com/u/outsider"],
    );
    let sender = ExternalSender::new(
        SignaturePublicKey::from(vec![0x33; 32]),
        mls_credential(&outsider.credential().unwrap()),
    );
    let mut extensions = room.group.extensions().clone();
    extensions
        .add_or_replace(Extension::ExternalSenders(vec![sender]))
        .unwrap();
    let answer = stage(
        &mut room,
        Change {
            extensions: Some(extensions),
            ..Change::default()
        },
    );
    assert!(
        refused_for(&answer).is_some_and(|why| why.contains("external sender")),
        "PLANT-DIDWEBVH-EXTERNAL-SENDER: {:?}",
        answer.err()
    );
}

/// Bob's two devices, one log listing both, in Alice's group with Alice; the record holds their heads.
struct TwoDevices {
    alice: Member,
    bob1: Member,
    /// Bob's first device's own group, joined from the Welcome.
    group: MlsGroup,
    group_info: Vec<u8>,
    tree: Vec<u8>,
    bob_log: mls_didwebvh::controller::DidLog,
}

fn two_devices() -> TwoDevices {
    let alice = Member::did_webvh(ALICE, "alice");
    let mut bob1 = Member::new(BOB);
    let mut bob2 = Member::new(BOB);
    let key = |m: &Member| -> mls_didwebvh::PublicKey {
        m.credential.signature_key.as_slice().try_into().unwrap()
    };
    let bob_log = log("bob", 0x0b, &[key(&bob1), key(&bob2)], &[BOB]);
    let credential = mls_credential(&bob_log.credential().unwrap());
    bob1.credential.credential = credential.clone();
    bob2.credential.credential = credential;
    let mut alices = group(&alice, GROUP);
    let (_commit, group_info, tree, welcome) = commit_welcoming(
        &mut alices,
        &alice,
        Change {
            adds: vec![&bob1, &bob2],
            record: Some(record([head_of(&alice), head_of(&bob1)])),
            ..Change::default()
        },
    );
    let group = join(&bob1, welcome.unwrap(), &tree);
    TwoDevices {
        alice,
        bob1,
        group,
        group_info,
        tree,
        bob_log,
    }
}

/// Bob's second device revoked in a fresh room: his log drops its key, and his first device commits the new log in its
/// update path with the record raised to its head (§Revoking a Device), with or without the revoked device's Remove.
/// The hub's answer.
fn revoke(remove: bool) -> Result<StagedRoomCommit, UpdateRefusal> {
    let TwoDevices {
        alice,
        bob1,
        mut group,
        group_info,
        tree,
        mut bob_log,
    } = two_devices();
    let bob1_key: mls_didwebvh::PublicKey =
        bob1.credential.signature_key.as_slice().try_into().unwrap();
    bob_log
        .append(
            "2026-11-26T10:00:02Z",
            &mls_didwebvh::controller::Parameters::default(),
            &mls_didwebvh::controller::UpdateKey::from_seed(&[0x0b; 32]),
            &[bob1_key],
        )
        .unwrap();
    let raised = record([
        head_of(&alice),
        mls_didwebvh::DidWebvhHead::from_log(bob_log.verified()),
    ]);
    let new_log = mls_credential(&bob_log.credential().unwrap());
    // Alice is leaf 0, Bob's devices leaves 1 and 2, in the order the Add named them.
    stage_on(
        &[ALICE, BOB],
        (&group_info, &tree),
        &mut group,
        &bob1,
        Change {
            removes: if remove { vec![2] } else { vec![] },
            record: Some(raised),
            credential: Some(new_log),
            ..Change::default()
        },
    )
}

/// A revocation (§Revoking a Device) with the revoked device's Remove in the same Commit is taken; without it the
/// revoked leaf stays and is refused, as the recorded head no longer authorizes its key (§Rules, Authorization: "A
/// Commit that raises the recorded head of S to a version that no longer authorizes some of S's leaves therefore has to
/// remove those leaves in the same Commit"). Revert check: skip the rules, and the Commit that keeps the revoked leaf
/// stages.
#[test]
fn a_revocation_must_remove_the_revoked_device() {
    let taken = revoke(true);
    assert!(taken.is_ok(), "{:?}", taken.err());
    let refused = revoke(false);
    assert!(
        refused_for(&refused).is_some_and(|why| why.contains("Authorization")),
        "PLANT-DIDWEBVH-AUTHORIZATION: {:?}",
        refused.err()
    );
}

/// A room of Basic and did_webvh members side by side: the record holds the did_webvh members' heads only, and a Commit
/// adding a Basic member leaves it as it is.
#[test]
fn basic_and_did_webvh_members_share_a_room() {
    let mut room = room();
    let dave = Member::basic_listing_did_webvh("mimi://example.com/u/dave");
    let answer = stage(
        &mut room,
        Change {
            adds: vec![&dave],
            ..Change::default()
        },
    );
    assert!(answer.is_ok(), "{:?}", answer.err());
}

/// A room of Basic members never enters the did_webvh checks, and the hub's tree after each of its Commits is byte for
/// byte the members' own: an Add and a Remove each stage as before, with nothing to build or check for did_webvh.
#[test]
fn a_basic_room_is_not_touched_by_the_did_webvh_rules() {
    use crate::mls_fixtures::add_commit;
    let alice = Member::new(ALICE);
    let bob = Member::new(BOB);
    let carol = Member::new(CAROL);
    let mut group = alice.create_group(GROUP);
    let (_commit, group_info, tree) = add_commit(&mut group, &alice, &[&bob]);
    let p = hub_listing(&[ALICE, BOB]);
    seed(&p, &group_info, &tree);
    let step = |p: &Provider, group: &mut MlsGroup, commit: Vec<u8>, group_info: Vec<u8>| {
        let tracking = p.room_tracking(ROOM).unwrap().unwrap();
        let stored = openmls::group::PublicGroup::load(
            &p.store.groups(),
            &openmls::prelude::GroupId::from_slice(GROUP),
        )
        .unwrap()
        .unwrap();
        let staged = p
            .stage_tracked_commit(ROOM, &tracking, &commit, Some(&full(&group_info)))
            .unwrap();
        assert!(
            !crate::didwebvh_rules::may_apply(&stored, &staged.staged),
            "a Basic room's Commit is not one the did_webvh rules apply to"
        );
        p.merge_tracked_commit(staged).unwrap();
        let hub_tree = openmls::group::PublicGroup::load(
            &p.store.groups(),
            &openmls::prelude::GroupId::from_slice(GROUP),
        )
        .unwrap()
        .unwrap()
        .export_ratchet_tree();
        assert_eq!(
            hub_tree.tls_serialize_detached().unwrap(),
            group
                .export_ratchet_tree()
                .tls_serialize_detached()
                .unwrap(),
            "the hub's tree is the members' tree"
        );
    };
    let (commit, group_info, _tree) = add_commit(&mut group, &alice, &[&carol]);
    step(&p, &mut group, commit, group_info);
    let (commit, _welcome, _info) = group
        .remove_members(
            &alice.provider,
            &alice.signer,
            &[openmls::prelude::LeafNodeIndex::new(2)],
        )
        .unwrap();
    group.merge_pending_commit(&alice.provider).unwrap();
    let group_info = crate::mls_fixtures::group_info_after(&group, &alice);
    step(
        &p,
        &mut group,
        commit.tls_serialize_detached().unwrap(),
        group_info,
    );
}

/// A Commit that creates a did_webvh_heads record in a room with no did_webvh member is refused: with no leaf to
/// record, the expected record is empty (§Rules, Record matches). Revert check: look for the record before the Commit
/// only, and the record is created unchecked.
#[test]
fn a_record_created_in_a_basic_room_is_refused() {
    use crate::mls_fixtures::{add_commit, app_data_commit};
    let alice = Member::new(ALICE);
    let bob = Member::new(BOB);
    let mut group = alice.create_group(GROUP);
    let (_commit, group_info, tree) = add_commit(&mut group, &alice, &[&bob]);
    let p = hub_listing(&[ALICE, BOB]);
    seed(&p, &group_info, &tree);
    let invented =
        crate::didwebvh_fixtures::log("ghost", 7, &[[0x44; 32]], &["mimi://example.com/u/ghost"]);
    let value = record([mls_didwebvh::DidWebvhHead::from_log(invented.verified())]);
    let commit = app_data_commit(&mut group, &alice, &[(heads(), value.clone(), value)]);
    let tracking = p.room_tracking(ROOM).unwrap().unwrap();
    let answer = p.stage_tracked_commit(ROOM, &tracking, &commit, None);
    assert!(
        refused_for(&answer).is_some_and(|why| why.contains("Record matches")),
        "PLANT-DIDWEBVH-RECORD-CREATED: {:?}",
        answer.err()
    );
}

/// A room of Alice and Bob (did_webvh), Bob with one device, seeded on a hub listing both; Bob's log then gains the key of
/// his second device. What a Commit about that device is made from.
struct OwnDeviceRoom {
    p: Provider,
    alice: Member,
    alices: MlsGroup,
    bob1: Member,
    bobs: MlsGroup,
    bob2: Member,
    /// The record raised to the head that authorizes Bob's second device.
    raised: Vec<u8>,
}

fn own_device_room() -> OwnDeviceRoom {
    let alice = Member::did_webvh(ALICE, "alice");
    let mut bob1 = Member::new(BOB);
    let mut bob2 = Member::new(BOB);
    let key = |m: &Member| -> mls_didwebvh::PublicKey {
        m.credential.signature_key.as_slice().try_into().unwrap()
    };
    let mut bob_log = log("bob", 0x0b, &[key(&bob1)], &[BOB]);
    bob1.credential.credential = mls_credential(&bob_log.credential().unwrap());
    let mut alices = group(&alice, GROUP);
    let (_commit, group_info, tree, welcome) = commit_welcoming(
        &mut alices,
        &alice,
        Change {
            adds: vec![&bob1],
            record: Some(record([head_of(&alice), head_of(&bob1)])),
            ..Change::default()
        },
    );
    let bobs = join(&bob1, welcome.unwrap(), &tree);
    let p = hub_listing(&[ALICE, BOB]);
    seed(&p, &group_info, &tree);
    bob_log
        .append(
            "2026-11-26T10:00:02Z",
            &mls_didwebvh::controller::Parameters::default(),
            &mls_didwebvh::controller::UpdateKey::from_seed(&[0x0b; 32]),
            &[key(&bob1), key(&bob2)],
        )
        .unwrap();
    bob2.credential.credential = mls_credential(&bob_log.credential().unwrap());
    let raised = record([
        head_of(&alice),
        mls_didwebvh::DidWebvhHead::from_log(bob_log.verified()),
    ]);
    OwnDeviceRoom {
        p,
        alice,
        alices,
        bob1,
        bobs,
        bob2,
        raised,
    }
}

impl OwnDeviceRoom {
    fn apply(&self, commit: &[u8]) -> Result<(), UpdateRefusal> {
        self.p.apply_commit_bundle(
            ROOM,
            commit,
            None,
            Some(&PeerIdentity::signed("example.com")),
            2,
        )
    }

    fn members(&self) -> usize {
        let tracking = self.p.room_tracking(ROOM).unwrap().unwrap();
        openmls::prelude::PublicGroup::load(
            &self.p.store.groups(),
            &openmls::prelude::GroupId::from_slice(&tracking.group_id),
        )
        .unwrap()
        .unwrap()
        .members()
        .count()
    }
}

/// Bob, a did_webvh member with one device in the room, adds a second device of his own through `update`: his log
/// gains the device's key, and his Commit adds it with the record raised to that head, changing no participant list.
/// The hub takes it (`canAddOwnClient` is not checked: the room has no roles); the tree holds three clients. The same
/// Commit from Alice, adding a device of Bob's, is refused as not her own; Bob's without the raised record is refused by
/// the group rules. Revert check: require a client-only Commit to carry no app data, and Bob's Commit is refused as
/// carrying no change.
#[test]
fn a_did_webvh_member_adds_its_own_device_with_its_raised_head_through_update() {
    let mut room = own_device_room();
    let raised = room.raised.clone();
    let (bytes, _, _) = commit(
        &mut room.bobs,
        &room.bob1,
        Change {
            adds: vec![&room.bob2],
            record: Some(raised),
            ..Change::default()
        },
    );
    let taken = room.apply(&bytes);
    assert!(taken.is_ok(), "PLANT-DIDWEBVH-OWN-FURTHER-LEAF: {taken:?}");
    assert_eq!(room.members(), 3);

    let mut room = own_device_room();
    let raised = room.raised.clone();
    let (bytes, _, _) = commit(
        &mut room.alices,
        &room.alice,
        Change {
            adds: vec![&room.bob2],
            record: Some(raised),
            ..Change::default()
        },
    );
    let refused = room.apply(&bytes);
    assert!(
        matches!(&refused, Err(UpdateRefusal::Invalid(why)) if *why == crate::list_leaves::NOT_OWN_CLIENT),
        "PLANT-DIDWEBVH-ADD-ANOTHERS: {refused:?}"
    );
    assert_eq!(room.members(), 2);

    let mut room = own_device_room();
    let (bytes, _, _) = commit(
        &mut room.bobs,
        &room.bob1,
        Change {
            adds: vec![&room.bob2],
            ..Change::default()
        },
    );
    let refused = room.apply(&bytes);
    assert!(
        matches!(&refused, Err(UpdateRefusal::Invalid(why)) if why.contains("Record matches")),
        "PLANT-DIDWEBVH-OWN-UNRAISED: {refused:?}"
    );
    assert_eq!(room.members(), 2);
}

/// Bob, a did_webvh member, moves his log on (a new entry: here it adds a key for a device not yet in the room) and
/// commits it alone: his new credential in his update path and the record raised to its head, no client added or
/// removed and no participant-list change (§Updating a Credential). It is held to the group rules like any other Commit:
/// the record raised without the credential that names it is refused by them (Record matches). Alice's Commit with no
/// proposal at all, renewing only her own path (RFC 9420 §12.4), is taken too. Revert check: take only Commits that
/// change a list or a client, and the log move and Alice's renewal are refused as carrying no change.
#[test]
fn a_did_webvh_members_log_move_alone_is_taken() {
    let mut room = own_device_room();
    let raised = room.raised.clone();
    let moved = room.bob2.credential.credential.clone();
    let (bytes, _, _) = commit(
        &mut room.bobs,
        &room.bob1,
        Change {
            record: Some(raised),
            credential: Some(moved),
            ..Change::default()
        },
    );
    let taken = room.apply(&bytes);
    assert!(taken.is_ok(), "PLANT-DIDWEBVH-LOG-MOVE: {taken:?}");
    assert_eq!(room.members(), 2);

    let mut room = own_device_room();
    let raised = room.raised.clone();
    let (bytes, _, _) = commit(
        &mut room.bobs,
        &room.bob1,
        Change {
            record: Some(raised),
            ..Change::default()
        },
    );
    let refused = room.apply(&bytes);
    assert!(
        matches!(&refused, Err(UpdateRefusal::Invalid(why)) if why.contains("§Rules")),
        "PLANT-DIDWEBVH-LOG-MOVE-RULES: a record raised past its member's credential was taken: {refused:?}"
    );

    let mut room = own_device_room();
    let (bytes, _, _) = commit(&mut room.alices, &room.alice, Change::default());
    let taken = room.apply(&bytes);
    assert!(
        taken.is_ok(),
        "PLANT-DIDWEBVH-KEY-ROTATION: a did_webvh member's Commit renewing only its own path was refused: {taken:?}"
    );
    assert_eq!(room.members(), 2);
}

/// Alice renews her own path with no proposal, but signs her new leaf with a key her log does not authorize: her
/// credential is unchanged, so the leaf is a successor of hers, and the group rules refuse it, reading the tree's leaves
/// before anything else (a leaf's log must authorize its key). Revert check: skip the group rules on a tracked Commit,
/// and the unauthorized key is taken.
#[test]
fn a_did_webvh_members_renewal_to_a_key_its_log_does_not_authorize_is_refused() {
    use openmls::prelude::tls_codec::Serialize as _;
    use openmls::prelude::{CredentialWithKey, NewSignerBundle};
    use openmls_traits::OpenMlsProvider as _;
    let mut room = own_device_room();
    let stranger = Member::new(ALICE);
    let unauthorized = CredentialWithKey {
        credential: room.alice.credential.credential.clone(),
        signature_key: stranger.credential.signature_key.clone(),
    };
    let (bytes, _, _) = room
        .alices
        .commit_builder()
        .force_self_update(true)
        .load_psks(room.alice.provider.storage())
        .unwrap()
        .build_with_new_signer(
            room.alice.provider.rand(),
            room.alice.provider.crypto(),
            &room.alice.signer,
            NewSignerBundle {
                signer: &stranger.signer,
                credential_with_key: unauthorized,
            },
            |_| true,
        )
        .unwrap()
        .stage_commit(&room.alice.provider)
        .unwrap()
        .into_contents();
    let refused = room.apply(&bytes.tls_serialize_detached().unwrap());
    assert!(
        matches!(&refused, Err(UpdateRefusal::Invalid(why)) if *why == "a did_webvh leaf's log does not verify or authorize its key"),
        "PLANT-DIDWEBVH-KEY-ROTATION-UNAUTHORIZED: a renewal to a key the log does not authorize was taken: {refused:?}"
    );
}

/// Seed a fresh hub listing Alice and Bob with `group_info` and `tree`, and apply `commit` to it through `update`.
fn apply_on_fresh_hub(
    group_info: &[u8],
    tree: &[u8],
    seeded: bool,
    commit: &[u8],
) -> Result<(), UpdateRefusal> {
    let p = hub_listing(&[ALICE, BOB]);
    if seeded {
        seed(&p, group_info, tree);
    }
    p.apply_commit_bundle(
        ROOM,
        commit,
        None,
        Some(&PeerIdentity::signed("example.com")),
        2,
    )
}

/// Bob joined with a Basic credential; his Commit puts a did_webvh credential in his update path and raises the record
/// to its head. That is a type change, not a log move: the update path's leaf is held to the same successor rule as a
/// held Update (`list_leaves.rs`), and the Commit is refused. Revert check: leave the update path's leaf out of the
/// renewed leaves, and the type change rides in as a log move.
#[test]
fn a_type_change_in_the_update_path_is_not_a_log_move() {
    let alice = Member::did_webvh(ALICE, "alice");
    let bob = Member::basic_listing_did_webvh(BOB);
    let mut alices = group(&alice, GROUP);
    let (_commit, group_info, tree, welcome) = commit_welcoming(
        &mut alices,
        &alice,
        Change {
            adds: vec![&bob],
            record: Some(record([head_of(&alice)])),
            ..Change::default()
        },
    );
    let mut bobs = join(&bob, welcome.unwrap(), &tree);
    let key: mls_didwebvh::PublicKey = bob.credential.signature_key.as_slice().try_into().unwrap();
    let bob_log = log("bob", 0x0b, &[key], &[BOB]);
    let raised = record([
        head_of(&alice),
        mls_didwebvh::DidWebvhHead::from_log(bob_log.verified()),
    ]);
    let (bytes, _, _) = commit(
        &mut bobs,
        &bob,
        Change {
            record: Some(raised),
            credential: Some(mls_credential(&bob_log.credential().unwrap())),
            ..Change::default()
        },
    );
    let refused = apply_on_fresh_hub(&group_info, &tree, true, &bytes);
    assert!(
        matches!(&refused, Err(UpdateRefusal::Invalid(why)) if *why == crate::list_leaves::CLIENT_CHANGES_CREDENTIAL_TYPE),
        "PLANT-DIDWEBVH-LOG-MOVE-TYPE: a credential type change rode in as a log move, or was refused as another user: {refused:?}"
    );
}

/// A log move with another proposal beside it is refused: here an AppDataUpdate for a component this hub has no rule for
/// (a GroupContextExtensions proposal cannot be built beside an AppDataUpdate at all; openmls refuses the order, and the
/// hub's decoder refuses it as a proposal type it does not read). So nothing but the record rides along. Revert check:
/// take any AppDataUpdate as the record, and the other component's change is taken unchecked.
#[test]
fn a_log_move_with_another_proposal_beside_it_is_refused() {
    let mut room = own_device_room();
    let raised = room.raised.clone();
    let moved = room.bob2.credential.credential.clone();
    let (bytes, _, _) = commit(
        &mut room.bobs,
        &room.bob1,
        Change {
            record: Some(raised),
            credential: Some(moved),
            updates: vec![(0xF0F1, b"rider".to_vec(), b"rider".to_vec())],
            ..Change::default()
        },
    );
    let refused = room.apply(&bytes);
    assert!(
        matches!(&refused, Err(UpdateRefusal::Invalid(why)) if why.contains("not one this hub can read")),
        "PLANT-DIDWEBVH-LOG-MOVE-RIDER: a proposal rode along with a log move: {refused:?}"
    );
}

/// A room whose tree this hub does not keep takes no log move: it cannot hold the record to the group rules. Revert
/// check: take the log move without a tree, and it is taken unchecked.
#[test]
fn an_untracked_room_takes_no_log_move() {
    let mut room = own_device_room();
    let raised = room.raised.clone();
    let moved = room.bob2.credential.credential.clone();
    let (bytes, _, _) = commit(
        &mut room.bobs,
        &room.bob1,
        Change {
            record: Some(raised),
            credential: Some(moved),
            ..Change::default()
        },
    );
    let refused = apply_on_fresh_hub(&[], &[], false, &bytes);
    assert!(
        matches!(&refused, Err(UpdateRefusal::Policy(why)) if why.contains("does not keep")),
        "PLANT-DIDWEBVH-LOG-MOVE-UNTRACKED: {refused:?}"
    );
}

#[path = "didwebvh_pass_tests.rs"]
mod passed;
