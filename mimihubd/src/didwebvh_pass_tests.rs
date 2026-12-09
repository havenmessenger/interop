//! What a did_webvh check that passes reports, for the hub's log line: the tree's did_webvh leaves and the record's
//! heads it held to the group rules, and nothing when the rules had nothing to hold.

use openmls::group::{ProposalStore, PublicGroup};
use openmls::messages::group_info::VerifiableGroupInfo;
use openmls::prelude::tls_codec::Deserialize as _;
use openmls::prelude::{Credential, RatchetTreeIn};
use openmls_traits::OpenMlsProvider as _;

use super::*;
use crate::didwebvh_rules::{check_commit, check_join, Passed};
use crate::mls_fixtures::add_commit;

/// The group a GroupInfo and tree stand for, as the hub reads them.
fn public_group(group_info: &[u8], tree: &[u8]) -> PublicGroup {
    let crypto = openmls_rust_crypto::OpenMlsRustCrypto::default();
    PublicGroup::from_external(
        crypto.crypto(),
        &crate::store::SqliteStore::in_memory().unwrap().groups(),
        RatchetTreeIn::tls_deserialize_exact(tree).unwrap(),
        VerifiableGroupInfo::tls_deserialize_exact(group_info).unwrap(),
        ProposalStore::new(),
    )
    .unwrap()
    .0
}

fn members(group: &PublicGroup) -> impl Iterator<Item = (Credential, Vec<u8>)> + '_ {
    group
        .members()
        .map(|member| (member.credential, member.signature_key))
}

/// A seed of two did_webvh members with both heads recorded passes, reporting two leaves and two heads; a group of
/// Basic members with no record reports nothing. Revert check: report nothing whenever the seed passes, and the first
/// answer is `None`.
#[test]
fn a_passing_seed_reports_the_did_webvh_leaves_and_heads_it_checked() {
    let room = room();
    let seed = public_group(&room.group_info, &room.tree);
    assert_eq!(
        check_join(seed.group_context(), members(&seed)),
        Ok(Some(Passed {
            leaves: 2,
            heads: 2
        })),
        "PLANT-DIDWEBVH-PASS-SEED"
    );

    let alice = Member::new(ALICE);
    let mut basic = alice.create_group(GROUP);
    let (_commit, group_info, tree) = add_commit(&mut basic, &alice, &[&Member::new(BOB)]);
    let basic = public_group(&group_info, &tree);
    assert_eq!(check_join(basic.group_context(), members(&basic)), Ok(None));
}

/// Bob adds his second device with the record raised: the Commit passes, reporting the three did_webvh leaves after it
/// and the two heads recorded. Revert check: report nothing whenever the Commit passes, and the answer is `None`.
#[test]
fn a_passing_commit_reports_the_did_webvh_leaves_and_heads_after_it() {
    let mut room = own_device_room();
    let tracking = room.p.room_tracking(ROOM).unwrap().unwrap();
    let before = PublicGroup::load(
        &room.p.store.groups(),
        &openmls::prelude::GroupId::from_slice(&tracking.group_id),
    )
    .unwrap()
    .unwrap()
    .group_context()
    .clone();
    let raised = room.raised.clone();
    let (_commit, group_info, tree) = commit(
        &mut room.bobs,
        &room.bob1,
        Change {
            adds: vec![&room.bob2],
            record: Some(raised),
            ..Change::default()
        },
    );
    let after = public_group(&group_info, &tree);
    assert_eq!(
        check_commit(&before, after.group_context(), members(&after)),
        Ok(Some(Passed {
            leaves: 3,
            heads: 2
        })),
        "PLANT-DIDWEBVH-PASS-COMMIT"
    );
}
