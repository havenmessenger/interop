//! A member verifies every `did_webvh` leaf it meets (draft-atwood-mls-didwebvh-credential): listing the credential type
//! claims the ability to validate it (RFC 9420 §5.3, §7.2), so a leaf whose log does not verify (§Log Verification) or
//! does not authorize the leaf's signature key (§Binding to the LeafNode) is refused by name. The hub reads the same two
//! checks (`mimihubd/src/credential.rs`).

use openmls::prelude::*;

use crate::DID_WEBVH;

/// Whether `credential`, on a leaf whose signature key is `signature_key`, is a `did_webvh` credential that does not
/// verify or does not authorize that key. Any other credential type passes: it is not this check's.
pub(crate) fn leaf(credential: &Credential, signature_key: &[u8]) -> Result<(), String> {
    if credential.credential_type() != CredentialType::Other(DID_WEBVH.credential_type()) {
        return Ok(());
    }
    let decoded = mls_didwebvh::DidWebvhCredential::decode(credential.serialized_content())
        .map_err(|e| format!("a did_webvh leaf does not decode: {e}"))?;
    let log = mls_didwebvh::verify_credential(&decoded)
        .map_err(|e| format!("a did_webvh leaf's log does not verify: {e:?}"))?;
    mls_didwebvh::rules::check_binding(signature_key, &log)
        .map_err(|e| format!("a did_webvh leaf's log does not authorize its key: {e:?}"))
}

/// Every leaf of the tree a member joins.
pub(crate) fn every_leaf(group: &MlsGroup) -> Result<(), String> {
    for member in group.members() {
        leaf(&member.credential, &member.signature_key)
            .map_err(|why| format!("leaf {}: {why}", member.index.u32()))?;
    }
    Ok(())
}

/// Every leaf a Commit adds or updates: its Adds' leaves, its Updates' leaves, and the committer's leaf in its path (an
/// external joiner's among them).
pub(crate) fn what_a_commit_brings(staged: &StagedCommit) -> Result<(), String> {
    let added = staged
        .add_proposals()
        .map(|add| add.add_proposal().key_package().leaf_node().clone());
    let updated = staged
        .update_proposals()
        .map(|update| update.update_proposal().leaf_node().clone());
    let path = staged.update_path_leaf_node().cloned();
    for node in added.chain(updated).chain(path) {
        leaf(node.credential(), node.signature_key().as_slice())
            .map_err(|why| format!("the Commit brings {why}"))?;
    }
    Ok(())
}
