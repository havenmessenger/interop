//! Whether a leaf supports what a room's group requires and uses (RFC 9420 §7.3): what a member's client checks of an Update
//! before it commits it, or takes the Commit that does.

use openmls::group::PublicGroup;
use openmls::prelude::{ExtensionType, LeafNode, ProposalType, VerifiableCiphersuite};

/// The extension types every client supports without saying so (RFC 9420 §7.2).
fn is_default_extension(extension: ExtensionType) -> bool {
    matches!(
        extension,
        ExtensionType::ApplicationId
            | ExtensionType::RatchetTree
            | ExtensionType::RequiredCapabilities
            | ExtensionType::ExternalPub
            | ExtensionType::ExternalSenders
    )
}

/// The proposal types every client supports without saying so (RFC 9420 §7.2).
fn is_default_proposal(proposal: ProposalType) -> bool {
    matches!(
        proposal,
        ProposalType::Add
            | ProposalType::Update
            | ProposalType::Remove
            | ProposalType::PreSharedKey
            | ProposalType::Reinit
            | ProposalType::ExternalInit
            | ProposalType::GroupContextExtensions
    )
}

/// Whether `leaf` can stand in `group`: its capabilities name the group's version and ciphersuite, each extension of the
/// GroupContext and of its own, what `required_capabilities` names, and the credential type of every member, and every
/// member's name its own.
pub(crate) fn supports_the_group(group: &PublicGroup, leaf: &LeafNode) -> bool {
    let capabilities = leaf.capabilities();
    let extension = |extension: ExtensionType| {
        is_default_extension(extension) || capabilities.extensions().contains(&extension)
    };
    let proposal = |proposal: ProposalType| {
        is_default_proposal(proposal) || capabilities.proposals().contains(&proposal)
    };
    let context = group.group_context();
    let own = leaf.credential().credential_type();
    let mut members = group
        .members()
        .filter_map(|member| group.leaf(member.index));
    capabilities
        .versions()
        .contains(&context.protocol_version())
        && capabilities
            .ciphersuites()
            .contains(&VerifiableCiphersuite::from(group.ciphersuite()))
        && capabilities.credentials().contains(&own)
        && context
            .extensions()
            .iter()
            .all(|present| extension(present.extension_type()))
        && leaf
            .extensions()
            .iter()
            .all(|present| extension(present.extension_type()))
        && context
            .extensions()
            .required_capabilities()
            .is_none_or(|required| {
                required.extension_types().iter().copied().all(extension)
                    && required.proposal_types().iter().copied().all(proposal)
                    && required
                        .credential_types()
                        .iter()
                        .all(|credential| capabilities.credentials().contains(credential))
            })
        && members.all(|member| {
            capabilities
                .credentials()
                .contains(&member.credential().credential_type())
                && member.capabilities().credentials().contains(&own)
        })
}
