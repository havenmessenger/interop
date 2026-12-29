//! Which of the proposals held for a room's next Commit that one Commit can carry.
//!
//! The next Commit must include what the hub holds (protocol-07 §3.5). But a Commit is not valid with several Update or
//! Remove proposals for one leaf (RFC 9420 §12.2), nor with two participant-list updates for one user (protocol-07 §7.5):
//! held all the same, they would leave the room without a Commit it can take until they expire. So of what is held about
//! one leaf the hub demands the one the RFC has a committer prefer, "any Remove received, or the most recent Update if
//! there are no Removes"; and a leave that says again what is held already is not held a second time.

use std::collections::BTreeSet;

use mimi_core::commit_wire::{decode_proposal_message, DecodedProposal, ReadProposal};
use mimi_core::participant_list::decode_participant_list_update;

use crate::UpdateRefusal;

/// A proposal as it was sent, with its `ProposalRef`.
pub(crate) type Sent = (Vec<u8>, Vec<u8>);

const HELD_IN_PART: UpdateRefusal = UpdateRefusal::Invalid(
    "the leave removes a user whose leave is held for this epoch together with one whose is not",
);

fn read(held: &[Sent]) -> Result<Vec<DecodedProposal>, UpdateRefusal> {
    held.iter()
        .map(|(_, message)| decode_proposal_message(message).map_err(|_| UpdateRefusal::Store))
        .collect()
}

/// The references the next Commit has to name of `held`, in the order they were held, when it removes the leaves
/// `removed_by_value` itself. Left out are the Updates of a leaf that a held Remove or the Commit itself removes, and
/// every Update of a leaf but its last. A Remove is never left out for an Update: whoever asked to leave is out with the
/// next Commit.
pub(crate) fn demanded(
    held: &[Sent],
    removed_by_value: &[u32],
) -> Result<Vec<Vec<u8>>, UpdateRefusal> {
    let proposals = read(held)?;
    let mut gone: BTreeSet<u32> = removed_by_value.iter().copied().collect();
    gone.extend(proposals.iter().filter_map(|held| match held.proposal {
        ReadProposal::Remove(leaf) => Some(leaf),
        _ => None,
    }));
    let mut updated = BTreeSet::new();
    let mut demanded: Vec<Vec<u8>> = proposals
        .into_iter()
        .rev()
        .filter(|held| match held.proposal {
            ReadProposal::Update(_) => !gone.contains(&held.sender) && updated.insert(held.sender),
            ReadProposal::Remove(_) | ReadProposal::Change(_) => true,
        })
        .map(|held| held.reference)
        .collect();
    demanded.reverse();
    Ok(demanded)
}

/// What of a leave, `messages` with the participants `removed` its list change removes, is not held yet: one Remove for
/// each leaf no held Remove names, and the list change unless every participant it removes is on their way out
/// already. Empty when the user's leave is held in full, as when two of their devices leave at once.
pub(crate) fn not_held_yet(
    messages: Vec<Sent>,
    removed: &[u32],
    held: &[Sent],
) -> Result<Vec<Sent>, UpdateRefusal> {
    let mut leaves = BTreeSet::new();
    let mut leaving = BTreeSet::new();
    for proposal in read(held)? {
        match proposal.proposal {
            ReadProposal::Remove(leaf) => {
                leaves.insert(leaf);
            }
            ReadProposal::Change(change) => {
                let update = decode_participant_list_update(&change.payload)
                    .map_err(|_| UpdateRefusal::Store)?;
                leaving.extend(update.removed_indices);
            }
            ReadProposal::Update(_) => {}
        }
    }
    let known = removed
        .iter()
        .filter(|index| leaving.contains(*index))
        .count();
    if known != 0 && known != removed.len() {
        return Err(HELD_IN_PART);
    }
    let proposals = read(&messages)?;
    Ok(messages
        .into_iter()
        .zip(proposals)
        .filter(|(_, proposal)| match &proposal.proposal {
            // The first of the leave's own Removes for a leaf counts, as one held before does.
            ReadProposal::Remove(leaf) => leaves.insert(*leaf),
            ReadProposal::Change(_) => known == 0,
            ReadProposal::Update(_) => true,
        })
        .map(|(message, _)| message)
        .collect())
}
