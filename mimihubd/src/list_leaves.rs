//! A tracked room's clients and its participant list stay paired (room-policy-04 §8.1.2, protocol-07 §7.5).
//!
//! MIMI lists users, and a user may have several clients (leaves). After every Commit a tracked room accepts:
//! - each client the Commit adds is a client of a user listed after it, and a further client of a user listed before it
//!   too (a client added with no change to its user's place in the list) is the committer's own: a member adds "other
//!   clients that share the same user identity (via Add proposals)" only by `canAddOwnClient` (room-policy-04 §8.1.1),
//!   and no capability lets it add a client of another listed user;
//! - a user the Commit takes off the list keeps no client in the group ("There MUST NOT be any clients of the removed
//!   user in the MLS group after the corresponding commit");
//! - a client of a user who stays listed is removed by that user, as its own client (`canRemoveOwnClient`), by a Remove
//!   it commits or a Remove or SelfRemove it proposed; or by a member whose role holds `canKick`, which removes another
//!   participant's clients without changing the list. Otherwise a member removes a user's clients only by taking the
//!   user off the list;
//! - a client keeps its credential: an Update, or the committer's new leaf, carries a valid successor of the credential
//!   of the leaf it replaces (RFC 9420 §5.3.1, [`crate::credential::is_successor`]), so no client becomes another
//!   user's, listed or not. For a Basic credential that is byte equality of the identity, not the canonical form the
//!   list is matched in: it is the comparison the room's clients make, so every renewal a client refuses is refused
//!   here first.
//!
//! A listed user with no client is valid (an inactive participant). Users are compared in canonical form.
//!
//! The check reads plain data, which [`crate::room_tree::StagedRoomCommit::list_and_leaves`] takes from the room's
//! group before the Commit and the Commit as staged on it. An untracked room has no tree to read, and keeps the
//! hub's Add and Remove checks alone.

use mimi_core::room_policy::{Capability, RoomPolicy};
use openmls::prelude::Credential;

/// A client a Commit removes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RemovedLeaf {
    /// The client's user, by its credential; `None` when the credential names no user.
    pub user: Option<String>,
    /// The user of the member who proposed the removal: the committer for a Remove it carries, the proposer for a held
    /// Remove, the client itself for a SelfRemove.
    pub proposer: Option<String>,
}

/// A client the Commit gives a new leaf: the credential and signature key of its leaf before (`None` if the tree had no
/// leaf there), and of its new leaf.
pub(crate) type Renewal = (Option<(Credential, Vec<u8>)>, (Credential, Vec<u8>));

/// A tracked room's participant list and clients around one Commit.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct ListAndLeaves {
    /// The list before the Commit: each user and its role.
    pub before: Vec<(String, u32)>,
    /// The users listed after it.
    pub after: Vec<String>,
    /// The user of each client the Commit adds (an external Commit's joiner included).
    pub added: Vec<Option<String>>,
    /// Each client the Commit removes.
    pub removed: Vec<RemovedLeaf>,
    /// The user of each client in the group after the Commit.
    pub leaves_after: Vec<Option<String>>,
    /// Each client the Commit gives a new leaf (an Update, or the committer's leaf in its update path): its credential
    /// and signature key before, and its new leaf's.
    pub renewed: Vec<Renewal>,
    /// The committer's user: the user of its leaf for a member's Commit, the joiner for an external Commit; `None` when
    /// its credential names no user.
    pub committer: Option<String>,
}

pub(crate) const ADDED_NOT_LISTED: &str =
    "a client the Commit adds is not a client of a participant listed after it";
pub(crate) const DELISTED_KEEPS_CLIENT: &str =
    "a participant the Commit takes off the list keeps a client in the group";
pub(crate) const CLIENT_OF_ANOTHER: &str =
    "the Commit removes a listed participant's client that the participant did \
     not remove as its own and no member who may kick removed";
pub(crate) const CLIENT_CHANGES_USER: &str =
    "a client's new leaf names another user than the client's";
pub(crate) const CLIENT_CHANGES_CREDENTIAL_TYPE: &str =
    "a client's new leaf carries another credential type than the client's: a Basic leaf and a did_webvh leaf, or two \
     did_webvh leaves under different type values, are not successors of each other";
pub(crate) const NOT_OWN_CLIENT: &str =
    "not-own-client: the Commit adds a further client of a listed participant that is not the committer's own";
pub(crate) const NO_ADD_OWN_CLIENT: &str =
    "no-add-own-client: the Commit adds a further client of the committer's own, and the committer's role does not \
     hold canAddOwnClient";

/// Refuses a Commit after which the room's clients and its list are not paired, by the rules in the module doc.
/// `policy` is the room's policy, when it has roles: removing one's own client then needs `canRemoveOwnClient` in the
/// user's role, and removing another's needs `canKick` in the proposer's; adding a further client of one's own needs
/// `canAddOwnClient`. A room without roles has no capability to check: a user may add and remove its own clients
/// there, and no one may add or remove another's without changing the list.
pub(crate) fn require_paired(
    view: &ListAndLeaves,
    policy: Option<&RoomPolicy>,
) -> Result<(), &'static str> {
    let listed_after = |user: &str| view.after.iter().any(|listed| listed == user);
    if let Some((before, after)) = view.renewed.iter().find(|(before, after)| {
        !before.as_ref().is_some_and(|(credential, key)| {
            crate::credential::is_successor((credential, key), (&after.0, &after.1))
        })
    }) {
        let changes_type = before
            .as_ref()
            .is_some_and(|(credential, _)| crate::credential::changes_type(credential, &after.0));
        return Err(if changes_type {
            CLIENT_CHANGES_CREDENTIAL_TYPE
        } else {
            CLIENT_CHANGES_USER
        });
    }
    if view
        .added
        .iter()
        .any(|user| !user.as_deref().is_some_and(listed_after))
    {
        return Err(ADDED_NOT_LISTED);
    }
    let has_roles = policy.is_some_and(|policy| !policy.roles.is_empty());
    for user in view.added.iter().flatten() {
        // A client of a user the Commit lists is authorized with the list change that lists it (the addition, or an
        // open or external join); only a further client of a user already listed is judged here.
        let Some((_, role)) = view.before.iter().find(|(listed, _)| listed == user) else {
            continue;
        };
        if view.committer.as_deref() != Some(user.as_str()) {
            return Err(NOT_OWN_CLIENT);
        }
        if has_roles
            && !policy
                .and_then(|policy| policy.role(*role))
                .is_some_and(|role| role.has(Capability::AddOwnClient))
        {
            return Err(NO_ADD_OWN_CLIENT);
        }
    }
    for (user, _) in &view.before {
        if !listed_after(user)
            && view
                .leaves_after
                .iter()
                .any(|leaf| leaf.as_deref() == Some(user.as_str()))
        {
            return Err(DELISTED_KEEPS_CLIENT);
        }
    }
    for removed in &view.removed {
        // A client of a user listed neither before nor after (one that names no user, or was never listed) may go:
        // removing it only brings the room back to the rule.
        let Some(user) = removed.user.as_deref() else {
            continue;
        };
        let listed_before = view.before.iter().find(|(listed, _)| listed == user);
        let (Some((_, role)), true) = (listed_before, listed_after(user)) else {
            continue;
        };
        let holds = |role: Option<u32>, capability: Capability| {
            policy.is_some_and(|policy| {
                role.and_then(|role| policy.role(role))
                    .is_some_and(|role| role.has(capability))
            })
        };
        let own = removed.proposer.as_deref() == Some(user);
        let as_own = own && (policy.is_none() || holds(Some(*role), Capability::RemoveOwnClient));
        let by_kick = !own
            && removed.proposer.as_deref().is_some_and(|proposer| {
                let proposer_role = view
                    .before
                    .iter()
                    .find(|(listed, _)| listed == proposer)
                    .map(|(_, role)| *role);
                holds(proposer_role, Capability::Kick)
            });
        if !(as_own || by_kick) {
            return Err(CLIENT_OF_ANOTHER);
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "list_leaves_tests.rs"]
mod tests;
