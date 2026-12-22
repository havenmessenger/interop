//! External joins to a room this hub hosts (protocol-07 §5.6, room-policy-04 §7.1 and §8.1): whether the room allows
//! them, and who may join that way.
//!
//! A room allows external Commits when its `mls_operational_policy` component says `external_commit_allowed`; a room
//! with no such component follows MLS, where an external join is possible, unless the deployment's policy sets
//! `external_commit_when_unset = "deny"`. Who may join: a listed participant whose role holds `canAddOwnClient` (a new
//! client of its user), or an unlisted user when role 0 holds `canOpenJoin`, whose external Commit then adds that user,
//! and only that user, to the participant list, into a non-zero role role 0 offers from role 0 and below that role's
//! `maximum_participants_constraint` (room-policy-04 §8.1.1). A role that carries a
//! `maximum_active_participants_constraint` takes no open join: this hub does not count active participants. A room
//! with no roles has no role checks (room-policy PR #52). Preauthorized users and joining codes are not read: an
//! unlisted user who could only join that way is refused (DIVERGENCES).

use mimi_core::operational_parameters::{decode_operational_parameters, OperationalParameters};
use mimi_core::participant_list::ParticipantListUpdate;
use mimi_core::room_policy::Capability;

use crate::policy::ExternalCommitWhenUnset;
use crate::{Provider, UpdateRefusal};

const NOT_ALLOWED_HERE: UpdateRefusal =
    UpdateRefusal::Policy("the room's policy does not allow external Commits");
const MAY_NOT_JOIN: UpdateRefusal =
    UpdateRefusal::Policy("the joiner may not join this room by an external Commit");
const ONLY_ITSELF: UpdateRefusal = UpdateRefusal::Policy(
    "an external Commit may change the participant list only to add its joiner",
);
const NO_OPEN_JOIN: UpdateRefusal = UpdateRefusal::Policy(
    "no-open-join: the room's role 0 does not hold canOpenJoin, and this hub supports neither joining codes nor \
     preauthorized joins",
);
const OPEN_JOIN_NO_TARGET: UpdateRefusal = UpdateRefusal::Policy(
    "open-join-no-target: role 0 holds canOpenJoin but its authorized_role_changes has no entry from role 0, so an \
     open join has no role to take",
);
const ROLE_NOT_OFFERED: UpdateRefusal = UpdateRefusal::Policy(
    "role-not-offered: an open join may take only a non-zero role that role 0 offers from role 0",
);
const ROOM_FULL: UpdateRefusal = UpdateRefusal::Policy(
    "room-full: the role an open join takes is at its maximum_participants_constraint",
);
const ACTIVE_LIMIT_UNENFORCED: UpdateRefusal = UpdateRefusal::Policy(
    "active-limit-unenforced: the role an open join takes carries a maximum_active_participants_constraint, which this \
     hub does not count",
);

impl Provider {
    /// The room's operational policy, if it has one.
    pub fn operational_parameters(
        &self,
        room_uri: &str,
    ) -> anyhow::Result<Option<OperationalParameters>> {
        match self.store.operational_policy(room_uri)? {
            Some(bytes) => Ok(Some(decode_operational_parameters(&bytes)?)),
            None => Ok(None),
        }
    }

    /// Whether the room allows external Commits at all.
    pub fn external_commits_allowed(&self, room_uri: &str) -> anyhow::Result<bool> {
        Ok(match self.operational_parameters(room_uri)? {
            Some(parameters) => parameters.external_commit_allowed,
            None => self.policy().external_commit_when_unset == ExternalCommitWhenUnset::Allow,
        })
    }

    /// Whether `user` (a canonical URI) may join the room by an external Commit, with `change` the participant-list
    /// change the Commit carries, if any.
    pub(crate) fn authorize_external_join(
        &self,
        room_uri: &str,
        user: &str,
        change: Option<&ParticipantListUpdate>,
    ) -> Result<(), UpdateRefusal> {
        if !self
            .external_commits_allowed(room_uri)
            .map_err(|_| UpdateRefusal::Store)?
        {
            return Err(NOT_ALLOWED_HERE);
        }
        // The role an unlisted joiner adds itself into, when the Commit adds it.
        let joins_as = match change {
            None => None,
            Some(change) => {
                if !change.removed_indices.is_empty()
                    || !change.changed_role_participants.is_empty()
                    || change.added_participants.len() != 1
                    || change.added_participants[0].user_uri != user
                {
                    return Err(ONLY_ITSELF);
                }
                Some(change.added_participants[0].role_index)
            }
        };
        let adds_itself = joins_as.is_some();
        let listed = self
            .store
            .list_participant_rows(room_uri)
            .map_err(|_| UpdateRefusal::Store)?
            .into_iter()
            .find(|row| row.member_uri == user);
        if listed.is_some() && adds_itself {
            return Err(ONLY_ITSELF);
        }
        let policy = self
            .room_policy(room_uri)
            .map_err(|_| UpdateRefusal::Store)?
            .filter(|policy| !policy.roles.is_empty());
        let Some(policy) = policy else {
            return if listed.is_some() || adds_itself {
                Ok(())
            } else {
                Err(MAY_NOT_JOIN)
            };
        };
        match (listed, joins_as) {
            (Some(row), _) => {
                if row
                    .role_index
                    .and_then(|role| policy.role(role))
                    .is_some_and(|role| role.has(Capability::AddOwnClient))
                {
                    Ok(())
                } else {
                    Err(MAY_NOT_JOIN)
                }
            }
            (None, None) => Err(MAY_NOT_JOIN),
            (None, Some(target)) => self.authorize_open_join(room_uri, &policy, target),
        }
    }

    /// Whether an unlisted user may add itself to the room as `target` (room-policy-04 §8.1.1): role 0 holds
    /// `canOpenJoin` and has an entry from role 0 (refused as open-join-no-target without one: the draft requires it,
    /// and this crate applies that at the join rather than at policy validation), the entry offers `target`, `target`
    /// is not role 0, and the room holds fewer than `target`'s
    /// `maximum_participants_constraint` users in it.
    fn authorize_open_join(
        &self,
        room_uri: &str,
        policy: &mimi_core::room_policy::RoomPolicy,
        target: u32,
    ) -> Result<(), UpdateRefusal> {
        let Some(opener) = policy.role(0).filter(|role| role.has(Capability::OpenJoin)) else {
            return Err(NO_OPEN_JOIN);
        };
        let offered = opener.targets_from(0);
        if offered.is_empty() {
            return Err(OPEN_JOIN_NO_TARGET);
        }
        if target == 0 || !offered.contains(&target) {
            return Err(ROLE_NOT_OFFERED);
        }
        let Some(role) = policy.role(target) else {
            return Err(ROLE_NOT_OFFERED);
        };
        if role.maximum_active_participants.is_some() {
            return Err(ACTIVE_LIMIT_UNENFORCED);
        }
        if let Some(maximum) = role.maximum_participants {
            let holding = self
                .store
                .list_participant_rows(room_uri)
                .map_err(|_| UpdateRefusal::Store)?
                .into_iter()
                .filter(|row| row.role_index == Some(target))
                .count();
            if holding >= maximum as usize {
                return Err(ROOM_FULL);
            }
        }
        Ok(())
    }

    /// Keep `data` (an `OperationalParameters` already read) as the room's operational policy; a room that no longer
    /// allows external Commits keeps no GroupInfo.
    pub(crate) fn set_operational_policy(
        &self,
        room_uri: &str,
        data: &[u8],
    ) -> Result<(), UpdateRefusal> {
        self.store
            .set_operational_policy(room_uri, data)
            .map_err(|_| UpdateRefusal::Store)?;
        if !self.external_commits_allowed(room_uri).unwrap_or(false) {
            self.store
                .keep_group_info(room_uri, 0, None)
                .map_err(|_| UpdateRefusal::Store)?;
        }
        Ok(())
    }

    /// After a tracked room's Commit: keep the bundle's GroupInfo for `epoch` when it is Full and the room allows external
    /// Commits; otherwise keep none, so an older one is never served for a newer epoch.
    pub(crate) fn keep_group_info_after(
        &self,
        room_uri: &str,
        epoch: u64,
        group_info: Option<&mimi_core::protocol_wire::GroupInfoOption>,
    ) -> Result<(), UpdateRefusal> {
        let full = group_info
            .filter(|info| {
                info.representation == mimi_core::protocol_wire::GroupInfoRepresentation::Full
            })
            .map(|info| info.payload.as_slice());
        let keep = match full {
            Some(full) => self
                .external_commits_allowed(room_uri)
                .map_err(|_| UpdateRefusal::Store)?
                .then_some(full),
            None => None,
        };
        self.store
            .keep_group_info(room_uri, epoch, keep)
            .map_err(|_| UpdateRefusal::Store)
    }

    /// Whether `user` may fetch the room's GroupInfo: the room allows external Commits, and the user may join it that way
    /// (a listed user by `canAddOwnClient`, an unlisted one by `canOpenJoin` into a role that would take it now, which
    /// its Commit will then use).
    pub(crate) fn may_fetch_group_info(&self, room_uri: &str, user: &str) -> bool {
        let listed = self
            .store
            .list_participant_rows(room_uri)
            .ok()
            .is_some_and(|rows| rows.iter().any(|row| row.member_uri == user));
        if listed {
            return self.authorize_external_join(room_uri, user, None).is_ok();
        }
        // The roles an open join could take; a room with no roles checks none, so any one stands for them all.
        let offered = self
            .room_policy(room_uri)
            .ok()
            .flatten()
            .and_then(|policy| policy.role(0).map(|role| role.targets_from(0).to_vec()))
            .filter(|offered| !offered.is_empty())
            .unwrap_or_else(|| vec![0]);
        offered.into_iter().any(|role_index| {
            let as_if = ParticipantListUpdate {
                added_participants: vec![mimi_core::participant_list::UserRolePair {
                    user_uri: user.to_string(),
                    role_index,
                }],
                ..Default::default()
            };
            self.authorize_external_join(room_uri, user, Some(&as_if))
                .is_ok()
        })
    }
}

#[cfg(test)]
#[path = "external_join_tests.rs"]
mod tests;
