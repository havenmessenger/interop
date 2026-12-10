//! A KeyPackage served for one room puts its user only in rooms the user's consent covers.
//!
//! protocol-07 §5.2: "When the request is being made in the context of adding the target user to a room, the request
//! MUST include the room ID for which the KeyPackage is intended, as the target may have only granted consent for a
//! specific room." The draft checks the room when a KeyPackage is fetched and says nothing about the Welcome that
//! spends it, so a requester holding a grant for room A could fetch for A and add the user to room B. This hub closes
//! that at delivery:
//!
//! - **Each serve is recorded** (`kpref_served`): the requester, the target and the room the request named.
//! - **At every place a Welcome reaches one of our users, the room is checked against those records**, with the user's
//!   consent as it stands then: covered when one of the requesters is allowed the room now (`keypackage_access`), or is
//!   the user itself. A revoke between fetch and Welcome therefore drops it.
//! - **No record, no delivery.** A KeyPackage of ours that was never served through keyMaterial (or was served before
//!   this hub kept records) has no requester to check, and its Welcome is dropped and logged rather than read as an
//!   any-room grant.
//!
//! The places: a Commit to a room this hub hosts that adds one of our users' clients is refused before anything
//! changes; a `notify` from another hub drops that user's Welcome (the others it names still get theirs); this hub's own
//! fan-out checks again. The compatibility `welcome/ingest` route queues only for users of the peer's own provider
//! (`Provider::peer_serves_user`), never ours, so it has nothing to check.
//!
//! **A user's own further client.** Where the Commit is seen (a room this hub hosts) and its committer is the added
//! client's own user, there is no consent question (`canAddOwnClient`), and the check is skipped. Elsewhere the committer
//! is not known, so an own-device Add that spends a KeyPackage this hub holds must fetch it through keyMaterial for the
//! user's own URI: the serve record's requester is then the user itself, which covers any room. An own-device path that
//! hands such a KeyPackage over some other way has its Welcome dropped here, and the log names it.
//!
//! **Last-resort reuse** (`MIMI_LAST_RESORT_REUSE`, off by default): a reused last-resort KeyPackage has several serve
//! records, and the hub cannot tell which requester made the Commit, so any of them whose consent covers the room covers
//! the Welcome.

use mimi_core::consent::KeyPackageAccess;

use crate::Provider;

/// Whether a Welcome that spends one of our users' KeyPackages may be delivered into a room.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WelcomeConsent {
    /// A requester the KeyPackage was served to is allowed the room now, or is the user itself.
    Covered,
    /// The KeyPackage was never served through keyMaterial, so no requester can be checked.
    NoRecord,
    /// It was served, and none of its requesters is allowed the room now.
    NotCovered { requesters: Vec<String> },
}

impl WelcomeConsent {
    pub(crate) fn covered(&self) -> bool {
        matches!(self, WelcomeConsent::Covered)
    }
}

impl Provider {
    /// The one check, at every place a Welcome or an Add reaches one of our users: may the KeyPackage `kpref` names
    /// put its user in `room`? `room` is `None` only where no room is known, which only an any-room grant covers.
    pub(crate) fn welcome_consented(
        &self,
        kpref: &[u8],
        room: Option<&str>,
    ) -> anyhow::Result<WelcomeConsent> {
        let served = self.store.kpref_served(kpref)?;
        if served.is_empty() {
            return Ok(WelcomeConsent::NoRecord);
        }
        for serve in &served {
            if mimi_core::uri::canonical(&serve.requester)
                == mimi_core::uri::canonical(&serve.target)
            {
                return Ok(WelcomeConsent::Covered);
            }
            if self.keypackage_access(&serve.requester, &serve.target, room)?
                == KeyPackageAccess::Allowed
            {
                return Ok(WelcomeConsent::Covered);
            }
        }
        Ok(WelcomeConsent::NotCovered {
            requesters: served.into_iter().map(|serve| serve.requester).collect(),
        })
    }

    /// [`Self::welcome_consented`] for delivering a Welcome to `user`, logging a refusal with the room, the reason and
    /// the requesters, so an operator can tell the requester's provider. Returns whether to deliver.
    pub(crate) fn deliver_welcome_consented(
        &self,
        user: &str,
        kpref: &[u8],
        room: &str,
    ) -> anyhow::Result<bool> {
        let consent = self.welcome_consented(kpref, Some(room))?;
        match &consent {
            WelcomeConsent::Covered => {}
            WelcomeConsent::NoRecord => eprintln!(
                "[mimihubd] welcome: dropped for {user} in {room}: its KeyPackage was not served through keyMaterial, \
                 so no consent can be checked (ref {})",
                ref_hex(kpref)
            ),
            WelcomeConsent::NotCovered { requesters } => eprintln!(
                "[mimihubd] welcome: dropped for {user} in {room}: the user's consent covers none of the requesters it \
                 was served to ({}) for this room (ref {})",
                requesters.join(", "),
                ref_hex(kpref)
            ),
        }
        Ok(consent.covered())
    }
}

impl Provider {
    /// Refuse a Commit to a room this hub hosts that adds a client of one of our users into a room the user's consent
    /// does not cover. A client added by its own user (`committer`, known in a room whose tree this hub keeps) needs no
    /// consent.
    pub(crate) fn require_added_clients_consented(
        &self,
        room_uri: &str,
        commit: &mimi_core::commit_wire::DecodedCommit,
        committer: Option<&str>,
    ) -> Result<(), crate::UpdateRefusal> {
        for added in &commit.adds {
            let Ok(kpref) =
                mimi_core::gate::keypackage_ref(&added.key_package, self.accepted_suites())
            else {
                return Err(crate::UpdateRefusal::NotAllowed);
            };
            let Some(user) = self
                .store
                .client_for_kpref(&kpref)
                .map_err(|_| crate::UpdateRefusal::Store)?
            else {
                continue;
            };
            let user_uri = format!("mimi://{}/u/{user}", self.domain);
            if committer.is_some_and(|committer| {
                mimi_core::uri::canonical(committer) == mimi_core::uri::canonical(&user_uri)
            }) {
                continue;
            }
            if !self
                .deliver_welcome_consented(&user, &kpref, room_uri)
                .map_err(|_| crate::UpdateRefusal::Store)?
            {
                return Err(crate::UpdateRefusal::Policy(
                    "a client is added to a room its user's consent does not cover",
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
impl Provider {
    /// For tests that deliver a Welcome: `requester` is granted `target_user`'s consent for `room` (any room when
    /// `None`), and one of the user's KeyPackages is served to it through keyMaterial, recording the serve.
    pub(crate) fn serve_with_consent(
        &self,
        requester: &str,
        target_user: &str,
        room: Option<&str>,
        now_unix: u64,
    ) -> Option<Vec<u8>> {
        let target_uri = if target_user.contains("://") {
            target_user.to_string()
        } else {
            format!("mimi://{}/u/{target_user}", self.domain)
        };
        self.store
            .set_consent(
                requester,
                &target_uri,
                room.unwrap_or(""),
                "granted",
                now_unix,
            )
            .unwrap();
        match self
            .serve_key_material_for(requester, target_user, &target_uri, room, now_unix, |_| {
                true
            })
            .unwrap()
        {
            Ok(crate::store::KeyClaim::Claimed(bytes)) => Some(bytes),
            _ => None,
        }
    }
}

/// A KeyPackageRef as lowercase hex, for a log line.
fn ref_hex(kpref: &[u8]) -> String {
    kpref.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
#[path = "keypackage_consent_tests.rs"]
mod tests;
