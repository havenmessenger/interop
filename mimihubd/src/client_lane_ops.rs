//! What the client lane does for one of this provider's users: publish and withdraw their KeyPackages, and read and
//! clear their queues. The lane's caller has already been authenticated for `user` (`client_lane`); nothing here takes
//! a user from a request body.

use mimi_core::uri::{MimiKind, MimiUri};

use mimihubd_api::wire::MissedElsewhere;

use crate::store::{MissedRow, QueueKind, QueuedItem};
use crate::Provider;

/// The most items one inbox read returns from each queue.
// LIMIT-REASON: wire-cost: one answer is a page; the reader asks again for the rest
pub const MAX_INBOX_PAGE: usize = 256;

/// The most bytes one inbox read returns from each queue, past its first item.
// LIMIT-REASON: wire-cost: 256 Commits at their largest would be one answer of 256 MiB
pub const MAX_INBOX_PAGE_BYTES: usize = 4 * 1024 * 1024;

/// The most KeyPackages one publish may carry.
// LIMIT-REASON: quota: the store keeps a bounded set per user; a larger publish would only evict its own rows
pub const MAX_PUBLISH: usize = 32;

/// Why a publish was refused. Nothing from a refused publish is stored.
#[derive(Debug, PartialEq, Eq)]
pub enum PublishRefusal {
    /// Too many KeyPackages in one request.
    TooMany,
    /// The KeyPackage at this index does not pass the suite gate or does not decode and validate.
    NotAccepted(usize),
    /// The KeyPackage at this index names someone other than the user in its credential.
    NotTheUser(usize),
    /// The KeyPackage at this index carries a credential of a type this hub does not read, so it names no user.
    CredentialNotSupported(usize),
}

/// One inbox read: the queued items after the given cursors, oldest first, and whether more are waiting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboxPage {
    pub welcomes: Vec<QueuedItem>,
    pub messages: Vec<QueuedItem>,
    /// What the user was not handed.
    pub missed: Vec<MissedRow>,
    pub more: bool,
}

impl Provider {
    /// The name `user` (a URI on this provider's domain) is stored under: the part after `/u/`.
    pub fn local_name(&self, user: &str) -> Option<String> {
        let uri = MimiUri::parse(user).ok()?;
        if uri.kind != Some(MimiKind::User) || !uri.is_local_to(&self.domain) {
            return None;
        }
        let canonical = mimi_core::uri::canonical(user);
        let name = canonical.rsplit_once("/u/")?.1;
        (!name.is_empty() && !name.contains('/')).then(|| name.to_string())
    }

    /// Publish `key_packages` for `user`: each must pass the suite gate and carry `user`, exactly, as its basic
    /// credential's identity. All are checked before any is stored.
    pub fn lane_publish(
        &self,
        user: &str,
        client: Option<&str>,
        key_packages: &[Vec<u8>],
        now_unix: u64,
    ) -> anyhow::Result<Result<usize, PublishRefusal>> {
        let Some(name) = self.local_name(user) else {
            anyhow::bail!("not a user of this provider");
        };
        if key_packages.len() > MAX_PUBLISH {
            return Ok(Err(PublishRefusal::TooMany));
        }
        let user = mimi_core::uri::canonical(user);
        for (at, kp) in key_packages.iter().enumerate() {
            let Ok(credential) = mimi_core::gate::keypackage_credential(kp, self.accepted_suites())
            else {
                return Ok(Err(PublishRefusal::NotAccepted(at)));
            };
            if !crate::credential::is_read(&credential.credential) {
                return Ok(Err(PublishRefusal::CredentialNotSupported(at)));
            }
            // As the credential states it, not canonicalized: a KeyPackage is bound to the user it names exactly.
            let stated = crate::credential::stated_uri(
                &credential.credential,
                credential.signature_key.as_slice(),
            );
            if stated.as_deref() != Some(user.as_str()) {
                return Ok(Err(PublishRefusal::NotTheUser(at)));
            }
        }
        for kp in key_packages {
            self.publish_client_key_package(&name, client, kp, now_unix)?;
        }
        Ok(Ok(key_packages.len()))
    }

    /// How many unexpired one-time KeyPackages `user` has published, and whether it has a last-resort one: what its
    /// client reads to know when to publish more. With `client`, only those published for that client of the user's.
    pub fn lane_key_package_count(
        &self,
        user: &str,
        client: Option<&str>,
        now_unix: u64,
    ) -> anyhow::Result<(u64, bool)> {
        let Some(name) = self.local_name(user) else {
            anyhow::bail!("not a user of this provider");
        };
        self.store.client_key_package_count(&name, client, now_unix)
    }

    /// Withdraw every KeyPackage published for `user`, so no one can add them from now on; with `client`, only those
    /// published for that client of the user's, leaving the others'.
    pub fn lane_withdraw(&self, user: &str, client: Option<&str>) -> anyhow::Result<usize> {
        let Some(name) = self.local_name(user) else {
            anyhow::bail!("not a user of this provider");
        };
        self.store.remove_client_key_packages(&name, client)
    }

    /// The names `user`'s queued items may be stored under: local fan-out queues under the member's URI, delivery
    /// from another provider's room under the stored name.
    fn queue_names(&self, user: &str) -> anyhow::Result<[String; 2]> {
        let Some(name) = self.local_name(user) else {
            anyhow::bail!("not a user of this provider");
        };
        Ok([mimi_core::uri::canonical(user), name])
    }

    /// Read `user`'s queues after the cursors, leaving the items in place. `after_missed` is the reader's place in the
    /// marks; a reader that names none gets the first ones, and `more` says nothing of the others, so that one which does
    /// not know marks, and never acknowledges any, is not told for ever that more wait.
    pub fn lane_inbox(
        &self,
        user: &str,
        after_welcome: i64,
        after_message: i64,
        after_missed: Option<i64>,
        limit: usize,
    ) -> anyhow::Result<InboxPage> {
        let names = self.queue_names(user)?;
        let names = [names[0].as_str(), names[1].as_str()];
        let limit = limit.clamp(1, MAX_INBOX_PAGE);
        let page = |kind, after| {
            self.store
                .queue_page(kind, &names, after, limit, MAX_INBOX_PAGE_BYTES)
        };
        let (welcomes, more_welcomes) = page(QueueKind::Welcomes, after_welcome)?;
        let (messages, more_messages) = page(QueueKind::Messages, after_message)?;
        let (missed, more_missed) =
            self.store
                .missed_page(names[0], after_missed.unwrap_or(0), limit)?;
        let more = more_welcomes || more_messages || (more_missed && after_missed.is_some());
        Ok(InboxPage {
            welcomes,
            messages,
            missed,
            more,
        })
    }

    /// Remove `user`'s queued items and marks up to the cursors; returns how many went of each.
    pub fn lane_ack(
        &self,
        user: &str,
        welcomes_up_to: i64,
        messages_up_to: i64,
        missed_up_to: i64,
    ) -> anyhow::Result<(usize, usize, usize)> {
        let names = self.queue_names(user)?;
        let names = [names[0].as_str(), names[1].as_str()];
        Ok((
            self.store
                .ack_queue(QueueKind::Welcomes, &names, welcomes_up_to)?,
            self.store
                .ack_queue(QueueKind::Messages, &names, messages_up_to)?,
            self.store.ack_missed(names[0], missed_up_to)?,
        ))
    }

    /// What users of other providers were not handed of `user`'s rooms, past `after`, and whether more wait. A list beside
    /// the inbox's own, since nothing in it is missing for `user`.
    pub fn lane_missed_elsewhere(
        &self,
        user: &str,
        after: i64,
        limit: usize,
    ) -> anyhow::Result<(Vec<MissedRow<MissedElsewhere>>, bool)> {
        let names = self.queue_names(user)?;
        self.store
            .missed_elsewhere_page(&names[0], after, limit.clamp(1, MAX_INBOX_PAGE))
    }

    /// Remove `user`'s marks of other providers up to `up_to`; returns how many went.
    pub fn lane_ack_missed_elsewhere(&self, user: &str, up_to: i64) -> anyhow::Result<usize> {
        let names = self.queue_names(user)?;
        self.store.ack_missed_elsewhere(&names[0], up_to)
    }
}
