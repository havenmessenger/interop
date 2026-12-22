//! The last act of a clean stop: what the write-ahead log still holds goes into the database file, so that the file
//! alone is the whole store while the hub is stopped. SQLite does this when the last connection closes, but the hub's
//! stays open until the process ends: its listeners and workers each hold the store.

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use crate::Provider;

/// How long a stop waits for another connection that is reading or writing the store, such as a snapshot being taken.
/// With the time the peer listener has to drain it stays under the 90 seconds systemd gives a service to stop.
pub const OTHER_CONNECTION_WAIT: Duration = Duration::from_secs(20);

/// Move the write-ahead log into the database file at `db_path` and say on stderr how that went. It never fails the
/// stop: what stays in the log is safe there, and the next start reads it.
///
/// The returned guard holds the store. Keep it until the process ends: a request answered after this would be in the
/// log again, and not in the file.
#[must_use = "the store takes writes again once the guard is dropped"]
pub fn settle_store<'hub>(
    hub: &'hub Mutex<Provider>,
    db_path: &str,
    wait: Duration,
) -> MutexGuard<'hub, Provider> {
    let held = hub.lock().unwrap_or_else(PoisonError::into_inner);
    match held.store.settle(wait) {
        Ok(true) => eprintln!("[mimihubd] stopped; {db_path} alone is the whole store"),
        Ok(false) => eprintln!(
            "[mimihubd] stopped; the latest changes are still in {db_path}-wal, because another connection was using \
             the store: keep {db_path}, {db_path}-wal and {db_path}-shm together"
        ),
        Err(error) => eprintln!(
            "[mimihubd] stopped; the latest changes may still be in {db_path}-wal ({error}): keep {db_path}, \
             {db_path}-wal and {db_path}-shm together"
        ),
    }
    held
}
