//! Moving the write-ahead log into the database file, for a stop.

use std::time::Duration;

use super::SqliteStore;

impl SqliteStore {
    /// Copy everything the write-ahead log holds into the database file and empty the log. Waits up to `wait` for other
    /// connections that are using the store. `true` when the file alone now holds every committed change; `false` when
    /// another connection kept some of them in the log; the file alone may then not even open.
    pub(crate) fn settle(&self, wait: Duration) -> anyhow::Result<bool> {
        self.conn.busy_timeout(wait)?;
        let (busy, in_log, copied): (i64, i64, i64) =
            self.conn
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })?;
        // Busy with every frame copied means only the emptying of the log was kept from happening. A checkpoint that
        // could not start at all is busy with -1 for both.
        Ok(busy == 0 || (in_log >= 0 && in_log == copied))
    }
}

#[cfg(test)]
#[path = "store_settle_tests.rs"]
mod tests;
