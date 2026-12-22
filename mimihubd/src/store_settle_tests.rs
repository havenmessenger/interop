//! After [`SqliteStore::settle`] the database file alone is the whole store, or the caller is told that it is not.

use super::*;
use rusqlite::Connection;

const WAIT: Duration = Duration::from_millis(200);

fn scratch(test: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("mimihubd_settle_{test}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Whether the database file by itself, copied away from its log, has `handle` enrolled. A file that does not open has
/// not: while a reader holds back part of the log, SQLite copies some pages of a change and not others.
fn alone_has(dir: &std::path::Path, handle: &str) -> bool {
    let lone = dir.join("lone").join("hub.db");
    let _ = std::fs::remove_dir_all(dir.join("lone"));
    std::fs::create_dir_all(dir.join("lone")).unwrap();
    std::fs::copy(dir.join("hub.db"), &lone).unwrap();
    SqliteStore::open(lone.to_str().unwrap())
        .and_then(|store| store.is_enrolled(handle))
        .unwrap_or(false)
}

#[test]
fn settling_puts_the_log_into_the_file_and_empties_it() {
    let dir = scratch("whole");
    let store = SqliteStore::open(dir.join("hub.db").to_str().unwrap()).unwrap();
    store.enroll("erin").unwrap();
    assert!(
        !alone_has(&dir, "erin"),
        "the change is in the log only, or this test shows nothing"
    );

    assert!(store.settle(WAIT).unwrap());

    assert!(
        alone_has(&dir, "erin"),
        "STOP-SETTLES: the file alone has it"
    );
    assert_eq!(
        std::fs::metadata(dir.join("hub.db-wal")).unwrap().len(),
        0,
        "nothing is left in the log"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_reader_that_keeps_changes_in_the_log_is_reported_and_settling_works_once_it_is_done() {
    let dir = scratch("reader");
    let path = dir.join("hub.db");
    let store = SqliteStore::open(path.to_str().unwrap()).unwrap();
    store.enroll("erin").unwrap();
    // A read that began before the next change: that change cannot go into the file while the read is open.
    let reader = Connection::open(&path).unwrap();
    reader.execute_batch("BEGIN").unwrap();
    let _: i64 = reader
        .query_row("SELECT count(*) FROM sqlite_master", [], |row| row.get(0))
        .unwrap();
    store.enroll("frank").unwrap();

    assert!(
        !store.settle(WAIT).unwrap(),
        "STOP-SAYS-UNSETTLED: the change is still in the log only"
    );
    assert!(!alone_has(&dir, "frank"));

    reader.execute_batch("COMMIT").unwrap();
    assert!(store.settle(WAIT).unwrap());
    assert!(alone_has(&dir, "frank"));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_store_without_a_log_is_settled_as_it_is() {
    assert!(SqliteStore::in_memory().unwrap().settle(WAIT).unwrap());
}
