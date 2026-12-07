//! The store runs in write-ahead logging, and a store made before it converts on its first open with its data intact.

use super::*;

fn scratch(test: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("mimihubd_wal_{test}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn journal_mode(path: &std::path::Path) -> String {
    Connection::open(path)
        .unwrap()
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .unwrap()
}

/// Every table's row count, read by a connection of its own.
fn counts(path: &std::path::Path) -> Vec<(String, i64)> {
    let db = Connection::open(path).unwrap();
    let names: Vec<String> = db
        .prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    names
        .into_iter()
        .map(|name| {
            let count = db
                .query_row(&format!("SELECT count(*) FROM \"{name}\""), [], |row| {
                    row.get(0)
                })
                .unwrap();
            (name, count)
        })
        .collect()
}

#[test]
fn a_new_store_runs_in_write_ahead_logging() {
    let dir = scratch("new");
    let path = dir.join("hub.db");
    let _store = SqliteStore::open(path.to_str().unwrap()).unwrap();
    assert_eq!(
        journal_mode(&path),
        "wal",
        "STORE-WAL: a reader never holds up the hub's writes"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_store_from_before_write_ahead_logging_converts_on_first_open_with_its_data() {
    let dir = scratch("upgrade");
    let path = dir.join("hub.db");
    Connection::open(&path)
        .unwrap()
        .execute_batch(include_str!(
            "../tests/fixtures/hub_before_welcome_room.sql"
        ))
        .unwrap();
    assert_eq!(
        journal_mode(&path),
        "delete",
        "the fixture is a rollback-journal store"
    );
    let before = counts(&path);
    assert!(
        before.iter().any(|(_, count)| *count > 0),
        "the fixture holds rows to keep: {before:?}"
    );

    let store = SqliteStore::open(path.to_str().unwrap()).unwrap();

    assert_eq!(journal_mode(&path), "wal");
    let after = counts(&path);
    for (table, count) in &before {
        let now = after
            .iter()
            .find(|(name, _)| name == table)
            .map(|(_, count)| *count);
        assert_eq!(
            now,
            Some(*count),
            "{table} keeps its rows through the conversion"
        );
    }
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn an_in_memory_store_opens_as_before() {
    let store = SqliteStore::in_memory().unwrap();
    store.enroll("alice").unwrap();
}
