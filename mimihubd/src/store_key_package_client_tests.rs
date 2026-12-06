//! A user's KeyPackages kept per client: each client counts and removes its own, untagged requests act on all of them,
//! and a claim takes any client's.

use super::*;

const NOW: u64 = 1_000;
const LATER: u64 = NOW + 100;

/// Two clients of Bob's and an untagged package: a count or removal naming a client sees only that client's; one naming
/// none sees them all. Revert check: ignore the client in the count or the removal, and the per-client figures are
/// Bob's whole pool.
#[test]
fn each_client_counts_and_removes_only_its_own_key_packages() {
    let s = SqliteStore::open(":memory:").unwrap();
    s.add_client_key_package("bob", Some("a"), b"a1", LATER, false)
        .unwrap();
    s.add_client_key_package("bob", Some("a"), b"a2", LATER, false)
        .unwrap();
    s.add_client_key_package("bob", Some("b"), b"b1", LATER, false)
        .unwrap();
    s.add_key_package("bob", b"untagged", LATER).unwrap();

    assert_eq!(
        s.client_key_package_count("bob", Some("a"), NOW).unwrap(),
        (2, false),
        "PLANT-CLIENT-TAG-IGNORED: a client counts its own packages only"
    );
    assert_eq!(
        s.client_key_package_count("bob", Some("b"), NOW).unwrap(),
        (1, false)
    );
    assert_eq!(s.key_package_count("bob", NOW).unwrap(), (4, false));

    assert_eq!(
        s.remove_client_key_packages("bob", Some("b")).unwrap(),
        1,
        "PLANT-CLIENT-WITHDRAW-ALL: a client removes its own packages only"
    );
    assert_eq!(
        s.client_key_package_count("bob", Some("a"), NOW).unwrap(),
        (2, false),
        "the other client's packages stay"
    );
    assert_eq!(s.key_package_count("bob", NOW).unwrap(), (3, false));
    assert_eq!(s.remove_key_packages("bob").unwrap(), 3);
    assert_eq!(s.key_package_count("bob", NOW).unwrap(), (0, false));
}

/// A claim for Bob takes a package whichever client published it.
#[test]
fn a_claim_takes_any_clients_key_package() {
    let s = SqliteStore::open(":memory:").unwrap();
    s.add_client_key_package("bob", Some("b"), b"b1", LATER, false)
        .unwrap();
    assert_eq!(
        s.claim_key_package("bob", NOW, false).unwrap(),
        Some(b"b1".to_vec())
    );
    assert_eq!(s.claim_key_package("bob", NOW, false).unwrap(), None);
}

/// A store written before packages carried a client opens with the column added, and its rows are untagged: counted
/// with the user's, never with a client's.
#[test]
fn a_store_from_before_clients_reads_its_key_packages_as_untagged() {
    let path = std::env::temp_dir().join(format!("mimi-kp-client-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&path);
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE keypackages (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 username TEXT NOT NULL,
                 kp_bytes BLOB NOT NULL,
                 not_after INTEGER NOT NULL,
                 last_resort INTEGER NOT NULL DEFAULT 0
             );
             INSERT INTO keypackages (username, kp_bytes, not_after) VALUES ('bob', x'01', 2000);",
        )
        .unwrap();
    }
    let s = SqliteStore::open(path.to_str().unwrap()).unwrap();
    assert_eq!(s.key_package_count("bob", NOW).unwrap(), (1, false));
    assert_eq!(
        s.client_key_package_count("bob", Some("a"), NOW).unwrap(),
        (0, false)
    );
    assert_eq!(s.remove_client_key_packages("bob", Some("a")).unwrap(), 0);
    assert_eq!(s.remove_key_packages("bob").unwrap(), 1);
    drop(s);
    let _ = std::fs::remove_file(&path);
}
