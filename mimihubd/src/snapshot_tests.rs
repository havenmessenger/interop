use super::*;
use crate::Provider;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "mimihubd-snapshot-{tag}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// A running hub's provider over a store file, and the file's path.
fn hub_at(dir: &Path) -> (Arc<Mutex<Provider>>, PathBuf) {
    let path = dir.join("hub.db");
    let provider = Provider::open("hub.example", path.to_str().unwrap()).unwrap();
    (Arc::new(Mutex::new(provider)), path)
}

fn at(secs: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(secs)
}

fn copy_counts(dir: &Path, stamp: &str) -> BTreeMap<String, i64> {
    let db = Connection::open_with_flags(
        dir.join(format!("{stamp}{COPY}")),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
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
fn snapshots_are_off_unless_a_directory_is_named_and_on_when_it_is() {
    assert_eq!(
        SnapshotSettings::from_values(None, Some("60"), Some("3")).unwrap(),
        None
    );
    assert_eq!(
        SnapshotSettings::from_values(Some("  "), None, None).unwrap(),
        None
    );
    let on = SnapshotSettings::from_values(Some("/var/lib/mimi/snapshots"), None, None)
        .unwrap()
        .expect("a named directory turns snapshots on");
    assert_eq!(on.every, Duration::from_secs(3600));
    assert_eq!(on.keep, 2);
    assert!(SnapshotSettings::from_values(Some("/s"), Some("0"), None).is_err());
    assert!(SnapshotSettings::from_values(Some("/s"), None, Some("none")).is_err());
}

#[test]
fn a_snapshot_is_a_checked_copy_whose_manifest_matches_it() {
    let dir = scratch("copy");
    let (hub, path) = hub_at(&dir);
    hub.lock().unwrap().enroll("alice").unwrap();
    hub.lock().unwrap().enroll("bob").unwrap();
    let snapshots = dir.join("snapshots");

    let manifest = take(&path, &snapshots, 2, at(1_796_644_800)).unwrap();

    assert_eq!(manifest.stamp, "20261207T120000Z");
    assert_eq!(manifest.integrity, "ok");
    assert_eq!(finished(&snapshots).unwrap(), vec![manifest.stamp.clone()]);
    assert_eq!(
        manifest.tables,
        copy_counts(&snapshots, &manifest.stamp),
        "SNAPSHOT-MANIFEST: the manifest's counts are the copy's"
    );
    assert!(
        manifest.tables.values().any(|count| *count >= 2),
        "the enrolled users are in the copy"
    );
    let written: serde_json::Value = serde_json::from_slice(
        &fs::read(snapshots.join(format!("{}{MANIFEST}", manifest.stamp))).unwrap(),
    )
    .unwrap();
    assert_eq!(written["integrity"], "ok");
    assert_eq!(written["bytes"], manifest.bytes);
    assert!(
        written["read_ms"].is_u64(),
        "SNAPSHOT-READ-MS: the manifest says how long the read took"
    );
}

#[test]
fn a_copy_taken_while_another_connection_writes_holds_whole_commits() {
    let dir = scratch("writer");
    let (_hub, path) = hub_at(&dir);
    Connection::open(&path)
        .unwrap()
        .execute_batch("CREATE TABLE pairs (n INTEGER PRIMARY KEY, body TEXT NOT NULL);")
        .unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let writer = {
        let stop = Arc::clone(&stop);
        let path = path.clone();
        std::thread::spawn(move || {
            let db = Connection::open(&path).unwrap();
            db.busy_timeout(Duration::from_secs(5)).unwrap();
            let mut written = 0;
            while !stop.load(Ordering::Relaxed) {
                // Two rows a transaction: a copy with an odd count would hold half a commit.
                db.execute_batch(
                    "BEGIN IMMEDIATE; INSERT INTO pairs (body) VALUES (hex(randomblob(64))); \
                     INSERT INTO pairs (body) VALUES (hex(randomblob(64))); COMMIT;",
                )
                .unwrap();
                written += 2;
            }
            written
        })
    };
    let snapshots = dir.join("snapshots");
    let mut seen = Vec::new();
    for second in 0..5 {
        let manifest = take(&path, &snapshots, 10, at(1_796_600_000 + second)).unwrap();
        seen.push(manifest.tables["pairs"]);
    }
    stop.store(true, Ordering::Relaxed);
    assert!(writer.join().unwrap() > 0);
    for count in seen {
        assert_eq!(
            count % 2,
            0,
            "SNAPSHOT-CONSISTENT: a copy holds whole commits only ({count})"
        );
    }
}

#[test]
fn the_hub_writes_on_while_a_snapshot_reads_its_store() {
    let dir = scratch("not-held");
    let (hub, path) = hub_at(&dir);
    // A store big enough that its copy takes a while to read.
    Connection::open(&path)
        .unwrap()
        .execute_batch(
            "CREATE TABLE ballast (body BLOB NOT NULL);
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 12000)
             INSERT INTO ballast SELECT randomblob(4096) FROM n;",
        )
        .unwrap();
    let snapshots = dir.join("snapshots");
    let running = Arc::new(AtomicBool::new(true));
    let snapshot = {
        let running = Arc::clone(&running);
        let path = path.clone();
        let snapshots = snapshots.clone();
        std::thread::spawn(move || {
            // The writes stop when the snapshot ends, whether it finished or failed.
            let taken = take(&path, &snapshots, 2, at(1_796_644_800));
            running.store(false, Ordering::Relaxed);
            taken
        })
    };
    // The hub writes through its own connection while the copy reads.
    let mut during = Vec::new();
    let mut next = 0;
    while running.load(Ordering::Relaxed) {
        let started = Instant::now();
        hub.lock().unwrap().enroll(&format!("user{next}")).unwrap();
        if running.load(Ordering::Relaxed) {
            during.push(started.elapsed());
        }
        next += 1;
    }
    let manifest = snapshot.join().unwrap().unwrap_or_else(|error| {
        panic!("SNAPSHOT-WRITER-NOT-HELD: the snapshot could not read beside the hub's writes: {error:#}")
    });

    assert!(
        manifest.read_ms >= 20,
        "the copy took long enough to write during: {} ms",
        manifest.read_ms
    );
    // A writer held by the copy would finish at most once while it ran, at its end. The hub's writes go on through it:
    // several finish while it reads, each well before the copy does.
    assert!(
        during.len() >= 3,
        "SNAPSHOT-WRITER-NOT-HELD: the hub went on writing while the snapshot read: {} writes in {} ms",
        during.len(),
        manifest.read_ms
    );
    let slowest = during.iter().max().unwrap();
    assert!(
        slowest.as_millis() < u128::from(manifest.read_ms),
        "SNAPSHOT-WRITER-NOT-HELD: no write waited out the copy: slowest {slowest:?}, copy {} ms",
        manifest.read_ms
    );
}

#[test]
fn a_partial_snapshot_is_never_finished_and_is_removed_at_the_next_run() {
    let dir = scratch("partial");
    let (_hub, path) = hub_at(&dir);
    let snapshots = dir.join("snapshots");
    fs::create_dir_all(&snapshots).unwrap();
    let crashed = "20261207T110000Z";
    fs::write(snapshots.join(format!("{crashed}{COPY}{PARTIAL}")), b"half").unwrap();
    fs::write(
        snapshots.join(format!("{crashed}{MANIFEST}{PARTIAL}")),
        b"{}",
    )
    .unwrap();
    // A crash between the two renames leaves a copy with no manifest: not finished either.
    let unmanifested = "20261207T113000Z";
    fs::write(snapshots.join(format!("{unmanifested}{COPY}")), b"copy").unwrap();
    assert!(
        finished(&snapshots).unwrap().is_empty(),
        "SNAPSHOT-PARTIAL: only a snapshot with its manifest is finished"
    );

    take(&path, &snapshots, 2, at(1_796_644_800)).unwrap();

    assert!(!snapshots.join(format!("{crashed}{COPY}{PARTIAL}")).exists());
    assert!(!snapshots
        .join(format!("{crashed}{MANIFEST}{PARTIAL}"))
        .exists());
    assert_eq!(
        finished(&snapshots).unwrap(),
        vec!["20261207T120000Z".to_string()]
    );
}

#[test]
fn only_the_newest_snapshots_are_kept() {
    let dir = scratch("keep");
    let (_hub, path) = hub_at(&dir);
    let snapshots = dir.join("snapshots");
    for hour in 0..4 {
        take(&path, &snapshots, 2, at(1_796_630_400 + hour * 3600)).unwrap();
    }
    assert_eq!(
        finished(&snapshots).unwrap(),
        vec![
            "20261207T100000Z".to_string(),
            "20261207T110000Z".to_string()
        ],
        "SNAPSHOT-KEEP: the newest two are kept"
    );
    let left = fs::read_dir(&snapshots).unwrap().count();
    assert_eq!(
        left, 4,
        "each kept snapshot is its copy and its manifest, nothing else"
    );
}

#[test]
fn a_second_snapshot_at_the_same_second_is_refused_and_the_first_is_kept() {
    let dir = scratch("same");
    let (_hub, path) = hub_at(&dir);
    let snapshots = dir.join("snapshots");
    take(&path, &snapshots, 2, at(1_796_644_800)).unwrap();
    assert!(take(&path, &snapshots, 2, at(1_796_644_800)).is_err());
    assert_eq!(finished(&snapshots).unwrap().len(), 1);
}

#[test]
fn stamps_are_utc_and_sort_as_the_times_do() {
    assert_eq!(utc_stamp(0), "19700101T000000Z");
    assert_eq!(utc_stamp(951_782_400), "20000229T000000Z");
    assert_eq!(utc_stamp(1_796_644_800), "20261207T120000Z");
    assert!(is_stamp("20261207T120000Z"));
    assert!(!is_stamp("20261207T120000Z.db"));
}
