//! The hub's own copies of its store, for a backup that never opens the live file.
//!
//! A second process that opens a SQLite store a server has open shares its locks and its memory-mapped WAL index, and a
//! different SQLite build doing so can leave the server reading memory that is no longer mapped. So the hub copies its
//! store itself, on a timer: a read-only connection of its own to the same file runs `VACUUM INTO`, which writes one
//! committed state of the whole store to a new file. The store runs in write-ahead logging, so that read holds up no
//! request: writers go on while it runs, and the hub's own lock is never taken for it. How long the read took is kept in
//! the manifest, so a store that grows shows it before it matters.
//!
//! Each snapshot is two files in the snapshot directory, named for its UTC time:
//! - `<stamp>.db`, the copy;
//! - `<stamp>.manifest.json`, written last: how long the copy read the store, the copy's size, `PRAGMA integrity_check`
//!   and one row count per table, all read from the copy, never from the live store.
//!
//! Both are written as `.partial` files, synced, and renamed, the copy first, so a manifest means the snapshot is
//! finished; a backup ships a snapshot only by its manifest. A `.partial` left by a crash is removed at the next run, and
//! the newest snapshots are kept, the rest removed. Snapshots are off unless `MIMI_SNAPSHOT_DIR` is set.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OpenFlags};
use serde::Serialize;

/// The directory snapshots are written to. Unset, the hub takes none.
pub const SNAPSHOT_DIR: &str = "MIMI_SNAPSHOT_DIR";
/// Seconds between snapshots; an hour when unset.
pub const SNAPSHOT_EVERY_SECS: &str = "MIMI_SNAPSHOT_EVERY_SECS";
/// How many finished snapshots are kept.
pub const SNAPSHOT_KEEP: &str = "MIMI_SNAPSHOT_KEEP";

const DEFAULT_EVERY: Duration = Duration::from_secs(60 * 60);
// LIMIT-REASON: retention: the newest copy, and the one before it in case the newest was taken of a store already wrong.
const DEFAULT_KEEP: usize = 2;
const FIRST_AFTER: Duration = Duration::from_secs(5 * 60);
const BUSY_WAIT: Duration = Duration::from_secs(5);
const PARTIAL: &str = ".partial";
const COPY: &str = ".db";
const MANIFEST: &str = ".manifest.json";

/// When and where the hub takes its snapshots.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotSettings {
    pub dir: PathBuf,
    pub every: Duration,
    pub keep: usize,
}

impl SnapshotSettings {
    /// The settings from their resolved values, or `None` when no directory is set.
    pub fn from_values(
        dir: Option<&str>,
        every: Option<&str>,
        keep: Option<&str>,
    ) -> anyhow::Result<Option<Self>> {
        let Some(dir) = dir.filter(|dir| !dir.trim().is_empty()) else {
            return Ok(None);
        };
        let every = match every {
            None => DEFAULT_EVERY,
            Some(text) => match text.trim().parse::<u64>() {
                Ok(secs) if secs > 0 => Duration::from_secs(secs),
                _ => anyhow::bail!(
                    "{SNAPSHOT_EVERY_SECS} must be a whole number of seconds above zero"
                ),
            },
        };
        let keep = match keep {
            None => DEFAULT_KEEP,
            Some(text) => match text.trim().parse::<usize>() {
                Ok(keep) if keep > 0 => keep,
                _ => anyhow::bail!("{SNAPSHOT_KEEP} must be a whole number above zero"),
            },
        };
        Ok(Some(Self {
            dir: PathBuf::from(dir),
            every,
            keep,
        }))
    }
}

/// What one finished snapshot holds, read from the copy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Manifest {
    pub format: u32,
    pub taken_at: u64,
    pub stamp: String,
    pub bytes: u64,
    /// How long the copy read the live store, in milliseconds: the time its read transaction was open.
    pub read_ms: u64,
    /// What `PRAGMA integrity_check` said of the copy; a snapshot is finished only when it says `ok`.
    pub integrity: String,
    /// Rows per table in the copy.
    pub tables: BTreeMap<String, i64>,
}

/// Take one snapshot of the store at `store` into `dir` and keep the newest `keep`. On any failure nothing is finished,
/// the partial files are removed, and the snapshots already there are kept.
pub fn take(store: &Path, dir: &Path, keep: usize, now: SystemTime) -> anyhow::Result<Manifest> {
    fs::create_dir_all(dir)?;
    remove_partials(dir)?;
    let taken_at = now.duration_since(UNIX_EPOCH)?.as_secs();
    let stamp = utc_stamp(taken_at);
    let copy = dir.join(format!("{stamp}{COPY}"));
    let manifest_path = dir.join(format!("{stamp}{MANIFEST}"));
    if copy.exists() || manifest_path.exists() {
        anyhow::bail!("a snapshot named {stamp} already exists");
    }
    let copy_partial = dir.join(format!("{stamp}{COPY}{PARTIAL}"));
    let manifest_partial = dir.join(format!("{stamp}{MANIFEST}{PARTIAL}"));
    let written =
        write(store, &copy_partial, &manifest_partial, taken_at, &stamp).and_then(|manifest| {
            fs::rename(&copy_partial, &copy)?;
            fs::rename(&manifest_partial, &manifest_path)?;
            sync_dir(dir)?;
            Ok(manifest)
        });
    match written {
        Ok(manifest) => {
            prune(dir, keep)?;
            Ok(manifest)
        }
        Err(error) => {
            let _ = fs::remove_file(&copy_partial);
            let _ = fs::remove_file(&manifest_partial);
            Err(error)
        }
    }
}

fn write(
    store: &Path,
    copy: &Path,
    manifest_path: &Path,
    taken_at: u64,
    stamp: &str,
) -> anyhow::Result<Manifest> {
    let read_ms = copy_store(store, copy)?;
    let manifest = read_copy(copy, taken_at, stamp, read_ms)?;
    if manifest.integrity != "ok" {
        anyhow::bail!(
            "the snapshot copy failed its integrity check ({}); no snapshot is finished",
            manifest.integrity
        );
    }
    fs::File::open(copy)?.sync_all()?;
    let mut file = fs::File::create(manifest_path)?;
    file.write_all(&serde_json::to_vec_pretty(&manifest)?)?;
    file.sync_all()?;
    Ok(manifest)
}

/// Copy the store at `store` to `copy` with `VACUUM INTO` on a read-only connection of this process, and say how long the
/// read took. The connection never writes the store and takes none of the hub's own locks.
fn copy_store(store: &Path, copy: &Path) -> anyhow::Result<u64> {
    let target = copy
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("a snapshot path must be UTF-8"))?;
    let db = Connection::open_with_flags(
        store,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    db.busy_timeout(BUSY_WAIT)?;
    let reading = Instant::now();
    db.execute("VACUUM INTO ?1", [target])?;
    let read_ms = u64::try_from(reading.elapsed().as_millis()).unwrap_or(u64::MAX);
    drop(db);
    Ok(read_ms)
}

/// The copy's check and row counts, read from the copy alone.
fn read_copy(copy: &Path, taken_at: u64, stamp: &str, read_ms: u64) -> anyhow::Result<Manifest> {
    let db = Connection::open_with_flags(copy, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let integrity: String = db.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
    let names: Vec<String> = db
        .prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )?
        .query_map([], |row| row.get(0))?
        .collect::<Result<_, _>>()?;
    let mut tables = BTreeMap::new();
    for name in names {
        let quoted = name.replace('"', "\"\"");
        let count: i64 =
            db.query_row(&format!("SELECT count(*) FROM \"{quoted}\""), [], |row| {
                row.get(0)
            })?;
        tables.insert(name, count);
    }
    drop(db);
    Ok(Manifest {
        format: 1,
        taken_at,
        stamp: stamp.to_owned(),
        bytes: fs::metadata(copy)?.len(),
        read_ms,
        integrity,
        tables,
    })
}

/// Remove files a crash left half-written.
fn remove_partials(dir: &Path) -> anyhow::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_name().to_string_lossy().ends_with(PARTIAL) {
            fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

/// The stamps of the finished snapshots in `dir`, oldest first: those with a manifest and a copy.
pub fn finished(dir: &Path) -> anyhow::Result<Vec<String>> {
    let mut stamps = Vec::new();
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if let Some(stamp) = name.strip_suffix(MANIFEST) {
            if is_stamp(stamp) && dir.join(format!("{stamp}{COPY}")).is_file() {
                stamps.push(stamp.to_owned());
            }
        }
    }
    stamps.sort();
    Ok(stamps)
}

fn prune(dir: &Path, keep: usize) -> anyhow::Result<()> {
    let stamps = finished(dir)?;
    let extra = stamps.len().saturating_sub(keep);
    for stamp in &stamps[..extra] {
        // The manifest goes first, so a snapshot half removed is never taken for a finished one.
        fs::remove_file(dir.join(format!("{stamp}{MANIFEST}")))?;
        fs::remove_file(dir.join(format!("{stamp}{COPY}")))?;
    }
    if extra > 0 {
        sync_dir(dir)?;
    }
    Ok(())
}

/// `YYYYMMDDTHHMMSSZ` for a time in unix seconds: names that sort as the times do.
pub fn utc_stamp(unix: u64) -> String {
    let (year, month, day) = civil_from_days(unix / 86_400);
    let rem = unix % 86_400;
    format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn is_stamp(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() == 16
        && bytes[8] == b'T'
        && bytes[15] == b'Z'
        && bytes[..8]
            .iter()
            .chain(&bytes[9..15])
            .all(u8::is_ascii_digit)
}

/// The proleptic Gregorian date of a count of days since 1970-01-01.
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + u64::from(month <= 2), month, day)
}

fn sync_dir(dir: &Path) -> std::io::Result<()> {
    fs::File::open(dir)?.sync_all()
}

/// One scheduled run, with one line on the hub's log either way. A failure never stops the hub.
pub fn run(store: &Path, settings: &SnapshotSettings) {
    match take(store, &settings.dir, settings.keep, SystemTime::now()) {
        Ok(manifest) => eprintln!(
            "[mimihubd] snapshot {} written: {} bytes, {} tables, read {} ms",
            manifest.stamp,
            manifest.bytes,
            manifest.tables.len(),
            manifest.read_ms
        ),
        Err(error) => {
            eprintln!("[mimihubd] snapshot failed: {error}; the snapshots already taken are kept")
        }
    }
}

/// Take snapshots of the store at `store` on a thread of their own: the first five minutes after start, then every
/// `settings.every`, one at a time, for the life of the process.
pub fn spawn(store: PathBuf, settings: SnapshotSettings) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        std::thread::sleep(FIRST_AFTER);
        loop {
            run(&store, &settings);
            std::thread::sleep(settings.every);
        }
    })
}

#[cfg(test)]
#[path = "snapshot_tests.rs"]
mod tests;
