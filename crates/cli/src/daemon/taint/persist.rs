//! Keeping the taint table across a daemon restart.
//!
//! A `deadbolt run` registers once and doesn't contact the daemon again
//! until its command exits, so a table held only in memory left every
//! running command untainted when the daemon restarted — which
//! `deadbolt update` does on purpose. The table is therefore written to
//! `taints.json` beside the daemon's lock ([`deadbolt_client::Paths::taints`],
//! in the runtime directory the daemon secures before it serves) whenever
//! a run registers or ends, and read back, pruned by `(pid, start)`, when
//! a daemon starts.
//!
//! What is stored per run is its root `(pid, start)` and the hash of its
//! run id: the id itself, which ends the run, never reaches disk, and
//! ending a restored run still takes the id and the run's own process.
//! A run's capability is not stored: capabilities die with the daemon
//! that minted them, so a restored run is refused everything, which is
//! the safe direction.
//!
//! A file that is there but can't be read — corrupt, a symlink, another
//! version, too large — is not an empty table. The daemon then treats
//! every caller as inside a run (the screen's `status`-and-`stop`-only
//! refusal) until the file is removed and it restarts, rather than silently
//! untainting runs it can't see. On Linux a start time is ticks since
//! boot, so the boot time is stored too and a file from a previous boot,
//! whose runs are all dead, is discarded instead of matching a recycled
//! pid that happens to share a start tick.

use std::io::Read;
use std::path::Path;
use std::time::Instant;

use anyhow::{Context, Result, bail};
use deadbolt_client::peer::ancestry::OsProcesses;
use serde::{Deserialize, Serialize};

use super::{MAX_RUNS, TaintEntry, TaintTable};

/// The stored format's version. Another version is unreadable, not empty:
/// a daemon that can't read the runs a newer one stored must not serve
/// their processes as clean.
const VERSION: u32 = 1;
/// The most a stored table may weigh: [`MAX_RUNS`] entries of about 140
/// bytes each, with room to spare. Past it the file is not one of ours.
const MAX_BYTES: u64 = 1 << 20;

#[derive(Serialize, Deserialize)]
struct Stored {
    version: u32,
    /// The boot the start times belong to (Linux; see the module docs).
    boot: Option<u64>,
    runs: Vec<StoredRun>,
}

#[derive(Serialize, Deserialize)]
struct StoredRun {
    /// The hex hash of the run id, never the id.
    run: String,
    pid: u32,
    start: [u64; 2],
}

impl TaintTable {
    /// The table a starting daemon begins with: the runs a previous
    /// daemon stored at `path`, pruned to the processes still there. No
    /// file is an empty table; a file that can't be read is an
    /// `unreadable` one, which refuses everyone but `status` and `stop`.
    pub fn load(path: &Path) -> Self {
        match Self::read(path) {
            Ok(table) => table,
            Err(error) => {
                tracing::warn!(
                    "reading the stored run taints: {error:#}; refusing \
                     daemon secrets until {} is removed and the daemon restarts",
                    path.display()
                );
                Self {
                    entries: Vec::new(),
                    unreadable: true,
                }
            }
        }
    }

    fn read(path: &Path) -> Result<Self> {
        let meta = match std::fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(error) => {
                return Err(error).with_context(|| format!("reading {}", path.display()));
            }
        };
        // The daemon writes this file by renaming a temporary over it, so
        // a symlink here was put there by something else; don't follow it.
        if !meta.is_file() {
            bail!("{} is not a regular file", path.display());
        }
        let mut bytes = Vec::new();
        std::fs::File::open(path)
            .and_then(|file| file.take(MAX_BYTES + 1).read_to_end(&mut bytes))
            .with_context(|| format!("reading {}", path.display()))?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_BYTES {
            bail!("{} is larger than a taint table can be", path.display());
        }
        let stored: Stored = serde_json::from_slice(&bytes)
            .with_context(|| format!("reading {}", path.display()))?;
        if stored.version != VERSION {
            bail!(
                "{} is version {}, this daemon reads version {VERSION}",
                path.display(),
                stored.version
            );
        }
        if stored.runs.len() > MAX_RUNS {
            bail!("{} holds more runs than can register", path.display());
        }
        // A previous boot's runs are dead, and on Linux their start ticks
        // could name this boot's processes by coincidence.
        if let (Some(stored_boot), Some(boot)) = (stored.boot, boot_time())
            && stored_boot != boot
        {
            return Ok(Self::default());
        }
        let mut table = Self::default();
        for run in stored.runs {
            let run_id_hash = deadbolt_engine::unhex::<32>(&run.run).map_err(|_| {
                anyhow::anyhow!("{} holds a run that isn't a hash", path.display())
            })?;
            table.entries.push(TaintEntry {
                run_id_hash,
                root_pid: run.pid,
                root_start: (run.start[0], run.start[1]),
                // Capabilities die with the daemon that minted them.
                cap_id: None,
                created_at: Instant::now(),
            });
        }
        table.prune(&OsProcesses);
        Ok(table)
    }

    /// Writes the table to `path` atomically, so the next daemon reads
    /// these runs or the ones before them, never half a table. An
    /// unreadable table is never written over: that would clear the
    /// refusal it exists to keep.
    pub fn persist(&self, path: &Path) -> Result<()> {
        if self.unreadable {
            bail!("the stored run taints couldn't be read; not replacing them");
        }
        let stored = Stored {
            version: VERSION,
            boot: boot_time(),
            runs: self
                .entries
                .iter()
                .map(|entry| StoredRun {
                    run: deadbolt_engine::hex(&entry.run_id_hash),
                    pid: entry.root_pid,
                    start: [entry.root_start.0, entry.root_start.1],
                })
                .collect(),
        };
        let body = serde_json::to_string(&stored)? + "\n";
        crate::browser::write_atomic(path, &body)
            .with_context(|| format!("writing {}", path.display()))
    }
}

/// When this boot began, in epoch seconds: what a Linux start time's
/// ticks are counted from. Other systems name a start by the epoch
/// itself, so there is no boot to tell apart.
#[cfg(target_os = "linux")]
fn boot_time() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/stat").ok()?;
    text.lines()
        .find_map(|line| line.strip_prefix("btime "))
        .and_then(|time| time.trim().parse().ok())
}

#[cfg(not(target_os = "linux"))]
fn boot_time() -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use deadbolt_client::peer::ancestry::ProcessFacts;

    use super::super::Taint;
    use super::*;

    /// This process, registered as a run and stored: a fresh table read
    /// from the file still taints it, the file never holds the run id,
    /// and the id still ends the restored run.
    #[test]
    fn a_stored_run_is_read_back_and_ends_with_its_id() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("taints.json");
        let me = std::process::id();
        let start = OsProcesses.facts(me).unwrap().start;
        let mut table = TaintTable::default();
        let run = table.register(me, start, None).unwrap();
        table.persist(&path).unwrap();
        let stored = std::fs::read_to_string(&path).unwrap();
        assert!(
            !stored.contains(&deadbolt_engine::hex(&run)),
            "the run id itself is never stored: {stored}"
        );

        let mut restored = TaintTable::load(&path);
        assert!(!restored.unreadable);
        assert!(matches!(
            restored.check_ancestry(&OsProcesses, me, start),
            Taint::Run(_)
        ));
        let mut wrong = run;
        wrong[0] ^= 1;
        assert!(restored.unregister(&wrong, Some((me, start))).is_err());
        assert!(restored.unregister(&run, Some((me, start))).is_ok());
        assert!(restored.is_empty());
    }

    /// An entry whose process is gone — or whose pid now names another
    /// process, as here — is pruned as the table is read, not kept to
    /// taint whoever reuses its pid.
    #[test]
    fn a_stale_entry_is_pruned_on_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("taints.json");
        let me = std::process::id();
        let start = OsProcesses.facts(me).unwrap().start;
        let mut table = TaintTable::default();
        // This pid, but a start time that isn't this process's.
        table.register(me, (start.0 + 1, start.1), None).unwrap();
        table.persist(&path).unwrap();

        let restored = TaintTable::load(&path);
        assert!(!restored.unreadable);
        assert!(restored.is_empty(), "the stale entry was pruned");
    }

    /// No file is an empty table; a file that can't be read is an
    /// unreadable one, and persisting never clears it.
    #[test]
    fn a_missing_file_is_empty_and_a_corrupt_one_is_unreadable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("taints.json");
        let missing = TaintTable::load(&path);
        assert!(missing.is_empty() && !missing.unreadable);

        std::fs::write(&path, "not a taint table").unwrap();
        let corrupt = TaintTable::load(&path);
        assert!(corrupt.is_empty() && corrupt.unreadable);
        assert!(corrupt.persist(&path).is_err());
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "not a taint table",
            "the unreadable file is left for a person to remove"
        );

        let other_version = Stored {
            version: VERSION + 1,
            boot: None,
            runs: Vec::new(),
        };
        std::fs::write(&path, serde_json::to_string(&other_version).unwrap()).unwrap();
        assert!(TaintTable::load(&path).unreadable);
    }

    /// A previous boot's table is discarded whole: its runs are dead,
    /// and their start ticks could name this boot's processes.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_previous_boots_table_is_discarded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("taints.json");
        let me = std::process::id();
        let start = OsProcesses.facts(me).unwrap().start;
        let mut table = TaintTable::default();
        table.register(me, start, None).unwrap();
        table.persist(&path).unwrap();
        let Some(boot) = boot_time() else { return };
        let mut stored: Stored =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        stored.boot = Some(boot - 1);
        std::fs::write(&path, serde_json::to_string(&stored).unwrap()).unwrap();

        let restored = TaintTable::load(&path);
        assert!(!restored.unreadable);
        assert!(restored.is_empty());
    }
}
