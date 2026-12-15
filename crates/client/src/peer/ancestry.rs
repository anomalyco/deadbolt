//! Canonical upward process-ancestry walk.
//!
//! Shared by caller identification (`peer`), `deadbolt run` taint screening
//! (`daemon::taint`), and `deadbolt broker` lineage checks (`broker`). Walking
//! upward through one implementation keeps cycle protection, hop bounds,
//! monotonic start-time checks (pid-reuse detection), and Linux `hidepid`
//! handling identical everywhere.

use std::cell::RefCell;
use std::collections::HashSet;
use std::ops::ControlFlow;

use deadbolt_proto::daemon::Ancestor;

/// A process's start time: `(seconds, microseconds)` since the epoch on
/// macOS, `(clock ticks after boot, 0)` on Linux, `(FILETIME 100ns ticks, 0)`
/// on Windows.
pub type Start = (u64, u64);

/// Windows FILETIME epoch offset: 100ns ticks between 1601-01-01 and 1970-01-01.
pub const FILETIME_UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;
/// 100-nanosecond ticks per second.
pub const FILETIME_TICKS_PER_SEC: u64 = 10_000_000;

/// Converts a 64-bit Windows FILETIME (100ns ticks since 1601-01-01) to Unix
/// seconds without underflow (`overflow-checks = true` in release).
pub fn filetime_to_unix_secs(filetime: u64) -> Option<u64> {
    filetime
        .checked_sub(FILETIME_UNIX_EPOCH_TICKS)
        .map(|ticks| ticks / FILETIME_TICKS_PER_SEC)
}

/// What the upward walk reads of a process: its parent and when it started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Facts {
    pub ppid: u32,
    pub start: Start,
}

/// A parent whose facts can't be read, as Linux's `hidepid` explains it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hidden {
    /// Hidden, and no visible process started it: the walk has reached the
    /// system's processes.
    SystemBoundary,
    /// Hidden, started by this visible process, where the walk goes on.
    VisibleParent(u32),
}

/// What a pid is now: its facts, a process whose facts can't be read here,
/// or no process at all. Only the last is safe to forget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessLookup {
    Alive(Facts),
    /// A process exists, but its facts can't be read here: a zombie, or
    /// another user's process under `hidepid`. Transient, so fail closed.
    Unreadable,
    /// No process has this pid now: it was reaped.
    Gone,
}

impl ProcessLookup {
    /// The facts of a live, readable process.
    pub fn alive(self) -> Option<Facts> {
        match self {
            Self::Alive(facts) => Some(facts),
            Self::Unreadable | Self::Gone => None,
        }
    }
}

/// Reads process [`Facts`] by pid; [`OsProcesses`] on a live machine, a
/// table in tests.
pub trait ProcessFacts {
    fn facts(&self, pid: u32) -> Option<Facts>;

    /// What `pid` is now, for a caller that must tell a reaped process from
    /// one it can't read. A table that only holds facts can't tell the two
    /// apart, so its missing rows read as [`ProcessLookup::Unreadable`] and
    /// fail closed; [`OsProcesses`] knows the difference.
    fn lookup(&self, pid: u32) -> ProcessLookup {
        match self.facts(pid) {
            Some(facts) => ProcessLookup::Alive(facts),
            None => ProcessLookup::Unreadable,
        }
    }

    /// Why `parent`, whose facts didn't read, is out of sight while its
    /// child `(child, child_start)` still names it: `None` unless that's
    /// proven (Linux's `hidepid`).
    fn hidden(&self, _parent: u32, _child: u32, _child_start: Start) -> Option<Hidden> {
        None
    }
}

/// The running system's processes.
#[derive(Debug, Clone, Copy, Default)]
pub struct OsProcesses;

impl ProcessFacts for OsProcesses {
    #[cfg(target_os = "macos")]
    fn facts(&self, pid: u32) -> Option<Facts> {
        self.lookup(pid).alive()
    }

    /// `ESRCH` from `proc_pidinfo` (or a pid no `c_int` can hold) is a
    /// reaped process; `EPERM` is another user's, answered by `sysctl`; and
    /// a zombie's facts are no proof of what it can do, so it fails closed.
    #[cfg(target_os = "macos")]
    fn lookup(&self, pid: u32) -> ProcessLookup {
        use deadbolt_os::process::{Absent, ZOMBIE, bsd_info_state, kinfo_proc};
        fn live(status: u32, ppid: u32, start: Start) -> ProcessLookup {
            if status == ZOMBIE {
                ProcessLookup::Unreadable
            } else {
                ProcessLookup::Alive(Facts { ppid, start })
            }
        }
        match bsd_info_state(pid) {
            Ok(info) => live(info.status, info.ppid, info.start),
            Err(Absent::Gone) => ProcessLookup::Gone,
            // Other users' processes (launchd, login, sshd) answer only here.
            Err(Absent::Unreadable) => match kinfo_proc(pid) {
                Some(info) if u32::try_from(info.pid).ok() == Some(pid) => {
                    match u32::try_from(info.ppid) {
                        Ok(ppid) => live(info.stat, ppid, info.start),
                        Err(_) => ProcessLookup::Unreadable,
                    }
                }
                _ => ProcessLookup::Unreadable,
            },
        }
    }

    #[cfg(target_os = "linux")]
    fn facts(&self, pid: u32) -> Option<Facts> {
        self.lookup(pid).alive()
    }

    /// `/proc` answers `ENOENT` for a reaped pid and `EACCES` under
    /// `hidepid`; a state this can't read, or every thread a zombie, proves
    /// nothing about what the process may still do.
    #[cfg(target_os = "linux")]
    fn lookup(&self, pid: u32) -> ProcessLookup {
        // `stat` finds the name's end with `rfind(')')`, so a name holding
        // spaces or parentheses can't shift the fields after it.
        // A thread-group leader that exited while its other threads run is
        // a zombie, still alive: `stat` reads it through them.
        match super::linux::state(pid) {
            super::linux::State::Alive(stat) => ProcessLookup::Alive(Facts {
                ppid: stat.ppid,
                start: (stat.start_ticks, 0),
            }),
            super::linux::State::Unreadable => ProcessLookup::Unreadable,
            super::linux::State::Gone => ProcessLookup::Gone,
        }
    }

    #[cfg(target_os = "linux")]
    fn hidden(&self, parent: u32, child: u32, child_start: Start) -> Option<Hidden> {
        super::linux::hidden_parent(parent, child, child_start.0)
    }

    #[cfg(windows)]
    fn facts(&self, pid: u32) -> Option<Facts> {
        self.lookup(pid).alive()
    }

    /// Reads live process facts via `OpenProcess` + `GetProcessTimes` +
    /// `NtQueryInformationProcess(ProcessBasicInformation)`, falling back to
    /// `NtQuerySystemInformation(SystemProcessInformation)` for `SYSTEM` /
    /// restricted ancestors. Start times are full 64-bit `FILETIME` 100ns
    /// ticks in `start.0`.
    #[cfg(windows)]
    fn lookup(&self, pid: u32) -> ProcessLookup {
        use deadbolt_os::process::{Absent, process_facts_state};
        match process_facts_state(pid) {
            Ok(facts) if facts.alive => ProcessLookup::Alive(Facts {
                ppid: facts.ppid,
                start: (facts.create_time, 0),
            }),
            Ok(_) | Err(Absent::Gone) => ProcessLookup::Gone,
            Err(Absent::Unreadable) => ProcessLookup::Unreadable,
        }
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    fn facts(&self, _pid: u32) -> Option<Facts> {
        None
    }
}

/// One process visited during an upward walk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AncestorStep {
    /// A visible process whose facts were read and whose start time is no
    /// later than its child's.
    Visible { pid: u32, start: Start },
    /// A hidden parent (`hidepid`) that has a visible ancestor above it;
    /// the walk continues from that visible ancestor next.
    Hidden { pid: u32 },
}

/// Why an upward walk stopped without the visitor short-circuiting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalkEnd {
    /// Reached init/launchd (pid 1 on Unix; pid 0 or 4 on Windows).
    Root,
    /// Reached a proven `hidepid` system boundary.
    SystemBoundary,
    /// An intermediate parent exited and was reaped without reparenting
    /// (normal for orphaned Windows processes such as those started by
    /// `userinit.exe` -> `explorer.exe`).
    ParentGone,
    /// A process other than pid 1 reported `ppid == 0`.
    NoParent,
    /// A parent's start time was later than its child's: the real parent
    /// exited and its pid was reused.
    PidReused,
    /// The starting process's own facts couldn't be read or didn't match
    /// its expected start time.
    StartMismatch,
    /// `pid`'s facts couldn't be read and weren't proven hidden by the OS.
    Unreadable { pid: u32 },
    /// The parent chain looped back to an already-visited pid.
    Cycle,
    /// Reached `max_hops` before finding a root.
    HopLimit,
}

/// Walks upward from `(pid, start)`, verifying `facts.facts(pid)` matches
/// `start`, visiting `(pid, start)` first and then each ancestor up to
/// `max_hops` hops.
pub fn walk_from<B>(
    facts: &impl ProcessFacts,
    pid: u32,
    start: Start,
    max_hops: usize,
    mut visit: impl FnMut(AncestorStep) -> ControlFlow<B>,
) -> ControlFlow<B, WalkEnd> {
    let Some(me) = facts.facts(pid).filter(|f| f.start == start) else {
        return ControlFlow::Continue(WalkEnd::StartMismatch);
    };
    if let ControlFlow::Break(found) = visit(AncestorStep::Visible {
        pid,
        start: me.start,
    }) {
        return ControlFlow::Break(found);
    }
    walk_ancestors(facts, pid, me.ppid, me.start, max_hops, visit)
}

/// Whether `pid` is the OS root process (`0` or `4` on Windows, `1` on Unix).
fn is_root_pid(pid: u32) -> bool {
    #[cfg(windows)]
    {
        matches!(pid, 0 | 4)
    }
    #[cfg(not(windows))]
    {
        pid == 1
    }
}

/// Walks the ancestors of `pid` (whose parent is `ppid`, born at `start`),
/// nearest first, up to `max_hops` hops.
///
/// Guards against cycles (tracking every visited pid in a set), pid reuse
/// (requiring each visible parent to have started no later than the last
/// visible child), Linux `hidepid` boundaries, and exited intermediate parents
/// on Windows (`WalkEnd::ParentGone`).
pub fn walk_ancestors<B>(
    facts: &impl ProcessFacts,
    pid: u32,
    ppid: u32,
    start: Start,
    max_hops: usize,
    mut visit: impl FnMut(AncestorStep) -> ControlFlow<B>,
) -> ControlFlow<B, WalkEnd> {
    if is_root_pid(pid) {
        return ControlFlow::Continue(WalkEnd::Root);
    }
    let mut seen = HashSet::from([pid]);
    let mut child = pid;
    let mut child_start = start;
    let mut next = ppid;
    let mut via_hidden = false;
    let mut hops = 0usize;

    loop {
        if next == 0 {
            #[cfg(windows)]
            return ControlFlow::Continue(WalkEnd::Root);
            #[cfg(not(windows))]
            return ControlFlow::Continue(WalkEnd::NoParent);
        }
        if hops >= max_hops {
            return ControlFlow::Continue(WalkEnd::HopLimit);
        }
        if !seen.insert(next) {
            return ControlFlow::Continue(WalkEnd::Cycle);
        }
        hops += 1;

        let parent = match facts.lookup(next) {
            ProcessLookup::Alive(parent) => parent,
            ProcessLookup::Gone => {
                #[cfg(windows)]
                {
                    return ControlFlow::Continue(WalkEnd::ParentGone);
                }
                #[cfg(not(windows))]
                {
                    if via_hidden {
                        return ControlFlow::Continue(WalkEnd::Unreadable { pid: next });
                    }
                    match facts.hidden(next, child, child_start) {
                        None => return ControlFlow::Continue(WalkEnd::Unreadable { pid: next }),
                        Some(Hidden::SystemBoundary) => {
                            return ControlFlow::Continue(WalkEnd::SystemBoundary);
                        }
                        Some(Hidden::VisibleParent(visible)) => {
                            if let ControlFlow::Break(found) =
                                visit(AncestorStep::Hidden { pid: next })
                            {
                                return ControlFlow::Break(found);
                            }
                            next = visible;
                            via_hidden = true;
                            continue;
                        }
                    }
                }
            }
            ProcessLookup::Unreadable => {
                if via_hidden {
                    return ControlFlow::Continue(WalkEnd::Unreadable { pid: next });
                }
                match facts.hidden(next, child, child_start) {
                    None => return ControlFlow::Continue(WalkEnd::Unreadable { pid: next }),
                    Some(Hidden::SystemBoundary) => {
                        return ControlFlow::Continue(WalkEnd::SystemBoundary);
                    }
                    Some(Hidden::VisibleParent(visible)) => {
                        if let ControlFlow::Break(found) = visit(AncestorStep::Hidden { pid: next })
                        {
                            return ControlFlow::Break(found);
                        }
                        // The visible grandparent must not be younger than the last
                        // visible child. Keep `child` and `child_start` unchanged.
                        next = visible;
                        via_hidden = true;
                        continue;
                    }
                }
            }
        };

        if parent.start > child_start {
            return ControlFlow::Continue(WalkEnd::PidReused);
        }
        if let ControlFlow::Break(found) = visit(AncestorStep::Visible {
            pid: next,
            start: parent.start,
        }) {
            return ControlFlow::Break(found);
        }
        if is_root_pid(next) {
            return ControlFlow::Continue(WalkEnd::Root);
        }
        child = next;
        child_start = parent.start;
        next = parent.ppid;
        via_hidden = false;
    }
}

/// Collects `pid`'s ancestors (starting from `ppid`, child born at `start`),
/// nearest first, up to `max_hops`, and whether the chain reached init/launchd
/// or a proven `hidepid` system boundary.
pub fn collect_ancestry(
    pid: u32,
    ppid: u32,
    start: Start,
    max_hops: usize,
    lookup: impl FnMut(u32) -> Option<(Ancestor, Facts)>,
    hidden: impl FnMut(u32, u32, Start) -> Option<Hidden>,
) -> (Vec<Ancestor>, bool) {
    struct Adapter<L, H> {
        lookup: RefCell<L>,
        hidden: RefCell<H>,
        last: RefCell<Option<(u32, Ancestor)>>,
    }

    impl<L, H> ProcessFacts for Adapter<L, H>
    where
        L: FnMut(u32) -> Option<(Ancestor, Facts)>,
        H: FnMut(u32, u32, Start) -> Option<Hidden>,
    {
        fn facts(&self, pid: u32) -> Option<Facts> {
            let (ancestor, facts) = (self.lookup.borrow_mut())(pid)?;
            *self.last.borrow_mut() = Some((pid, ancestor));
            Some(facts)
        }

        fn hidden(&self, parent: u32, child: u32, child_start: Start) -> Option<Hidden> {
            (self.hidden.borrow_mut())(parent, child, child_start)
        }
    }

    let adapter = Adapter {
        lookup: RefCell::new(lookup),
        hidden: RefCell::new(hidden),
        last: RefCell::new(None),
    };
    let mut ancestry = Vec::new();
    let end = walk_ancestors(&adapter, pid, ppid, start, max_hops, |step| {
        match step {
            AncestorStep::Visible { pid, .. } => {
                if let Some((cached_pid, entry)) = adapter.last.borrow_mut().take()
                    && cached_pid == pid
                {
                    ancestry.push(entry);
                }
            }
            AncestorStep::Hidden { pid } => {
                ancestry.push(Ancestor {
                    pid,
                    name: "(hidden)".into(),
                    path: None,
                });
            }
        }
        ControlFlow::<()>::Continue(())
    });
    #[cfg(windows)]
    let complete = matches!(
        end,
        ControlFlow::Continue(WalkEnd::Root | WalkEnd::SystemBoundary | WalkEnd::ParentGone)
    );
    #[cfg(not(windows))]
    let complete = matches!(
        end,
        ControlFlow::Continue(WalkEnd::Root | WalkEnd::SystemBoundary)
    );
    (ancestry, complete)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    struct Table {
        rows: HashMap<u32, Facts>,
        hidden: HashMap<(u32, u32, Start), Hidden>,
    }

    impl Table {
        fn new(rows: &[(u32, u32, Start)]) -> Self {
            Self {
                rows: rows
                    .iter()
                    .map(|&(pid, ppid, start)| (pid, Facts { ppid, start }))
                    .collect(),
                hidden: HashMap::new(),
            }
        }

        fn with_hidden(
            mut self,
            parent: u32,
            child: u32,
            child_start: Start,
            kind: Hidden,
        ) -> Self {
            self.hidden.insert((parent, child, child_start), kind);
            self
        }
    }

    impl ProcessFacts for Table {
        fn facts(&self, pid: u32) -> Option<Facts> {
            self.rows.get(&pid).copied()
        }

        fn hidden(&self, parent: u32, child: u32, child_start: Start) -> Option<Hidden> {
            self.hidden.get(&(parent, child, child_start)).copied()
        }
    }

    #[test]
    fn walks_to_root_and_checks_start_monotonicity() {
        let root = if cfg!(windows) { 4 } else { 1 };
        let table = Table::new(&[
            (root, 0, (1, 0)),
            (20, root, (2, 0)),
            (30, 20, (3, 0)),
            (40, 30, (4, 0)),
        ]);
        let mut visited = Vec::new();
        let end = walk_from(&table, 40, (4, 0), 64, |step| {
            visited.push(step);
            ControlFlow::<()>::Continue(())
        });
        assert_eq!(end, ControlFlow::Continue(WalkEnd::Root));
        assert_eq!(
            visited,
            [
                AncestorStep::Visible {
                    pid: 40,
                    start: (4, 0)
                },
                AncestorStep::Visible {
                    pid: 30,
                    start: (3, 0)
                },
                AncestorStep::Visible {
                    pid: 20,
                    start: (2, 0)
                },
                AncestorStep::Visible {
                    pid: root,
                    start: (1, 0)
                },
            ]
        );

        // Same second, later microsecond: parent is younger -> PidReused.
        let younger = Table::new(&[(root, 0, (1, 0)), (30, root, (4, 1)), (40, 30, (4, 0))]);
        let end = walk_from(
            &younger,
            40,
            (4, 0),
            64,
            |_| ControlFlow::<()>::Continue(()),
        );
        assert_eq!(end, ControlFlow::Continue(WalkEnd::PidReused));

        // Mismatched starting process.
        let end = walk_from(&table, 40, (99, 0), 64, |_| ControlFlow::<()>::Continue(()));
        assert_eq!(end, ControlFlow::Continue(WalkEnd::StartMismatch));
    }

    #[test]
    fn detects_cycles_and_hop_limits() {
        let cycle = Table::new(&[(10, 11, (1, 0)), (11, 10, (1, 0))]);
        let mut hops = 0;
        let end = walk_from(&cycle, 10, (1, 0), 4096, |_| {
            hops += 1;
            ControlFlow::<()>::Continue(())
        });
        assert_eq!(end, ControlFlow::Continue(WalkEnd::Cycle));
        assert_eq!(hops, 2);

        let self_loop = Table::new(&[(10, 10, (1, 0))]);
        let end = walk_from(&self_loop, 10, (1, 0), 64, |_| {
            ControlFlow::<()>::Continue(())
        });
        assert_eq!(end, ControlFlow::Continue(WalkEnd::Cycle));

        let rows: Vec<_> = (1..=20).map(|p| (p, p - 1, (u64::from(p), 0))).collect();
        let deep = Table::new(&rows);
        let end = walk_from(&deep, 20, (20, 0), 5, |_| ControlFlow::<()>::Continue(()));
        assert_eq!(end, ControlFlow::Continue(WalkEnd::HopLimit));
    }

    #[test]
    fn handles_hidepid_visible_parent_and_system_boundary() {
        let root = if cfg!(windows) { 4 } else { 1 };
        let through = Table::new(&[(root, 0, (1, 0)), (20, root, (20, 0)), (30, 25, (30, 0))])
            .with_hidden(25, 30, (30, 0), Hidden::VisibleParent(20));
        let mut visited = Vec::new();
        let end = walk_from(&through, 30, (30, 0), 64, |step| {
            visited.push(step);
            ControlFlow::<()>::Continue(())
        });
        assert_eq!(end, ControlFlow::Continue(WalkEnd::Root));
        assert_eq!(
            visited,
            [
                AncestorStep::Visible {
                    pid: 30,
                    start: (30, 0)
                },
                AncestorStep::Hidden { pid: 25 },
                AncestorStep::Visible {
                    pid: 20,
                    start: (20, 0)
                },
                AncestorStep::Visible {
                    pid: root,
                    start: (1, 0)
                },
            ]
        );

        // A visible grandparent younger than the last visible child is pid reuse.
        let younger_grand = Table::new(&[(1, 0, (1, 0)), (20, 1, (99, 0)), (30, 25, (30, 0))])
            .with_hidden(25, 30, (30, 0), Hidden::VisibleParent(20));
        let end = walk_from(&younger_grand, 30, (30, 0), 64, |_| {
            ControlFlow::<()>::Continue(())
        });
        assert_eq!(end, ControlFlow::Continue(WalkEnd::PidReused));

        // A cycle through a hidden parent stops immediately.
        let hidden_cycle = Table::new(&[(30, 25, (30, 0))]).with_hidden(
            25,
            30,
            (30, 0),
            Hidden::VisibleParent(30),
        );
        let end = walk_from(&hidden_cycle, 30, (30, 0), 64, |_| {
            ControlFlow::<()>::Continue(())
        });
        assert_eq!(end, ControlFlow::Continue(WalkEnd::Cycle));

        // System boundary ends cleanly.
        let boundary =
            Table::new(&[(30, 25, (30, 0))]).with_hidden(25, 30, (30, 0), Hidden::SystemBoundary);
        let end = walk_from(&boundary, 30, (30, 0), 64, |_| {
            ControlFlow::<()>::Continue(())
        });
        assert_eq!(end, ControlFlow::Continue(WalkEnd::SystemBoundary));

        // Unproven missing parent is Unreadable.
        let missing = Table::new(&[(30, 25, (30, 0))]);
        let end = walk_from(&missing, 30, (30, 0), 64, |_| {
            ControlFlow::<()>::Continue(())
        });
        assert_eq!(end, ControlFlow::Continue(WalkEnd::Unreadable { pid: 25 }));
    }

    /// The OS tells a reaped pid from one it can't read: pruning a run by
    /// the first is safe, by the second is not.
    #[test]
    fn a_pid_no_process_has_is_gone() {
        assert_eq!(OsProcesses.lookup(u32::MAX), ProcessLookup::Gone);
        // This process has its pid, and its facts.
        let me = std::process::id();
        assert_eq!(
            OsProcesses.lookup(me),
            ProcessLookup::Alive(OsProcesses.facts(me).unwrap())
        );
    }

    #[test]
    fn filetime_to_unix_secs_is_overflow_safe() {
        assert_eq!(filetime_to_unix_secs(0), None);
        assert_eq!(filetime_to_unix_secs(FILETIME_UNIX_EPOCH_TICKS - 1), None);
        assert_eq!(filetime_to_unix_secs(FILETIME_UNIX_EPOCH_TICKS), Some(0));
        assert_eq!(
            filetime_to_unix_secs(
                FILETIME_UNIX_EPOCH_TICKS + 1_700_000_000 * FILETIME_TICKS_PER_SEC
            ),
            Some(1_700_000_000)
        );
        assert!(filetime_to_unix_secs(u64::MAX).is_some());
    }

    #[cfg(windows)]
    #[test]
    fn windows_parent_gone_vs_unreadable_and_root_pids() {
        struct LookupTable {
            entries: HashMap<u32, ProcessLookup>,
        }
        impl ProcessFacts for LookupTable {
            fn facts(&self, pid: u32) -> Option<Facts> {
                self.lookup(pid).alive()
            }
            fn lookup(&self, pid: u32) -> ProcessLookup {
                self.entries
                    .get(&pid)
                    .copied()
                    .unwrap_or(ProcessLookup::Unreadable)
            }
        }

        // PID 4 is a Windows root.
        let to_system = LookupTable {
            entries: HashMap::from([
                (
                    4,
                    ProcessLookup::Alive(Facts {
                        ppid: 0,
                        start: (1, 0),
                    }),
                ),
                (
                    100,
                    ProcessLookup::Alive(Facts {
                        ppid: 4,
                        start: (2, 0),
                    }),
                ),
                (
                    200,
                    ProcessLookup::Alive(Facts {
                        ppid: 100,
                        start: (3, 0),
                    }),
                ),
            ]),
        };
        let end = walk_from(&to_system, 200, (3, 0), 64, |_| {
            ControlFlow::<()>::Continue(())
        });
        assert_eq!(end, ControlFlow::Continue(WalkEnd::Root));

        // Exited parent (`Gone`) completes visible chain as `WalkEnd::ParentGone`.
        let orphan = LookupTable {
            entries: HashMap::from([
                (100, ProcessLookup::Gone),
                (
                    200,
                    ProcessLookup::Alive(Facts {
                        ppid: 100,
                        start: (3, 0),
                    }),
                ),
            ]),
        };
        let end = walk_from(
            &orphan,
            200,
            (3, 0),
            64,
            |_| ControlFlow::<()>::Continue(()),
        );
        assert_eq!(end, ControlFlow::Continue(WalkEnd::ParentGone));

        // Unreadable parent stays fail-closed as `WalkEnd::Unreadable`.
        let denied = LookupTable {
            entries: HashMap::from([
                (100, ProcessLookup::Unreadable),
                (
                    200,
                    ProcessLookup::Alive(Facts {
                        ppid: 100,
                        start: (3, 0),
                    }),
                ),
            ]),
        };
        let end = walk_from(
            &denied,
            200,
            (3, 0),
            64,
            |_| ControlFlow::<()>::Continue(()),
        );
        assert_eq!(end, ControlFlow::Continue(WalkEnd::Unreadable { pid: 100 }));
    }

    #[test]
    fn os_processes_walks_this_process_to_root() {
        let me = std::process::id();
        let facts = OsProcesses.facts(me).unwrap();
        #[cfg(unix)]
        assert_eq!(facts.ppid, std::os::unix::process::parent_id());

        #[cfg(not(windows))]
        {
            let end = walk_from(&OsProcesses, me, facts.start, 1024, |_| {
                ControlFlow::<()>::Continue(())
            });
            assert!(
                matches!(
                    end,
                    ControlFlow::Continue(WalkEnd::Root | WalkEnd::SystemBoundary)
                ),
                "{end:?}"
            );
        }

        #[cfg(windows)]
        {
            // Validate the live first hop independently. Windows does not
            // reparent orphaned processes: an ancestor above a live parent can
            // exit, keep its old pid in a descendant's ppid, and have that pid
            // reused by a younger process later. `PidReused` is then the correct
            // fail-closed result for the upper chain, but the first hop must
            // still be this process's live, no-younger parent.
            assert_ne!(facts.ppid, me, "self-parented process");
            let parent = match OsProcesses.lookup(facts.ppid) {
                ProcessLookup::Alive(parent) => parent,
                other => panic!("live parent {} lookup failed: {other:?}", facts.ppid),
            };
            assert!(
                parent.start <= facts.start,
                "parent {} started {:?} after child {:?}",
                facts.ppid,
                parent.start,
                facts.start
            );

            let mut first_two: [Option<(u32, Start)>; 2] = [None, None];
            let mut visible_index = 0usize;
            let end = walk_from(&OsProcesses, me, facts.start, 1024, |step| {
                if let AncestorStep::Visible { pid, start } = step {
                    if visible_index < first_two.len() {
                        first_two[visible_index] = Some((pid, start));
                    }
                    visible_index += 1;
                }
                ControlFlow::<()>::Continue(())
            });
            assert_eq!(
                first_two,
                [Some((me, facts.start)), Some((facts.ppid, parent.start))],
                "first hop must be this process then its live parent {}",
                facts.ppid
            );
            assert!(
                matches!(
                    end,
                    ControlFlow::Continue(WalkEnd::Root | WalkEnd::ParentGone | WalkEnd::PidReused)
                ),
                "{end:?}"
            );
        }
    }
}
