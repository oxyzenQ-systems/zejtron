// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
//
//! The userspace eBPF surface (night-improve-1, the zelynic/zylaxion
//! lineage discipline): the chain - load, verifier, tracepoint,
//! counter, readback, detach - as infrastructure only. No command
//! consumes the counter yet; only `doctor` reads it.
//!
//! Three concerns in this entry module, shared by both build lanes:
//!
//! - the pin path constants (single source of truth for everything
//!   the probe leaves at /sys/fs/bpf/zejtron - the loader writes them,
//!   the doctor stats them, `bpftool` prints them verbatim);
//! - the kernel facts probe (std-only: /proc/sys/kernel/osrelease,
//!   /sys/kernel/btf/vmlinux, /sys/kernel/security/lockdown,
//!   /proc/self/status CapEff - no subprocess, no PATH dependency,
//!   no libc; the precise instrument for a kernel-facing lane);
//! - the AlignedElf embedding wrapper (unconditional since
//!   night-weekly-maintenance-1).
//!
//! The verb surface - [`attach`] and [`detach`] - is unconditional
//! (night-weekly-maintenance-1): the eBPF support is a permanent part
//! of the binary, never a feature toggle. The kernel facts and pin
//! paths compile unconditionally for the same reason - the doctor's
//! \[eBPF\] section is always present and always honest.

use std::path::Path;

/// Root pin directory on bpffs. Everything zejtron leaves in the
/// kernel lives under this one directory - `detach` removes it whole.
pub const PIN_DIR: &str = "/sys/fs/bpf/zejtron";

/// Program pin - the exec probe (the probe program itself, for
/// introspection and reload).
pub const PIN_PROG: &str = "/sys/fs/bpf/zejtron/probe";

/// Link pin - the exec probe's attachment (unlinking it detaches the
/// probe).
pub const PIN_LINK: &str = "/sys/fs/bpf/zejtron/probe_link";

/// Map pin - the stats counter (`stats[0]` counts sched_process_exec
/// events since attach; the doctor reads it through this pin).
pub const PIN_MAP_STATS: &str = "/sys/fs/bpf/zejtron/stats";

/// Program pin - the socket-state probe (night-improve-2's
/// inet_sock_set_state program).
pub const PIN_PROG_SOCK: &str = "/sys/fs/bpf/zejtron/sock_probe";

/// Link pin - the socket-state probe's attachment.
pub const PIN_LINK_SOCK: &str = "/sys/fs/bpf/zejtron/sock_probe_link";

/// Map pin - the sock_events ring buffer (the port surface's event
/// window drains it through this pin; night-improve-2).
pub const PIN_MAP_SOCK_EVENTS: &str = "/sys/fs/bpf/zejtron/sock_events";

/// Program pin - the file-open probe (night-improve-3's kprobe on
/// vfs_open).
pub const PIN_PROG_OPEN: &str = "/sys/fs/bpf/zejtron/open_probe";

/// Link pin - the file-open probe's attachment.
pub const PIN_LINK_OPEN: &str = "/sys/fs/bpf/zejtron/open_probe_link";

/// Program pin - the file-write probe (night-improve-59: the
/// raw_syscalls/sys_enter tracepoint, self-verified at attach).
pub const PIN_PROG_WRITE: &str = "/sys/fs/bpf/zejtron/write_probe";

/// Link pin - the file-write probe's attachment.
pub const PIN_LINK_WRITE: &str = "/sys/fs/bpf/zejtron/write_probe_link";

/// Program pin - the vectorized-write probe (night-improve-42's
/// kprobe on vfs_writev - the BTF-verified symbol; do_iter_write is
/// the verified fallback the loader may attach instead).
pub const PIN_PROG_WRITEV: &str = "/sys/fs/bpf/zejtron/writev_probe";

/// Link pin - the vectorized-write probe's attachment.
pub const PIN_LINK_WRITEV: &str = "/sys/fs/bpf/zejtron/writev_probe_link";

/// Program pin - the vectorized-write probe's syscall-plane arm
/// (night-frontier-Z15, the out-hunt close): the sys_enter tracepoint
/// filtered to the vectorized family, planted ONLY where the record
/// door proved the interior kprobe anchor silent (the 7.x -O3 class).
pub const PIN_PROG_WRITEV_SYS: &str = "/sys/fs/bpf/zejtron/writev_sys_probe";

/// Link pin - the vectorized-write probe's syscall-plane arm's
/// attachment.
pub const PIN_LINK_WRITEV_SYS: &str = "/sys/fs/bpf/zejtron/writev_sys_probe_link";

/// Program pin - the post-mortem exit probe (night-improve-47's
/// tracepoint on sched/sched_process_exit; the program lives in
/// ebpf/src/exits.rs).
pub const PIN_PROG_EXIT: &str = "/sys/fs/bpf/zejtron/exit_probe";

/// Link pin - the post-mortem exit probe's attachment.
pub const PIN_LINK_EXIT: &str = "/sys/fs/bpf/zejtron/exit_probe_link";

/// Program pin - the unlink probe (night-frontier-2): the vfs_unlink
/// kprobe, the forensic closer for the file arena.
pub const PIN_PROG_UNLINK: &str = "/sys/fs/bpf/zejtron/unlink_probe";

/// Link pin - the unlink probe's attach link.
pub const PIN_LINK_UNLINK: &str = "/sys/fs/bpf/zejtron/unlink_probe_link";

/// Program pin - the rename probe (night-frontier-2): the vfs_rename
/// kprobe, the movement half of the forensic pair.
pub const PIN_PROG_RENAME: &str = "/sys/fs/bpf/zejtron/rename_probe";
/// The mmap-dirty probe's program pin (night-frontier-Z7, D4) - the
/// anchor symbol is per-host (the dirty ladder), the pin name is
/// role-named.
pub const PIN_PROG_DIRTY: &str = "/sys/fs/bpf/zejtron/dirty_probe";
/// The mmap-dirty probe's link pin.
pub const PIN_LINK_DIRTY: &str = "/sys/fs/bpf/zejtron/dirty_probe_link";
/// The splice probe's program pin (night-frontier-Z7, D4).
pub const PIN_PROG_SPLICE: &str = "/sys/fs/bpf/zejtron/splice_probe";
/// The splice probe's link pin.
pub const PIN_LINK_SPLICE: &str = "/sys/fs/bpf/zejtron/splice_probe_link";
/// The io_uring probe's program pin (night-frontier-Z7, D4).
pub const PIN_PROG_IOURING: &str = "/sys/fs/bpf/zejtron/iouring_probe";
/// The io_uring probe's link pin.
pub const PIN_LINK_IOURING: &str = "/sys/fs/bpf/zejtron/iouring_probe_link";

/// Program pin - the memory-backed fault probe (night-frontier-Z9,
/// D6): the shared-write-fault anchor the ladder vouches for,
/// role-named like every capability pin.
pub const PIN_PROG_MEMBACKED: &str = "/sys/fs/bpf/zejtron/membacked_probe";
/// Link pin - the memory-backed fault probe's attachment.
pub const PIN_LINK_MEMBACKED: &str = "/sys/fs/bpf/zejtron/membacked_probe_link";

/// Program pin - the open-funnel probe (night-frontier-Z14, the
/// O_PATH close): the do_sys_openat2 kretprobe, role-named like
/// every capability pin.
pub const PIN_PROG_OPENPATH: &str = "/sys/fs/bpf/zejtron/openpath_probe";
/// Link pin - the open-funnel probe's attachment.
pub const PIN_LINK_OPENPATH: &str = "/sys/fs/bpf/zejtron/openpath_probe_link";

/// Link pin - the rename probe's attach link.
pub const PIN_LINK_RENAME: &str = "/sys/fs/bpf/zejtron/rename_probe_link";

/// Map pin - the tracked_inodes filter map (the in-kernel price
/// control: the kprobes check it before recording; the holds/touch/
/// why windows write and clear it through this pin).
pub const PIN_MAP_TRACKED_INODES: &str = "/sys/fs/bpf/zejtron/tracked_inodes";

/// Map pin - the file_events ring buffer (the Evidence Ledger's
/// event stream).
pub const PIN_MAP_FILE_EVENTS: &str = "/sys/fs/bpf/zejtron/file_events";

/// Map pin - the proc_events ring buffer (night-improve-47's exit
/// stream - the post-mortem doctor drains the last few seconds of
/// process exits through this pin).
pub const PIN_MAP_PROC_EVENTS: &str = "/sys/fs/bpf/zejtron/proc_events";

/// Map pin - the offsets config map (the struct offsets parsed from
/// the host's own BTF at attach; the kprobes read their walks from
/// it).
pub const PIN_MAP_OFFSETS: &str = "/sys/fs/bpf/zejtron/offsets";

/// Map pin - the drop census (night-frontier-Z1): the ring
/// reserve-failure counters, one slot per ring (DROP_SLOT_* in
/// events.rs), read through this pin by
/// [`readback::read_drop_census`] so the Unaccounted blocks can name
/// how many events the camera saw but the rings could not hold.
pub const PIN_MAP_DROP_CENSUS: &str = "/sys/fs/bpf/zejtron/drop_census";

/// Map pin - the generation stamp (night-frontier-Z2): the pin
/// estate's identity - boot identity, probe object identity, attach
/// instant - written once at attach and read back at every recording
/// boundary ([`estate::verify_at_drain`]) so the camera found is
/// proven to be this boot's own camera, planted by this build.
pub const PIN_MAP_GENERATION: &str = "/sys/fs/bpf/zejtron/generation";

/// Every pin the attach lane can name, in removal order (every link
/// precedes its own program - unlinking a link detaches it; the
/// core links lead). Thirty-six entries - the estate's full pin
/// VOCABULARY: one link/program pair per probe (the exec tracepoint,
/// the sock tracepoint, the five file
/// probes - the open
/// probe, the write probe, the writev probe, and since
/// night-frontier-2 the unlink and rename probes - and the
/// post-mortem exit tracepoint, plus the five capability probes: the
/// dirty anchor, the splice probe, the io_uring probe, since
/// night-frontier-Z9 the memory-backed fault probe, and since
/// night-frontier-Z14 the open-funnel kretprobe - the O_PATH close)
/// and eight maps
/// (stats, sock_events, proc_events, tracked_inodes, file_events,
/// offsets, the drop census, and since night-frontier-Z2 the
/// generation stamp), plus since night-frontier-Z15 the
/// vectorized-write lane's syscall-plane arm pair beside the
/// interior kprobe pair. The vocabulary is NOT the planted estate:
/// the two writev arm pairs never coexist on a host (the record
/// door decides which arm rides) and a named-down capability leaves
/// its pair absent, so at most thirty-four pins plant anywhere
/// (thirteen pairs at full ride) - the attach summary counts the
/// pins that exist, never this array's length. The exec probe
/// reuses its
/// existing pins (the phase-1 program carries the counter, not a new
/// section). Thirteen through night-improve-3, eighteen from
/// night-improve-4, thirteen again since night-improve-34, fifteen
/// from night-improve-42 (the writev probe's pair joined), eighteen
/// from night-improve-47: the exit probe's pair and its proc_events
/// ring joined when the post-mortem doctor grew its drain, twenty-two
/// from night-frontier-2: the unlink and rename probes' pairs joined
/// when the forensic question grew its answer, twenty-three from
/// night-frontier-Z1: the drop census joined when the rings stopped
/// dropping in silence, twenty-four from night-frontier-Z2: the
/// generation stamp joined when the estate had to prove it is this
/// boot's own camera, thirty from night-frontier-Z7 (the
/// off-path trio), thirty-two from night-frontier-Z9 (the
/// memory-backed fault probe, the tmpfs residual's closer),
/// thirty-four from night-frontier-Z14 (the open-funnel kretprobe's
/// pair), thirty-six from night-frontier-Z15 (the vectorized-write
/// lane's syscall-plane arm pair joined the VOCABULARY - it plants
/// only where the record door proves the interior anchor silent,
/// one arm per host, so the per-host planted ceiling stays
/// thirty-four).
pub const ALL_PINS: [&str; 36] = [
    PIN_LINK,
    PIN_LINK_SOCK,
    PIN_LINK_OPEN,
    PIN_LINK_WRITE,
    PIN_LINK_WRITEV,
    PIN_LINK_WRITEV_SYS,
    PIN_LINK_UNLINK,
    PIN_LINK_RENAME,
    PIN_LINK_EXIT,
    PIN_PROG,
    PIN_PROG_SOCK,
    PIN_PROG_OPEN,
    PIN_PROG_WRITE,
    PIN_PROG_WRITEV,
    PIN_PROG_WRITEV_SYS,
    PIN_PROG_UNLINK,
    PIN_PROG_RENAME,
    PIN_PROG_EXIT,
    PIN_MAP_STATS,
    PIN_MAP_SOCK_EVENTS,
    PIN_MAP_PROC_EVENTS,
    PIN_MAP_TRACKED_INODES,
    PIN_MAP_FILE_EVENTS,
    PIN_MAP_OFFSETS,
    PIN_MAP_DROP_CENSUS,
    PIN_MAP_GENERATION,
    PIN_LINK_DIRTY,
    PIN_LINK_SPLICE,
    PIN_LINK_IOURING,
    PIN_LINK_MEMBACKED,
    PIN_LINK_OPENPATH,
    PIN_PROG_DIRTY,
    PIN_PROG_SPLICE,
    PIN_PROG_IOURING,
    PIN_PROG_MEMBACKED,
    PIN_PROG_OPENPATH,
];

/// True when every pin of a complete attach exists. A partial pin
/// set reads as NOT attached - `attach` cleans and replants.
pub fn all_pins_present() -> bool {
    // THE CORE-CAMERA LAW (night-frontier-Z7, restored): the window
    // paths' presence verdict is the CORE pins' existence - a
    // named-down off-path capability must NEVER flip the core camera
    // into the log lane (the mask stays the attach boundary's
    // bookkeeping; an orphan off-path pin shows in the doctor's row).
    // The FILTER is the law's whole body: ANDing a Some-classified
    // entry into this .all() made the verdict false on every host
    // that named one capability down - every window fell to the
    // snapshot lane (night-zen-lts-Z: the record estate silent).
    ALL_PINS
        .iter()
        .filter(|p| !estate::optional_lane_pin(p))
        .all(|p| Path::new(p).exists())
}

/// True when at least one pin exists - the "zejtron left something in
/// the kernel" signal the doctor's Pins row and `attach`'s self-heal
/// path read.
pub fn any_pin_present() -> bool {
    ALL_PINS.iter().any(|p| Path::new(p).exists())
}

/// The canonical marker the pin-open sites prefix on a permission
/// denial (night-hunter-5): the pins exist - an attach session
/// planted them - but this caller may not open them (EPERM/EACCES at
/// BPF_OBJ_GET, the non-root run against a root attach session). The
/// fallback ladder (commands::lane) classifies on this constant and
/// steps down to the snapshot lane instead of dying; the wording is
/// repo-owned, never aya's, so the classification cannot drift with
/// a dependency bump.
pub const PIN_ACCESS_DENIED: &str = "pin access denied (requires root)";

/// True when the error is a permission denial at the pin-open
/// syscall itself. Map operations after a successful open (insert,
/// remove, drain) are mid-command deaths and stay hard errors - the
/// chain did not refuse this caller, it failed under the command.
/// Note the syscall can refuse before the filesystem lookup: an
/// unprivileged host with unprivileged bpf disabled answers
/// BPF_OBJ_GET with EPERM whether the pin exists or not (the CI
/// runners taught the classifier this shape), so a pin-absent
/// unprivileged host degrades too - the same honest note, the same
/// snapshot lane.
pub fn pin_access_denied(e: &aya::maps::MapError) -> bool {
    matches!(
        e,
        aya::maps::MapError::SyscallError(se)
            if se.call == "BPF_OBJ_GET"
                && se.io_error.kind() == std::io::ErrorKind::PermissionDenied
    )
}

// ── The kernel facts probe (std-only, both build lanes) ──────────────

/// The kernel's lockdown verdict, from /sys/kernel/security/lockdown.
/// The active mode is the bracketed entry ("\[none\] integrity
/// confidentiality"); an absent interface means the lockdown LSM is
/// not compiled in and cannot block anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockdownMode {
    /// No lockdown (the bracketed entry is `[none]`, or the interface
    /// is absent - the LSM is not in the kernel).
    None,
    /// `[integrity]` - kernel-integrity lockdown; blocks eBPF program
    /// loads.
    Integrity,
    /// `[confidentiality]` - the strict mode; blocks eBPF program
    /// loads.
    Confidentiality,
    /// The interface exists but this process may not read it (the
    /// file is root-only on hardened hosts). The attach attempt
    /// itself names the verdict if lockdown blocks it - the doctor
    /// never guesses.
    Unknown,
}

impl LockdownMode {
    /// The row label for the doctor's \[eBPF\] section.
    pub fn label(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Integrity => "integrity",
            Self::Confidentiality => "confidentiality",
            Self::Unknown => "unknown (unreadable)",
        }
    }

    /// True when this mode blocks eBPF program loads.
    pub fn blocks_bpf(self) -> bool {
        matches!(self, Self::Integrity | Self::Confidentiality)
    }
}

/// The kernel floor for the eBPF lane: 5.15 (the verified floor the
/// zelynic/zylaxion lineages pin; the BPF_ATOMIC v3 bytecode and the
/// tracepoint surfaces are all inside it).
pub const KERNEL_FLOOR: (u32, u32) = (5, 15);

/// Every kernel fact the \[eBPF\] lane decisions ride on, probed once
/// and shared by the doctor's section and the attach preflight - one
/// probe, one verdict, no drift between the two surfaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelFacts {
    /// The kernel release ("5.15.0-arch1-1" shape), from
    /// /proc/sys/kernel/osrelease. `None` when unreadable - rare, but
    /// the verdict names it honestly.
    pub release: Option<String>,
    /// /sys/kernel/btf/vmlinux exists (needed by the verifier for
    /// BTF-powered loads; Phase 1's tracepoint object carries legacy
    /// map definitions, but BTF presence is still reported - later
    /// phases lean on it).
    pub btf_present: bool,
    /// The lockdown verdict.
    pub lockdown: LockdownMode,
    /// CAP_BPF (bit 39) in the effective capability set.
    pub cap_bpf: bool,
    /// CAP_PERFMON (bit 38) in the effective capability set.
    pub cap_perfmon: bool,
}

impl KernelFacts {
    /// The release for display: the probed string or "unknown".
    pub fn release_label(&self) -> &str {
        self.release.as_deref().unwrap_or("unknown")
    }

    /// True when the release meets the 5.15 floor. An unparsable or
    /// unreadable release is NOT a pass - the lane refuses what it
    /// cannot verify.
    pub fn kernel_meets_floor(&self) -> bool {
        let Some((major, minor)) = self.release.as_deref().and_then(parse_kernel_version) else {
            return false;
        };
        (major, minor) >= KERNEL_FLOOR
    }

    /// True when the effective capability set carries both CAP_BPF
    /// and CAP_PERFMON - what a tracepoint load needs on 5.8+. The
    /// CapEff line is the truth regardless of euid: a container root
    /// without the bits reads honestly as incapable.
    pub fn caps_sufficient(&self) -> bool {
        self.cap_bpf && self.cap_perfmon
    }

    /// The honest caps row label: which of the two capabilities is
    /// missing, named.
    pub fn caps_label(&self) -> String {
        match (self.cap_bpf, self.cap_perfmon) {
            (true, true) => "CAP_BPF + CAP_PERFMON present".to_owned(),
            (true, false) => "missing (CAP_PERFMON)".to_owned(),
            (false, true) => "missing (CAP_BPF)".to_owned(),
            (false, false) => "missing (CAP_BPF + CAP_PERFMON)".to_owned(),
        }
    }
}

/// Parse "major.minor" out of a kernel release string. Returns None
/// for anything that does not open with two numeric components.
pub fn parse_kernel_version(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    Some((major, minor))
}

/// Probe every kernel fact the lane decisions ride on. std-only: no
/// subprocess, no PATH dependency, no libc - the same
/// read-the-source discipline the rest of zejtron applies to /proc.
pub fn probe_kernel() -> KernelFacts {
    KernelFacts {
        release: read_kernel_release(),
        btf_present: Path::new("/sys/kernel/btf/vmlinux").exists(),
        lockdown: probe_lockdown(),
        cap_bpf: cap_bit_present(CAP_BPF),
        cap_perfmon: cap_bit_present(CAP_PERFMON),
    }
}

/// CAP_BPF, capability bit 39 (Linux 5.8+).
const CAP_BPF: u32 = 39;

/// CAP_PERFMON, capability bit 38 (Linux 5.8+).
const CAP_PERFMON: u32 = 38;

/// CAP_SYS_ADMIN, capability bit 21: the capability a mount(2)
/// needs (night-improve-61, the mounts module's ensure pair).
pub(crate) const CAP_SYS_ADMIN: u32 = 21;

/// Read the kernel release from /proc/sys/kernel/osrelease (the same
/// string `uname -r` prints, without the subprocess).
fn read_kernel_release() -> Option<String> {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").ok()?;
    let release = release.trim();
    if release.is_empty() {
        None
    } else {
        Some(release.to_owned())
    }
}

/// Read the lockdown verdict. The file's active mode is the bracketed
/// entry; an absent file means the LSM is not in the kernel (none).
fn probe_lockdown() -> LockdownMode {
    let Ok(content) = std::fs::read_to_string("/sys/kernel/security/lockdown") else {
        // Absent: the lockdown LSM is not compiled in - nothing can
        // be locked down. (A permission denial on a present file is
        // the unreadable case, handled by the same arm honestly
        // below: the doctor never guesses a mode it cannot read, but
        // an absent interface is a fact, not a guess.)
        if std::path::Path::new("/sys/kernel/security/lockdown").exists() {
            return LockdownMode::Unknown;
        }
        return LockdownMode::None;
    };
    let content = content.trim();
    if content.contains("[integrity]") {
        LockdownMode::Integrity
    } else if content.contains("[confidentiality]") {
        LockdownMode::Confidentiality
    } else if content.contains("[none]") {
        LockdownMode::None
    } else {
        LockdownMode::Unknown
    }
}

/// True when `bit` is set in the process's effective capability set
/// (the CapEff line of /proc/self/status, the kernel's own truth
/// about what this process may do - not a guess from euid).
pub(crate) fn cap_bit_present(bit: u32) -> bool {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return false;
    };
    for line in status.lines() {
        let Some(rest) = line.strip_prefix("CapEff:") else {
            continue;
        };
        let hex = rest.trim();
        // CapEff is a 64-bit mask in hexadecimal, no 0x prefix. Bits
        // past the parsed width (an empty or short line) read as
        // absent - the honest direction.
        let Ok(mask) = u64::from_str_radix(hex, 16) else {
            return false;
        };
        return mask & (1u64 << bit) != 0;
    }
    false
}

// ── The AlignedElf embedding ───────────────────

pub mod embedded;

/// The socket-event record contract (night-improve-2) - shared with
/// the BPF crate via `#[path]`: the ebpf crate compiles it no_std
/// into the object, the host compiles the same file for the readers.
pub mod events;

// The events contract's test pins (night-improve-3). The declaration
// rides here, not inside events.rs (night-datapath-1): the law file
// stays a pure leaf the proofs package compiles through #[path], and
// the same test file stays in the same gate lanes.
#[cfg(test)]
#[path = "../../test/ebpf/file_events_tests.rs"]
mod events_contract_tests;

pub mod btf;
pub mod lane;
pub use lane::{LaneVerdict, floor_label, lane_verdict};
mod btf_decode;
/// The identity walk's parse (night-frontier-Z8, D5; split from
/// btf.rs at the 600-LOC cap, night-frontier-Z14): the netns chain
/// every record's identity block rides.
mod btf_identity;
/// The planting half of the loader (night-hunter-4's pure move at
/// the 600 LOC cap): the probe-object names and the per-program
/// plant chain the loader's attach orchestrates.
mod btf_offpath;
/// The open-funnel lane's BTF anchor (night-frontier-Z14): the
/// syscall-plane O_PATH close - do_sys_openat2 vouched present and
/// struct file's f_flags member walked from the host's own BTF.
mod btf_openpath;
mod btf_unlink;
mod btf_writev;
/// The camera object (night-netrunner-Z1): the embedded probe, its plant-time anchor gate.
pub mod camera_object;
pub mod cost;
/// The pin estate's identity (night-frontier-Z2): the generation
/// stamp - written at attach, re-derived at every recording boundary,
/// refused by name on drift.
pub mod estate;
pub mod fileprobe;
/// The loader (attach/detach), the counter readback, the two ring
/// readers, the BTF offsets parser, the filter-map writer, and the
/// file-window capture.
pub mod loader;
/// The module plane reader (night-frontier-Z13): the kernel's two
/// module views - /proc/modules (the list) and /sys/module (the
/// kset) - reconciled, the built-in class named.
pub mod module_plane;
/// The mount prerequisites (night-improve-61): the tracefs and
/// bpffs seats the estate rides on, ensured at attach time and
/// probed for the doctor's Tracefs row.
pub mod mounts;
/// The public ID plane reader (night-frontier-Z11, phase b): the
/// pinned estate reconciled against the kernel's own id enumeration.
pub mod plane_reader;
mod plant;
pub mod readback;
/// The drain-boundary offsets re-verification (night-frontier-Z1):
/// the second half of the offsets law - attach verifies the parse
/// before anything is planted, and the file ring's drain re-derives
/// the planted walk table from the host's CURRENT BTF before any
/// record is trusted.
pub mod reverify;
pub mod ringbuf;
pub mod summary;
pub mod tracked;
mod verify_offpath;
// The two doors the 600-LOC cap moved out of verify_offpath (night-
// frontier-Z15 - pure moves, the loader/lanes.rs sibling precedent):
// the io_uring raw-syscall door and the vmsplice both-arms pipe door.
mod verify_iouring;
mod verify_openpath;
/// The rename record's where-did-it-go door (night-frontier-Z13):
/// a real rename must come back carrying its destination name
/// before the arm's slots stay planted.
mod verify_rename;
mod verify_vmsplice;
mod verify_write;

/// The verb surface: the loader's attach/detach, the doctor's and
/// the verbs' single truth.
pub use loader::{attach, detach};

#[cfg(test)]
#[path = "../../test/ebpf/lane_tests.rs"]
mod tests;
