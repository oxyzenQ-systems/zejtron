// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! The open-funnel lane's BTF anchor (night-frontier-Z14, the
//! O_PATH close): the estate's own funnel archaeology (the Z13
//! answer recorded in the README's Limitations) proved no single
//! non-inlined funnel carries every open across the floor-to-now
//! range EXCEPT `do_sys_openat2` - present on every committed
//! dialect 5.15 through 7.3, serving the whole syscall plane
//! (open, openat, openat2) including the O_PATH peeks the vfs_open
//! probe cannot see (a path-only fd crosses no vfs_open - the
//! attacker's silent scanning and exfil-staging handle, invisible
//! to every kprobe open camera that anchors at the interior).
//!
//! THE ANCHOR'S SHAPE, AND WHY THE SIGNATURE CHURN DOES NOT MATTER:
//! do_sys_openat2's parameters churned across the span (the 5.15
//! line takes `const char __user *filename`, the later ones moved
//! to `struct filename *`) - and the lane reads NO argument at all.
//! The probe anchors at the RETURN (a kretprobe): the syscall's
//! return value is the installed fd, the fd walks the estate's own
//! BTF-verified fd-table chain to the struct file, and the O_PATH
//! filter reads the file's own `f_flags` - the number
//! fcntl(F_GETFL) hands userspace, the userspace-observable truth
//! about the open's class. The signature churn the argument-position
//! scans exist for cannot touch a lane that never reads an
//! argument; the two facts this lane verifies are the symbol's
//! presence (the kretprobe's attach seat, BTF FUNC) and the f_flags
//! member's offset (the filter's one hop, walked from this host's
//! own BTF).
//!
//! THE OFF-PATH FAMILY LAW: a host whose BTF cannot vouch either
//! fact names the capability down (the probe unplanted, the mask
//! bit clear, the attach summary naming it) - never an attach
//! refusal, the same posture as the dirty/splice/io_uring/membacked
//! lanes. The O_PATH truth is additive depth, not core.

use super::btf::{BtfFile, member_offset};

/// The kernel symbol the open-funnel kretprobe attaches to: the one
/// syscall-plane funnel the committed corpus proves present on every
/// dialect, serving open/openat/openat2 including O_PATH.
pub const OPENPATH_SYMBOL: &str = "do_sys_openat2";

/// The verified open-funnel lane, in the offsets-map slot it rides:
/// the struct file f_flags member offset the O_PATH filter reads
/// after the fd-walk. The loader writes it at
/// OFF_SLOT_FILE_F_FLAGS (events.rs); the probe reads it from the
/// map, never from a compiled constant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenPathLane {
    /// The byte offset of struct file's f_flags member - the open
    /// flags the kernel set on the file, O_PATH included (the same
    /// bits fcntl(F_GETFL) returns to userspace).
    pub f_flags_offset: u64,
}

/// The pure verifier: given the raw BTF file bytes, return the
/// verified lane. Separated from [`verify_openpath_lane`] so the
/// tests and the fuzz harness can drive it with synthetic blobs end
/// to end. Both facts verify from the same parse; a refusal on
/// either names its own stage.
pub fn verify_openpath_lane_in(data: &[u8]) -> Result<OpenPathLane, String> {
    let ctx = BtfFile::new(data)?;
    verify_openpath_lane_ctx(&ctx)
}

/// The context-bound verifier the corpus suite and the fuzz harness
/// drive beside the file-bound form: the FUNC presence check and
/// the f_flags member walk, each refusal naming its stage. Pub for
/// the tests; the lane's own law lives above.
pub fn verify_openpath_lane_ctx(ctx: &BtfFile<'_>) -> Result<OpenPathLane, String> {
    // The attach seat: the FUNC record for the funnel symbol. Its
    // absence (an inlined-everywhere shape no committed dialect
    // carries, or a foreign kernel) is the named-down direction -
    // the kretprobe would have nothing verifiable to anchor at.
    if ctx.find_func(OPENPATH_SYMBOL).is_none() {
        return Err(format!(
            "no BTF FUNC record for {OPENPATH_SYMBOL} - this kernel does not \
             carry the syscall-plane open funnel under a verifiable name"
        ));
    }
    // The filter's one hop: struct file's f_flags. The fd-walk's own
    // slots (task_struct.files, files_struct.fdt, fdtable.max_fds,
    // fdtable.fd, file.f_inode, inode.i_ino, inode.i_sb,
    // super_block.s_dev) are the CORE offsets the write probe
    // already rides - this lane appends exactly one member of its
    // own.
    let file = ctx
        .find_struct("file")
        .ok_or_else(|| "struct file not found in BTF".to_owned())?;
    let f_flags_offset = member_offset(ctx, file, "file", "f_flags")?;
    if f_flags_offset == 0 {
        // f_flags is never the first member of struct file on any
        // committed dialect (the union f_u leads); a zero here is a
        // walk that cannot be distinguished from the unverified slot
        // zero the probe's own gate refuses on.
        return Err(
            "struct file member f_flags walked to offset 0 - indistinguishable \
             from the unverified slot; refusing rather than planting a walk the \
             probe's zero-gate would silently skip"
                .to_owned(),
        );
    }
    Ok(OpenPathLane { f_flags_offset })
}
