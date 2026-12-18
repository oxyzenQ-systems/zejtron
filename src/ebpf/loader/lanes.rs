// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
//
//! The attach boundary's BTF-lane verification (night-frontier-Z15's
//! split of loader.rs at the 600-LOC no-mercy cap - a PURE move, the
//! plant.rs/summary.rs sibling precedents): the parse half the
//! loader runs before anything is planted. Every core lane's shape
//! law (identity, the writev symbol, the unlink/rename anchors) is
//! a hard attach refusal here; every additive lane (the off-path
//! set, the open-funnel) is a named-down Option. The loader keeps
//! the orchestration half - the gate verdict, the pin lifecycle,
//! the doors, the fail protocol - and this module owns the BTF
//! read, whole.

use super::super::btf;
use super::super::btf_offpath;
use super::super::btf_openpath;
use super::super::btf_unlink;
use super::super::btf_writev;
use crate::output::verbose::vlog;

/// The BTF boundary's verdict: every lane the plant step and the
/// offsets writer consume, derived from ONE read of the host's
/// vmlinux BTF. The core lanes' facts are non-Option (their parse
/// failures refused the attach); the additive lanes ride Options
/// (named down, never guessed).
pub(super) struct BtfLanes {
    /// The identity walk's four offsets (night-frontier-Z8, D5).
    pub identity_offsets: btf::IdentityOffsets,
    /// The vectorized-write lane's BTF-vouched attach symbol
    /// (vfs_writev preferred, do_iter_write the verified fallback).
    pub writev_symbol: &'static str,
    /// The unlink/rename anchors (night-frontier-2).
    pub unlink_lane: btf_unlink::UnlinkLane,
    /// The mmap-dirty anchor ladder's verdict (night-frontier-Z7).
    pub dirty_anchor: Option<btf_offpath::DirtyAnchor>,
    /// The off-path hops (night-frontier-Z7/Z9/Z15).
    pub offpath_offsets: Option<btf_offpath::OffPathOffsets>,
    /// The io_uring shape (night-frontier-Z7; the tracepoint SEAT
    /// check stays in the loader - it is a tracefs fact, not a BTF
    /// fact).
    pub iouring_lane: Option<btf_offpath::IouringLane>,
    /// The memory-backed fault funnel (night-frontier-Z9).
    pub membacked_lane: Option<btf_offpath::MemBackedLane>,
    /// The open-funnel lane (night-frontier-Z14).
    pub openpath_lane: Option<btf_openpath::OpenPathLane>,
}

/// Read the host's own vmlinux BTF once and verify every lane's
/// shape from it. A core lane that cannot vouch refuses the attach
/// by name (the offsets law's own posture, zero pins touched); an
/// additive lane that cannot vouch names down (the off-path family
/// law) and the loader plants nothing for it.
pub(super) fn verify_btf_lanes(btf_data: &[u8]) -> Result<BtfLanes, String> {
    // 1.55. The identity walk's own parse (night-frontier-Z8, D5):
    //       the four offsets every record's netns identity rides,
    //       from the same host BTF. Identity is CORE - a failure is
    //       a hard attach refusal, by name, with zero pins touched:
    //       a record whose netns silently read garbage would be the
    //       failure class the offsets law exists to prevent (the
    //       off-path trio below is the additive contrast: named
    //       down, never a refusal).
    let identity_offsets = btf::parse_identity_offsets(btf_data).map_err(|e| {
        format!(
            "attach refused: cannot verify the identity walk's offsets from BTF \
             ({e}). Every record carries the actor's network-namespace inode, \
             walked through task_struct.nsproxy -> nsproxy.net_ns -> net.ns -> \
             ns_common.inum at offsets taken from /sys/kernel/btf/vmlinux - a \
             kernel whose BTF cannot vouch for the chain cannot carry verified \
             identity, and a guessed offset reads garbage silently. No probe \
             is planted"
        )
    })?;
    vlog!(
        "btf",
        "identity walk verified from BTF: task_struct.nsproxy {}, nsproxy.net_ns {}, net.ns {}, ns_common.inum {}",
        identity_offsets[0],
        identity_offsets[1],
        identity_offsets[2],
        identity_offsets[3]
    );

    // 1.6. The writev symbol verification (night-improve-42): the
    //      vectorized-write probe probes a symbol whose first argument
    //      must be a pointer to struct file. The symbol and its
    //      argument shape are read from the same host BTF, before
    //      anything is planted - the argument-position sibling of
    //      the offsets law above. A kernel that carries neither
    //      vfs_writev nor do_iter_write under a verifiable shape
    //      refuses here, by name, with zero pins touched.
    let writev_symbol = btf_writev::verify_writev_symbol_in(btf_data)?;
    vlog!(
        "btf",
        "writev attach symbol verified from BTF: {writev_symbol} (arg0: struct file)"
    );

    // 1.7. The unlink/rename anchor verification (night-frontier-2):
    //      the two forensic kprobes' argument shapes are read from
    //      the same host BTF, before anything is planted - the
    //      parameter-index sibling of the offsets law above. The
    //      vfs_unlink signature churned across the floor (mnt_userns
    //      in 5.12 moved dentry from arg1 to arg2), so the dentry
    //      argument position is DERIVED per host - a signature move
    //      re-derives instead of misreading, and an unrecognizable
    //      shape refuses here, by name, with zero pins touched.
    let unlink_lane = btf_unlink::verify_unlink_lane_in(btf_data)?;
    vlog!(
        "btf",
        "unlink anchor verified from BTF: vfs_unlink's struct dentry * rides \
         argument {}; rename anchor verified: renamedata.old_dentry at offset {}; {}",
        unlink_lane.dentry_arg,
        unlink_lane.old_dentry_offset,
        if unlink_lane.new_name.is_some() {
            "new-name walk vouched (new_dentry + d_name + qstr.name)"
        } else {
            "new-name walk named down - the record rides the honest absence"
        }
    );

    // 1.75. The off-path lanes (night-frontier-Z7, D4): the mmap-dirty
    //       anchor ladder, the off-path offsets, and the io_uring
    //       shape, all from the same BTF blob the core parses rode.
    //       These lanes are ADDITIVE - a host that cannot vouch for a
    //       capability NAMES it down here and plants nothing for it;
    //       the core camera's five probes never depend on any of them.
    //       The hard refusals the core lanes carry (wrong-shaped
    //       symbols, missing BTF for the core walk) do not apply to
    //       the additive set: a present-but-moved io_kiocb is a
    //       named-down, not a dead camera.
    let dirty_anchor = match btf_offpath::verify_dirty_anchor_in(btf_data) {
        Ok(anchor) => {
            vlog!(
                "btf",
                "dirty anchor verified from BTF: {symbol} (the mmap-dirty probe rides it)",
                symbol = anchor.symbol
            );
            Some(anchor)
        }
        Err(error) => {
            vlog!("btf", "mmap-dirty capability named down: {error}");
            None
        }
    };
    let offpath_offsets = match btf_offpath::parse_offpath_offsets(btf_data) {
        Ok(offsets) => {
            vlog!(
                "btf",
                "off-path offsets verified: page.mapping {pm}, address_space.host {host}, io_kiocb.file {file}, file.f_mode {mode}",
                pm = offsets.page_mapping.unwrap_or(0),
                host = offsets.address_space_host.unwrap_or(0),
                file = offsets.io_kiocb_file.unwrap_or(0),
                mode = offsets.file_f_mode.unwrap_or(0)
            );
            Some(offsets)
        }
        Err(error) => {
            vlog!("btf", "the off-path offsets parse named down: {error}");
            None
        }
    };
    let iouring_lane = match btf_offpath::verify_iouring_lane_in(btf_data) {
        Ok(Some(lane)) => Some(lane),
        Ok(None) => {
            vlog!(
                "btf",
                "io_uring capability named down (no io_kiocb in this kernel's BTF)"
            );
            None
        }
        Err(error) => {
            vlog!("btf", "io_uring capability named down: {error}");
            None
        }
    };
    // The memory-backed lane (night-frontier-Z9, D6): the shared-
    // write-fault anchor ladder and its walk chain, from the same
    // BTF blob. ADDITIVE like every off-path lane: a host whose BTF
    // carries no vouchable arm names the capability down and plants
    // nothing for it.
    let membacked_lane = match btf_offpath::verify_membacked_lane_in(btf_data) {
        Ok(Some(lane)) => {
            vlog!(
                "btf",
                "memory-backed anchor verified from BTF: {anchor} (vm_fault.page {page}, \
                 super_block.s_type {sb_type}, file_system_type.name {fst_name})",
                anchor = lane.anchor,
                page = lane.vm_fault_page_offset,
                sb_type = lane.sb_type_offset,
                fst_name = lane.fst_name_offset
            );
            Some(lane)
        }
        Ok(None) => {
            vlog!(
                "btf",
                "memory-backed capability named down (no vouchable shared-write-fault arm in this kernel's BTF)"
            );
            None
        }
        Err(error) => {
            vlog!("btf", "memory-backed capability named down: {error}");
            None
        }
    };
    // The open-funnel lane (night-frontier-Z14, the O_PATH close):
    // the do_sys_openat2 FUNC seat and the f_flags member walk, from
    // the same BTF blob. ADDITIVE like every capability lane: a host
    // whose BTF carries neither vouchable fact names the capability
    // down and plants nothing for it.
    let openpath_lane = match btf_openpath::verify_openpath_lane_in(btf_data) {
        Ok(lane) => {
            vlog!(
                "btf",
                "open-funnel anchor verified from BTF: do_sys_openat2 (file.f_flags at \
                 {flags}, the O_PATH filter's hop)",
                flags = lane.f_flags_offset
            );
            Some(lane)
        }
        Err(error) => {
            vlog!("btf", "open-path capability named down: {error}");
            None
        }
    };

    Ok(BtfLanes {
        identity_offsets,
        writev_symbol,
        unlink_lane,
        dirty_anchor,
        offpath_offsets,
        iouring_lane,
        membacked_lane,
        openpath_lane,
    })
}
