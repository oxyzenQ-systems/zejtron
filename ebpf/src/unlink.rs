// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
//
// zejtron eBPF probe, the unlink/rename programs (night-frontier-2).
// A dedicated module under the 600-LOC no-mercy cap, the exits.rs /
// write.rs precedent: two programs live beside the six - same crate,
// same single-sourced record contract, same license law.
//
// WHY THESE PROGRAMS EXIST: the ledger's oldest named hole (the
// README's Limitations carried it since phase 3) is the forensic
// question it could not answer: WHO DELETED THIS FILE. The open and
// write probes see a file's life; its death crossed nothing. The
// vfs_unlink kprobe was skipped at night-improve-3 for the right
// reason - its signature churned across the floor (mnt_userns
// prepended in 5.12 shifted dentry from arg1 to arg2), and a kprobe
// argument position is compiled into the program, so no single
// compiled position serves the floor-to-now range. op=3 stayed
// reserved for the whole wait.
//
// THE ANCHOR IS DATA, NOT CODE: the position problem dissolves when
// the position stops being compiled. The host's BTF parameter scan
// (src/ebpf/btf_unlink.rs) derives the vfs_unlink argument index
// that carries the `struct dentry *` on THIS kernel (2 on the idmap+
// kernels, 1 before them) and the struct renamedata member offset of
// old_dentry, both into the offsets map (OFF_SLOT_UNLINK_DENTRY_ARG,
// OFF_SLOT_RENAMEDATA_OLD_DENTRY); the probes below read their
// context arguments through the map, and a signature move re-derives
// per host instead of misreading. A kernel whose shapes are
// unrecognizable refuses at attach, by name, before anything is
// planted - the offsets law, applied to argument positions.
//
// RENAME rides vfs_rename, the funnel every rename(2) flavor passes
// through - one renamedata argument carrying old_dir, old_dentry,
// new_dir, new_dentry. At entry the file still sits at its OLD name,
// so the old dentry's (inode, device) is the side the filter map
// knows; the record says the file the ledger is watching was renamed
// away by this pid, at this time. night-frontier-Z13 appends the
// where-did-it-go arm: the destination dentry (renamedata.
// new_dentry, its member offset BTF-derived beside the old side's)
// walks to its own d_name (dentry.d_name -> qstr.name, two more
// BTF-derived offsets), and the kernel's string helper copies the
// destination name into the record's tail at event time - the
// forensic pair's second half, "where did it go" beside "who moved
// it". The walk is a field capability, not a probe: a host whose
// BTF cannot vouch the three offsets (or whose record-verify fails
// at attach) leaves them zero, the walk gates on zero, and every
// rename record still rides with the honest named absence - the
// comm discipline, never a guessed destination and never a dropped
// rename.
//
// THE HONEST BOUNDARY: a kprobe argument read reaches the six
// register arguments (x86_64 SysV); a dentry parameter living past
// arg5 would return None here and drop the event (no mainline
// signature puts it there - vfs_unlink carries four). A failed walk
// drops the event - a passive probe never fails the kernel path it
// is riding, the same posture as the open and writev probes. No
// drop census: the walk is two hops shorter than the write probe's
// fd-table climb, and the anchor itself is BTF-verified at attach
// (the census exists because the WRITE probe's anchor history earned
// it; this one refuses instead of anchoring wrong).

use aya_ebpf::{
    EbpfContext,
    helpers::{bpf_get_current_pid_tgid, bpf_ktime_get_ns, bpf_probe_read_kernel_str_bytes},
    macros::kprobe,
    programs::ProbeContext,
};

// The kprobe context's argument-register offsets: struct pt_regs, the
// kernel's own x86_64 layout (r15..r10, then r9, r8, rax, rcx, rdx,
// rsi, rdi - include/asm/ptrace.h ordering), pinned as constants by
// the same law as the sock probe's verified ctx_offsets: the kprobes
// attach to x86_64 kernels only (the estate's one architecture), so
// the offsets are the OBJECT's truth, not the build host's. The aya
// bindings' pt_regs type follows the host arch - a shape that broke
// the arm64 e2e leg's cross-build (found live) and would have shipped
// aarch64 register semantics into an x86_64 object - which is why
// these reads carry their own offsets instead of the binding's fields.
const PT_REGS_R9: usize = 64;
const PT_REGS_R8: usize = 72;
const PT_REGS_RCX: usize = 88;
const PT_REGS_RDX: usize = 96;
const PT_REGS_RSI: usize = 104;
const PT_REGS_RDI: usize = 112;

use super::{read_offset_slot, read_ptr_at, read_u32_at, read_u64_at};
use crate::events::{
    FILE_OP_RENAME, FILE_OP_UNLINK, FILE_NAME_ABSENT, FILE_NAME_COMPLETE,
    FILE_NAME_UNCERTAIN, FileEvent, OFF_SLOT_DENTRY_D_INODE, OFF_SLOT_DENTRY_D_NAME,
    OFF_SLOT_INODE_I_INO, OFF_SLOT_INODE_I_SB, OFF_SLOT_QSTR_NAME,
    OFF_SLOT_RENAMEDATA_NEW_DENTRY, OFF_SLOT_RENAMEDATA_OLD_DENTRY, OFF_SLOT_SUPER_BLOCK_S_DEV,
    OFF_SLOT_UNLINK_DENTRY_ARG, device_token_from_kernel, pack_filter_key,
};
use crate::{file_events, tracked_inodes};

/// The shared identity walk: from the dentry in hand to the
/// (inode, device) pair the filter map keys on - dentry->d_inode for
/// the inode, d_inode->i_ino for the number, d_inode->i_sb->s_dev
/// for the canonical device token. Every hop reads its OWN slot
/// straight from the map (the D8 stub law, night-frontier-Z13's wall
/// fix: the publish tail holds no offset-set array at all - the
/// 5.15 verifier's combined-stack wall, each frame rounded to 32
/// bytes, refused the unlink chain at 544 with the 224-byte set
/// beside the 144-byte record) and every read is probe-read (a bad
/// address returns None, never a fault). `None` drops the event.
unsafe fn identity_of(dentry: usize) -> Option<(u64, u64)> {
    // SAFETY: every hop is a probe-read helper call (bpf_probe_read_kernel
    // beneath, a bad address returns None, never a fault) at a
    // BTF-verified offset read from the attach-time map, one slot per
    // hop; the verifier re-proves the chain at load time.
    unsafe {
        let inode = read_ptr_at(dentry, read_offset_slot(OFF_SLOT_DENTRY_D_INODE)?)?;
        let ino = read_u64_at(inode, read_offset_slot(OFF_SLOT_INODE_I_INO)?)?;
        let sb = read_ptr_at(inode, read_offset_slot(OFF_SLOT_INODE_I_SB)?)?;
        let s_dev = read_u32_at(sb, read_offset_slot(OFF_SLOT_SUPER_BLOCK_S_DEV)?)?;
        Some((ino, device_token_from_kernel(s_dev)))
    }
}

/// The filter-and-publish tail, shared verbatim by both probes: the
/// tracked_inodes check happens in the kernel, before a single byte
/// of ring traffic is spent (the open probe's price control), and a
/// pass publishes the 144-byte record (night-frontier-Z13's width)
/// with the acting process's pid and its identity block
/// (night-frontier-Z8, D5).
/// The publish tail carries NO offset set at all (night-frontier-Z13's
/// wall fix, the D8 stub law carried through the whole chain): every
/// hop - the identity walk, the actor identity's netns chain, the
/// where-did-it-go arm - reads its own slot straight from the map,
/// so the frame holds the record alone against the 5.15 verifier's
/// 512-byte combined wall (each frame rounded to 32 bytes; the
/// array-bearing shape measured 544 and the floor attach refused).
///
/// `renamedata` carries the rename probe's aggregate pointer (the
/// where-did-it-go walk's base, night-frontier-Z13) or `None` on the
/// unlink side. The walk fills the record's new_name tail in place -
/// one frame, no second buffer.
unsafe fn publish_if_tracked(dentry: usize, renamedata: Option<usize>, op: u8) {
    // SAFETY: the offset reads run through the probe-read helpers (a
    // bad address returns None, never a fault) at BTF-verified
    // offsets, tracked_inodes.get is a typed map lookup the verifier
    // checks, file_events.output is the ring's typed publish helper,
    // and bpf_ktime_get_ns is an infallible integer helper - the
    // verifier re-proves the whole body at load time.
    unsafe {
        let Some((ino, device)) = identity_of(dentry) else {
            return;
        };
        let key = pack_filter_key(ino, device);
        if tracked_inodes.get(&key).is_none() {
            return;
        }
        // night-frontier-Z1: a failed reservation counts in the drop
        // census (the file-events slot - five probes share the one
        // ring), never silent. The walk-stage census this module's
        // header deliberately skips (the write probe's anchor history
        // earned that one) is a different instrument: this counter is
        // the ring's own reserve truth, and the ring serves five
        // probes. The identity block (night-frontier-Z8, D5) rides
        // the same record - its netns hops read their own slots from
        // the map (the wall-fix shape above).
        let actor = super::identity::actor_identity_from_map();
        let mut record = FileEvent {
            timestamp_ns: bpf_ktime_get_ns(),
            op,
            _pad: [0; 7],
            inode: ino,
            device,
            pid: (bpf_get_current_pid_tgid() >> 32) as u32,
            _pad2: 0,
            cgroup_id: actor.cgroup_id,
            comm: actor.comm,
            netns_inum: actor.netns_inum,
            _pad3: 0,
            new_name: [0; 64],
            new_name_state: FILE_NAME_ABSENT,
            _pad4: [0; 7],
        };
        // night-frontier-Z13, the where-did-it-go arm: renamedata ->
        // new_dentry -> d_name -> qstr.name -> the string helper. All
        // three offsets must be nonzero (the host vouched the walk at
        // attach, and the record-verify proved it fires); any zero, or
        // any failed hop, or a failed string read leaves the field at
        // its zeros - the honest named absence, never a guessed
        // destination, and never a dropped rename record (a passive
        // probe never drops evidence it already holds because one
        // auxiliary field refused - the comm precedent).
        if let Some(renamedata) = renamedata {
            // Each slot read degrades to the honest absence on an
            // unreadable map - the named-down posture's own zeros.
            let slot_new_dentry =
                read_offset_slot(OFF_SLOT_RENAMEDATA_NEW_DENTRY).unwrap_or(0);
            let slot_d_name = read_offset_slot(OFF_SLOT_DENTRY_D_NAME).unwrap_or(0);
            let slot_qstr_name = read_offset_slot(OFF_SLOT_QSTR_NAME).unwrap_or(0);
            if slot_new_dentry != 0 && slot_d_name != 0 && slot_qstr_name != 0 {
                if let Some(new_dentry) = read_ptr_at(renamedata, slot_new_dentry)
                    .filter(|p| *p != 0)
                {
                    // The name pointer's address: the qstr's seat
                    // inside the dentry plus its own name member - the
                    // sum IS the name pointer's own address (the
                    // netns-inum walk's composed-hop precedent).
                    let name_at = slot_d_name + slot_qstr_name;
                    if let Some(name_ptr) = read_ptr_at(new_dentry, name_at).filter(|p| *p != 0)
                    {
                        if let Ok(filled) = bpf_probe_read_kernel_str_bytes(
                            name_ptr as *const u8,
                            &mut record.new_name,
                        ) {
                            // The helper returns the bytes it wrote,
                            // NUL included: a whole return means the
                            // source filled the buffer (at least 63
                            // bytes of name, possibly more), anything
                            // shorter is a whole name.
                            record.new_name_state = if filled.len() >= 64 {
                                FILE_NAME_UNCERTAIN
                            } else {
                                FILE_NAME_COMPLETE
                            };
                        }
                    }
                }
            }
        }
        if file_events.output::<FileEvent>(&record, 0).is_err() {
            super::count_ring_drop(crate::events::DROP_SLOT_FILE);
        }
    }
}

/// The unlink probe: vfs_unlink hands the program the dentry being
/// unlinked, at the BTF-derived argument index (read from the
/// offsets map - the position is this kernel's data). The walk, the
/// filter, and the record mirror the open probe; the op is
/// FILE_OP_UNLINK, the slot op=3 reserved for since night-improve-3.
/// Every aya-ebpf call inside is an `unsafe fn` (ctx arg reads, the
/// ktime and pid helpers) - the unsafe block is that API contract,
/// nothing more.
#[kprobe(function = "vfs_unlink")]
pub fn unlink_probe(ctx: ProbeContext) -> u32 {
    // SAFETY: the context is touched ONLY through fixed-register
    // loads (compile-time pt_regs offsets, the pinned-offset shape
    // this module documents below) and aya probe-reads, every kernel
    // hop runs through the probe-read helpers (a bad address returns
    // None, never a fault), every offset comes from the BTF-verified
    // offsets map written at attach, and the verifier re-proves the
    // whole body at load time.
    unsafe {
        // The stub's own slot, read straight from the map: the
        // publish tail carries no offset set at all (night-frontier-
        // Z13's wall fix, the D8 stub law through the whole chain),
        // so the verifier's combined-stack budget carries the record
        // alone - never the by-value copies the floor's first real
        // attach refused, nor the 224-byte set the second refusal
        // named.
        let Some(arg_raw) = read_offset_slot(OFF_SLOT_UNLINK_DENTRY_ARG) else {
            return 0;
        };
        let arg = arg_raw as usize;
        // The dentry read, FIXED-SHAPE AT THE BYTECODE LEVEL: the
        // position is this host's data (the offsets map, BTF-derived
        // at attach), but the context is touched ONLY through six
        // fixed-register loads - every one unconditional, every one a
        // compile-time pt_regs offset - and the BTF-derived index
        // selects among the pre-loaded values on the stack. The
        // pointer arithmetic aya's own arg(n) performs on the context
        // is a coin flip in LLVM's lowering: the same source compiled
        // into `ctx += computed; load *(ctx)` - a variable-offset
        // context read, the exact class the 5.15 and 6.8 verifiers
        // refuse while the newest accept - found live when the same
        // object attached on the 6.1x moving-latest witness and was
        // refused on the 5.15 floor kernel. A source-level match of
        // fixed branches compiles to the same computed load (the
        // constants fold), so the six-loads-first shape is the only
        // honest guarantee: the disassembly carries six `ldx *(ctx +
        // C)` and no arithmetic on the context pointer.
        // Six volatile register reads at the pinned offsets: volatile
        // cannot be folded by LLVM, so the disassembly carries six
        // fixed `ldx *(ctx + C)` loads and the pointer arithmetic
        // never returns - proven by the disassembly gate, not by hope
        // (the fixed-branch shape folded into the same computed load).
        let regs = ctx.as_ptr() as *const u8;
        // The volatile reads ride the probe's single unsafe scope above
        // (the aya API-contract block); a per-read unsafe block nested
        // here is flagged unused_unsafe by the compiler - the warning
        // sweep that keeps the build output clean (zero warnings is the
        // release bar).
        let arg0 = core::ptr::read_volatile(regs.add(PT_REGS_RDI) as *const u64);
        let arg1 = core::ptr::read_volatile(regs.add(PT_REGS_RSI) as *const u64);
        let arg2 = core::ptr::read_volatile(regs.add(PT_REGS_RDX) as *const u64);
        let arg3 = core::ptr::read_volatile(regs.add(PT_REGS_RCX) as *const u64);
        let arg4 = core::ptr::read_volatile(regs.add(PT_REGS_R8) as *const u64);
        let arg5 = core::ptr::read_volatile(regs.add(PT_REGS_R9) as *const u64);
        let dentry = match arg {
            0 => arg0,
            1 => arg1,
            2 => arg2,
            3 => arg3,
            4 => arg4,
            5 => arg5,
            _ => 0,
        };
        let dentry = dentry as usize;
        if dentry == 0 {
            return 0;
        }
        publish_if_tracked(dentry, None, FILE_OP_UNLINK);
    }
    0
}

/// The rename probe: vfs_rename hands the program the renamedata
/// aggregate (arg0, the shape func_arg0_struct pinned at attach);
/// the old_dentry member offset (BTF-derived, anonymous-descent
/// hardened) turns it into the dentry the filter map knows. The op
/// is FILE_OP_RENAME - the ledger learns the file moved, which
/// process moved it, and (night-frontier-Z13, when this host
/// vouched the walk) WHERE it went: the aggregate pointer rides
/// into the publish tail beside the old side, and the record's
/// new_name arm answers the forensic pair's second half.
#[kprobe(function = "vfs_rename")]
pub fn rename_probe(ctx: ProbeContext) -> u32 {
    // SAFETY: the renamedata register read is a fixed-offset volatile
    // load at a compile-time pt_regs offset (the pinned-offset shape
    // the unlink probe documents), every kernel hop runs through the
    // probe-read helpers (a bad address returns None, never a fault)
    // at BTF-verified offsets, and the verifier re-proves the whole
    // body at load time.
    unsafe {
        // The stub's own slot, read straight from the map - the same
        // one-copy shape the unlink probe carries (night-frontier-Z11,
        // D8).
        // arg0: struct renamedata * (BTF-verified at attach). The one
        // register read carries the same pinned-offset volatile shape
        // as the unlink probe's six: fixed load, host-independent,
        // verifier-safe from the 5.15 floor up.
        let renamedata =
            core::ptr::read_volatile((ctx.as_ptr() as *const u8).add(PT_REGS_RDI) as *const u64);
        let renamedata = renamedata as usize;
        if renamedata == 0 {
            return 0;
        }
        let Some(slot) = read_offset_slot(OFF_SLOT_RENAMEDATA_OLD_DENTRY) else {
            return 0;
        };
        let Some(dentry) = read_ptr_at(renamedata, slot) else {
            return 0;
        };
        if dentry == 0 {
            return 0;
        }
        publish_if_tracked(dentry, Some(renamedata), FILE_OP_RENAME);
    }
    0
}
