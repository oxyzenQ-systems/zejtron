// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
//
// zejtron eBPF probe, the open-funnel program (night-frontier-Z14,
// the O_PATH close - a dedicated module under the 600-LOC no-mercy
// cap, the membacked.rs precedent).
//
// THE HOLE: an open(2)/openat(2)/openat2(2) carrying O_PATH installs
// a descriptor that can neither read nor write - the handle class
// every kprobe open camera (this estate's vfs_open anchor included)
// renders as silence, because the path-only fd crosses no vfs_open:
// path_openat returns the file before do_open ever reaches the
// interior. The silent class is the attacker's own tool: a scanning
// loop that O_PATH-probes paths pays no read cost and trips no
// atime; an exfil-staging handle holds a file open invisibly; a
// permission probe maps the reachable surface without touching it.
//
// THE ANCHOR: do_sys_openat2's RETURN - the one syscall-plane funnel
// the committed corpus proves present on every dialect 5.15 through
// 7.3 (the Z13 funnel archaeology's own answer, now pinned by the
// corpus suite). The probe reads NO argument at all: the 5.15-era
// `const char __user *filename` churned to `struct filename *` on
// the later lines, and a lane that never reads an argument is a
// lane the churn cannot touch. The return value is the installed
// fd; the fd walks the estate's own BTF-verified fd-table chain
// (task_struct.files -> files_struct.fdt -> max_fds bounds ->
// fd[fd] -> struct file) - the write probe's own hops - and the
// file's f_flags carries the O_PATH filter: the number
// fcntl(F_GETFL) returns, the userspace-observable truth about the
// open's class, read from the file the kernel itself installed.
//
// THE COST SHAPE (the write probe's own precedent): every
// successful userspace open pays the fd-walk's bounded constant
// reads before the tracked gate - the same per-syscall shape the
// write probe pays on every write(2), and writes vastly outnumber
// opens on every host. The RING traffic stays bounded by questions
// (the tracked_inodes gate fires before the record), and the
// O_PATH filter sits BEFORE the gate's inode walk: non-O_PATH opens
// leave after the f_flags read, so the walk's price on a normal
// open is the fd-table descent plus one member read.
//
// THE HONEST BOUNDARIES, named: a FAILED open (retval < 0) has no
// fd and no inode to gate on, so attempts stay unrecorded; the
// kernel-internal plane (filp_open and friends) crosses no
// do_sys_openat2 and stays the vfs_open probe's own truth; and the
// flags beyond O_PATH (O_NOFOLLOW, O_DIRECTORY, O_CLOEXEC) do not
// ride the record - the op vocabulary's word "peeked" IS the class,
// and the record contract stays 144 bytes with its rename tail
// untouched. The verify door at attach proves the lane with a REAL
// O_PATH open of a tracked scratch (verify_openpath): a probe that
// cannot record one peek unplants and names the capability down,
// never a silent anchor.

use aya_ebpf::{
    EbpfContext,
    helpers::{bpf_get_current_pid_tgid, bpf_get_current_task, bpf_ktime_get_ns},
    macros::kretprobe,
    programs::RetProbeContext,
};

use super::{STATS_ZOP_RAN, STATS_ZOP_STAGE_BASE, read_offset_slot, read_ptr_at, read_u32_at,
            read_u64_at, stats};
use crate::events::{
    DROP_SLOT_FILE, FILE_NAME_ABSENT, FILE_OP_OPEN_PATH, FileEvent, OFF_SLOT_FDT_FD,
    OFF_SLOT_FDT_MAX_FDS, OFF_SLOT_FILE_F_FLAGS, OFF_SLOT_FILE_F_INODE, OFF_SLOT_FILES_FDT,
    OFF_SLOT_INODE_I_INO, OFF_SLOT_INODE_I_SB, OFF_SLOT_SUPER_BLOCK_S_DEV, OFF_SLOT_TASK_FILES,
    device_token_from_kernel, pack_filter_key,
};
use crate::{file_events, tracked_inodes};

// The kretprobe context's return-value offset: struct pt_regs, the
// kernel's own x86_64 layout, rax - the register the SysV ABI hands
// integer returns in (include/asm/ptrace.h ordering, the same class
// as the unlink probe's pinned argument offsets). The estate's one
// architecture is the object's truth, not the build host's; the
// read is VOLATILE at the fixed offset so LLVM cannot fold it into
// context arithmetic (the disassembly-gate law the unlink probe's
// six-loads shape pinned).
const PT_REGS_RC: usize = 80;

/// O_PATH, the open(2) flag class this lane exists for
/// (asm-generic/fcntl.h: 010000000 octal, 2097152 decimal - the ABI
/// itself, not a kernel fact; stable since 2.6.39, under the
/// estate's floor).
const O_PATH: u32 = 0x20_0000;

/// The stage census (night-frontier-Z14's silent-anchor hunt, the
/// zjw shape): every exit path counts its stage in the stats map so
/// a door that stayed silent NAMES the furthest stage it reached
/// userspace-side - the write door's furthest_stage precedent, the
/// instrument the "attachable, pinned, absolutely silent" class
/// demands (the write probe's own second-generation story).
unsafe fn zop_stage(stage: u64) {
    if let Some(counter) = stats.get(STATS_ZOP_STAGE_BASE + (stage as u32 - 1)) {
        counter.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
}

/// The open-funnel program (night-frontier-Z14): a kretprobe at
/// do_sys_openat2's return, filtering to path-only opens by the
/// installed file's own f_flags, gating on the tracked inode, and
/// publishing the 144-byte record with the actor's identity block -
/// the same ring, the same census, the same discipline every file
/// probe rides.
#[kretprobe(function = "do_sys_openat2")]
pub fn openpath_probe(ctx: RetProbeContext) -> u32 {
    // SAFETY: the context is touched ONLY through one fixed-register
    // volatile load (the return value at PT_REGS_RC, a compile-time
    // pt_regs offset); every kernel dereference below runs through
    // the probe-read helpers (a bad address returns None, never a
    // fault), every hop's offset comes from the BTF-verified offsets
    // map written at attach (read per hop - the publish tail carries
    // no offset-set array, the 5.15 verifier's 512-byte combined
    // wall the Z13 fix pinned), the fd is bounds-checked against
    // max_fds before the fd array is indexed, and the verifier
    // re-proves the whole body at load time.
    unsafe {
        // The return value: the installed fd, or the negated errno
        // of a failed open. A failed open leaves immediately - no fd
        // to walk, and the honest boundary names the class (attempts
        // stay unrecorded).
        let regs = ctx.as_ptr() as *const u8;
        let retval = core::ptr::read_volatile(regs.add(PT_REGS_RC) as *const i64);
        if retval < 0 {
            return 0;
        }
        // The ran census: the kretprobe FIRED and a nonnegative fd
        // came back. Zero here after the door's own opens is the
        // anchor-silent verdict - the class this census exists to
        // name.
        if let Some(ran) = stats.get(STATS_ZOP_RAN) {
            ran.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
        let fd = retval as u64;
        let fdu = fd as u32;

        // The fd-table descent (the write probe's own hops, read per
        // slot from the map - the D8 stub law: no offset-set array
        // rides the frame).
        let task = bpf_get_current_task() as usize;
        let Some(files_off) = read_offset_slot(OFF_SLOT_TASK_FILES) else {
            zop_stage(1);
            return 0;
        };
        let Some(files) = read_ptr_at(task, files_off).filter(|f| *f != 0) else {
            zop_stage(1);
            return 0;
        };
        let Some(fdt_off) = read_offset_slot(OFF_SLOT_FILES_FDT) else {
            zop_stage(1);
            return 0;
        };
        let Some(fdt) = read_ptr_at(files, fdt_off).filter(|f| *f != 0) else {
            zop_stage(1);
            return 0;
        };
        let Some(max_off) = read_offset_slot(OFF_SLOT_FDT_MAX_FDS) else {
            zop_stage(1);
            return 0;
        };
        let Some(max_fds) = read_u32_at(fdt, max_off) else {
            zop_stage(1);
            return 0;
        };
        if fdu >= max_fds {
            zop_stage(1);
            return 0;
        }
        let Some(fd_arr_off) = read_offset_slot(OFF_SLOT_FDT_FD) else {
            zop_stage(1);
            return 0;
        };
        let Some(fd_array) = read_ptr_at(fdt, fd_arr_off) else {
            zop_stage(1);
            return 0;
        };
        if fd_array == 0 {
            zop_stage(1);
            return 0;
        }
        let Some(file) = read_ptr_at(fd_array, fd * 8).filter(|f| *f != 0) else {
            zop_stage(1);
            return 0;
        };

        // The O_PATH filter: the file's own f_flags, the number
        // fcntl(F_GETFL) returns. The slot's zero-gate IS the
        // named-down posture (a lane the host could not vouch
        // leaves its slot zero, and the probe refuses to guess); a
        // file without the O_PATH bit is a normal open - the
        // vfs_open probe's own truth, never double-recorded here.
        let Some(flags_off) = read_offset_slot(OFF_SLOT_FILE_F_FLAGS) else {
            zop_stage(2);
            return 0;
        };
        if flags_off == 0 {
            zop_stage(2);
            return 0;
        }
        let Some(flags) = read_u32_at(file, flags_off) else {
            zop_stage(2);
            return 0;
        };
        if flags & O_PATH == 0 {
            // The expected exit for every normal open - the lane's
            // own price control, counted so a path-only open that
            // lands HERE (the filter's truth wrong on this kernel)
            // is distinguishable from the walk never reaching the
            // filter.
            zop_stage(3);
            return 0;
        }

        // The identity walk (the unlink probe's own shape): the file
        // to its inode, the inode's number, and the superblock's
        // canonical device token - the (inode, device) pair the
        // filter map keys on.
        let Some(f_inode_off) = read_offset_slot(OFF_SLOT_FILE_F_INODE) else {
            zop_stage(4);
            return 0;
        };
        let Some(inode) = read_ptr_at(file, f_inode_off) else {
            zop_stage(4);
            return 0;
        };
        let Some(i_ino_off) = read_offset_slot(OFF_SLOT_INODE_I_INO) else {
            zop_stage(4);
            return 0;
        };
        let Some(ino) = read_u64_at(inode, i_ino_off) else {
            zop_stage(4);
            return 0;
        };
        let Some(i_sb_off) = read_offset_slot(OFF_SLOT_INODE_I_SB) else {
            zop_stage(4);
            return 0;
        };
        let Some(sb) = read_ptr_at(inode, i_sb_off) else {
            zop_stage(4);
            return 0;
        };
        let Some(s_dev_off) = read_offset_slot(OFF_SLOT_SUPER_BLOCK_S_DEV) else {
            zop_stage(4);
            return 0;
        };
        let Some(s_dev) = read_u32_at(sb, s_dev_off) else {
            zop_stage(4);
            return 0;
        };

        // The tracked gate: the kernel-side bound on ring traffic,
        // before a single byte is spent (the open probe's price
        // control, the whole camera's cost law).
        let device = device_token_from_kernel(s_dev);
        let key = pack_filter_key(ino, device);
        if tracked_inodes.get(&key).is_none() {
            zop_stage(5);
            return 0;
        }

        // Stage 6: the gate passed and the record is being submitted
        // (the ring's own reserve truth rides the drop census beside
        // it, the ring's law).
        zop_stage(6);
        // The record: the same 144-byte contract every file probe
        // publishes, op=11 the vocabulary's twelfth word, the actor's
        // identity block read at event time (Z8, D5), the rename tail
        // at its zeros (the named absence - not a rename).
        let actor = super::identity::actor_identity_from_map();
        if file_events
            .output::<FileEvent>(
                &FileEvent {
                    timestamp_ns: bpf_ktime_get_ns(),
                    op: FILE_OP_OPEN_PATH,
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
                },
                0,
            )
            .is_err()
        {
            // night-frontier-Z1: a failed reservation counts in the
            // drop census (the file-events slot - six probes share
            // the one ring), never silent.
            super::count_ring_drop(DROP_SLOT_FILE);
        }
    }
    0
}
