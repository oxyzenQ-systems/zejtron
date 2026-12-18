// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! The file-event op vocabulary (split from events.rs at the 600-LOC
//! no-mercy cap, night-frontier-Z14 - a pure move, gates green in
//! between, the dropcensus.rs/procexit.rs sibling precedent): the
//! `op` field's append-only word list, the vocabulary the record
//! contract never renumbers. The child rides the parent's #[path]
//! chain on both sides of the ring; the re-export in events.rs
//! keeps every consumer's path as it was.

/// `op` for FileEvent: a file was opened (the vfs_open kprobe fired
/// on the queried inode's path).
pub const FILE_OP_OPEN: u8 = 1;

/// `op` for FileEvent: a file was written (the syscall-anchored
/// write probe fired on the queried inode's file - night-improve-57:
/// the write(2) entry itself, not the inlinable interior).
pub const FILE_OP_WRITE: u8 = 2;

/// `op` for FileEvent: a file was unlinked. DEFINED at night-improve-3
/// but left unproduced there (the vfs_unlink signature churned across
/// the floor, so no single compiled offset served the range; op=3
/// stayed reserved so the record contract never renumbers).
/// night-frontier-2 produces it at last: the unlink probe's dentry
/// argument position is derived from the host's own BTF at attach
/// (src/ebpf/btf_unlink.rs) and rides the offsets map - the position
/// is per-host data, not a compiled constant, and a signature move
/// re-derives instead of misreading.
pub const FILE_OP_UNLINK: u8 = 3;

/// `op` for FileEvent: a file was written through the vectorized
/// path (the vfs_writev kprobe fired on the queried inode's file).
/// op=4, night-improve-42: the false-negative gap named in README
/// Limitations since phase 3 - a writev/pwritev write never crossed
/// vfs_write, so the ledger could read silent ("no writes") while a
/// vectorized writer was active on the file. writev(2), pwritev(2),
/// and pwritev2(2) all funnel through vfs_writev, so one op covers
/// the syscall family; the host-side label names the path ("writev")
/// so the row tells the operator WHICH write path crossed. The op
/// vocabulary renumbers never.
pub const FILE_OP_WRITEV: u8 = 4;

/// `op` for FileEvent: a file was renamed (night-frontier-2): the
/// vfs_rename kprobe fired on the queried inode's file - the rename
/// half of the forensic pair (the ledger can now answer "who moved
/// it" beside "who deleted it"). The record carries the OLD dentry's
/// identity: at vfs_rename entry the file still sits at its old name,
/// so the (inode, device) the filter map knows is the old side's.
/// op=5, the vocabulary's sixth word; the numbering never renumbers.
pub const FILE_OP_RENAME: u8 = 5;

/// `op` for FileEvent: an mmap'd page of the file became dirty
/// (night-frontier-Z7, D4 - the off-path write truth): a memory
/// store through a MAP_SHARED mapping wrote the file WITHOUT any
/// write(2) crossing - the exact gap every kprobe write camera
/// (this one included, until now) renders as silence, and the gap a
/// real attacker writes through deliberately. The probe anchors the
/// kernel's own page-dirtying path (filemap_dirty_folio on folio
/// kernels, __set_page_dirty_nobuffers on the page-shape ones - the
/// anchor chosen from the host's own BTF at attach), descends the
/// mapping to the backing inode through BTF-walked offsets, and the
/// tracked_inodes gate keeps the cost bounded by questions, not by
/// host activity. The memory-backed residual (tmpfs/ramfs never
/// reach these anchors) is night-frontier-Z9's own close - op=10.
/// op=6, the vocabulary's seventh word.
pub const FILE_OP_MMAP_DIRTY: u8 = 6;

/// `op` for FileEvent: splice moved data INTO the file (night-
/// frontier-Z7, D4): splice(2) copied from another descriptor (a
/// pipe, another file) into the tracked file's descriptor - a copy
/// path that crosses no write(2) and no writev probe. The probe
/// rides raw_syscalls/sys_enter (the write probe's own tracepoint,
/// the zero-observed-failures anchor class), filters to __NR_splice,
/// resolves BOTH descriptors through the BTF-verified fd-table walk,
/// and records the tracked side. op=7, the vocabulary's eighth word.
pub const FILE_OP_SPLICE_IN: u8 = 7;

/// `op` for FileEvent: splice moved data OUT OF the file (night-
/// frontier-Z7, D4): splice(2) copied the tracked file's content
/// away - the exfiltration half of the copy-path truth, the
/// direction the write-class probes never saw because nothing wrote
/// the file. Same probe, same fd-table walk, the tracked side named.
/// op=8, the vocabulary's ninth word.
pub const FILE_OP_SPLICE_OUT: u8 = 8;

/// `op` for FileEvent: an io_uring write-class submission targeted
/// the file (night-frontier-Z7, D4): async kiocb writes call
/// call_write_iter directly and cross NEITHER write probe - the
/// named residual since night-improve-42. The probe rides the
/// io_uring:io_uring_submit_sqe tracepoint (availability-scanned per
/// host at attach; a kernel without it refuses the capability by
/// name, never guesses), descends the submitted io_kiocb to its
/// struct file through BTF-walked offsets, filters to the write-class
/// opcodes (the liburing ABI numbers), and the tracked_inodes gate
/// bounds the cost. The record fires at submission; the acting pid
/// is the submitting task (for io-wq offload, the worker's own -
/// the task that drove the kernel path, named as such by the row).
/// op=9, the vocabulary's tenth word.
pub const FILE_OP_IO_URING_WRITE: u8 = 9;

/// `op` for FileEvent: an mmap store crossed a MEMORY-BACKED file's
/// page (night-frontier-Z9, D6 - the memory-backed write truth, the
/// off-path estate's third rung): a memory store through a MAP_SHARED
/// mapping on a tmpfs/ramfs-backed file (memfd_create rides tmpfs's
/// own superblock class) wrote the file WITHOUT any dirty-anchor
/// crossing - the residual the Z7 estate named, closed through the
/// shared-write fault path, the one mechanism the store cannot skip.
/// The anchor (fault_dirty_shared_page on the 5.15-6.8 line, the
/// surviving wp_page_shared arm on the 7.x line - per-host BTF data,
/// the writev probe's attach-symbol precedent) gates on the
/// superblock's registered filesystem name read at event time
/// (i_sb->s_type->name = tmpfs/ramfs, the kernel's own registration
/// table, never a compiled guess), record-verified with a real memfd
/// store before the capability is claimed (the verify_offpath door).
/// The 7.x line's non-present fault arm is inlined past any vouchable
/// symbol - a first store through a fresh PTE stays outside the
/// record there: named, never guessed. op=10, the vocabulary's
/// eleventh word.
pub const FILE_OP_MMAP_MEMBACKED: u8 = 10;

/// `op` for FileEvent: a PATH-ONLY open targeted the file
/// (night-frontier-Z14, the open-funnel close): an open(2)/openat(2)/
/// openat2(2) carrying O_PATH installed a descriptor that can
/// neither read nor write - the handle class every kprobe open
/// camera rendered as silence, because the path-only fd crosses no
/// vfs_open (the interior anchor the open probe rides). The probe
/// anchors at do_sys_openat2's RETURN (the one syscall-plane funnel
/// the committed corpus proves present on every dialect 5.15 through
/// 7.3): the returned fd walks the estate's own BTF-verified
/// fd-table chain to the struct file, the file's own f_flags (the
/// number fcntl(F_GETFL) returns) carries the O_PATH filter, and the
/// tracked_inodes gate bounds the ring traffic by questions. A NEW
/// op, not a widening of op=1: an existing op=1 consumer filtering
/// "opened" rows must never see its rows' meaning drift to include
/// path-only handles - the append-only law's contract-safety arm.
/// op=11, the vocabulary's twelfth word.
pub const FILE_OP_OPEN_PATH: u8 = 11;

/// `op` for FileEvent: vmsplice moved USER MEMORY INTO the tracked
/// pipe (night-frontier-Z15, the direction-resolution close):
/// vmsplice(2)'s write-mode arm - `vmsplice_to_pipe`, the arm the
/// kernel's own dispatch selects when the passed file carries
/// FMODE_WRITE - pinned the iov's pages into the pipe. The residual
/// the splice lane named since night-frontier-Z7 ("vmsplice's
/// direction is flags-dependent, not descriptor-shaped") closes on
/// the kernel's own dispatch bit: the probe reads the passed file's
/// `f_mode` (BTF-derived per host, the same walk the O_PATH filter's
/// f_flags rides) and names the direction the way the kernel itself
/// chose it - the read is the kernel's dispatch input, never a
/// guess from the syscall's flags argument (SPLICE_F_GIFT names
/// intent, never the arm the kernel took). The tracked object is
/// the pipe: a host tracks it the way any file is tracked (the
/// (inode, device) the stat of the pipe fd reports), the gate
/// bounds the ring traffic by questions as always, and the
/// record-verify door fires BOTH arms at attach (a real
/// user-to-pipe vmsplice and a real pipe-to-user vmsplice must both
/// come back through the probe). op=12, the vocabulary's thirteenth
/// word.
pub const FILE_OP_VMSPLICE_IN: u8 = 12;

/// `op` for FileEvent: vmsplice moved the tracked pipe's content OUT
/// to user memory (night-frontier-Z15, the direction-resolution
/// close): vmsplice(2)'s read-mode arm - `vmsplice_to_user`, the arm
/// the kernel's dispatch selects when the passed file is read-only -
/// drained the pipe's pages into the iov's buffers. The pipe's
/// content landed in the actor's own address space without splice(2)
/// moving it anywhere and without any write(2) - the drain half of
/// the pipe-traffic truth, named beside op=12 the way op=7/op=8 name
/// splice's two directions. A NEW op, not a widening of op=8: an
/// existing op=8 consumer's "spliced out" rows must never drift in
/// meaning (the append-only law's contract-safety arm, the op=11
/// precedent). op=13, the vocabulary's fourteenth word.
pub const FILE_OP_VMSPLICE_OUT: u8 = 13;
