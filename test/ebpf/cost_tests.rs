// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
//
//! The camera cost pins (night-frontier-Z4): the price of the
//! camera, measured from the tree's own artifacts and pinned as
//! test facts. A probe change that grows a program's instruction
//! count, or a ring resize, fails here until the table is
//! consciously re-pinned - the cost regression gate, the same shape
//! the corpus digests ride. The buyer re-derives every number with
//! one command (`readelf -SW ebpf-prebuilt/zejtron-ebpf.o`, the
//! section size divided by eight) - the table below is arithmetic,
//! not marketing.
//!
//! A NEW DIALECT of the cost table (a program added, a ring added)
//! joins by: run `cargo test camera_cost -- --nocapture` (the
//! derivation harness prints the table), update the pins and
//! docs/CAMERA-COST.md, and state the why in the commit.

use crate::ebpf::cost;

/// The pinned instruction table: one row per program section, the
/// shared helper text separate. Sorted by section name (the walker's
/// own order), frozen.
const PROGRAM_PINS: [(&str, usize); 13] = [
    // night-frontier-Z7 (D4), the conscious re-pin: the off-path
    // trio rides the same cost contract - the folio-shape dirty
    // anchor is a 4-instruction stub over the shared subprogram
    // (bpf2bpf call; the walk itself lives in the shared text), the
    // page-shape anchor reads the page.mapping hop inline, the
    // io_uring probe carries its opcode filter and request walk,
    // and the splice probe rides the sys_enter section beside the
    // write probe (the two programs share the one section, the
    // walker sums them). THE INLINE LAW (found live by the C77 root
    // leg): a bpf2bpf call into .text leaves an unresolved
    // pseudo-call at BPF_PROG_LOAD - the 5.15 runner's verifier
    // refused the splice probe with EPERM - so every walk is
    // #[inline(always)] and each program carries its own hops (the
    // folio anchor 95, the page anchor 109, the splice probe's 344
    // beside the write probe's 591 in the shared section). The rows
    // stay in the walker's own (byte-sorted) section order.
    // night-frontier-Z8 (D5), the conscious re-pin: the actor
    // identity rides EVERY record now - cgroup id (one helper call),
    // comm (one helper call), netns inode (the four-hop walk,
    // inline-always per the INLINE LAW, each probe carrying its own
    // hops). The inline-only programs each grew by their own identity
    // fill (the dirty anchor 109 -> 225, vfs_open 109 -> 225, the
    // sys_enter section 935 -> 1323 across the write and splice
    // probes, the sock probe 144 -> 261, io_uring 143 -> 261); the
    // unlink/rename pair stayed at their own stub sizes because their
    // shared publish tail lives in .text, which grew 382 -> 547 for
    // the same identity fill. The price of "who did this, and from
    // where" riding every record without a cross-lookup - and the
    // rings grew with it (the file ring doubled, the conscious
    // re-pin below).
    // night-frontier-Z9 (D6), the conscious re-pin: the memory-backed
    // rung joins the camera - ONE new program (287 instructions,
    // inline-always like every walk in this crate: the vm_fault.page
    // hop, the mapping descent, the tracked gate, the class gate, and
    // the registered-filesystem-name read through the kernel's own
    // string helper). The shared text grew 547 -> 583 because the
    // fs-name classification is shared by nothing - it is the probe's
    // own tail; the .text growth rides the string helper's call
    // framing the compiler laid down beside the identity fill. The
    // price of closing the tmpfs/ramfs/memfd residual: one probe, 287
    // instructions, zero new maps, zero new rings.
    ("kprobe/__set_page_dirty_nobuffers", 242),
    ("kprobe/fault_dirty_shared_page", 295),
    ("kprobe/filemap_dirty_folio", 226),
    ("kprobe/vfs_open", 237),
    ("kprobe/vfs_rename", 25),
    ("kprobe/vfs_unlink", 40),
    ("kprobe/vfs_writev", 231),
    // night-frontier-Z14 (the open-funnel close): the O_PATH lane's
    // one program - the return read, the fd-table descent, the
    // f_flags filter, the identity walk, the gate, and the publish,
    // every hop a per-slot read (the wall law), and the stage census
    // the silent-anchor hunt demanded (the zjw shape: a ran counter
    // and six per-stage counters, so a door that stays silent names
    // its furthest stage). 607 instructions: one program, zero new
    // maps, one stats census, zero new rings.
    ("kretprobe/do_sys_openat2", 607),
    ("tracepoint/io_uring/io_uring_submit_sqe", 271),
    ("tracepoint/raw_syscalls/sys_enter", 2624),
    ("tracepoint/sched/sched_process_exec", 12),
    ("tracepoint/sched/sched_process_exit", 75),
    ("tracepoint/sock/inet_sock_set_state", 280),
];

// night-frontier-Z11 (D8), the conscious re-pin: the unlink/rename
// stubs now read their own context slot straight from the offsets map
// and carry NO offset set at all - the 5.15 floor verifier caps a
// CALL CHAIN's combined stack, and the floor's first real attach
// refused the three by-value copies (704 bytes against the 512
// budget). The stubs ride their original stub sizes (21 -> 23 and
// 36 -> 39, one map lookup each), the shared tail owns the one set
// (583 -> 582), and the whole chain sums inside the floor's budget.
// night-frontier-Z13, the conscious re-pin: the where-did-it-go arm
// rides the record's tail - every FileEvent constructor grew its
// three extra field stores (the inline-only probes each grew 13-16),
// the shared publish tail carries the new-name walk beside the
// widened record's copy (582 -> 696), the rename stub gained its
// aggregate-pointer argument (23 -> 25), the unlink stub one slot
// read (39 -> 40). The combined rename chain's stack frame measures
// 372 bytes against the verifier's 512-byte wall (the objdump
// proof), and the file ring doubles (the ring re-pin below) so the
// held-record window GROWS under the wider record.
// night-frontier-Z13 (the wall fix), the second conscious re-pin of
// the same era: the offsets map's growth 25 -> 28 slots pushed every
// probe's CALL CHAIN past the 5.15 verifier's 512-byte wall (the
// kernel-floor lane's live refusal: inet_sock_set_state at 544 -
// the caller's by-value return buffer beside the subprog's own
// array, both grown by the 24 new bytes). The out-param law fixes
// the class at the subprog boundary: read_offset_set now writes
// through the CALLER's array (its own frame near zero), the page
// stub reads its single slot straight from the map (the D8 stub
// law's own shape), and the publish tail drops its array ENTIRELY
// (the unlink chain's second refusal at 544, the frames rounded to
// 32 bytes: every hop - identity, netns, where-did-it-go - reads
// its own slot straight from the map, the frame holding the record
// alone at 224 bytes). The whole camera nets out SMALLER: 3984 ->
// 3802 (the rows 3288 -> 3174 as the stub shapes shed their sets,
// the shared text 696 -> 628) then 3887 (the publish tail's own
// hops inlined, .text 628 -> 713) - the price of every chain
// fitting the floor verifier's wall, paid and re-paid in
// instructions rather than in refused attaches. Then
// night-frontier-Z14's first hop: the offsets map grew 28 -> 29
// slots (the open-funnel lane's f_flags member), and the write
// probe's offset-set array - the one [0u64; OFF_SLOTS] local it
// reads its hops through - grew with it: 713 -> 723, ten
// instructions of one more zero-store. No probe grew, no walk
// grew; the map's own tail grew, and the cost table says so.
// night-frontier-Z15 (the vmsplice direction-resolution close), the
// conscious re-pin: the offsets map grew 29 -> 30 slots (the f_mode
// hop the direction naming reads), every full-set walker paid the
// same one-slot zero-store (+10), and the splice probe carries the
// vmsplice arm whole (1314 -> 1912: the fd resolve, the f_mode read,
// the dispatch, and the same publish tail the splice arms ride - the
// cost bounded by the tracked_inodes gate as always). The arm's own
// shape changed the module's inlining layout: the shared text shed
// its weight into the programs that call it (723 -> 428, the inline
// law's own economics), so the whole camera nets 4504 -> 4881 - the
// price of the direction truth riding every splice-family record.
// night-frontier-Z15's out-hunt (the writev syscall-plane arm), the
// second conscious re-pin of the era: the sys_enter section carries
// the vectorized-write lane's fallback arm (1912 -> 2624, +712: the
// fd resolve, the walk, the gate, and the publish - planted ONLY
// where the record door proved the interior vfs_writev anchor
// silent, so the quiet-arm hosts pay NOTHING at runtime; the
// section is compile-time size, the rides-nowhere program costs a
// pin slot and bytes, never cycles). The whole camera: 4881 -> 5593.
const SHARED_TEXT_PIN: usize = 428;

/// The kernel-side ring contract: three bounded rings - the file
/// events ring at 1 MiB (night-frontier-Z13's conscious re-pin: the
/// record grew 72 -> 144 bytes carrying the rename destination name,
/// and the ring doubled so the held-record window GREW - 6898 records
/// at the 152-byte aya stride versus the 6553 the old 512 KiB held at
/// the 80-byte stride - the +512 KiB is the price of "where did it
/// go" riding every rename record), the sock events ring at 256 KiB
/// (kept: its filter bounds it to LISTEN/UDP-close transitions too
/// rare to need the memory), and the process exit ring at 256 KiB
/// (its record did not grow).
const RING_COUNT_PIN: usize = 3;
const RING_TOTAL_BYTES_PIN: usize = 1024 * 1024 + 256 * 1024 + 256 * 1024;

#[test]
fn the_camera_instruction_cost_is_pinned_per_program() {
    // The regression gate: the measured counts must equal the pin,
    // row for row. A probe that grew (or shrank) fails here until
    // the table is consciously re-pinned - a cost change is a
    // contract change, named in the commit.
    let cost = cost::measured().expect("the prebuilt object walks");
    assert_eq!(
        cost.programs.len(),
        PROGRAM_PINS.len(),
        "the program count moved: the cost table needs a conscious re-pin"
    );
    for (pin, measured) in PROGRAM_PINS.iter().zip(cost.programs.iter()) {
        assert_eq!(measured.section, pin.0, "the section order moved");
        assert_eq!(
            measured.instructions, pin.1,
            "the instruction count of {} moved: a cost change needs a conscious re-pin",
            pin.0
        );
    }
    assert_eq!(
        cost.shared_text_instructions, SHARED_TEXT_PIN,
        "the shared helper text moved: a cost change needs a conscious re-pin"
    );
}

#[test]
fn the_camera_total_instruction_cost_is_pinned() {
    let cost = cost::measured().expect("the prebuilt object walks");
    let total = cost.total_instructions();
    assert_eq!(
        total,
        PROGRAM_PINS.iter().map(|p| p.1).sum::<usize>() + SHARED_TEXT_PIN,
        "the walker's total disagrees with its own rows"
    );
}

#[test]
fn the_kernel_ring_contract_is_pinned_from_source() {
    // The rings ride the SOURCE, not a copy: the scan walks the BPF
    // crate for the RingBuf sites, so a resize moves the sum and
    // this pin fails until the contract is consciously re-pinned.
    let (count, total) = cost::kernel_rings_from_source().expect("the BPF sources scan");
    assert_eq!(
        count, RING_COUNT_PIN,
        "the ring count moved: the cost contract needs a conscious re-pin"
    );
    assert_eq!(
        total, RING_TOTAL_BYTES_PIN,
        "the kernel-side ring bytes moved: the cost contract needs a conscious re-pin"
    );
}

#[test]
fn the_cost_derivation_table_renders_whole() {
    // The derivation harness: prints every number the published
    // table (docs/CAMERA-COST.md) carries. Run with --nocapture.
    let cost = cost::measured().expect("the prebuilt object walks");
    let rings = cost::kernel_rings_from_source().expect("the BPF sources scan");
    let table = cost::render_table(&cost, rings);
    println!("=== the camera cost table (night-frontier-Z4) ===");
    println!("{table}");
    assert!(table.contains("programs total:"));
    assert!(table.contains("kernel-side rings: 3 rings, 1572864 bytes total"));
}
