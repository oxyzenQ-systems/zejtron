// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
//
//! loader unit pins. Lives under the single test/ tree
//! (night-improve-18, the discipline contract) and is #[path]-wired
//! from src/ebpf/loader.rs. The privileged one-shot itself (attach on
//! a live host) is exercised by the owner's live session, not by unit
//! pins - what IS pinned here is the embedded object's structural
//! truth and the contract constants the kernel side mirrors.

use super::*;
// The contract constants moved to plant.rs (night-hunter-4's pure
// move at the 600 LOC cap); the pins follow the contract, and the
// pin-path constants ride the ebpf module's one directory truth.
use crate::ebpf::plant::{
    EXIT_PROGRAM, EXIT_TRACEPOINT_CATEGORY, EXIT_TRACEPOINT_EVENT, MAP_PROC_EVENTS, MAP_STATS,
    PROGRAM, TRACEPOINT_CATEGORY, TRACEPOINT_EVENT,
};
use crate::ebpf::summary::detach_summary;
use crate::ebpf::{
    PIN_LINK, PIN_LINK_DIRTY, PIN_LINK_EXIT, PIN_LINK_IOURING, PIN_LINK_OPENPATH, PIN_LINK_WRITEV,
    PIN_MAP_PROC_EVENTS, PIN_MAP_STATS, PIN_PROG, PIN_PROG_DIRTY, PIN_PROG_EXIT, PIN_PROG_IOURING,
    PIN_PROG_OPENPATH, PIN_PROG_WRITEV,
};

// The probe-object structural pin (ELF magic, AlignedElf contract)
// moved with the object itself (night-netrunner-Z1): it lives in
// test/ebpf/camera_object_tests.rs, #[path]-wired from
// src/ebpf/camera_object.rs.

#[test]
fn contract_constants_pin_the_attach_point() {
    // The userspace constants mirror the kernel side's contracts
    // (ebpf/src/main.rs): the program symbol, the tracepoint pair,
    // the map name. Both sides keep them in lockstep.
    assert_eq!(PROGRAM, "sched_process_exec");
    assert_eq!(TRACEPOINT_CATEGORY, "sched");
    assert_eq!(TRACEPOINT_EVENT, "sched_process_exec");
    assert_eq!(MAP_STATS, "stats");
}

#[test]
fn contract_constants_pin_the_post_mortem_exit_attach_point() {
    // night-improve-47's exit probe (ebpf/src/exits.rs) carries its
    // own contract, pinned the same way: the program symbol, the
    // tracepoint pair, the ring map. The exit tracepoint exists
    // on every kernel the 5.15 floor allows.
    assert_eq!(EXIT_PROGRAM, "sched_process_exit");
    assert_eq!(EXIT_TRACEPOINT_CATEGORY, "sched");
    assert_eq!(EXIT_TRACEPOINT_EVENT, "sched_process_exit");
    assert_eq!(MAP_PROC_EVENTS, "proc_events");
}

#[test]
fn pin_paths_are_the_one_directory_contract() {
    // Every pin the loader plants lives under /sys/fs/bpf/zejtron -
    // the single directory detach removes whole.
    assert_eq!(PIN_DIR, "/sys/fs/bpf/zejtron");
    assert!(PIN_LINK.starts_with("/sys/fs/bpf/zejtron/"));
    assert!(PIN_PROG.starts_with("/sys/fs/bpf/zejtron/"));
    assert!(PIN_MAP_STATS.starts_with("/sys/fs/bpf/zejtron/"));
    assert!(PIN_LINK_EXIT.starts_with("/sys/fs/bpf/zejtron/"));
    assert!(PIN_PROG_EXIT.starts_with("/sys/fs/bpf/zejtron/"));
    assert!(PIN_MAP_PROC_EVENTS.starts_with("/sys/fs/bpf/zejtron/"));
}

// ── The quiet-by-default summary law (the verbosity masterclass) ────
//
// The default human output of the attach/detach verbs is ONE short
// line - no probe-name wall, no pin dump (the data lives behind -v).
// These guards pin the law from both directions: the default line
// stays quiet and small, and the -v branch is where the wall went.

#[test]
fn estate_counts_classify_the_whole_pin_estate() {
    // The classifier's naming contract against the real constants,
    // told once at the vocabulary ceiling: the full array classifies
    // fourteen programs, fourteen links, eight maps, and the three
    // counts cover every entry, so a future probe pair updates the
    // classification without touching this pin, and a naming drift
    // fails here instead of printing a wrong count. The array is
    // the VOCABULARY - both vectorized-write arm pairs live in it,
    // and no host ever plants more than one of them (the record
    // door decides), so the loader hands the classifier the pins
    // that exist, never the raw array.
    let (programs, links, maps) = crate::ebpf::summary::estate_counts_of(&crate::ebpf::ALL_PINS);
    assert_eq!(
        programs, 14,
        "the array classifies fourteen probe programs (the writev lane's two arm pairs both live in the vocabulary - exactly one plants per host)"
    );
    assert_eq!(links, 14, "every program rides one link pin");
    assert_eq!(maps, 8, "the estate plants eight maps");
    assert_eq!(
        programs + links + maps,
        crate::ebpf::ALL_PINS.len(),
        "every pin must classify into exactly one role"
    );
    // The planted-shape pin: the classifier speaks the pins it is
    // given, nothing else. A host where the record door moved the
    // writev lane to its syscall-plane arm (the interior pair
    // absent) and two capabilities named down (the dirty and
    // io_uring pairs absent) plants eleven pairs plus the eight
    // maps - the counts must say exactly that, never the
    // vocabulary's fourteen.
    let planted: Vec<&str> = crate::ebpf::ALL_PINS
        .iter()
        .copied()
        .filter(|pin| {
            *pin != PIN_LINK_WRITEV
                && *pin != PIN_PROG_WRITEV
                && *pin != PIN_LINK_DIRTY
                && *pin != PIN_PROG_DIRTY
                && *pin != PIN_LINK_IOURING
                && *pin != PIN_PROG_IOURING
        })
        .collect();
    let (programs, links, maps) = crate::ebpf::summary::estate_counts_of(&planted);
    assert_eq!(
        programs, 11,
        "eight core pairs plus splice, membacked, openpath"
    );
    assert_eq!(links, 11, "every planted program rides one link");
    assert_eq!(maps, 8, "the eight maps always plant");
    assert_eq!(programs + links + maps, planted.len());
}

#[test]
fn attach_success_default_is_one_quiet_line() {
    // The default success line: single-line, no probe names, no
    // pin list, no pin directory - the planted estate's shape and
    // the camera's posture, nothing else. The counts speak the pins
    // the loader passed: this fixture is a host where the writev
    // lane rides its syscall-plane arm (the interior pair absent)
    // and the open-path capability named down (its pair absent) -
    // twelve pairs and eight maps planted, and the line says
    // exactly that, never the vocabulary's fourteen.
    let planted: Vec<&str> = crate::ebpf::ALL_PINS
        .iter()
        .copied()
        .filter(|pin| {
            *pin != PIN_LINK_WRITEV
                && *pin != PIN_PROG_WRITEV
                && *pin != PIN_LINK_OPENPATH
                && *pin != PIN_PROG_OPENPATH
        })
        .collect();
    let concise = attach_success_summary(&Ok(0), "vfs_writev", true, 0b1111, &planted, false);
    assert!(
        !concise.contains('\n'),
        "default output is one line: {concise}"
    );
    assert!(
        concise.chars().count() < 160,
        "default attach output must stay one line (the quiet law's own \
         bound, widened consciously for the off-path capability label), \
         got {}: {concise}",
        concise.chars().count()
    );
    assert!(!concise.contains("sched_process_exec"));
    assert!(!concise.contains("vfs_"), "no probe names: {concise}");
    assert!(!concise.contains("sys_enter"));
    assert!(!concise.contains("inet_sock"));
    assert!(!concise.contains("probe_link"), "no pin list: {concise}");
    assert!(!concise.contains(PIN_DIR), "no pin directory: {concise}");
    assert!(!concise.contains("BTF"), "no BTF detail: {concise}");
    // The shape it DOES carry: the planted counts and the camera
    // posture.
    assert!(concise.contains("12 programs"));
    assert!(concise.contains("12 links"));
    assert!(concise.contains("8 maps"));
    assert!(concise.contains("probes attached successfully"));
    // The off-path truth rides the quiet line (night-frontier-Z7,
    // D4; the memory-backed rung joins at night-frontier-Z9, D6):
    // the capability set named, never claimed silently.
    assert!(concise.contains("off-path truth: mmap-dirty+splice+io_uring+memory-backed"));
    assert!(concise.contains("Lazy Camera is now recording"));
    // The named-down honesty pin: two more capabilities down (the
    // dirty and io_uring pairs gone with them) and the line shrinks
    // with the estate - it must never claim the pairs that never
    // planted. This is the recorded example host the README and
    // USAGE quote: splice and memory-backed riding, ten pairs,
    // twenty-eight pins.
    let named_down: Vec<&str> = planted
        .iter()
        .copied()
        .filter(|pin| {
            *pin != PIN_LINK_DIRTY
                && *pin != PIN_PROG_DIRTY
                && *pin != PIN_LINK_IOURING
                && *pin != PIN_PROG_IOURING
        })
        .collect();
    let down = attach_success_summary(
        &Ok(0),
        "vfs_writev",
        true,
        crate::ebpf::estate::OFFPATH_BIT_SPLICE | crate::ebpf::estate::OFFPATH_BIT_MEMBACKED,
        &named_down,
        false,
    );
    assert!(
        down.contains("10 programs"),
        "the line speaks the planted set: {down}"
    );
    assert!(down.contains("10 links"));
    assert!(down.contains("8 maps"));
    assert!(down.contains("off-path truth: splice+memory-backed"));
    assert!(
        !down.contains("12 programs"),
        "the line must not claim absent pairs: {down}"
    );
}

#[test]
fn attach_verbose_names_the_syscall_plane_arm_when_it_rides() {
    // The writev lane's arm is per-host (night-frontier-Z15): where
    // the interior kprobe proved silent, the summary names the
    // syscall-plane arm AND the silence verdict - a camera that
    // changed arms without saying so would be the silent-drift
    // class. The fixture's present set carries the syscall-plane
    // pair and not the interior pair, the shape the door leaves on
    // such a host.
    let planted: Vec<&str> = crate::ebpf::ALL_PINS
        .iter()
        .copied()
        .filter(|pin| *pin != PIN_LINK_WRITEV && *pin != PIN_PROG_WRITEV)
        .collect();
    let verbose = attach_success_summary(&Ok(0), "vfs_writev", true, 0b1111, &planted, true);
    assert!(verbose.contains("syscall-plane arm"));
    assert!(verbose.contains("the interior anchor was silent"));
    assert!(verbose.contains("writev_sys_probe"));
    assert!(verbose.contains("vfs_writev"));
}

#[test]
fn attach_verbose_carries_the_probe_and_pin_details() {
    // -v is where the wall lives: the probe names, the BTF
    // verification claims, the counter read, and the whole pin
    // list, multi-line - strictly more than the quiet line. The
    // pin list's membership is the PRESENT set's exact truth (the
    // night-depth-cleanup-Z-3 law): token equality, so the
    // substring shadow ("writev_probe" hiding inside
    // "writev_sys_probe") cannot pass for a name.
    let planted: Vec<&str> = crate::ebpf::ALL_PINS
        .iter()
        .copied()
        .filter(|pin| {
            *pin != PIN_LINK_WRITEV
                && *pin != PIN_PROG_WRITEV
                && *pin != PIN_LINK_OPENPATH
                && *pin != PIN_PROG_OPENPATH
        })
        .collect();
    let concise = attach_success_summary(&Ok(0), "vfs_writev", true, 0b1111, &planted, false);
    let verbose = attach_success_summary(&Ok(0), "vfs_writev", true, 0b1111, &planted, true);
    assert!(verbose.contains("sched_process_exec"));
    assert!(verbose.contains("vfs_writev"));
    assert!(verbose.contains("vfs_open"));
    assert!(verbose.contains("vfs_unlink"));
    assert!(verbose.contains("vfs_rename"));
    assert!(verbose.contains("sys_enter"));
    assert!(verbose.contains("offsets verified from this host's BTF"));
    assert!(verbose.contains("pins:"));
    assert!(verbose.contains(PIN_DIR));
    assert!(verbose.contains("events since attach: N=0"));
    // The off-path truth label rides EVERY shape (night-frontier-Z14,
    // the hunt-report law): a verbose wall that dropped the capability
    // set would leave the lanes' label gates blind exactly when -v
    // runs - the attach's honesty contract is not a quiet-shape
    // detail.
    assert!(verbose.contains("off-path truth: mmap-dirty+splice+io_uring+memory-backed"));
    assert!(verbose.contains('\n'), "the verbose report is multi-line");
    assert!(verbose.chars().count() > concise.chars().count());
    // The wall names exactly the pins that planted: the base names
    // of the passed set, as a set - an absent arm or a named-down
    // pair must NOT appear (the never-claim-what-did-not-plant
    // law).
    let base_names = |pins: &[&str]| -> Vec<String> {
        pins.iter()
            .map(|pin| {
                std::path::Path::new(pin)
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or(pin)
                    .to_owned()
            })
            .collect()
    };
    let pin_wall_tokens = |wall: &str| -> Vec<String> {
        let tail = wall
            .split("pins: ")
            .nth(1)
            .expect("the verbose wall carries a pin list");
        let list = tail
            .strip_prefix(format!("{PIN_DIR} (").as_str())
            .and_then(|list| list.strip_suffix(')'))
            .expect("the pin list names the pin directory then the pins");
        list.split(", ").map(str::to_owned).collect()
    };
    let mut named = pin_wall_tokens(&verbose);
    let mut expected = base_names(&planted);
    named.sort();
    expected.sort();
    assert_eq!(
        named, expected,
        "the wall names exactly the planted pins, never the absent arm or the named-down pair"
    );
    // The vocabulary pass (the re-hardcode outlaw, heir to the
    // night-depth-cleanup-Z-3 loop): hand the wall the whole array
    // and every base name appears - a pin that lands without a wall
    // slot fails here the moment it lands.
    let full = attach_success_summary(
        &Ok(0),
        "vfs_writev",
        false,
        0b1111,
        &crate::ebpf::ALL_PINS,
        true,
    );
    let mut named = pin_wall_tokens(&full);
    let mut expected = base_names(&crate::ebpf::ALL_PINS);
    named.sort();
    expected.sort();
    assert_eq!(
        named, expected,
        "every vocabulary pin is nameable when present (the re-hardcode outlaw)"
    );
}

#[test]
fn attach_already_default_is_quiet_and_verbose_names_the_pointer() {
    // The idempotent re-attach: default stays one quiet line with
    // the live counter; -v keeps the full shape with the detach
    // pointer.
    let concise = attach_already_summary(&Ok(7), false);
    assert!(
        !concise.contains('\n'),
        "default output is one line: {concise}"
    );
    assert!(
        concise.chars().count() < 100,
        "default already-attached output must stay under 100 chars: {concise}"
    );
    assert!(!concise.contains(PIN_DIR));
    assert!(concise.contains("already attached"));
    assert!(concise.contains("events since attach: N=7"));
    let verbose = attach_already_summary(&Ok(7), true);
    assert!(verbose.contains("doctor --detach"));
    assert!(verbose.contains("the core pins are present"));
    assert!(verbose.chars().count() > concise.chars().count());
}

#[test]
fn attach_counter_unreadable_stays_honest_in_both_lanes() {
    // A counter readback failure never fabricates a number: the
    // default line says unreadable (short), the verbose line keeps
    // the exact error.
    let err = Err("no such map".to_owned());
    let concise = attach_already_summary(&err, false);
    assert!(concise.contains("counter unreadable"), "{concise}");
    assert!(!concise.contains("N="), "no fabricated count: {concise}");
    let verbose = attach_already_summary(&err, true);
    assert!(verbose.contains("counter unreadable (no such map)"));
}

#[test]
fn detach_default_is_one_quiet_line() {
    // The default detach line: the task's masterclass shape, no pin
    // directory path, one line. The swept note rides only when the
    // sledgehammer actually swept something.
    let concise = detach_summary(18, 0, false);
    assert_eq!(concise, "eBPF probes detached (18 pins removed).");
    assert!(
        concise.chars().count() < 100,
        "default detach output must stay under 100 chars: {concise}"
    );
    assert!(!concise.contains(PIN_DIR));
    let swept = detach_summary(18, 2, false);
    assert!(swept.contains("2 foreign entries swept"), "{swept}");
    assert!(!swept.contains('\n'));
    let verbose = detach_summary(18, 0, true);
    assert!(verbose.contains("unpinned 18 pin(s)"));
    assert!(verbose.contains(PIN_DIR));
    assert!(verbose.chars().count() > concise.chars().count());
}

// The camera anchor gate's pins moved with the concern itself
// (night-netrunner-Z1): the embedded object, the gate, and the
// alignment preflight live in test/ebpf/camera_object_tests.rs,
// #[path]-wired from src/ebpf/camera_object.rs - the pure move the
// 600-LOC cap owns.
