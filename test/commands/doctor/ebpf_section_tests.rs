// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
//
//! doctor [eBPF] section unit pins. Lives under the single test/ tree
//! (night-improve-18, the discipline contract) and is #[path]-wired
//! from src/commands/doctor/ebpf.rs. The section's live rendering
//! probes the host; what IS pinned here is the row shape (the pure
//! renderer) and the lane rows that do not depend on host state.

use super::*;

#[test]
fn section_shape_pins_every_row() {
    let section = format_section(
        "enabled (this binary)",
        "6.1.11",
        "present (/sys/kernel/btf/vmlinux exists)",
        "none",
        "CAP_BPF + CAP_PERFMON present",
        "present (/sys/kernel/tracing)",
        "live (attached, N=5 events since 2026-10-19 03:11:22 (UTC))",
        "Lazy Camera (Kernel: recording | CLI: asleep)",
        "sched_process_exec, inet_sock_set_state, vfs_open, raw_syscalls/sys_enter",
        "/sys/fs/bpf/zejtron (present: probe_link, sock_probe_link, open_probe_link, write_probe_link, \
probe, sock_probe, open_probe, write_probe, stats, sock_events, tracked_inodes, file_events, offsets)",
        "verified (10 pins, 34 public ids)",
        "verified (0 live modules, 108 built-in, 108 sysfs entries)",
        "bpftool map dump pinned /sys/fs/bpf/zejtron/stats (one invocation per map pin; every estate map answers verbatim)",
    );
    assert_eq!(
        section,
        "\n  [eBPF]\n  \
         Feature:     enabled (this binary)\n  \
         Kernel:      6.1.11\n  \
         BTF:         present (/sys/kernel/btf/vmlinux exists)\n  \
         Lockdown:    none\n  \
         Caps:        CAP_BPF + CAP_PERFMON present\n  \
         Tracefs:     present (/sys/kernel/tracing)\n  \
         Lane:        live (attached, N=5 events since 2026-10-19 03:11:22 (UTC))\n  \
         Mode:        Lazy Camera (Kernel: recording | CLI: asleep)\n  \
         Probes:      sched_process_exec, inet_sock_set_state, vfs_open, raw_syscalls/sys_enter\n  \
         Pins:        /sys/fs/bpf/zejtron (present: probe_link, sock_probe_link, open_probe_link, \
write_probe_link, probe, sock_probe, open_probe, write_probe, stats, sock_events, tracked_inodes, \
file_events, offsets)
  ID Plane:    verified (10 pins, 34 public ids)
  Modules:     verified (0 live modules, 108 built-in, 108 sysfs entries)
  Introspect:  bpftool map dump pinned /sys/fs/bpf/zejtron/stats (one invocation per map pin; every estate map answers verbatim)"
    );
}

#[test]
fn live_section_renders_the_separated_block() {
    // The live section (host-probing) still renders the contract
    // shape: one blank line, the indented header, then exactly
    // thirteen rows, whatever the host says - a broken renderer
    // cannot hide behind host variance. The Introspect row rides
    // last (night-masterclass-elegance-1): the closing transparency
    // pointer, host-independent like the Probes row.
    let section = section();
    let lines: Vec<&str> = section.lines().collect();
    assert_eq!(
        lines.len(),
        15,
        "the section is the blank line + header + 13 rows"
    );
    assert_eq!(lines[0], "", "one blank line separates the section");
    assert_eq!(lines[1], "  [eBPF]", "the header rides the KV indent");
    for row in &lines[2..] {
        assert!(row.starts_with("  "), "every row is indented: {row}");
    }
    assert!(
        lines[7].starts_with("  Tracefs:     "),
        "the tracefs row rides between Caps and Lane: {section}"
    );
    assert!(
        lines[9].starts_with("  Mode:        Lazy Camera (Kernel: "),
        "the mode row rides between Lane and Probes: {section}"
    );
    assert!(
        lines[9].ends_with("| CLI: asleep)"),
        "the CLI half is the standing truth: {section}"
    );
    assert_eq!(
        lines[10],
        "  Probes:      sched_process_exec, inet_sock_set_state, vfs_open, raw_syscalls/sys_enter, vfs_writev, vfs_unlink, vfs_rename, sched_process_exit",
        "the probes row is the binary's contract, host-independent"
    );
    assert_eq!(
        lines[14],
        format!("  Introspect:  {}", introspect_value()),
        "the introspect row closes the section, host-independent"
    );
}

#[test]
fn introspect_value_names_the_kernel_truth_path() {
    // night-masterclass-elegance-1: the row names bpftool (the
    // auditor's own tool), the one pin directory the loader plants,
    // and a concrete map pin - the stats counter the Lane row's N=
    // reads through - so the cross-check is exact: dump the map,
    // compare the array against the row, without running zejtron
    // again. The hint is the binary's own contract: host-independent
    // (no probe rides it), plain bytes (no tier wrapper in the
    // path), and the pin path rides the PIN_MAP_STATS constant - a
    // pin-path drift fails here, not in the field.
    let value = introspect_value();
    assert!(
        value.starts_with("bpftool map dump pinned "),
        "the hint names the auditor's tool and the dump verb: {value}"
    );
    assert_eq!(
        value,
        format!(
            "bpftool map dump pinned {} (one invocation per map pin; every estate map answers verbatim)",
            crate::ebpf::PIN_MAP_STATS
        ),
        "the pin rides the constant, never a copied string"
    );
    assert!(
        crate::ebpf::PIN_MAP_STATS.starts_with(crate::ebpf::PIN_DIR),
        "the named map lives under the one pin directory"
    );
    assert!(
        !value.contains('\x1b'),
        "the hint never carries an escape byte: {value:?}"
    );
}

#[test]
fn lane_rows_for_host_independent_verdicts() {
    assert_eq!(lane_row(&LaneVerdict::Live), "live (attach available)");
    assert_eq!(
        lane_row(&LaneVerdict::Snapshot(
            "kernel 5.10.1 is below the 5.15 floor".to_owned()
        )),
        "snapshot (kernel 5.10.1 is below the 5.15 floor)"
    );
}

#[test]
fn mode_row_follows_the_verdict_and_never_claims_a_dead_camera() {
    // The doctrine's own sentence, verbatim, on the attached host -
    // and the honest negative on every other verdict: the row can
    // never say "recording" while nothing is attached.
    assert_eq!(
        mode_row(&LaneVerdict::LiveAttached),
        "Lazy Camera (Kernel: recording | CLI: asleep)"
    );
    assert_eq!(
        mode_row(&LaneVerdict::Live),
        "Lazy Camera (Kernel: not recording | CLI: asleep)"
    );
    assert_eq!(
        mode_row(&LaneVerdict::Snapshot(
            "kernel 5.10.1 is below the 5.15 floor".to_owned()
        )),
        "Lazy Camera (Kernel: not recording | CLI: asleep)"
    );
}

#[test]
fn feature_and_btf_rows_name_both_states() {
    assert_eq!(btf_row(true), "present (/sys/kernel/btf/vmlinux exists)");
    assert_eq!(btf_row(false), "absent");

    // The support is unconditional - the row is a constant.
    assert_eq!(feature_row(), "enabled (this binary)");
}

#[test]
fn pins_row_lists_every_pin_in_planting_order() {
    // The present list names the whole set from ALL_PINS - the same
    // list attach prints, the same set detach removes. On a host
    // with no pins the row says absent; the pin-name source itself
    // is what this pins (the order, the spelling).
    let names = pin_names();
    assert_eq!(
        names,
        vec![
            "probe_link",
            "sock_probe_link",
            "open_probe_link",
            "write_probe_link",
            "writev_probe_link",
            "writev_sys_probe_link",
            "unlink_probe_link",
            "rename_probe_link",
            "exit_probe_link",
            "probe",
            "sock_probe",
            "open_probe",
            "write_probe",
            "writev_probe",
            "writev_sys_probe",
            "unlink_probe",
            "rename_probe",
            "exit_probe",
            "stats",
            "sock_events",
            "proc_events",
            "tracked_inodes",
            "file_events",
            "offsets",
            "drop_census",
            "generation",
            "dirty_probe_link",
            "splice_probe_link",
            "iouring_probe_link",
            "membacked_probe_link",
            "openpath_probe_link",
            "dirty_probe",
            "splice_probe",
            "iouring_probe",
            "membacked_probe",
            "openpath_probe"
        ]
    );
}

#[test]
fn tracefs_row_names_both_states_with_their_verdicts() {
    // night-improve-61: the mount the tracepoint attaches resolve
    // through. Present names the seat; absent names the remedy
    // (a privileged attach mounts it - the ensure pair).
    assert_eq!(
        tracefs_row(ebpf::mounts::TracefsState::Mounted(
            ebpf::mounts::TRACEFS_PRIMARY
        )),
        "present (/sys/kernel/tracing)"
    );
    assert_eq!(
        tracefs_row(ebpf::mounts::TracefsState::Mounted(
            ebpf::mounts::TRACEFS_FALLBACK
        )),
        "present (/sys/kernel/debug/tracing)"
    );
    assert_eq!(
        tracefs_row(ebpf::mounts::TracefsState::Absent),
        "absent (attach mounts it under CAP_SYS_ADMIN)"
    );
}

#[test]
fn tracefs_json_fact_is_plain_bytes_in_both_states() {
    // night-lts-p0 (audit R-1): the JSON lane serializes the plain
    // fact, never the text row's painted token - on a color terminal
    // the old shape leaked the ANSI escapes into doctor --print-json's
    // tracefs field and a jq pipeline parsed invisible bytes. Pinned
    // exactly in both states, with the escape-byte law on top: the
    // fact's construction routes through no tier wrapper, so the
    // bytes stay plain whatever capability stdout carries.
    let mounted = tracefs_fact(ebpf::mounts::TracefsState::Mounted(
        ebpf::mounts::TRACEFS_PRIMARY,
    ));
    assert_eq!(mounted, "present (/sys/kernel/tracing)");
    let fallback = tracefs_fact(ebpf::mounts::TracefsState::Mounted(
        ebpf::mounts::TRACEFS_FALLBACK,
    ));
    assert_eq!(fallback, "present (/sys/kernel/debug/tracing)");
    let absent = tracefs_fact(ebpf::mounts::TracefsState::Absent);
    assert_eq!(absent, "absent (attach mounts it under CAP_SYS_ADMIN)");
    for fact in [mounted, fallback, absent] {
        assert!(
            !fact.contains('\x1b'),
            "the JSON fact never carries an escape byte: {fact:?}"
        );
    }
}

#[test]
fn tracefs_row_and_fact_speak_one_truth() {
    // night-lts-p0: both surfaces read the same plain parts, so they
    // cannot drift - the row is the fact with the token painted (the
    // test build renders Mono, the hermeticity law, so the row's
    // bytes are the fact's bytes here; on a color terminal only the
    // token gains its tiers).
    let state = ebpf::mounts::TracefsState::Mounted(ebpf::mounts::TRACEFS_PRIMARY);
    assert_eq!(tracefs_row(state), tracefs_fact(state));
    let absent = ebpf::mounts::TracefsState::Absent;
    assert_eq!(tracefs_row(absent), tracefs_fact(absent));
}
