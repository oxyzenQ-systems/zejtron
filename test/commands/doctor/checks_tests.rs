// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! checks unit pins. Lives under the single test/ tree
//! (night-improve-18, the discipline contract: every test
//! file belongs under test/) and is #[path]-wired from
//! src/commands/doctor/checks.rs, so `super::` reaches the module exactly like the
//! inline tests did.

use super::*;
use crate::test_tempdir::TempDir;

#[test]
fn missing_systemctl_is_warn_not_fail() {
    let check = check_systemctl("zejtron-missing-systemctl-test-command");

    assert_eq!(check.status, CheckStatus::Warn);
    assert_eq!(check.check, "systemctl");
}

#[test]
fn missing_journalctl_is_warn_not_fail() {
    let check = check_journalctl("zejtron-missing-journalctl-test-command");

    assert_eq!(check.status, CheckStatus::Warn);
    assert_eq!(check.check, "journalctl");
}

#[test]
fn procfs_missing_is_fail() {
    let directory = TempDir::new().unwrap();
    let check = check_procfs(&directory.path().join("missing-proc"));

    assert_eq!(check.status, CheckStatus::Fail);
    assert_eq!(check.check, "procfs");
}

#[test]
fn proc_net_parse_count_formatting() {
    let directory = TempDir::new().unwrap();
    fs::write(
        directory.path().join("tcp"),
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 46743 2 0000000000000000 100 0 0 10 0\n",
    )
    .unwrap();

    let check = check_proc_net(directory.path());

    assert_eq!(check.status, CheckStatus::Warn);
    assert_eq!(check.check, "proc_net");
    assert!(check.message.contains("1 socket parsed"));
}

#[test]
fn proc_net_idle_netns_is_ok_not_fail() {
    let directory = TempDir::new().unwrap();
    // The Container E2E shape: every net file readable, zero socket
    // rows (a fresh netns). The surface works; the verdict is OK.
    let header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
    for name in ["tcp", "udp", "tcp6", "udp6"] {
        fs::write(directory.path().join(name), header).unwrap();
    }

    let check = check_proc_net(directory.path());

    assert_eq!(check.status, CheckStatus::Ok);
    assert_eq!(check.check, "proc_net");
    assert!(check.message.contains("0 sockets parsed"));
}

#[test]
fn proc_net_no_readable_file_is_fail() {
    let directory = TempDir::new().unwrap();
    // The broken-procfs shape: not one /proc/net file readable.
    let check = check_proc_net(directory.path());

    assert_eq!(check.status, CheckStatus::Fail);
    assert_eq!(check.check, "proc_net");
}

#[test]
fn container_init_vocabulary_recognizes_the_field_report_class() {
    // The 2026-12-08 field report: catatonit at PID 1, a /k8s.io/
    // cgroup path, and no .dockerenv/.containerenv - the shape the
    // old marker list classified "bare-metal or VM". Every runtime
    // init in the vocabulary must match its sched first line (the
    // kernel's "name (pid, #threads: N)" shape).
    for (name, init) in [
        ("catatonit (1, #threads: 1)", Some("catatonit")),
        ("tini (195, #threads: 1)", Some("tini")),
        ("dumb-init (1, #threads: 1)", Some("dumb-init")),
        ("s6-svscan (1, #threads: 3)", Some("s6-svscan")),
        ("conmon (100, #threads: 1)", Some("conmon")),
        ("CATATONIT (1, #threads: 1)", Some("catatonit")),
    ] {
        assert_eq!(pid1_is_container_init(name), init, "sched line: {name}");
    }
}

#[test]
fn container_init_vocabulary_rejects_host_shapes() {
    // The host shapes that must never match: the systemd/init family
    // and an arbitrary non-init entrypoint name (the corroboration
    // rule - an unknown name is evidence only when a marker already
    // fired, never on its own).
    for name in [
        "systemd (1, #threads: 1)",
        "init (1, #threads: 1)",
        "my-entrypoint (1, #threads: 1)",
        "",
    ] {
        assert_eq!(
            pid1_is_container_init(name),
            None,
            "sched line must not match: {name}"
        );
    }
}

#[test]
fn container_cgroup_vocabulary_covers_the_field_report_path() {
    // The k8s.io/ containerd CRI shape (the field report host) and
    // the other runtime fragments the historic /docker/, /kubepods/,
    // and /lxc/ set missed.
    for cg_line in [
        "11:name=systemd:/k8s.io/c-6b180609-1463cd94",
        "0::/docker/abc123",
        "0::/libpod/abc123",
        "12:pids:/kubepods/podabc",
        "1:name=systemd:/lxc/container-0",
    ] {
        assert!(
            CONTAINER_CGROUPS.iter().any(|frag| cg_line.contains(frag)),
            "cgroup line must match a fragment: {cg_line}"
        );
    }
    // A plain systemd host cgroup stays unrecognized.
    assert!(
        !CONTAINER_CGROUPS
            .iter()
            .any(|frag| "0::/system.slice/sshd.service".contains(frag))
    );
}
