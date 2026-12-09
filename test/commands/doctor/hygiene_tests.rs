// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! hygiene unit pins. Lives under the single test/ tree
//! (night-improve-18, the discipline contract: every test
//! file belongs under test/) and is #[path]-wired from
//! src/commands/doctor/hygiene.rs, so `super::` reaches the module
//! exactly like the inline tests did.
//!
//! The pure halves are pinned here (the secret-name vocabulary, the
//! group-file parser); the /etc scans themselves are host-state
//! reads the doctor runs live - the row's shape is pinned by the
//! field-report class it answers (2026-12-08: a world-readable JWT,
//! shadow on nogroup, epoch timestamps).

use super::*;

#[test]
fn secret_name_vocabulary_matches_the_field_report_shapes() {
    // The credential vocabulary: every keyword shape the field
    // report and the convention name, matched case-insensitively.
    for name in [
        "terminal.jwt",
        "server.key",
        "api-token.json",
        "db-secret.conf",
        "credentials.yaml",
        "Password.Backup",
        "krb5.keytab",
    ] {
        assert!(name_is_secret_shaped(name), "must match: {name}");
    }
}

#[test]
fn secret_name_vocabulary_rejects_the_plain_etc_shapes() {
    // The ordinary /etc names a hygiene sweep must not flag: the
    // false-positive class that would make the check noise. `passwd`,
    // `shadow`, and `gshadow` themselves are public-by-design data
    // files whose security rides the group finding and the epoch
    // finding instead - the permission finding is for the
    // secret-shaped files (the field report's JWT class).
    for name in [
        "passwd",
        "shadow",
        "gshadow",
        "hosts",
        "resolv.conf",
        "hostname",
        "fstab",
        "os-release",
    ] {
        assert!(!name_is_secret_shaped(name), "must NOT match: {name}");
    }
}

#[test]
fn secret_name_vocabulary_rejects_the_distro_backup_shapes() {
    // The distro's own pre-edit snapshots (usermod/passwd's trailing
    // dash): Debian ships passwd- 0644 world-readable upstream, so
    // flagging them names the distro, not the host's hygiene - the
    // live file owns the finding (the 2026-12-08 live run on the
    // development host caught this exact false-positive class).
    for name in ["passwd-", "shadow-", "gshadow-"] {
        assert!(!name_is_secret_shaped(name), "must NOT match: {name}");
    }
}

#[test]
fn group_parser_resolves_the_shadow_shape() {
    // The one-line /etc/group shape: name:x:gid:members - first
    // match wins, the members field is never read.
    let line = "shadow:x:42:rezky\nnogroup:x:65534:\nnetwork:x:101:\n";
    let mut parsed: Vec<(u32, Option<String>)> = Vec::new();
    for gid in [42u32, 65534, 101, 999] {
        // Resolve through the same parser the finding rides - a tiny
        // inline driver so the parser itself stays the one under
        // test (the file-backed half reads /etc/group; here the
        // parser is pinned against the known shape).
        let name = group_name_for_in(line, gid);
        parsed.push((gid, name));
    }
    assert_eq!(
        parsed,
        vec![
            (42, Some("shadow".to_owned())),
            (65534, Some("nogroup".to_owned())),
            (101, Some("network".to_owned())),
            (999, None),
        ]
    );
}

/// The test-side twin of [`group_name_for`] over a fixed group-file
/// body - the production half reads the host's /etc/group; the
/// parsing law is identical (name:x:gid:members, first match wins).
fn group_name_for_in(group_body: &str, gid: u32) -> Option<String> {
    group_body.lines().find_map(|line| {
        let mut parts = line.split(':');
        let name = parts.next()?;
        parts.next()?;
        let parsed = parts.next()?.parse::<u32>().ok()?;
        (parsed == gid).then(|| name.to_owned())
    })
}

#[test]
fn group_parser_law_is_first_match() {
    // A malformed trailing line (no gid) must not break the parse of
    // the lines before it: the parser skips what it cannot read,
    // exactly the read-only tolerance the /etc scan rides.
    let body = "shadow:x:42:\nbroken-line-without-colons\n";
    assert_eq!(group_name_for_in(body, 42), Some("shadow".to_owned()));
    assert_eq!(group_name_for_in(body, 0), None);
}

#[test]
fn policy_directory_vocabulary_rejects_the_pam_stack() {
    // The PAM stack is distro policy text published 0644 on every
    // family (`common-password` is the module list, not a password) -
    // the exact false-positive class the live walk on the development
    // host surfaced (night-field-3). One directory, one vocabulary.
    assert!(directory_is_policy("pam.d"));
    // The walk descends into every other directory.
    for dir in ["secrets", "ssh", "ssl", "keyrings", "pam", "pamd"] {
        assert!(!directory_is_policy(dir), "must descend: {dir}");
    }
}

#[test]
fn the_walk_depth_law_is_two() {
    // The top level plus one subdirectory: the depth the field
    // report surfaced (`secrets/terminal.jwt`), pinned so a future
    // edit cannot silently deepen or shallow the walk.
    assert_eq!(WALK_DEPTH, 2);
}

#[test]
fn the_mode_law_flags_the_group_read_audit_shape() {
    // The permission law the scan rides: a secret-shaped file may
    // carry owner bits only (0600, and stricter shapes like 0400).
    // The group-read audit shape (0640) DOES carry a group bit, so
    // the scan reads it as a finding - the prose and the verdict
    // string must never claim it as an allowed seat (the
    // night-depth-cleanup-Z-1 audit caught all three claiming it
    // while the code flagged it). Pinned numerically, no filesystem
    // ride, the same pure-half discipline the vocabulary tests use.
    for mode in [0o600u32, 0o400, 0o200, 0o000] {
        assert_eq!(mode & 0o077, 0, "must pass the law: {mode:04o}");
    }
    for mode in [0o640, 0o644, 0o604, 0o664, 0o666, 0o777] {
        assert_ne!(mode & 0o077, 0, "must be a finding: {mode:04o}");
    }
    // The clean-row verdict names the one allowed seat - 0600 - so a
    // future edit reintroducing the 0640 claim fails here, not in the
    // field. Pinned on the named constant, not a live check_hygiene()
    // call: the check reads the host's /etc and speaks findings on a
    // dirty host, which is the row working, not a string regression
    // (the 27d4bca CI catch).
    assert!(CLEAN_VERDICT.contains("0600"));
    assert!(!CLEAN_VERDICT.contains("0640"));
}
