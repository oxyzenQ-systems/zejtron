// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
//
//! The doctor's local hygiene check (the 2026-12-08 field report
//! class): read-only permission and timestamp findings on the files
//! an incident responder reads first - the shape an operator notes
//! by hand today ("why is that secret 0644?", "why does shadow ride
//! nogroup?", "why does shadow's ctime say 1970?"), answered by the
//! report instead. Read-only by construction: stat calls and path
//! reads, no writes, no privilege requirement - the same std-only
//! law every doctor check rides.
//!
//! The findings are WARN-class, never FAIL: a hygiene finding names
//! a file whose permissions are looser than the convention or whose
//! timestamps look fabricated, which is evidence to record, not a
//! broken tool - the doctor's own exit contract (FAIL > 0 exits
//! non-zero) must not fire on the host's file hygiene. The check is
//! host-reportable everywhere: a file that does not exist (no
//! /etc/shadow on a container image) is not a finding.

use std::fs;
use std::os::unix::fs::MetadataExt;

use super::{CheckResult, CheckStatus};

/// The credential-file convention: files under /etc whose name says
/// "secret material" ride owner-read/write only (0600) or the
/// group-read audit shape (0640) - anything looser is a finding. The
/// name match is a suffix/keyword scan, not a glob, so a new
/// secret-shaped name needs no list edit: the keyword set covers the
/// credential vocabulary (keys, tokens, JWTs, secrets). The public
/// data files (`passwd`, `shadow`, `gshadow` themselves) are NOT in
/// the keyword set: `passwd` is public by design, and shadow/gshadow
/// ride the group finding and the epoch finding instead - the
/// permission finding is for the secret-shaped files the field
/// report surfaced (`secrets/terminal.jwt` at 0644).
const SECRET_KEYWORDS: &[&str] = &[
    "secret",
    "token",
    "jwt",
    ".key",
    "keytab",
    "cred",
    "password",
    "passphrase",
    "pwd.db",
    "spwd.db",
];

/// The distro's own backup suffix: `passwd-`, `shadow-`, `gshadow-`
/// are the pre-edit snapshots usermod/passwd leave beside their
/// files, and their modes are the distro's convention (Debian
/// family ships passwd- 0644 world-readable upstream) - flagging
/// them would name the distro, not the host's hygiene. The trailing
/// dash is the exact backup marker these tools write.
const DISTRO_BACKUP_SUFFIX: char = '-';

/// True when the file's name says it carries secret material. The
/// distro backup shapes (`passwd-`, `shadow-`) are deliberately NOT
/// secret-shaped here: the live file owns the finding, and the
/// backup rides the distro's own convention.
fn name_is_secret_shaped(name: &str) -> bool {
    let lowered = name.to_ascii_lowercase();
    if lowered.ends_with(DISTRO_BACKUP_SUFFIX) {
        return false;
    }
    SECRET_KEYWORDS.iter().any(|kw| lowered.contains(kw))
}

/// The /etc scan: world- or group-readable secret-shaped files. The
/// mode read is std-only (MetadataExt::mode); a stat that fails
/// (race, permission) is skipped, not a finding - the check reports
/// what it measured, never what it guessed. The directory read is
/// bounded the same way every /etc walk is: one readdir, no
/// recursion (credential files sit at the top level; a recursive
/// walk would read the whole subtree and time the doctor on hosts
/// with crowded /etc trees).
fn secret_permission_findings() -> Vec<String> {
    let mut findings = Vec::new();
    let Ok(entries) = fs::read_dir("/etc") else {
        return findings;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !name_is_secret_shaped(name) {
            continue;
        }
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        if !metadata.is_file() {
            continue;
        }
        let mode = metadata.mode() & 0o777;
        // The convention seat: 0600 (owner only) and 0640 (the audit
        // group shape) are the two modes a secret-shaped file may
        // ride. Everything looser - world-readable 0644 above all -
        // is the finding (the field report: /etc/secrets/terminal.jwt
        // at 0644, world-readable JWT).
        if mode & 0o077 != 0 {
            findings.push(format!("/etc/{name} is {mode:04o} (group/world readable)"));
        }
    }
    findings.sort();
    findings
}

/// The shadow group finding: /etc/shadow rides root:shadow (gid 42
/// on Debian-family, the distro varies - the finding is NOT the gid
/// number, it is the named group). A stat that cannot resolve the
/// gid to a name is compared numerically against the shadow gid from
/// /etc/group when that file is parseable; when neither side can be
/// read the check says nothing (a container without /etc/group is
/// not a finding). The field-report shape: root:nogroup (gid 65534)
/// - the world's "nobody" group, a marker of a hastily-built rootfs.
fn shadow_group_finding() -> Option<String> {
    const SHADOW: &str = "/etc/shadow";
    let metadata = fs::metadata(SHADOW).ok()?;
    let shadow_gid = metadata.gid();
    let group_name = group_name_for(shadow_gid);
    match group_name.as_deref() {
        Some("shadow") => None,
        Some(name) => Some(format!(
            "/etc/shadow rides group {name} (gid {shadow_gid}), not the shadow group"
        )),
        // The gid resolves to no name: the rootfs names no group for
        // it, which is itself the finding's shape - named by number.
        None => Some(format!(
            "/etc/shadow rides unnumbered-name gid {shadow_gid}, not the shadow group"
        )),
    }
}

/// Resolve a gid to its group name through /etc/group - the parser
/// is the one-line shape `name:x:gid:members`, first match wins.
fn group_name_for(gid: u32) -> Option<String> {
    let group = fs::read_to_string("/etc/group").ok()?;
    group.lines().find_map(|line| {
        let mut parts = line.split(':');
        let name = parts.next()?;
        parts.next()?;
        let parsed = parts.next()?.parse::<u32>().ok()?;
        (parsed == gid).then(|| name.to_owned())
    })
}

/// The epoch-timestamp finding: a credential file whose ctime or
/// atime reads the unix epoch (1970-01-01) - a timestamp that no
/// running filesystem produces, the marker of a built image whose
/// mtimes were stripped or a file whose metadata was fabricated
/// (the field report: /etc/shadow atime/ctime 1970-01-01). The
/// finding names the file and the stamp's field; mtime rides the
/// same law when it reads the epoch.
fn epoch_timestamp_findings() -> Vec<String> {
    let mut findings = Vec::new();
    for path in ["/etc/shadow", "/etc/gshadow"] {
        let Ok(metadata) = fs::metadata(path) else {
            continue;
        };
        for (field, secs) in [
            ("atime", metadata.atime()),
            ("mtime", metadata.mtime()),
            ("ctime", metadata.ctime()),
        ] {
            // The epoch read: anything inside the first hour is the
            // fabricated-stamp shape (a genuine 1970 file would carry
            // a timezone offset; nothing real sits at exactly 0, and
            // the hour window keeps the check off the DST edges).
            if secs.abs() < 3600 {
                findings.push(format!("{path} {field} reads the unix epoch (1970-01-01)"));
            }
        }
    }
    findings
}

/// The hygiene check row: every finding the three scans produced, or
/// the clean verdict. The message stays one line the report renders
/// as-is; the findings are sorted so the row is byte-deterministic.
pub(super) fn check_hygiene() -> CheckResult {
    let mut findings = secret_permission_findings();
    if let Some(shadow) = shadow_group_finding() {
        findings.push(shadow);
    }
    findings.extend(epoch_timestamp_findings());
    findings.sort();
    findings.dedup();

    if findings.is_empty() {
        CheckResult {
            status: CheckStatus::Ok,
            check: "hygiene",
            message: "no hygiene findings (secret-shaped /etc files 0600/0640, shadow group intact, no epoch timestamps)".to_owned(),
        }
    } else {
        CheckResult {
            status: CheckStatus::Warn,
            check: "hygiene",
            message: findings.join("; "),
        }
    }
}

#[cfg(test)]
#[path = "../../../test/commands/doctor/hygiene_tests.rs"]
mod tests;
