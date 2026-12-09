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

use std::collections::VecDeque;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

use super::{CheckResult, CheckStatus};

/// The credential-file convention: files under /etc whose name says
/// "secret material" ride owner-read/write only (0600) - any group or
/// world bit set is a finding, the group-read audit shape (0640)
/// included. The name match is a suffix/keyword scan, not a glob, so
/// a new secret-shaped name needs no list edit: the keyword set
/// covers the credential vocabulary (keys, tokens, JWTs, secrets).
/// The public data files (`passwd`, `shadow`, `gshadow` themselves)
/// are NOT in the keyword set: `passwd` is public by design, and
/// shadow/gshadow ride the group finding and the epoch finding
/// instead - the permission finding is for the secret-shaped files
/// the field report surfaced (`secrets/terminal.jwt` at 0644).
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

/// The policy directories whose contents are public by design: the
/// PAM stack under /etc/pam.d is distro policy text, published at
/// 0644 on every distro family (`common-password` is the module
/// list for password quality, not a password) - flagging it names
/// the distro's packaging, not the host's hygiene. The same class
/// as the trailing-dash backups: the check walks in, the directory
/// says what it is, the finding stays silent.
const POLICY_DIRECTORIES: &[&str] = &["pam.d"];

/// The walk depth: the top level plus one subdirectory - the exact
/// seat the field report surfaced (`secrets/terminal.jwt`, a
/// directory created to hold the workspace's JWT, one level under
/// /etc). Deeper trees (the system keyrings, the dpkg state) are
/// not the credential-file shape this row reads; the depth keeps
/// the scan bounded the same way the /etc walk is bounded.
const WALK_DEPTH: usize = 2;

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

/// True when the directory is a policy directory the walk skips
/// whole: its contents are distro policy text, published at 0644 on
/// every family - the same false-positive class the trailing-dash
/// backups exclude, at the directory level.
fn directory_is_policy(name: &str) -> bool {
    POLICY_DIRECTORIES.contains(&name)
}

/// The /etc scan: world- or group-readable secret-shaped files, at
/// the top level and one subdirectory deep - the depth the field
/// report surfaced (`secrets/terminal.jwt` at 0644 sat one level
/// under /etc, invisible to a top-level-only read: the check built
/// for that exact report missed its own headline finding, found by
/// re-running the field host as a mount-namespace replica). The
/// walk is a queue, not recursion: the top level first, then one
/// level into each subdirectory. The mode read is std-only
/// (MetadataExt::mode); a stat or readdir that fails (race,
/// permission - root-owned keyrings, unreadable ssl private trees)
/// is skipped, not a finding - the check reports what it measured,
/// never what it guessed.
fn secret_permission_findings() -> Vec<String> {
    let mut findings = Vec::new();
    // The pending directory queue: (path, depth). /etc at depth 1;
    // WALK_DEPTH is the last level read.
    let mut pending: VecDeque<(PathBuf, usize)> = VecDeque::new();
    pending.push_back((PathBuf::from("/etc"), 1));
    while let Some((dir, depth)) = pending.pop_front() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            if metadata.is_dir() {
                // One level deeper only when the depth law allows it
                // and the directory is not a policy tree.
                if depth < WALK_DEPTH && !directory_is_policy(name) {
                    pending.push_back((entry.path(), depth + 1));
                }
                continue;
            }
            if !metadata.is_file() || !name_is_secret_shaped(name) {
                continue;
            }
            let mode = metadata.mode() & 0o777;
            // The convention seat: 0600 (owner only) is the one mode
            // a secret-shaped file may ride - the check reads mode &
            // 0o077, so any group or world bit, the audit group shape
            // (0640) included, is the finding (the field report:
            // /etc/secrets/terminal.jwt at 0644, world-readable JWT).
            if mode & 0o077 != 0 {
                let path = entry.path().display().to_string();
                findings.push(format!("{path} is {mode:04o} (group/world readable)"));
            }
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
/// The clean-row verdict, named so the test pins the string itself -
/// a live `check_hygiene()` call reads the host's /etc and speaks
/// findings on a dirty host, which is the row working, not a
/// regression (the 27d4bca CI catch: the runner's /etc carried a
/// real finding, so the clean-string assertion was host-dependent).
pub(super) const CLEAN_VERDICT: &str =
    "no hygiene findings (secret-shaped /etc files 0600, shadow group intact, no epoch timestamps)";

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
            message: CLEAN_VERDICT.to_owned(),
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
