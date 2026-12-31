// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Shared process-context helper - the single source of truth for
//! investigator-grade process introspection.
//!
//! The inventory below is exactly what the binary calls; the
//! night-total-lts-3 audit removed the unwired remainder (the
//! ProcessContext builder, the parent-chain walker, and their private
//! status-field parsers) that a former blanket dead-code allowance
//! kept hidden: the feature freeze leaves no "upcoming depth upgrade"
//! for unwired helpers to be a foundation for, and every retired
//! surface's helpers went with it. The `commands/` modules own their
//! status parsing today; anything a second consumer needs graduates
//! into this module at that moment, not before.

pub mod pacman;
pub mod pathguard;
use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::Path;

/// The one `/etc/passwd` reader: uid -> username, built once per
/// invocation and shared by every consumer that renders an owner.
/// The night-total-lts-3 dedupe collapsed four parsers into this one
/// (touch's map builder, system's per-call lookup_username, and the
/// per-call resolve_username twins in holds and port) - and the hot
/// one, `recent`, had been re-reading and re-parsing the file once
/// PER ROW of its output.
pub fn passwd_users() -> io::Result<HashMap<u32, String>> {
    parse_passwd_users(&fs::read_to_string("/etc/passwd")?)
}

/// The pure parser behind [`passwd_users`]: passwd format
/// `name:password:uid:gid:gecos:home:shell`, empty names and
/// unparsable uids skipped.
pub fn parse_passwd_users(contents: &str) -> io::Result<HashMap<u32, String>> {
    let mut users = HashMap::new();
    for line in contents.lines() {
        let mut fields = line.split(':');
        let Some(name) = fields.next().filter(|name| !name.is_empty()) else {
            continue;
        };
        fields.next();
        let Some(uid) = fields.next().and_then(|uid| uid.parse::<u32>().ok()) else {
            continue;
        };
        users.insert(uid, name.to_owned());
    }
    Ok(users)
}

/// The passwd entry for a uid the status files carry as text:
/// `None` when the text is not a uid or the map has no entry - the
/// caller renders the absence, never a guess. The fd walks of holds
/// and port shared two exact copies of it beside the parsers the
/// night-total-lts-3 dedupe collapsed; it graduates into this module
/// at the second consumer (night-oQs-4).
pub fn resolve_username(uid: &str, users: &HashMap<u32, String>) -> Option<String> {
    let uid = uid.parse::<u32>().ok()?;
    users.get(&uid).cloned()
}

/// The display name for a uid: the passwd entry, or the numeric
/// string when the map has no entry (unprivileged container, foreign
/// uid) - callers degrade, never guess.
pub fn uid_to_user(uid: u32, users: &HashMap<u32, String>) -> String {
    users.get(&uid).cloned().unwrap_or_else(|| uid.to_string())
}

/// Group names by GID from one /etc/group read
/// (night-dragon-lts-1). The uid and gid namespaces are DISTINCT:
/// a gid names a group in /etc/group, not a user in /etc/passwd,
/// and the two maps only coincide where a user's primary group
/// carries its own number (root:root). Every owner row that renders
/// a group resolves through this map, never through the passwd one.
/// The pre-fix ledgers looked gids up in the uid map, so any gid
/// that numerically collided with a differently-named uid rendered
/// that USER's name as the group (the classic 100 = first user vs
/// gid 100 = "users" on Arch-style hosts).
pub fn group_users() -> io::Result<HashMap<u32, String>> {
    parse_group_users(&fs::read_to_string("/etc/group")?)
}

/// The pure parser behind [`group_users`]: group format
/// `name:password:gid:member,list`, empty names and unparsable gids
/// skipped. Mirrors [`parse_passwd_users`] field for field.
pub fn parse_group_users(contents: &str) -> io::Result<HashMap<u32, String>> {
    let mut groups = HashMap::new();
    for line in contents.lines() {
        let mut fields = line.split(':');
        let Some(name) = fields.next().filter(|name| !name.is_empty()) else {
            continue;
        };
        fields.next();
        let Some(gid) = fields.next().and_then(|gid| gid.parse::<u32>().ok()) else {
            continue;
        };
        groups.insert(gid, name.to_owned());
    }
    Ok(groups)
}

/// The display name for a gid: the group entry, or the numeric
/// string when the map has no entry - the gid-side mirror of
/// [`uid_to_user`], callers degrade, never guess.
pub fn gid_to_group(gid: u32, groups: &HashMap<u32, String>) -> String {
    groups.get(&gid).cloned().unwrap_or_else(|| gid.to_string())
}

/// The real UID of the current process, read from /proc/self/status
/// (the Uid: row's second field is the effective uid). `None` when
/// procfs is unreadable - callers degrade, never guess.
pub fn effective_uid() -> Option<u32> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        let Some(rest) = line.strip_prefix("Uid:") else {
            continue;
        };
        let mut fields = rest.split_whitespace();
        fields.next();
        return fields.next()?.parse::<u32>().ok();
    }
    None
}

/// Root refusal wording for the surfaces where root is the hazard
/// (night-improve-16). A network fetch under sudo inherits root's
/// environment wholesale, and a filesystem write under sudo plants
/// root-owned files the invoking user cannot read back - the sibling
/// pattern from zelynic's update guard, imported verbatim: pure
/// function of the euid fact so both the decision and the wording
/// are unit-pinned (CI never runs as root, the tests still pin
/// every byte).
///
/// The audit record (night-improve-16, restated by the v80 surface
/// reduction night-improve-0 and kept true since): the fatal set is
/// exactly one surface - `--check-update`, the network fetch, whose
/// refusal this module's caller in `update` composes from
/// [`root_refusal`] + [`effective_uid`]. Every other surface in the
/// binary is read-only by construction - journalctl/package-db
/// queries only - and stays unguarded on purpose; keep this line
/// true when surfaces change.
pub fn root_refusal(euid_is_root: bool, surface: &str) -> Option<String> {
    if euid_is_root {
        Some(format!(
            "root refused - {surface}, do not use sudo\n  tip: re-run without sudo"
        ))
    } else {
        None
    }
}

/// The one `/proc/<pid>/status` field reader behind every consumer:
/// the value after `key:`, trimmed, empty refused. The
/// night-total-lts-3 dedupe collapsed three byte-identical private
/// copies (proc, holds/procfs, port/owners) into this module so the
/// status grammar has one definition and one place to harden.
///
/// The reader stays FAITHFUL on purpose: several fields are
/// multi-value lines (Uid is tab-separated), so bytes pass through
/// unmodified and every parser keeps its structure. Neutralizing
/// hostile text is the display layer's job - the free-form Name
/// field goes through [`read_status_name`], cmdlines through
/// [`sanitize_display`] inside [`read_cmdline`].
pub fn read_status_value(status: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}:");
    status
        .lines()
        .find_map(|line| line.strip_prefix(&prefix).map(str::trim))
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

/// The display-bound reader for the one status field whose value is
/// free-form hostile text: the process Name (comm). A local process
/// controls those bytes via prctl, and the Name renders on the proc
/// tree, the holds/why actor rows, and the port owner rows - so this
/// is the one field the terminal-safety neutralizer runs on at the
/// read boundary (night-total-lts-3, the CWE-150 pass).
pub fn read_status_name(status: &str) -> Option<String> {
    read_status_value(status, "Name").map(|name| sanitize_display(&name))
}

/// The process name for a pid at read time: `/proc/<pid>/status`
/// read and passed through [`read_status_name`], so a row attributed
/// at event time neutralizes hostile bytes exactly like the proc
/// tree and the owner rows do. The port lanes' two private readers
/// predated the CWE-150 pass and never rode it - a process packing
/// its comm with escape bytes rode the event rows raw (night-oQs-3,
/// the second consumer's graduation into this module). `None` when
/// the process is gone or hidden: the caller counts that toward its
/// unaccounted block.
pub fn status_name(pid: u32) -> Option<String> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    read_status_name(&status)
}

/// The inode inside a `/proc/<pid>/fd/<n>` link target of the shape
/// `socket:[<inode>]`; `None` for any other target (a pipe, an
/// anonymous inode, a real file). The fd walks of holds and port
/// share it - two exact copies that the night-total-lts-3 dedupe
/// left beside the username twins it collapsed, graduated into this
/// module at their second consumer (night-oQs-4).
pub fn parse_socket_inode(path: &Path) -> Option<u64> {
    let text = path.to_string_lossy();
    let inode = text.strip_prefix("socket:[")?.strip_suffix(']')?;
    inode.parse().ok()
}

/// The terminal-safety neutralizer for every hostile-sourced string
/// that reaches a rendered row - process names, cmdlines, audit comm
/// values, cgroup units, cwd and symlink targets, filenames from
/// trees other users write. A local process controls its own comm and
/// argv byte for byte, and an escape sequence that survives into the
/// terminal can forge the evidence stream zejtron exists to report
/// (CWE-150, the same class the update check's `tag_is_safe` already
/// refuses for the release tag).
///
/// The neutral form keeps the evidence readable: every Unicode control
/// character (C0, DEL, and the C1 range - `char::is_control`) renders
/// as its `escape_debug` form (`ESC` becomes the six printable
/// characters `\u{1b}`), so the hostile byte stays visible in the row
/// without ever reaching the terminal as a control. Honest data pays
/// one scan and comes back byte-identical.
pub fn sanitize_display(input: &str) -> String {
    // The fast path: honest text is the overwhelming common case, and
    // one `any` scan proves it without a per-char rebuild.
    if !input.chars().any(char::is_control) {
        return input.to_owned();
    }
    input
        .chars()
        .map(|c| {
            if c.is_control() {
                c.escape_debug().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// The refusal-echo cap (night-total-hardening-1): an operand echoed
/// back inside a refusal line is the user's own bytes, and a
/// pathological ask - a 100KB filename, a megabyte of digits - used
/// to ride the refusal verbatim, flooding the terminal and every CI
/// log that captured it. Refusal lines carry the operand through
/// [`sanitize_display`] and cap it at this many characters, with a
/// trailing "..." naming the cut; honest short operands come back
/// byte-identical.
pub const MAX_OPERAND_DISPLAY_CHARS: usize = 96;

/// The refusal-echo shape: [`sanitize_display`] plus the
/// [`MAX_OPERAND_DISPLAY_CHARS`] cap. The take walks chars, never
/// bytes, so a multibyte operand can never be cut mid-character.
pub fn display_operand(input: &str) -> String {
    let sanitized = sanitize_display(input);
    if sanitized.chars().count() <= MAX_OPERAND_DISPLAY_CHARS {
        return sanitized;
    }
    let mut capped: String = sanitized.chars().take(MAX_OPERAND_DISPLAY_CHARS).collect();
    capped.push_str("...");
    capped
}

/// Read `/proc/<pid>/cmdline` and split on NUL bytes into argv tokens.
/// Returns `None` if the file is unreadable or empty.
///
/// `/proc/<pid>/cmdline` is NUL-separated (not newline). An empty file
/// means the process is a kernel thread (`[kworker/...]`) — in that case
/// callers should fall back to the `Name` field from `/proc/<pid>/status`.
pub fn read_cmdline(proc_root: &Path, pid: u32) -> Option<String> {
    let path = proc_root.join(pid.to_string()).join("cmdline");
    parse_cmdline_bytes(&fs::read(&path).ok()?)
}

/// The pure parser behind [`read_cmdline`]: raw `/proc/<pid>/cmdline`
/// bytes in, argv tokens out. Split on NUL, NUL-separated (not
/// newline); an empty byte stream means the process is a kernel
/// thread and the caller falls back to the `Name` field from
/// `/proc/<pid>/status`. Separated from the filesystem read so the
/// fuzz lane drives the exact byte grammar the kernel serves
/// (night-improve-43): hostile bytes, non-UTF-8 argv, NUL edge cases,
/// all of it lands here first - and the composed result exits through
/// [`sanitize_display`] like every other hostile-sourced string.
pub fn parse_cmdline_bytes(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    // Replace trailing NULs, then split on NUL, join with space.
    let trimmed = bytes.trim_ascii_end();
    if trimmed.is_empty() {
        return None;
    }
    let mut tokens = Vec::new();
    let mut start = 0;
    for (i, &b) in trimmed.iter().enumerate() {
        if b == 0 {
            if i > start
                && let Ok(s) = std::str::from_utf8(&trimmed[start..i])
            {
                tokens.push(s.to_owned());
            }
            start = i + 1;
        }
    }
    if start < trimmed.len()
        && let Ok(s) = std::str::from_utf8(&trimmed[start..])
    {
        tokens.push(s.to_owned());
    }
    if tokens.is_empty() {
        None
    } else {
        Some(sanitize_display(&tokens.join(" ")))
    }
}

/// Extract the systemd unit name from a cgroup string.
///
/// cgroup v2 paths look like:
///   `0::/system.slice/nginx.service`
///   `0::/user.slice/user-1000.slice/user@1000.service/app.slice/dbus.service`
///   `0::/system.slice/systemd-resolved.service`
///
/// Returns the last component ending in `.service`, `.socket`, `.scope`,
/// `.mount`, `.swap`, `.timer`, or `.target`. Returns `None` when no
/// recognizable unit suffix is found (e.g., kernel threads, cgroup v1
/// legacy paths without unit names).
pub fn extract_systemd_unit(cgroup: &str) -> Option<String> {
    let suffixes = [
        ".service", ".socket", ".scope", ".mount", ".swap", ".timer", ".target",
    ];
    // Walk path components in reverse, return first match
    for component in cgroup.split('/').rev() {
        for suffix in &suffixes {
            if component.ends_with(suffix) && component.len() > suffix.len() {
                // The terminal-safety neutralizer at the exit (the
                // CWE-150 law): a delegated cgroup directory can
                // carry any byte but NUL and '/', and an escape that
                // survives into the terminal can forge the evidence
                // stream. Honest names come back byte-identical.
                return Some(sanitize_display(component));
            }
        }
    }
    None
}

/// The one `/proc/<pid>/cgroup` line discipline every enrichment
/// reader rides: read the file, take the last non-empty line (the
/// unified v2 line on a v2 host), and hand the path after the last
/// colon to the caller's extractor. ONE copy on purpose - the
/// discipline lives here and every reader below inherits it, so a
/// future line-choice decision cannot drift between readers (the
/// same drift class the ledger version pins bit in the night-lts-p1
/// wave).
fn read_last_cgroup_path(proc_root: &Path, pid: u32) -> Option<String> {
    let cgroup = fs::read_to_string(proc_root.join(pid.to_string()).join("cgroup")).ok()?;
    let last = cgroup.lines().rev().find(|l| !l.trim().is_empty())?;
    // Format: `0::/system.slice/nginx.service` - take everything
    // after the last `:`; a colon-less line rides whole.
    Some(
        last.rsplit_once(':')
            .map(|(_, p)| p)
            .unwrap_or(last)
            .to_owned(),
    )
}

/// Read `/proc/<pid>/cgroup` and extract the systemd unit name.
pub fn read_systemd_unit(proc_root: &Path, pid: u32) -> Option<String> {
    extract_systemd_unit(&read_last_cgroup_path(proc_root, pid)?)
}

/// True when the component is exactly 64 hex characters - the
/// container id shape the cgroupfs drivers use as the path component
/// itself (`/docker/<id>`, v1 and v2 alike).
fn is_container_hex_id(component: &str) -> bool {
    component.len() == 64 && component.chars().all(|c| c.is_ascii_hexdigit())
}

/// The container attribution parsed from a cgroup PATH (the pure
/// half; [`read_container_attribution`] is the /proc half): the
/// runtime word (one of the closed vocabulary the parser answers
/// with) and the container id it names, `None` when the path names
/// no container.
///
/// The signatures, walked in reverse like [`extract_systemd_unit`]
/// (the container's own scope is the last meaningful component):
/// the systemd-driver scopes (`docker-<id>.scope`,
/// `cri-containerd-<id>.scope`, `crio-<id>.scope`,
/// `libpod-<id>.scope`, the runtime named by the scope's own
/// prefix, the kubepods ancestry riding the path but never faking a
/// runtime word), the LXC payload scope (`lxc.payload.<name>.scope`,
/// where the payload NAME is the id, not a hex id), and the cgroupfs
/// driver's bare 64-hex component (`/docker/<id>`). A process on a
/// plain host cgroup (a systemd service, a login shell, a kernel
/// thread) answers `None` (the absence is the honest answer, not a
/// missed container).
pub fn extract_container_attribution(cgroup_path: &str) -> Option<(&'static str, String)> {
    for component in cgroup_path.split('/').rev() {
        // The scope forms: strip the known prefix, require the
        // `.scope` suffix, require a non-empty remainder as the id.
        for (prefix, runtime) in [
            ("docker-", "docker"),
            ("cri-containerd-", "containerd"),
            ("crio-", "cri-o"),
            ("libpod-", "podman"),
        ] {
            if let Some(id) = component
                .strip_prefix(prefix)
                .filter(|rest| rest.ends_with(".scope") && rest.len() > ".scope".len())
            {
                // The terminal-safety neutralizer at the exit (the
                // CWE-150 law): the id's bytes are cgroup-name bytes
                // a delegated creator controls, and the hex shape
                // alone does not guarantee honesty on the scope
                // forms. Honest ids come back byte-identical.
                return Some((runtime, sanitize_display(&id[..id.len() - ".scope".len()])));
            }
        }
        // The LXC payload scope: `lxc.payload.<name>.scope` - the
        // payload name rides where a hex id would, unvalidated by
        // design (an LXC container is named, not hashed) - exactly
        // the surface the neutralizer exists for.
        if let Some(name) = component
            .strip_prefix("lxc.payload.")
            .filter(|rest| rest.ends_with(".scope") && rest.len() > ".scope".len())
        {
            return Some((
                "lxc",
                sanitize_display(&name[..name.len() - ".scope".len()]),
            ));
        }
        // The cgroupfs form: the container id IS the component. The
        // 64-hex guard already pins the byte vocabulary to ASCII hex,
        // and the neutralizer keeps the law total - honest ids are
        // byte-identical, so this is a no-op on the guarded shape.
        if is_container_hex_id(component) {
            return Some(("docker", sanitize_display(component)));
        }
    }
    None
}

/// Read `/proc/<pid>/cgroup` and extract the container attribution:
/// the runtime word and the container id, `None` when the pid is
/// unreadable or its cgroup names no container. Rides the one
/// [`read_last_cgroup_path`] line discipline, like
/// [`read_systemd_unit`].
pub fn read_container_attribution(proc_root: &Path, pid: u32) -> Option<(&'static str, String)> {
    extract_container_attribution(&read_last_cgroup_path(proc_root, pid)?)
}

#[cfg(test)]
#[path = "../../test/system/system_tests.rs"]
mod tests;
