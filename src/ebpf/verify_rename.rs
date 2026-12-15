// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
//
//! The rename record's where-did-it-go arm - the attach-time record
//! verification (night-frontier-Z13, the verify_write.rs doctrine
//! carried to the destination-name field): the offsets law and the
//! BTF lane verify the PARSE; this verifies the RECORD. The three
//! slots can be vouched by BTF and still mis-walk (a member resolved
//! to a wrong-but-valid shape reads a wrong-but-valid string
//! SILENTLY - the exact class the record doors exist to kill), so a
//! real rename(2) of a tracked scratch must come back through the
//! drained ring carrying the destination's own name: op=5, the
//! scratch's (inode, device), new_name_state COMPLETE, and the
//! record's new_name equal to the destination's basename.
//!
//! THE NAMED-DOWN LAW (the off-path lanes' own): a verification
//! failure does NOT refuse the attach - the rename probe stands on
//! its old-side anchors, and the field capability stands down
//! instead: the three offsets slots are ZEROED through the pin (the
//! field capability's unplant - plant::zero_rename_name_slots, the
//! unplant_offpath_capability twin), every rename record then rides
//! the honest named absence, and the loader's verbose trace carries
//! the exact reason. What the estate never does is CLAIM the
//! where-did-it-go arm without demonstrating it - a silent or
//! guessed destination name would be the exact lie the record
//! contract refuses everywhere else.
//!
//! The scratch rides verify_write.rs's hardened creator (the atomic
//! mkdir, the ownership check, the process-random name); the key is
//! untracked on both legs of every retry, the fail protocol. A
//! rename is not idempotent (the second rename of a gone source
//! fails ENOENT), so every retry renames the file BACK - the swap
//! alternates the destination, and each drain sees a fresh, real
//! rename(2) with a fresh destination name to match.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};

use super::events::{FILE_NAME_COMPLETE, FILE_OP_RENAME};
use super::ringbuf::drain_file_events;
use super::tracked::{track_file, untrack_file};
use super::verify_write::create_scratch;
use crate::commands::lane::device_token_from_stat;

/// The whole door: track a scratch, rename it really, and demand the
/// drained record carry the destination's own name. `Err` carries
/// the named-down reason; the caller zeroes the slots and the
/// capability rides the honest absence.
pub(crate) fn verify_rename_new_name() -> Result<(), String> {
    let (dir, probe) = create_scratch()?;
    let result = rename_once(&dir, &probe);
    let _ = fs::remove_dir_all(&dir);
    result
}

/// One leg: the scratch pair's first member is tracked, renamed to
/// the second, and the drain must answer with the second member's
/// name. The retry alternates the direction (a rename is not
/// idempotent: retrying means renaming back - a fresh, real rename
/// with a fresh destination), bounded by the same 400ms budget the
/// off-path doors ride.
fn rename_once(dir: &Path, probe: &Path) -> Result<(), String> {
    let dest = dir.join("rename-verify-destination");
    let meta = fs::metadata(probe).map_err(|e| format!("the rename verification scratch: {e}"))?;
    let inode = meta.ino();
    let device = device_token_from_stat(meta.dev());
    let deadline = Instant::now() + Duration::from_millis(400);
    let mut from = probe.to_path_buf();
    let mut to = dest.clone();
    loop {
        track_file(inode, device)?;
        let rename = fs::rename(&from, &to);
        if let Err(error) = rename {
            let _ = untrack_file(inode, device);
            return Err(format!("the rename verification action failed: {error}"));
        }
        let drained = match drain_file_events() {
            Ok(events) => events,
            Err(error) => {
                let _ = untrack_file(inode, device);
                return Err(format!("the rename verification drain failed: {error}"));
            }
        };
        let expected = to
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .as_bytes();
        let found = drained.iter().any(|event| {
            event.inode == inode
                && event.device == device
                && event.op == FILE_OP_RENAME
                && event.new_name_state == FILE_NAME_COMPLETE
                && name_bytes(event) == expected
        });
        if found {
            let _ = untrack_file(inode, device);
            return Ok(());
        }
        if Instant::now() > deadline {
            let _ = untrack_file(inode, device);
            return Err(format!(
                "the rename record stayed silent for its own action \
                 (inode {inode:#x} tracked, no op=5 record carrying the \
                 destination name) - the where-did-it-go walk cannot be \
                 trusted on this host"
            ));
        }
        // The next leg renames the file back: a fresh source, a fresh
        // destination, a fresh record to match.
        std::mem::swap(&mut from, &mut to);
    }
}

/// The record's new_name bytes up to the NUL the helper's contract
/// guarantees - the comm discipline's own slice, for the compare.
fn name_bytes(event: &super::events::FileEvent) -> &[u8] {
    let end = event
        .new_name
        .iter()
        .position(|b| *b == 0)
        .unwrap_or(event.new_name.len());
    &event.new_name[..end]
}
