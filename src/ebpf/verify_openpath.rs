// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! The open-funnel lane's record-verification door (night-frontier-
//! Z14, the O_PATH close; the verify_rename.rs sibling shape): a
//! REAL O_PATH open of a tracked scratch must come back through the
//! probe - op=11, the scratch's own (inode, device) - before the
//! capability is claimed. The write probe's own doctrine carried
//! whole: the offsets law and the BTF lane verify the PARSE, this
//! door verifies the RECORD, and a probe that cannot demonstrate
//! its own record unplants and names the capability down - never a
//! silent anchor, never an attach refusal (the additive lanes' law:
//! the core camera never depends on them).
//!
//! The scratch rides the hardened creator the write door owns
//! (verify_write.rs's atomic-mkdir + ownership-check shape): the
//! O_PATH open crosses no content path, so the door writes nothing
//! into it - the handle is the whole action.

use std::ffi::CString;
use std::time::{Duration, Instant};

use super::events::{FILE_OP_OPEN_PATH, FileEvent};
use super::ringbuf::drain_file_events;
use super::tracked::{track_file, untrack_file};
use super::verify_write::create_scratch;
use crate::commands::lane::device_token_from_stat;

/// O_PATH (asm-generic/fcntl.h, the ABI's own constant - the same
/// number the probe filters on).
const O_PATH: i32 = 0x20_0000;

/// Verify the open-funnel probe's record: track the scratch, open it
/// O_PATH through openat(2) - the syscall plane the funnel serves -
/// and demand the drained ring carry the scratch's own op=11 record.
/// The retry loop is the membacked door's own shape (the ring's
/// publish and the drain race inside one event's span on the slowest
/// hosts); the deadline bounds it.
pub fn verify_openpath_probe() -> Result<(), String> {
    let (_dir, probe_path) = create_scratch()?;
    // The C seat: the scratch path as a CString the syscalls take.
    // The creator's own shape guarantees no interior NUL (its name
    // is the tool's own constant stem + a hex nonce).
    let path_c = CString::new(probe_path.as_os_str().as_encoded_bytes().to_vec())
        .map_err(|_| "the open-funnel door's scratch path carries a NUL".to_owned())?;
    // SAFETY: zeroed libc::stat is the syscall's own output shape -
    // every byte the kernel does not write stays zero, no valid
    // address is built from it.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: stat(2) reads the scratch's own (inode, device) - the
    // identity the tracked_inodes gate and the probe's s_dev walk
    // must agree on (the same converter every door rides).
    if unsafe { libc::stat(path_c.as_ptr(), &mut stat) } != 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!("the open-funnel door's stat(2) failed: {err}"));
    }
    let inode = stat.st_ino;
    let device = device_token_from_stat(stat.st_dev);
    let deadline = Instant::now() + Duration::from_millis(400);
    loop {
        track_file(inode, device)?;
        // SAFETY: openat(2) with O_PATH through libc - the syscall
        // plane's own call, AT_FDCWD the reserved constant; the
        // returned fd is checked and closed on every path (a
        // path-only fd holds no locks and no content - closing it is
        // the whole teardown).
        let fd = unsafe { libc::openat(libc::AT_FDCWD, path_c.as_ptr(), O_PATH | libc::O_CLOEXEC) };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            let _ = untrack_file(inode, device);
            break Err(format!(
                "the open-funnel door's openat(O_PATH) failed: {err}"
            ));
        }
        // SAFETY: closing the fd this door owns; a path-only fd has
        // no kernel-visible aliases.
        let _ = unsafe { libc::close(fd) };
        let drained = match drain_file_events() {
            Ok(events) => events,
            Err(error) => {
                let _ = untrack_file(inode, device);
                break Err(format!(
                    "the open-funnel verification drain failed: {error}"
                ));
            }
        };
        if drained
            .iter()
            .any(|event| openpath_record(event, inode, device))
        {
            let _ = untrack_file(inode, device);
            break Ok(());
        }
        if Instant::now() > deadline {
            let _ = untrack_file(inode, device);
            break Err(format!(
                "the probe stayed silent for its own O_PATH peek \
                 (scratch inode {inode:#x} tracked, no op={FILE_OP_OPEN_PATH} record \
                 drained) - the capability cannot demonstrate its own record"
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The record the door demands: the scratch's own identity and the
/// open-funnel op - the pure predicate, separated so the door's law
/// is pinnable without a live ring.
fn openpath_record(event: &FileEvent, inode: u64, device: u64) -> bool {
    event.inode == inode && event.device == device && event.op == FILE_OP_OPEN_PATH
}

#[cfg(test)]
#[path = "../../test/ebpf/verify_openpath_tests.rs"]
mod tests;
