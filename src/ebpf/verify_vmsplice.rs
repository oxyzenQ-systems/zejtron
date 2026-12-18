// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
//
//! The vmsplice direction arm's attach-time record door
//! (night-frontier-Z15, split from verify_offpath.rs at the 600-LOC
//! no-mercy cap - a PURE move, the loader/lanes.rs sibling
//! precedent): the direction-resolution close's own proof. The
//! orchestration half (which doors run, what the mask claims) stays
//! with verify_offpath; this module owns the pipe door whole - the
//! tracked pipe, the two real vmsplice arms, the drain that must
//! carry BOTH directions back.

use std::time::{Duration, Instant};

use super::events::{FILE_OP_VMSPLICE_IN, FILE_OP_VMSPLICE_OUT};
use super::ringbuf::drain_file_events;
use super::tracked::{track_file, untrack_file};
use crate::commands::lane::device_token_from_stat;

/// The vmsplice door: a real pipe tracked by its own (inode, device)
/// (the same identity stat of the pipe fd reports - the pipefs
/// superblock's token, the same converter every lane rides), a real
/// user-memory-to-pipe vmsplice (the write-mode arm, op=12), and a
/// real pipe-to-user vmsplice over the bytes the first arm pinned
/// (the read-mode arm, op=13). BOTH directions must come back: the
/// direction naming is the capability, and one direction without the
/// other is half a proof - the guess class. The memfd door's own
/// fail protocol: the pipe's key untracks on every leg of every
/// retry, the fds close on every exit, the deadline bounds the
/// wait.
pub(super) fn verify_vmsplice_capability() -> Result<(), String> {
    let mut pipe_fds = [0i32; 2];
    // SAFETY: pipe(2) through libc, both fds checked and closed on
    // every exit path.
    unsafe {
        if libc::pipe(pipe_fds.as_mut_ptr()) != 0 {
            let err = std::io::Error::last_os_error();
            return Err(format!(
                "pipe(2) failed for the vmsplice verification: {err}"
            ));
        }
    }
    let (pipe_rd, pipe_wr) = (pipe_fds[0], pipe_fds[1]);
    // SAFETY: zeroed libc::stat is the syscall's own output shape -
    // no valid address is built from the untouched bytes.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fstat(2) reads the pipe's own (inode, device) - one
    // pipefs inode serves both ends, so one track covers both arms.
    if unsafe { libc::fstat(pipe_wr, &mut stat) } != 0 {
        let err = std::io::Error::last_os_error();
        // SAFETY: closing the fds this door owns is the fail protocol.
        let _ = unsafe { libc::close(pipe_rd) };
        // SAFETY: the same fail-protocol close, the second fd of the
        // pair this door owns.
        let _ = unsafe { libc::close(pipe_wr) };
        return Err(format!(
            "the vmsplice verification pipe fstat failed: {err}"
        ));
    }
    let inode = stat.st_ino;
    let device = device_token_from_stat(stat.st_dev);
    // The payload arm A pins INTO the pipe, and arm B's receive
    // buffer. Sized well under the pipe's default capacity so one
    // arm-A fill leaves room to drain.
    const PAYLOAD: &[u8] = b"vmsplice both directions - the door's own bytes";
    let mut sink = [0u8; PAYLOAD.len()];
    let deadline = Instant::now() + Duration::from_millis(400);
    let result = loop {
        if let Err(error) = track_file(inode, device) {
            break Err(format!("the vmsplice verification track failed: {error}"));
        }
        let push = vmsplice_action(pipe_wr, pipe_rd, PAYLOAD, &mut sink);
        if let Err(error) = push {
            let _ = untrack_file(inode, device);
            break Err(format!("the vmsplice action failed: {error}"));
        }
        let drained = match drain_file_events() {
            Ok(events) => events,
            Err(error) => {
                let _ = untrack_file(inode, device);
                break Err(format!("the vmsplice verification drain failed: {error}"));
            }
        };
        let saw_in = drained.iter().any(|event| {
            event.inode == inode && event.device == device && event.op == FILE_OP_VMSPLICE_IN
        });
        let saw_out = drained.iter().any(|event| {
            event.inode == inode && event.device == device && event.op == FILE_OP_VMSPLICE_OUT
        });
        if saw_in && saw_out {
            let _ = untrack_file(inode, device);
            break Ok(());
        }
        if Instant::now() > deadline {
            let _ = untrack_file(inode, device);
            break Err(format!(
                "the probe stayed silent for its own vmsplice action \
                 (pipe inode {inode:#x} tracked, direction records \
                 op={FILE_OP_VMSPLICE_IN}: {}, op={FILE_OP_VMSPLICE_OUT}: {}) - \
                 the capability cannot demonstrate both directions",
                saw_in, saw_out
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    // SAFETY: both fds belong to this door; closed exactly once on
    // the single exit path.
    let _ = unsafe { libc::close(pipe_rd) };
    // SAFETY: the second fd of the pair, the same single exit path.
    let _ = unsafe { libc::close(pipe_wr) };
    result
}

/// The two real vmsplice arms, fired per attempt: user memory INTO
/// the pipe's write end (the kernel's FMODE_WRITE dispatch -
/// vmsplice_to_pipe), then the pipe's content OUT its read end into
/// the sink buffer (the read-only dispatch - vmsplice_to_user).
/// Every return is checked; a failure names itself.
fn vmsplice_action(
    pipe_wr: i32,
    pipe_rd: i32,
    payload: &[u8],
    sink: &mut [u8],
) -> Result<(), String> {
    let source = libc::iovec {
        iov_base: payload.as_ptr().cast_mut().cast(),
        iov_len: payload.len(),
    };
    // SAFETY: vmsplice(2) with one iovec over a buffer this process
    // owns; the fd is the pipe's write end (the FMODE_WRITE arm the
    // probe names op=12). flags 0 - no gift, no nonblock: the plain
    // dispatch both arms of the door prove.
    let pinned = unsafe { libc::vmsplice(pipe_wr, &source, 1, 0) };
    if pinned < 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!("vmsplice(2) into the pipe failed: {err}"));
    }
    let sink_iov = libc::iovec {
        iov_base: sink.as_mut_ptr().cast(),
        iov_len: sink.len(),
    };
    // SAFETY: vmsplice(2) draining the pipe's read end into the sink
    // buffer this process owns - the read-only dispatch the probe
    // names op=13. The drain leaves the pipe empty for the next
    // retry leg's arm A.
    let moved = unsafe { libc::vmsplice(pipe_rd, &sink_iov, 1, 0) };
    if moved < 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!("vmsplice(2) out of the pipe failed: {err}"));
    }
    Ok(())
}
