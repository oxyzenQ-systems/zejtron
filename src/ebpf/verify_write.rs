// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
//
//! The write probe's attach-time self-verification (night-improve-59):
//! the last door the silent-anchor class can never pass.
//!
//! The night this pass closed had three write-probe generations: the
//! vfs_write kprobe (dead on the -O3 distro builds that inline it
//! into the syscall stub), the stub kprobe (attachable, pinned, and
//! absolutely silent - the drop census proved the program never
//! ran, while ftrace probes at the same name and the same raw
//! kallsyms address fired beside it), and the sys_enter tracepoint
//! that finally records. Two of the three were SILENT ANCHORS - a
//! class of failure where the attach succeeds, the pins exist, and
//! no event ever lands. The offsets law (refuse without a BTF-verified
//! set) and the writev symbol law (refuse without a shape-vouched
//! symbol) never covered it: both verify the PARSE, not the RECORD.
//!
//! This module extends the doctrine to record-verify: after the
//! whole estate is planted, attach tracks a scratch file, pushes one
//! write through the probe, drains the ring, and demands the scratch's
//! own (inode, device, op) back. Found: attach proceeds. Not found:
//! the attach REFUSES - loudly, with the scratch's facts in the
//! message - and the pins come down (the caller detaches first), so
//! a probe that cannot record one byte can never claim to be live.
//!
//! The scratch rides a process-named temp directory and is removed
//! unconditionally; the tracked key is untracked on both legs of
//! every retry (the fail protocol: no window ends with a leaked
//! key). The drain consumes by contract (the ring reader's own
//! law), so each retry writes fresh bytes before draining again.

use std::fs;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::events::{FILE_OP_WRITE, FILE_OP_WRITEV};
use super::readback::{read_fd_walk_offsets, read_write_census};
use super::ringbuf::drain_file_events;
use super::tracked::{track_file, untrack_file};
use crate::commands::lane::device_token_from_stat;

/// The write probe's drop-census stage meanings (the stage numbers
/// ebpf/src/write.rs's zjw_drop carries): the kernel-side census
/// names the furthest hop the walk reached and dropped at, and this
/// table turns the number into the hop's full name - the exact step
/// a silent verification failed, never a mute refusal.
fn stage_meaning(stage: u64) -> &'static str {
    match stage {
        1 => "the offsets map was unreadable (the walk never started)",
        3 => "task->files unreadable or null",
        4 => "files->fdt unreadable or null (the fd-table indirection hop)",
        5 => "fdt->max_fds unreadable",
        6 => "fd out of the table's range (fd >= max_fds)",
        7 => "fdt->fd array pointer unreadable or null",
        8 => "fd[fd] unreadable or null (no struct file behind the descriptor)",
        9 => "file->f_inode unreadable",
        10 => "inode->i_ino unreadable",
        11 => "file->f_path.mnt unreadable",
        12 => "mnt->mnt_sb unreadable",
        13 => "sb->s_dev unreadable",
        14 => "the tracked_inodes filter missed (the walked identity did not match)",
        _ => "unnamed stage",
    }
}

/// Demand one recorded write through the freshly planted probe.
///
/// The scratch rides an OS-random name and is created by an atomic
/// `mkdir(2)` whose result is ownership-checked BEFORE any byte is
/// written (night-zen-lts-1): a pre-planted directory fails the mkdir
/// and the caller retries with a fresh name, and a directory we did
/// not create is refused outright - root never writes through a
/// predictable, attacker-shaped path. The entropy source is std's
/// `RandomState` (per-process OS-seeded SipHash keys), so the hardening
/// carries zero new dependencies, per the module's own law.
pub fn verify_write_probe() -> Result<(), String> {
    let (dir, probe) = create_scratch()?;
    let result = verify_once(&dir, &probe);
    let _ = fs::remove_dir_all(&dir);
    result
}

/// Demand one recorded vectorized write through the freshly planted
/// writev lane (night-frontier-Z15, the out-hunt close): the write
/// probe's own record-verify doctrine carried one lane over. The
/// loader runs it right after the write door passes - where the
/// interior kprobe anchor RIDES, its record comes back and the lane
/// keeps serving; where the anchor proves silent (the 7.x -O3 class:
/// BTF-present, attachable, never executed), the failure here is the
/// verdict that moves the lane to its syscall-plane arm. The scratch
/// and the fail protocol are verify_write_probe's own; the pushed
/// action is a real writev(2) - two iovecs, the syscall family the
/// op=4 record names.
pub fn verify_writev_probe() -> Result<(), String> {
    let (dir, probe) = create_scratch()?;
    let result = verify_writev_once(&dir, &probe);
    let _ = fs::remove_dir_all(&dir);
    result
}

/// Create the verification scratch: `mkdir(2)` (atomic, no
/// follow-the-symlink semantics) under a random name, retrying the
/// handful of times a collision deserves, then refusing any directory
/// whose owner is not this process's effective uid - the
/// pre-created-and-planted variant of the old predictable path is
/// dead by construction, not by hope.
pub(crate) fn create_scratch() -> Result<(PathBuf, PathBuf), String> {
    let euid = self_effective_uid()?;
    let mut last = String::new();
    for _ in 0..4 {
        let dir = std::env::temp_dir().join(format!(
            "zejtron-verify-write-{}-{:016x}",
            std::process::id(),
            scratch_nonce()
        ));
        match fs::create_dir(&dir) {
            Ok(()) => {
                let owned = fs::metadata(&dir)
                    .map_err(|e| format!("the write verification scratch: {e}"))?
                    .uid();
                if owned != euid {
                    return Err(format!(
                        "the write verification scratch {dir:?} is not owned by \
                         this process's effective uid ({owned} != {euid}) - refusing \
                         to write through a directory we did not create"
                    ));
                }
                return Ok((dir.clone(), dir.join("probe")));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last = format!("the write verification scratch {dir:?}: {e}");
            }
            Err(e) => {
                return Err(format!("the write verification scratch {dir:?}: {e}"));
            }
        }
    }
    Err(format!(
        "the write verification scratch collided {last} four times - \
         refusing to reuse an existing directory"
    ))
}

/// One u64 of OS-seeded entropy: `RandomState` seeds its SipHash keys
/// from the OS per process, so each `build_hasher().finish()` yields a
/// fresh unpredictable value with nothing beyond std.
pub(crate) fn scratch_nonce() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish()
}

/// The effective uid, read from `/proc/self/status` (the estate's
/// procfs idiom - no libc dependency; std exposes no euid getter).
/// A host where this cannot be parsed gets a refusal, never a guess.
fn self_effective_uid() -> Result<u32, String> {
    let status =
        fs::read_to_string("/proc/self/status").map_err(|e| format!("/proc/self/status: {e}"))?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let field = rest
                .split_whitespace()
                .nth(1)
                .ok_or_else(|| "Uid: line lost its effective-uid field".to_owned())?;
            return field
                .parse::<u32>()
                .map_err(|e| format!("the effective uid {field:?}: {e}"));
        }
    }
    Err("/proc/self/status carried no Uid: line".to_owned())
}

/// One verification attempt: create the scratch, track it, push
/// writes, and drain with a bounded retry (the ring delivery is
/// synchronous with the syscall - the retries only guard against a
/// host whose reader position races the very first record).
fn verify_once(dir: &Path, probe: &Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("the write verification scratch {dir:?}: {e}"))?;
    fs::write(probe, b"first").map_err(|e| format!("the write verification scratch: {e}"))?;
    let meta = fs::metadata(probe).map_err(|e| format!("the write verification scratch: {e}"))?;
    let inode = meta.ino();
    let device = device_token_from_stat(meta.dev());

    let deadline = Instant::now() + Duration::from_millis(300);
    loop {
        track_file(inode, device)?;
        push_write(probe)?;
        let drained = match drain_file_events() {
            Ok(events) => events,
            Err(e) => {
                let _ = untrack_file(inode, device);
                return Err(format!(
                    "attach refused: the write verification drain failed: {e}"
                ));
            }
        };
        if drained
            .iter()
            .any(|e| e.inode == inode && e.device == device && e.op == FILE_OP_WRITE)
        {
            let _ = untrack_file(inode, device);
            return Ok(());
        }
        if Instant::now() > deadline {
            let _ = untrack_file(inode, device);
            let census_note = match read_write_census() {
                Ok(census) if census.drops == 0 && census.walked == 0 => {
                    "no census activity at all - the probe never executed its \
                     walk for the verification write (the sys_enter anchor \
                     itself never fired)"
                        .to_owned()
                }
                Ok(census) => match census.furthest {
                    Some((stage, count)) => {
                        // The planted numbers beside the hop: the
                        // fd-walk offsets the map actually held at
                        // refusal time - a zero slot (the
                        // night-hunter-3 plant bug) is visible in the
                        // message itself, never guessed at.
                        let planted = read_fd_walk_offsets()
                            .map(|o| format!("{o:?}"))
                            .unwrap_or_else(|e| format!("unreadable: {e}"));
                        format!(
                            "{} drop(s), {} completed walk(s), furthest drop at stage {}: \
                             {} ({} drop(s) there); planted fd-walk offsets \
                             [files, fdt, max_fds, fd]: {planted}",
                            census.drops,
                            census.walked,
                            stage,
                            stage_meaning(stage),
                            count
                        )
                    }
                    None => format!(
                        "{} drop(s), {} completed walk(s), but no per-stage count \
                         survived - the stage counters were wiped mid-verify",
                        census.drops, census.walked
                    ),
                },
                Err(e) => format!("the census could not be read ({e})"),
            };
            return Err(format!(
                "attach refused: the write probe stayed silent for its own \
                 verification write (inode {inode:#x} tracked, no op={FILE_OP_WRITE} \
                 record drained; the kernel-side census: {census_note}) - a probe \
                 that cannot record a single write must not claim to be live"
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// One plain append through the probe - write(2), the syscall the
/// sys_enter anchor rides.
fn push_write(probe: &Path) -> Result<(), String> {
    let mut file = fs::OpenOptions::new()
        .append(true)
        .open(probe)
        .map_err(|e| format!("the write verification scratch: {e}"))?;
    file.write_all(b"through")
        .map_err(|e| format!("the write verification append: {e}"))?;
    Ok(())
}

/// One verification attempt for the vectorized-write lane: create the
/// scratch, track it, push a real writev(2), and drain with a bounded
/// retry - the write door's own shape, the op byte the only
/// difference (op=4, the vocabulary's vectorized word).
fn verify_writev_once(_dir: &Path, probe: &Path) -> Result<(), String> {
    fs::write(probe, b"first").map_err(|e| format!("the writev verification scratch: {e}"))?;
    let meta = fs::metadata(probe).map_err(|e| format!("the writev verification scratch: {e}"))?;
    let inode = meta.ino();
    let device = device_token_from_stat(meta.dev());

    let deadline = Instant::now() + Duration::from_millis(300);
    loop {
        track_file(inode, device)?;
        push_writev(probe)?;
        let drained = match drain_file_events() {
            Ok(events) => events,
            Err(e) => {
                let _ = untrack_file(inode, device);
                return Err(format!(
                    "attach refused: the writev verification drain failed: {e}"
                ));
            }
        };
        if drained
            .iter()
            .any(|e| e.inode == inode && e.device == device && e.op == FILE_OP_WRITEV)
        {
            let _ = untrack_file(inode, device);
            return Ok(());
        }
        if Instant::now() > deadline {
            let _ = untrack_file(inode, device);
            let census_note = match read_write_census() {
                Ok(census) if census.drops == 0 && census.walked == 0 => {
                    "no census activity at all - the lane never executed its \
                     walk for the verification writev (the anchor itself \
                     never fired)"
                        .to_owned()
                }
                Ok(census) => match census.furthest {
                    Some((stage, count)) => {
                        let planted = read_fd_walk_offsets()
                            .map(|o| format!("{o:?}"))
                            .unwrap_or_else(|e| format!("unreadable: {e}"));
                        format!(
                            "{} drop(s), {} completed walk(s), furthest drop at stage {}: \
                             {} ({} drop(s) there); planted fd-walk offsets \
                             [files, fdt, max_fds, fd]: {planted}",
                            census.drops,
                            census.walked,
                            stage,
                            stage_meaning(stage),
                            count
                        )
                    }
                    None => format!(
                        "{} drop(s), {} completed walk(s), but no per-stage count \
                         survived - the stage counters were wiped mid-verify",
                        census.drops, census.walked
                    ),
                },
                Err(e) => format!("the census could not be read ({e})"),
            };
            return Err(format!(
                "attach refused: the vectorized-write lane stayed silent for its own \
                 verification writev (inode {inode:#x} tracked, no op={FILE_OP_WRITEV} \
                 record drained; the kernel-side census: {census_note}) - a lane \
                 that cannot record a single vectorized write must not claim to be live"
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// One real vectorized append through the lane - writev(2), the
/// syscall family the op=4 record names. Two iovecs, the witness
/// battery's own shape.
fn push_writev(probe: &Path) -> Result<(), String> {
    let file = fs::OpenOptions::new()
        .append(true)
        .open(probe)
        .map_err(|e| format!("the writev verification scratch: {e}"))?;
    let d1 = b"zejtron-writev-door-one";
    let d2 = b"zejtron-writev-door-two";
    let iov = [
        libc::iovec {
            iov_base: d1.as_ptr().cast_mut().cast(),
            iov_len: d1.len(),
        },
        libc::iovec {
            iov_base: d2.as_ptr().cast_mut().cast(),
            iov_len: d2.len(),
        },
    ];
    // SAFETY: writev(2) with two iovecs over buffers this process
    // owns, on a descriptor the scratch open returned; the return is
    // the moved byte count or the named error.
    let moved = unsafe { libc::writev(file.as_raw_fd(), iov.as_ptr(), 2) };
    if moved < 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!("the writev verification writev(2) failed: {err}"));
    }
    if moved != (d1.len() + d2.len()) as libc::ssize_t {
        return Err(format!(
            "the writev verification writev(2) moved {moved} of {} bytes",
            d1.len() + d2.len()
        ));
    }
    Ok(())
}
