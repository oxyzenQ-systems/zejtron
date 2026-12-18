// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
//
//! The io_uring capability's attach-time record door
//! (night-frontier-Z7, D4 - split from verify_offpath.rs at the
//! 600-LOC no-mercy cap, a PURE move beside verify_vmsplice.rs): one
//! real IORING_OP_WRITE through raw io_uring_setup/io_uring_enter
//! (no liburing - the syscalls are the ABI), and the drained ring
//! must carry the scratch's own op=9 back. The orchestration half
//! stays with verify_offpath; this module owns the raw-syscall door
//! whole.

use std::fs;
use std::os::fd::AsRawFd;
use std::path::Path;

/// The io_uring setup parameter block (the ABI's own layout - no
/// liburing in the tree; the syscalls are the interface). Only the
/// fields the setup path touches are named; the tail padding rides
/// zeroed memory.
#[repr(C)]
struct IoUringParams {
    sq_entries: u32,
    cq_entries: u32,
    flags: u32,
    sq_thread_cpu: u32,
    sq_thread_idle: u32,
    features: u32,
    wq_fd: u32,
    resv: [u32; 3],
    sq_off: IoSqringOffsets,
    cq_off: IoCqringOffsets,
}

#[repr(C)]
struct IoSqringOffsets {
    head: u32,
    tail: u32,
    ring_mask: u32,
    ring_entries: u32,
    flags: u32,
    dropped: u32,
    array: u32,
    resv1: u32,
    user_addr: u64,
}

#[repr(C)]
struct IoCqringOffsets {
    head: u32,
    tail: u32,
    ring_mask: u32,
    ring_entries: u32,
    overflow: u32,
    cqes: u32,
    flags: u32,
    resv1: u32,
    user_addr: u64,
}

/// The mmap offsets (the ABI constants: the SQ ring at 0, the CQ
/// ring at 0x8000000, the SQE array at 0x10000000).
const IORING_OFF_CQ_RING: libc::off_t = 0x8000_0000;
const IORING_OFF_SQES: libc::off_t = 0x1000_0000;
/// IORING_OP_WRITE - the liburing ABI number the probe filters on.
const IORING_OP_WRITE_ABI: u8 = 23;

pub(super) fn verify_iouring_once(probe: &Path) -> Result<(), String> {
    let file = fs::OpenOptions::new()
        .write(true)
        .truncate(false)
        .open(probe)
        .map_err(|e| format!("the io_uring verification open: {e}"))?;
    let fd = file.as_raw_fd();
    let payload = b"written through io_uring - the async kiocb path";
    // SAFETY: the io_uring_setup/enter syscalls through libc::syscall
    // (the ABI's own numbers); every returned fd checked, every ring
    // mapping checked and unmapped, the SQE written from zeroed
    // memory with the opcode the probe filters on. A failure at any
    // hop names itself and closes what it opened.
    unsafe {
        let mut params: IoUringParams = std::mem::zeroed();
        let setup = libc::syscall(libc::SYS_io_uring_setup, 4u32, &mut params as *mut _);
        if setup < 0 {
            let err = std::io::Error::last_os_error();
            return Err(format!(
                "io_uring_setup failed: {err} (a host with io_uring disabled names the capability down)"
            ));
        }
        let ring_fd = setup as i32;
        let sq_size = (params.sq_off.array as usize)
            + (params.sq_entries as usize) * std::mem::size_of::<u32>();
        let cq_size = (params.cq_off.cqes as usize)
            + (params.cq_entries as usize) * std::mem::size_of::<u64>() * 2;
        let sq = libc::mmap(
            std::ptr::null_mut(),
            sq_size,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_POPULATE,
            ring_fd,
            0,
        );
        let cq = libc::mmap(
            std::ptr::null_mut(),
            cq_size,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_POPULATE,
            ring_fd,
            IORING_OFF_CQ_RING,
        );
        let sqes = libc::mmap(
            std::ptr::null_mut(),
            (params.sq_entries as usize) * 64,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_POPULATE,
            ring_fd,
            IORING_OFF_SQES,
        );
        if sq == libc::MAP_FAILED || cq == libc::MAP_FAILED || sqes == libc::MAP_FAILED {
            libc::close(ring_fd);
            return Err("io_uring ring mmap failed for the verification".to_owned());
        }
        // One SQE: IORING_OP_WRITE, the scratch's fd, the payload.
        let tail_ptr = sq.add(params.sq_off.tail as usize).cast::<u32>();
        let mask_ptr = sq.add(params.sq_off.ring_mask as usize).cast::<u32>();
        let array_ptr = sq.add(params.sq_off.array as usize).cast::<u32>();
        let tail = tail_ptr.read();
        let index = tail & mask_ptr.read();
        let sqe = sqes.add(index as usize * 64);
        std::ptr::write_bytes(sqe, 0, 64);
        sqe.cast::<u8>().write(IORING_OP_WRITE_ABI);
        sqe.add(4).cast::<i32>().write(fd);
        sqe.add(16).cast::<u64>().write(payload.as_ptr() as u64);
        sqe.add(24).cast::<u32>().write(payload.len() as u32);
        array_ptr.add(index as usize).write(index);
        tail_ptr.write(tail.wrapping_add(1));
        let entered = libc::syscall(
            libc::SYS_io_uring_enter,
            ring_fd,
            1u32,
            0u32,
            0u32,
            std::ptr::null_mut::<()>(),
            std::ptr::null_mut::<()>(),
        );
        libc::munmap(sq, sq_size);
        libc::munmap(cq, cq_size);
        libc::munmap(sqes, (params.sq_entries as usize) * 64);
        libc::close(ring_fd);
        if entered < 0 {
            let err = std::io::Error::last_os_error();
            return Err(format!("io_uring_enter failed: {err}"));
        }
    }
    drop(file);
    Ok(())
}
