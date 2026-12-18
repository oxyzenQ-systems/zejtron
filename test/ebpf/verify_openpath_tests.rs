// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! The open-funnel door's predicate pins (night-frontier-Z14): the
//! record the door demands is the scratch's own identity AND the
//! open-funnel op - every other shape refused, including the
//! neighboring ops a real window could carry.

use super::super::events::{FILE_OP_OPEN, FILE_OP_OPEN_PATH, FILE_OP_WRITE, FileEvent};

fn record(op: u8, inode: u64, device: u64) -> FileEvent {
    FileEvent {
        timestamp_ns: 100,
        op,
        _pad: [0; 7],
        inode,
        device,
        pid: 1,
        _pad2: 0,
        cgroup_id: 0,
        comm: [0; 16],
        netns_inum: 0,
        _pad3: 0,
        new_name: [0; 64],
        new_name_state: 0,
        _pad4: [0; 7],
    }
}

#[test]
fn the_door_demands_the_scratch_identity_and_the_openpath_op() {
    // The one record that satisfies: same inode, same device, op=11.
    assert!(super::openpath_record(
        &record(FILE_OP_OPEN_PATH, 0x1234, 0x5678),
        0x1234,
        0x5678
    ));
    // Every neighboring shape refuses: a normal open (the vfs_open
    // probe's own truth), a write, a foreign inode, a foreign
    // device - the door must not launder another probe's record or
    // another file's identity as the capability's proof.
    assert!(!super::openpath_record(
        &record(FILE_OP_OPEN, 0x1234, 0x5678),
        0x1234,
        0x5678
    ));
    assert!(!super::openpath_record(
        &record(FILE_OP_WRITE, 0x1234, 0x5678),
        0x1234,
        0x5678
    ));
    assert!(!super::openpath_record(
        &record(FILE_OP_OPEN_PATH, 0x1235, 0x5678),
        0x1234,
        0x5678
    ));
    assert!(!super::openpath_record(
        &record(FILE_OP_OPEN_PATH, 0x1234, 0x5679),
        0x1234,
        0x5678
    ));
}
