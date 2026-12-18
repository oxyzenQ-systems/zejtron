// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! The offsets-map writer (split from plant.rs at the 600-LOC
//! no-mercy cap, night-frontier-Z14 - a pure move, gates green in
//! between, the plant/attach.rs sibling precedent): the pinned map's
//! slot writes, by OFF_SLOT_* constant and never by array position
//! (the night-hunter-3 lesson), plus the rename arm's named-down
//! zeroing.

use aya::maps::{Array, Map, MapData};

use super::super::btf;
use super::super::btf_unlink::UnlinkLane;
use super::super::events::{
    OFF_SLOT_ADDR_SPACE_HOST, OFF_SLOT_DENTRY_D_NAME, OFF_SLOT_FILE_F_FLAGS, OFF_SLOT_FILE_F_MODE,
    OFF_SLOT_FS_TYPE_NAME, OFF_SLOT_IO_KIOCB_FILE, OFF_SLOT_NET_NS, OFF_SLOT_NS_COMMON_INUM,
    OFF_SLOT_NSPROXY_NET, OFF_SLOT_PAGE_MAPPING, OFF_SLOT_QSTR_NAME,
    OFF_SLOT_RENAMEDATA_NEW_DENTRY, OFF_SLOT_RENAMEDATA_OLD_DENTRY, OFF_SLOT_SUPER_BLOCK_S_TYPE,
    OFF_SLOT_TASK_NSPROXY, OFF_SLOT_UNLINK_DENTRY_ARG, OFF_SLOT_VM_FAULT_PAGE,
};
use super::super::{PIN_MAP_OFFSETS, btf_offpath, btf_openpath};
use crate::output::verbose::vlog;

/// Write the BTF-parsed offsets through the pin, slot by slot in the
/// events.rs order: the struct-walk slots the file probes read, from
/// the host's own BTF, plus the two anchor slots the unlink/rename
/// lane's symbol walk resolved
/// (the vfs_unlink dentry argument index and the renamedata
/// old_dentry member offset), written through the OFF_SLOT_*
/// constants so a contract drift names its slot. Every write error
/// names the slot.
pub(crate) fn write_offsets(
    offsets: &btf::ProbeOffsets,
    lane: &UnlinkLane,
    offpath: Option<&btf_offpath::OffPathOffsets>,
    iouring: Option<&btf_offpath::IouringLane>,
    identity: &btf::IdentityOffsets,
    membacked: Option<&btf_offpath::MemBackedLane>,
    openpath: Option<&btf_openpath::OpenPathLane>,
) -> Result<(), String> {
    vlog!(
        "engine",
        "writing the BTF-parsed offsets into the pinned map"
    );
    let map_data = MapData::from_pin(PIN_MAP_OFFSETS)
        .map_err(|e| format!("pinned offsets map {PIN_MAP_OFFSETS}: {e}"))?;
    let mut owned = Map::Array(map_data);
    let mut map: Array<_, u64> = Array::try_from(&mut owned)
        .map_err(|e| format!("the pinned offsets map is not an array: {e}"))?;
    // The write list IS the parsed array, slot = index: the contract
    // between btf.rs (the values, built in slot order) and events.rs
    // (the OFF_SLOT_* indices) is slot-alignment itself, so this loop
    // structurally cannot lag it (the night-hunter-3 lesson: a
    // lagging writer once left the fd-walk slots zero on every host).
    // A value the map cannot hold fails right here, by slot, never
    // silently.
    for (slot, value) in offsets.iter().enumerate() {
        map.set(slot as u32, value, 0)
            .map_err(|e| format!("offsets[{slot}] write failed: {e}"))?;
    }
    // The two anchor slots, by their own constants: the night-hunter-3
    // lesson names the failure class a lagging writer breeds, so the
    // non-contiguous tail is written by the same OFF_SLOT_* contract
    // the BPF readers use - a renumber names itself here.
    set_slot(
        &mut map,
        OFF_SLOT_UNLINK_DENTRY_ARG,
        u64::from(lane.dentry_arg),
    )?;
    set_slot(
        &mut map,
        OFF_SLOT_RENAMEDATA_OLD_DENTRY,
        lane.old_dentry_offset,
    )?;
    // The where-did-it-go walk's three slots (night-frontier-Z13), by
    // their own constants: they ride only when the lane's arm
    // verified - a host whose BTF cannot vouch the walk leaves them
    // zero, and every rename record's new_name field then rides the
    // honest named absence (the record-verify door below can also
    // zero them post-verification, by the same slots).
    if let Some(walk) = lane.new_name {
        set_slot(
            &mut map,
            OFF_SLOT_RENAMEDATA_NEW_DENTRY,
            walk.new_dentry_offset,
        )?;
        set_slot(&mut map, OFF_SLOT_DENTRY_D_NAME, walk.dentry_d_name_offset)?;
        set_slot(&mut map, OFF_SLOT_QSTR_NAME, walk.qstr_name_offset)?;
    }
    // The off-path slots (night-frontier-Z7, D4), by their own
    // constants: the dirty pair and the io_kiocb hop ride only when
    // their lanes verified - a named-down capability leaves the
    // slots zero, and its program is never attached.
    if let Some(offpath) = offpath {
        let dirty_pair = [
            (OFF_SLOT_PAGE_MAPPING, offpath.page_mapping),
            (OFF_SLOT_ADDR_SPACE_HOST, offpath.address_space_host),
        ];
        for (slot, value) in dirty_pair {
            let Some(value) = value else {
                return Err(format!(
                    "the off-path offsets parse lost the slot {slot} the anchor verified - refusing"
                ));
            };
            map.set(slot, &value, 0)
                .map_err(|e| format!("offsets[{slot}] write failed: {e}"))?;
        }
        // The vmsplice direction arm's one hop (night-frontier-Z15),
        // by its own constant: the f_mode member the direction naming
        // reads. SOFT like the parse: a host whose BTF cannot vouch
        // the member leaves the slot zero, and the arm's zero-gate
        // stands the capability down (the door names it) - the splice
        // lane itself never depends on this slot.
        if let Some(f_mode) = offpath.file_f_mode {
            set_slot(&mut map, OFF_SLOT_FILE_F_MODE, f_mode)?;
        }
    }
    if let Some(lane) = iouring {
        map.set(OFF_SLOT_IO_KIOCB_FILE, &lane.io_kiocb_file_offset, 0)
            .map_err(|e| format!("offsets[{OFF_SLOT_IO_KIOCB_FILE}] write failed: {e}"))?;
    }
    // The identity-walk slots (night-frontier-Z8, D5), by their own
    // constants: the netns chain every record rides - written
    // EXPLICITLY, never by array position (the same law the anchors
    // and the off-path hops ride; the core array ride above covers
    // slots 0..12 and must never grow into this tail). Identity is
    // CORE: the parse already refused by name at the attach boundary,
    // so these slots always carry verified values when the estate
    // plants.
    for (slot, value) in [
        (
            OFF_SLOT_TASK_NSPROXY,
            identity[btf::IDENT_SLOT_TASK_NSPROXY],
        ),
        (OFF_SLOT_NSPROXY_NET, identity[btf::IDENT_SLOT_NSPROXY_NET]),
        (OFF_SLOT_NET_NS, identity[btf::IDENT_SLOT_NET_NS]),
        (
            OFF_SLOT_NS_COMMON_INUM,
            identity[btf::IDENT_SLOT_NS_COMMON_INUM],
        ),
    ] {
        map.set(slot, &value, 0)
            .map_err(|e| format!("offsets[{slot}] write failed: {e}"))?;
    }
    // The memory-backed walk slots (night-frontier-Z9, D6), by their
    // own constants. They ride only when the ladder verified; a
    // named-down capability leaves the slots zero, and its program
    // is never attached (the io_uring lane's own shape).
    if let Some(lane) = membacked {
        for (slot, value) in [
            (OFF_SLOT_VM_FAULT_PAGE, lane.vm_fault_page_offset),
            (OFF_SLOT_SUPER_BLOCK_S_TYPE, lane.sb_type_offset),
            (OFF_SLOT_FS_TYPE_NAME, lane.fst_name_offset),
        ] {
            map.set(slot, &value, 0)
                .map_err(|e| format!("offsets[{slot}] write failed: {e}"))?;
        }
    }
    // The open-funnel lane's one hop (night-frontier-Z14), by its own
    // constant: the O_PATH filter's f_flags member. It rides only
    // when the lane verified; a named-down capability leaves the
    // slot zero (the probe's own zero-gate), and its program is
    // never attached.
    if let Some(lane) = openpath {
        set_slot(&mut map, OFF_SLOT_FILE_F_FLAGS, lane.f_flags_offset)?;
    }
    Ok(())
}

/// One offsets-map slot write, its error naming the slot - the
/// write_offsets tail's shared shape (a drift or refusal names its
/// slot, never a bare map error).
fn set_slot(map: &mut Array<&mut MapData, u64>, slot: u32, value: u64) -> Result<(), String> {
    map.set(slot, &value, 0)
        .map_err(|e| format!("offsets[{slot}] write failed: {e}"))
}

/// Zero the where-did-it-go walk's three offsets slots (night-
/// frontier-Z13): the rename record's new-name arm's NAMED-DOWN
/// shape. The record-verify door calls this when a real rename's
/// record does not carry the destination name it must - the walk
/// cannot be trusted on this host, so the slots go to zero and the
/// probe's zero-gate turns every rename record's new_name field into
/// the honest absence (the unplant_offpath_capability twin for a
/// FIELD capability: nothing to unplant, the slots themselves stand
/// down).
pub(crate) fn zero_rename_name_slots() -> Result<(), String> {
    let map_data = MapData::from_pin(PIN_MAP_OFFSETS)
        .map_err(|e| format!("pinned offsets map {PIN_MAP_OFFSETS}: {e}"))?;
    let mut owned = Map::Array(map_data);
    let mut map: Array<&mut MapData, u64> = Array::try_from(&mut owned)
        .map_err(|e| format!("the pinned offsets map is not an array: {e}"))?;
    set_slot(&mut map, OFF_SLOT_RENAMEDATA_NEW_DENTRY, 0)?;
    set_slot(&mut map, OFF_SLOT_DENTRY_D_NAME, 0)?;
    set_slot(&mut map, OFF_SLOT_QSTR_NAME, 0)
}

/// Zero the vmsplice direction arm's f_mode slot (night-frontier-
/// Z15): the direction-naming arm's NAMED-DOWN shape, the rename
/// arm's own law (zero_rename_name_slots) carried one slot over.
/// The record-verify door calls this when the probe's real vmsplice
/// records do not come back in the directions they must - the
/// direction naming cannot be trusted on this host, so the slot
/// goes to zero and the probe's zero-gate turns the arm off (the
/// unplant_offpath_capability twin for a FIELD capability: the
/// splice probe itself stays planted and serving - only the
/// direction naming stands down).
pub(crate) fn zero_vmsplice_mode_slot() -> Result<(), String> {
    let map_data = MapData::from_pin(PIN_MAP_OFFSETS)
        .map_err(|e| format!("pinned offsets map {PIN_MAP_OFFSETS}: {e}"))?;
    let mut owned = Map::Array(map_data);
    let mut map: Array<&mut MapData, u64> = Array::try_from(&mut owned)
        .map_err(|e| format!("the pinned offsets map is not an array: {e}"))?;
    set_slot(&mut map, OFF_SLOT_FILE_F_MODE, 0)
}
