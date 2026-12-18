// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
//
//! The drain-boundary re-verification pins (night-frontier-Z1). The
//! live re-derivation (a real pinned offsets map against a real
//! /sys/kernel/btf/vmlinux) belongs to the owner's live session; the
//! host-tolerant shape is pinned by the drift law itself - the pure
//! compare, the refusal text, and the slot-name contract - driven
//! with synthetic walk tables. The IO wrappers name their stage (the
//! readback module's error-shape law); their live behavior is the
//! netrunner legs' proof, not a unit pin's.

use super::*;

/// A walk table where every slot agrees: the all-clear verdict, and
/// the base every drift test perturbs.
fn agreed() -> [u64; OFF_SLOTS as usize] {
    let mut table = [0u64; OFF_SLOTS as usize];
    for (slot, value) in table.iter_mut().enumerate() {
        // Distinct, nonzero values: a slot compare that silently
        // coerced could pass a table of zeros.
        *value = 16 + slot as u64 * 8;
    }
    table
}

#[test]
fn agreeing_tables_read_as_the_all_clear() {
    let planted = agreed();
    let derived = agreed();
    assert_eq!(drift_slot(&planted, &derived, u64::MAX), None);
}

#[test]
fn the_first_drifting_slot_is_the_named_one() {
    let planted = agreed();
    let mut derived = agreed();
    // Drift the LAST slot: the compare must still name the first
    // mismatch in order, not the deepest one, not a count.
    derived[OFF_SLOTS as usize - 1] += 1;
    assert_eq!(
        drift_slot(&planted, &derived, u64::MAX),
        Some(OFF_SLOTS as usize - 1)
    );
    // And the FIRST slot.
    let mut derived_first = agreed();
    derived_first[0] += 1;
    assert_eq!(drift_slot(&planted, &derived_first, u64::MAX), Some(0));
}

#[test]
fn every_slot_drifts_by_name() {
    // One drifting slot at a time, across the whole table: no slot is
    // exempt from the compare - the walk table is eighteen slots, and
    // a single stale one is enough to make records untrustworthy.
    let planted = agreed();
    for slot in 0..OFF_SLOTS as usize {
        let mut derived = agreed();
        derived[slot] = planted[slot] + 8;
        assert_eq!(
            drift_slot(&planted, &derived, u64::MAX),
            Some(slot),
            "slot {slot} ({}) drifted and the compare missed it",
            SLOT_NAMES[slot]
        );
    }
}

#[test]
fn every_named_down_capability_skips_when_its_bit_is_off() {
    // The named-down law (night-frontier-Z13, the C77 live catch): a
    // capability bit off means the planted zeros are the honest
    // absence, and the host's BTF may still vouch the chain - the
    // compare must SKIP those slots, never refuse the whole ring over
    // an absence the rows already name. Every capability family rides
    // this law; the where-did-it-go trio and the memory-backed trio
    // named here.
    let mask_without_rename = !super::estate::OFFPATH_BIT_RENAME_NAME;
    let mask_without_membacked = !super::estate::OFFPATH_BIT_MEMBACKED;
    let derived = agreed();
    // The where-did-it-go trio, the bit OFF: the exact shape the C77
    // seat refused (door-named-down arm, BTF still deriving values).
    let mut named_down_rename = agreed();
    named_down_rename[OFF_SLOT_RENAMEDATA_NEW_DENTRY as usize] = 0;
    named_down_rename[OFF_SLOT_DENTRY_D_NAME as usize] = 0;
    named_down_rename[OFF_SLOT_QSTR_NAME as usize] = 0;
    assert_eq!(
        drift_slot(&named_down_rename, &derived, mask_without_rename),
        None,
        "a named-down rename arm with a vouching BTF refused the drain"
    );
    // The memory-backed trio, the bit OFF.
    let mut named_down_membacked = agreed();
    named_down_membacked[OFF_SLOT_VM_FAULT_PAGE as usize] = 0;
    named_down_membacked[OFF_SLOT_SUPER_BLOCK_S_TYPE as usize] = 0;
    named_down_membacked[OFF_SLOT_FS_TYPE_NAME as usize] = 0;
    assert_eq!(
        drift_slot(&named_down_membacked, &derived, mask_without_membacked),
        None,
        "a named-down memory-backed arm with a vouching BTF refused the drain"
    );
}

#[test]
fn a_planted_rename_arm_still_refuses_when_its_chain_moves() {
    // The other direction of the same law: the bit ON claims the
    // walk, so the planted table must match the derived one - a
    // moved chain refuses by slot exactly like the core set.
    let mut planted = agreed();
    let mut derived = agreed();
    planted[OFF_SLOT_RENAMEDATA_NEW_DENTRY as usize] = 40; // the 5.15..6.8 pin
    derived[OFF_SLOT_RENAMEDATA_NEW_DENTRY as usize] = 32; // the 7.x pin
    assert_eq!(
        drift_slot(&planted, &derived, u64::MAX),
        Some(OFF_SLOT_RENAMEDATA_NEW_DENTRY as usize)
    );
    // And the off-bit skip is total, not value-sensitive: a stale
    // nonzero planted slot under an off bit is skipped with the
    // zeros (the unplant's own lane, zero_rename_name_slots, is the
    // one responsible for zeroing them - the compare's job is the
    // bit-vs-estate posture, not the unplant's bookkeeping).
    let mut planted_stale = agreed();
    planted_stale[OFF_SLOT_QSTR_NAME as usize] = 88;
    let mask_without_rename = !super::estate::OFFPATH_BIT_RENAME_NAME;
    assert_eq!(
        drift_slot(&planted_stale, &derived, mask_without_rename),
        None,
        "an off bit skips its slots entirely - the zero-vs-stale shape is the unplant's own"
    );
}

#[test]
fn the_refusal_names_slot_planted_and_current() {
    let planted = agreed();
    let mut derived = agreed();
    derived[3] = 999;
    let message = drift_message(3, planted[3], derived[3]);
    // The repo-owned sentinel carries the class (the
    // PIN_ACCESS_DENIED precedent: classifiers match the constant,
    // never the prose).
    assert!(message.starts_with(OFFSETS_DRIFT));
    // By slot: the index, its OFF_SLOT_* name, and both values -
    // the planted word first (the records were written with it),
    // the current kernel's word beside it.
    assert!(message.contains("offsets[3]"), "{message}");
    assert!(message.contains(SLOT_NAMES[3]), "{message}");
    assert!(message.contains("planted 40"), "{message}");
    assert!(message.contains("derives 999"), "{message}");
    // The recovery path is named: re-attach, not a guess.
    assert!(message.contains("re-attach"), "{message}");
}

#[test]
fn the_anchor_slots_carry_their_own_names() {
    // The two non-byte-offset slots (the unlink dentry argument
    // POSITION and the renamedata old_dentry MEMBER OFFSET) are
    // named as what they are - a refusal that called a position a
    // byte offset would teach the wrong lesson about slot 13.
    assert_eq!(SLOT_NAMES[13], "vfs_unlink dentry argument position");
    assert_eq!(SLOT_NAMES[14], "renamedata.old_dentry offset");
    // And the frozen struct-walk slots keep the attach trace's own
    // names (loader.rs's OFF_TRACE order): the same slot, one name,
    // both boundaries.
    assert_eq!(SLOT_NAMES[0], "dentry.d_inode");
    assert_eq!(SLOT_NAMES[12], "inode.i_sb");
    // The identity chain (night-frontier-Z8, D5): the four appended
    // struct-walk slots carry the attach trace's own names.
    assert_eq!(SLOT_NAMES[18], "task_struct.nsproxy");
    assert_eq!(SLOT_NAMES[19], "nsproxy.net_ns");
    assert_eq!(SLOT_NAMES[20], "net.ns");
    assert_eq!(SLOT_NAMES[21], "ns_common.inum");
}

#[test]
fn the_slot_name_table_covers_every_slot() {
    // The refusal renders SLOT_NAMES[slot] - a short table would
    // panic mid-refusal. One name per slot, every name non-empty.
    assert_eq!(SLOT_NAMES.len(), OFF_SLOTS as usize);
    for (slot, name) in SLOT_NAMES.iter().enumerate() {
        assert!(!name.is_empty(), "slot {slot} carries no name");
    }
}

#[test]
fn the_drift_marker_is_the_refusal_class() {
    // The sentinel is the only thing a matcher should need: stable
    // text, distinctive prefix, no OS prose riding it.
    assert_eq!(OFFSETS_DRIFT, "offsets drift at the drain boundary");
}

#[test]
fn the_derived_table_lays_the_anchors_at_their_slots() {
    // The derived-table assembly rides the OFF_SLOT_* constants for
    // the two anchors (the night-hunter-3 lesson: a lagging writer
    // breeds a silent misread). Pinned through the contract values:
    // slot 13 is the dentry ARGUMENT POSITION (a small index, 1 or
    // 2 on real hosts), slot 14 the old_dentry byte offset - and
    // the struct walk's thirteen values land at slots 0..13 in
    // order, never shifted.
    assert_eq!(OFF_SLOT_UNLINK_DENTRY_ARG, 13);
    assert_eq!(OFF_SLOT_RENAMEDATA_OLD_DENTRY, 14);
    // The struct walk's table is thirteen slots wide (the anchors,
    // the off-path hops, and the identity chain ride past it at
    // 13..22, each by its own parse and its own slots) - the size
    // pin holds the shape.
    assert_eq!(std::mem::size_of::<btf::ProbeOffsets>(), 13 * 8);
}

#[test]
fn the_live_host_derives_every_slot_the_attach_plants() {
    // The drift class the floor witness caught live (night-frontier-
    // Z15's own CI board): a NEW slot the attach parser derives but
    // the drain-boundary re-derivation forgot reads as a drift at
    // offsets[29] on EVERY attach of every host - the whole camera
    // refusing the drains it exists to serve. The live-host parity:
    // on a host that ships vmlinux BTF and vouches the walks, the
    // re-derivation's table must carry the f_mode hop the attach
    // parser plants - slot 29, both sides of ONE blob read. Soft on
    // hosts whose kernel below the floor refuses the walks: the
    // parity claims nothing where the parses themselves cannot run.
    if !std::path::Path::new("/sys/kernel/btf/vmlinux").exists() {
        return;
    }
    let Ok(data) = std::fs::read("/sys/kernel/btf/vmlinux") else {
        return;
    };
    let Ok(derived) = super::derived_offsets() else {
        return;
    };
    let Ok(offpath) = crate::ebpf::btf_offpath::parse_offpath_offsets(&data) else {
        return;
    };
    assert_eq!(
        derived[crate::ebpf::events::OFF_SLOT_FILE_F_MODE as usize],
        offpath.file_f_mode.unwrap_or(0),
        "the f_mode hop must re-derive beside the pair it rides - a slot the \
         attach plants but the boundary forgets is a drift on every host"
    );
}
