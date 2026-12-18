// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! The open-funnel lane's anchor pins (night-frontier-Z14): the
//! shared pub(super) blob builders drive the do_sys_openat2 presence
//! check and the f_flags member walk end to end - the happy blob
//! (the funnel FUNC plus a struct file whose f_flags sits at a
//! nonzero offset), the four refusal arms (no FUNC, no struct, no
//! member, the zero offset the probe's own zero-gate cannot
//! distinguish from unverified), each naming its stage. The
//! REAL-dialect pins ride the corpus suite (btf_corpus_tests.rs's
//! the_openpath_lanes_derive_per_dialect).

use super::tests::{StrTab, TypeWriter, build_btf};
use crate::ebpf::btf_openpath::verify_openpath_lane_in;

/// The happy blob's struct file: f_u leading (the real struct's own
/// first member is a union), f_flags at byte 8 (bit 64), f_inode
/// behind it - the shape every committed dialect's walk resolves.
fn file_struct(w: &mut TypeWriter, s: &mut StrTab, f_flags_bit: u32) {
    w.strukt(
        s,
        "file",
        64,
        &[
            ("f_u", 0),
            ("f_flags", f_flags_bit),
            ("f_path", 32 * 8),
            ("f_inode", 40 * 8),
        ],
    );
}

/// The funnel FUNC: do_sys_openat2 with any parameter shape - the
/// lane reads NO argument (the kretprobe anchors at the return, the
/// fd), so the signature churn across the span cannot touch it. The
/// synthetic proto carries two pointers to stand for the 5.15-era
/// userspace-pointer shape.
fn funnel_func(w: &mut TypeWriter, s: &mut StrTab, name: &str) {
    let int_id = w.peek_id();
    let char_ptr = w.ptr(int_id);
    let proto = w.peek_id();
    w.func_proto(s, int_id, &[("dfd", int_id), ("filename", char_ptr)]);
    w.func(s, name, proto);
}

#[test]
fn the_happy_blob_verifies_the_lane() {
    // The 5.15-era shape: the funnel FUNC present and f_flags at
    // byte 8 - the lane verifies whole, exactly one member of its
    // own beside the core fd-walk the write probe already rides.
    let mut w = TypeWriter::new();
    let mut s = StrTab::new();
    file_struct(&mut w, &mut s, 8 * 8);
    funnel_func(&mut w, &mut s, "do_sys_openat2");
    let lane = verify_openpath_lane_in(&build_btf(w, s)).expect("the happy shape verifies");
    assert_eq!(lane.f_flags_offset, 8, "f_flags at bit 64 = byte 8");
}

#[test]
fn the_missing_func_refuses_by_name() {
    // A kernel without the funnel under a verifiable name (an
    // inlined-everywhere shape, or a foreign tree) is the
    // named-down direction - the refusal names the symbol, never a
    // guess about where opens funnel.
    let mut w = TypeWriter::new();
    let mut s = StrTab::new();
    file_struct(&mut w, &mut s, 8 * 8);
    funnel_func(&mut w, &mut s, "sys_openat2");
    let err =
        verify_openpath_lane_in(&build_btf(w, s)).expect_err("a foreign funnel name must refuse");
    assert!(
        err.contains("no BTF FUNC record for do_sys_openat2"),
        "the refusal names the symbol: {err}"
    );
}

#[test]
fn the_missing_struct_refuses_by_name() {
    // No struct file at all: the refusal names the struct, the
    // member walk's own subject.
    let mut w = TypeWriter::new();
    let mut s = StrTab::new();
    funnel_func(&mut w, &mut s, "do_sys_openat2");
    let err = verify_openpath_lane_in(&build_btf(w, s))
        .expect_err("a blob without struct file must refuse");
    assert!(
        err.contains("struct file not found in BTF"),
        "the refusal names the struct: {err}"
    );
}

#[test]
fn the_missing_member_refuses_by_name() {
    // A struct file without the f_flags member (a future rework that
    // renames or nests it past the walk): the refusal names the
    // struct and the member together.
    let mut w = TypeWriter::new();
    let mut s = StrTab::new();
    w.strukt(&mut s, "file", 64, &[("f_u", 0), ("f_path", 32 * 8)]);
    funnel_func(&mut w, &mut s, "do_sys_openat2");
    let err = verify_openpath_lane_in(&build_btf(w, s)).expect_err("a memberless file must refuse");
    assert!(
        err.contains("struct file has no member f_flags in BTF"),
        "the refusal names the member: {err}"
    );
}

#[test]
fn the_zero_offset_refuses_as_indistinguishable() {
    // f_flags as the struct's FIRST member (a rework no committed
    // dialect carries): a zero offset is indistinguishable from the
    // unverified slot zero the probe's own zero-gate refuses on, so
    // the lane refuses rather than planting a walk its gate would
    // silently skip - the loud alternative to a quiet no-op.
    let mut w = TypeWriter::new();
    let mut s = StrTab::new();
    file_struct(&mut w, &mut s, 0);
    funnel_func(&mut w, &mut s, "do_sys_openat2");
    let err = verify_openpath_lane_in(&build_btf(w, s))
        .expect_err("a zero offset must refuse as indistinguishable");
    assert!(
        err.contains("walked to offset 0"),
        "the refusal names the indistinguishable-zero class: {err}"
    );
}
