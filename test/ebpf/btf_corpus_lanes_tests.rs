// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
//
//! The Z14/Z15-era lanes' corpus pins, split from btf_corpus_tests.rs
//! at the 600-LOC no-mercy cap (night-frontier-Z15 - a pure move, the
//! dropcensus.rs sibling precedent): the open-funnel lane (Z14), the
//! vmsplice direction arm (Z15), and the fresh-PTE funnel
//! archaeology's verdict (Z15). The corpus table and the digest law
//! stay in the parent; this file reaches them through super::.

use super::{CORPUS, corpus_btf};
use crate::ebpf::btf::BtfFile;

// ── night-frontier-Z14: the open-funnel lane per dialect ─────────────

#[test]
fn the_openpath_lanes_derive_per_dialect() {
    // The O_PATH close's own corpus lock: the do_sys_openat2 FUNC
    // presence (the kretprobe's attach seat) and the f_flags member
    // walk, derived from every committed blob. The census's frozen
    // story: the funnel symbol vouches on ALL FIVE dialects - the
    // Z13 funnel archaeology's own answer, now pinned in code
    // instead of prose - and struct file's f_flags member MOVES with
    // the kernel's own re-packing of the struct (64 on the 5.15/6.1
    // pair, 72 on the 6.6/6.8 pair, 40 on the 7.x line's rework -
    // three packings, exactly the reason the offset is per-host data
    // the offsets map carries, never a compiled constant). A parser
    // change that misreads any dialect fails here on every host,
    // forever.
    for dialect in &CORPUS {
        let data = corpus_btf(dialect.blob);
        let lane = crate::ebpf::btf_openpath::verify_openpath_lane_in(&data)
            .unwrap_or_else(|e| panic!("{} vouched no openpath lane: {e}", dialect.blob));
        assert_eq!(
            Some(lane.f_flags_offset),
            dialect.openpath_f_flags,
            "{} f_flags walk drifted from its pin",
            dialect.blob
        );
    }
    // The migration history, pinned as the disagreement the way the
    // f_path ladder pins its three packings: the 5.15-era packing
    // (64), the 6.6-era re-pack (72), and the 7.x rework (40) - a
    // parser pinned to any single era misreads another.
    let five15 = CORPUS[0].openpath_f_flags;
    let six6 = CORPUS[2].openpath_f_flags;
    let sevenx = CORPUS[4].openpath_f_flags;
    assert_ne!(five15, six6, "the 6.6 re-pack must differ from 5.15");
    assert_ne!(six6, sevenx, "the 7.x rework must differ from 6.6");
    assert_ne!(five15, sevenx, "the 7.x rework must differ from 5.15");
}

#[test]
fn the_openpath_derivation_harness() {
    // The new-dialect harness (the corpus doc's own recipe): print
    // the openpath table so a newly committed dialect pins by
    // observation, never by memory.
    for dialect in &CORPUS {
        let data = corpus_btf(dialect.blob);
        let lane = crate::ebpf::btf_openpath::verify_openpath_lane_in(&data);
        println!("=== {} ===", dialect.blob);
        println!("do_sys_openat2 + file.f_flags: {lane:?}");
    }
}

// ── night-frontier-Z15: the vmsplice direction arm per dialect ───────

#[test]
fn the_vmsplice_mode_hop_derives_per_dialect() {
    // The direction-resolution close's own corpus lock: struct file's
    // f_mode member - the kernel's own vmsplice dispatch input - read
    // through the soft off-path parse on every committed blob. The
    // frozen story: f_mode rides BESIDE f_flags in the struct's own
    // pair, but its OWN migration differs from the flags ladder's -
    // the pair's disagreement is the proof the offsets are data, not
    // constants. A parser change that misreads any dialect fails
    // here on every host, forever.
    for dialect in &CORPUS {
        let data = corpus_btf(dialect.blob);
        let offsets = crate::ebpf::btf_offpath::parse_offpath_offsets(&data)
            .unwrap_or_else(|e| panic!("{} vouched no off-path offsets: {e}", dialect.blob));
        assert_eq!(
            offsets.file_f_mode, dialect.offpath_f_mode,
            "{} f_mode walk drifted from its pin",
            dialect.blob
        );
    }
    // The migration history, pinned as its own ladder beside the
    // f_flags one: 68 on the 5.15/6.1 pair, 20 on the 6.6/6.8
    // re-pack, 4 on the 7.x rework - three packings, every one
    // different from the f_flags ladder's (64/72/40), the pair's
    // independence the corpus's own proof.
    let five15 = CORPUS[0].offpath_f_mode;
    let six6 = CORPUS[2].offpath_f_mode;
    let sevenx = CORPUS[4].offpath_f_mode;
    assert_eq!(five15, Some(68), "the 5.15-era packing");
    assert_eq!(six6, Some(20), "the 6.6-era re-pack");
    assert_eq!(sevenx, Some(4), "the 7.x rework");
    assert_ne!(five15, six6, "the 6.6 re-pack must differ from 5.15");
    assert_ne!(six6, sevenx, "the 7.x rework must differ from 6.6");
    assert_ne!(five15, sevenx, "the 7.x rework must differ from 5.15");
}

#[test]
fn the_vmsplice_mode_derivation_harness() {
    // The new-dialect harness (the corpus doc's own recipe): print
    // the f_mode table so a newly committed dialect pins by
    // observation, never by memory.
    for dialect in &CORPUS {
        let data = corpus_btf(dialect.blob);
        let offsets = crate::ebpf::btf_offpath::parse_offpath_offsets(&data);
        println!("=== {} ===", dialect.blob);
        println!("file.f_mode: {offsets:?}");
    }
}

// ── night-frontier-Z15: the fresh-PTE funnel archaeology's verdict ───

#[test]
fn the_fresh_pte_funnel_archaeology_verdict() {
    // The Z13 method's own shape, run against the write-fault plane:
    // the Z9 residual said the 7.x line's non-present fault arm is
    // "inlined past any vouchable symbol", and the question this
    // census answers from the committed bytes is whether ANY
    // non-inlined, BTF-vouchable funnel survives under the
    // shared-write fault's non-present arm - the fresh-PTE first
    // store. THE VERDICT, pinned per dialect: the dirty-accounting
    // funnel (fault_dirty_shared_page) is inlined away on the 7.x
    // line exactly as the residual named - and the PTE-INSTALLATION
    // funnel (finish_fault, the moment the fresh PTE is born, the
    // same plane the dirty funnel served on the older dialects)
    // survives OUTLINED with a vouchable struct vm_fault * first
    // argument on EVERY committed dialect, 5.15 through the 7.x
    // line. The close is therefore DESIGNED, not dreamed: the
    // membacked lane's non-present rung rides finish_fault, gated
    // by FAULT_FLAG_WRITE (vm_fault.flags, the ABI-class bit) and
    // the same tmpfs/ramfs class gate the wp arm reads - the walk
    // is the membacked probe's own, one anchor over. The negative
    // control rides beside it: the dirty funnel's absence on the
    // 7.x line is itself pinned, so a blob whose BTF lied about
    // either fact fails here before any parse runs.
    for dialect in &CORPUS {
        let data = corpus_btf(dialect.blob);
        let ctx =
            BtfFile::new(&data).unwrap_or_else(|e| panic!("{} must parse: {e}", dialect.blob));
        // The negative control: the dirty funnel's fate per dialect.
        assert_eq!(
            ctx.find_func("fault_dirty_shared_page").is_some(),
            dialect.fault_dirty_present,
            "{} fault_dirty_shared_page presence drifted from the archaeology pin",
            dialect.blob
        );
        // The verdict: the installation funnel survives everywhere,
        // with the shape the ladder's own law demands (arg0 = struct
        // vm_fault - the func_arg0_struct check the membacked ladder
        // rides).
        let func = ctx
            .find_func("finish_fault")
            .unwrap_or_else(|| panic!("{} lost the finish_fault funnel", dialect.blob));
        let arg0 = ctx
            .func_arg0_struct(func, "finish_fault")
            .unwrap_or_else(|e| panic!("{} finish_fault shape moved: {e}", dialect.blob));
        assert_eq!(
            arg0, "vm_fault",
            "{} finish_fault's first argument is struct {arg0}, not struct vm_fault - \
             the funnel exists but its shape moved; the close design re-derives, \
             never guesses",
            dialect.blob
        );
    }
    // The span story: the funnel is the plan's own constant - a
    // rung every dialect vouches, so the close never needs a
    // per-dialect fallback of its own.
    println!(
        "the fresh-PTE funnel archaeology verdict: finish_fault vouches on all \
         {} committed dialects; fault_dirty_shared_page is inlined away on the \
         7.x line only",
        CORPUS.len()
    );
}
