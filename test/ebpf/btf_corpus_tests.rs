// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
//
//! The real-kernel BTF corpus pins (night-frontier-Z2, E2; the
//! five-dialect span is night-frontier-Z3): the parser's regression
//! lock over REAL kernel dialects - the floor lane's own GA kernel
//! (jammy 5.15.0-25), Debian bookworm's current 6.1 point release
//! (6.1.0-50), the frozen mainline 6.6.95 build, the second GA
//! generation (noble 6.8.0-31), and the 7.x line (cachyos 7.3.3 at
//! capture time) - their .BTF sections extracted from the shipped
//! vmlinuz packages and committed whole under corpus/btf (the
//! provenance law lives in corpus/README.md, the extraction
//! instrument in scripts/ci/corpus-extract-dialect.sh). A parser
//! change that would misread any committed dialect fails here, on
//! every host, forever - the moving kernels stay locked live on the
//! witness legs; the corpus freezes the dialects themselves. The
//! pre-BTF dialect (focal GA 5.4.0-26) is pinned as a NAMED ABSENCE:
//! its payload carries no .BTF section, and the witness lane asserts
//! that refusal direction on every push.
//!
//! THE TABLES ARE THE STORY: the five committed dialects disagree in
//! exactly the slots the kernel generations moved - file.f_path
//! rides three packings (16 pre-rework, 152 after the
//! anonymous-aggregate rework, 64 on the re-packed 7.x line), f_inode
//! rides with it, task_struct.files marches 2928 -> 3552 with the
//! kernel's growth, and the mainline 6.6.95 build is a genuine struct
//! inode outlier (i_ino 80, i_sb 56) against every distro build of
//! its era. A parser change that silently normalized the tables - or
//! pinned one generation's layout over the others - fails here. The
//! integrity half rides the tree's own blake3 implementation
//! (build/blake3.rs, path-included): a committed blob that drifts
//! by one byte refuses by digest before any parse runs.
//!
//! A NEW DIALECT joins by: commit the blob under corpus/btf, run
//! `cargo test the_btf_corpus -- --nocapture` (the derivation
//! harness prints the table), and pin the digest + the table below.

// The blake3 reader rides the ONE include site the tree already
// carries (src/info/provenance.rs) - a second path-include of the
// same file is a rustc error, and one implementation is the law.
use crate::info::provenance::blake3;

use super::super::btf::BtfFile;
use super::super::btf_unlink;
use super::*;

/// The committed dialects: name, integrity digest, the thirteen
/// core struct offsets, the identity chain night-frontier-Z8
/// appends (its own parse, its own four slots), the unlink dentry
/// argument position, and the renamedata old_dentry member offset.
/// One row per real kernel, frozen. The span (night-frontier-Z3):
/// 5.15, 6.1 (Debian bookworm's current point release), 6.6 (the
/// frozen mainline build), 6.8, and the 7.x line (cachyos's
/// flagship at capture time) - the walk table's whole migration
/// history, frozen. The identity tail (night-frontier-Z8):
/// task_struct.nsproxy marches with the kernel's growth exactly
/// like task_struct.files does, nsproxy.net_ns sits at 40 on every
/// committed dialect, net.ns re-packs on the 7.x line (120 -> 128
/// -> 192), and ns_common.inum re-packs with it (16 -> 88 on
/// cachyos) - the identity walk is as version-shaped as every walk
/// before it, which is the whole reason the offsets are data.
struct Dialect {
    blob: &'static str,
    blake3: &'static str,
    offsets: [u64; 13],
    identity: [u64; 4],
    dentry_arg: u32,
    old_dentry_offset: u64,
    /// The where-did-it-go walk (night-frontier-Z13): renamedata's
    /// new_dentry, dentry's d_name, qstr's name - the three members
    /// the destination-name arm walks, per real kernel, frozen.
    new_name: Option<[u64; 3]>,
    /// The open-funnel lane (night-frontier-Z14): struct file's
    /// f_flags offset - the O_PATH filter's one hop after the
    /// fd-walk. `None` = the dialect vouches neither the
    /// do_sys_openat2 FUNC nor the member walk (the named-down
    /// expectation); every committed dialect vouches both.
    openpath_f_flags: Option<u64>,
    /// The vmsplice direction arm (night-frontier-Z15): struct
    /// file's f_mode offset - the kernel's own dispatch input, the
    /// one hop the direction naming reads after the fd-walk.
    /// `None` = the dialect vouches no member walk (the named-down
    /// expectation); every committed dialect vouches it.
    offpath_f_mode: Option<u64>,
    /// The funnel archaeology's own fact (night-frontier-Z15, the
    /// Z13 method): whether the shared-write fault's dirty-accounting
    /// funnel (`fault_dirty_shared_page`) survives outlined. TRUE on
    /// the 5.15-6.8 dialects (the membacked lane's direct arm rides
    /// it), FALSE on the 7.x line (inlined past any symbol - the Z9
    /// residual's own cause), and the pair-with-absence is the
    /// archaeology's negative control: a blob whose BTF lied would
    /// fail the pin before any parse runs.
    fault_dirty_present: bool,
}

const CORPUS: [Dialect; 5] = [
    Dialect {
        blob: "5.15.0-25-generic.btf",
        blake3: "7e88b941af6ed12b4cdb88951f504a4a2ee2996bb887673181bd8640166e181a",
        offsets: [48, 64, 16, 32, 8, 16, 0, 8, 2928, 32, 0, 8, 40],
        identity: [2944, 40, 120, 16],
        dentry_arg: 2,
        old_dentry_offset: 16,
        new_name: Some([40, 32, 8]),
        openpath_f_flags: Some(64),
        offpath_f_mode: Some(68),
        fault_dirty_present: true,
    },
    Dialect {
        blob: "6.1.0-50-amd64.btf",
        blake3: "be59ef22432ab05aabdd205a0ed524db156d8d6623345aeaed0b4105897e7a26",
        offsets: [48, 64, 16, 32, 8, 16, 0, 8, 3048, 32, 0, 8, 40],
        identity: [3064, 40, 128, 16],
        dentry_arg: 2,
        old_dentry_offset: 16,
        new_name: Some([40, 32, 8]),
        openpath_f_flags: Some(64),
        offpath_f_mode: Some(68),
        fault_dirty_present: true,
    },
    Dialect {
        blob: "6.6.95-060695-generic.btf",
        blake3: "18e1c444e5a913a5e185b92d1cb35d15812248f6e3dfa69723e6f6a649fbd132",
        offsets: [48, 80, 152, 168, 8, 16, 0, 8, 3056, 32, 0, 8, 56],
        identity: [3072, 40, 128, 16],
        dentry_arg: 2,
        old_dentry_offset: 16,
        new_name: Some([40, 32, 8]),
        openpath_f_flags: Some(72),
        offpath_f_mode: Some(20),
        fault_dirty_present: true,
    },
    Dialect {
        blob: "6.8.0-31-generic.btf",
        blake3: "147f8e1e2bad64b65e858e203edd5a8984de456593a0e31db156f42a400fdb35",
        offsets: [48, 64, 152, 168, 8, 16, 0, 8, 3080, 32, 0, 8, 40],
        identity: [3096, 40, 120, 16],
        dentry_arg: 2,
        old_dentry_offset: 16,
        new_name: Some([40, 32, 8]),
        openpath_f_flags: Some(72),
        offpath_f_mode: Some(20),
        fault_dirty_present: true,
    },
    Dialect {
        blob: "7.3.3-1-cachyos.btf",
        blake3: "85230401b1c90a414ceed7e46df3f83c02208d753a420205d3ae692b16d936b7",
        offsets: [48, 64, 64, 32, 8, 16, 0, 8, 3552, 32, 0, 8, 40],
        identity: [3576, 40, 192, 88],
        dentry_arg: 2,
        old_dentry_offset: 16,
        new_name: Some([32, 32, 8]),
        openpath_f_flags: Some(40),
        offpath_f_mode: Some(4),
        fault_dirty_present: false,
    },
];

fn corpus_btf(name: &str) -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("corpus/btf")
        .join(name);
    std::fs::read(&path)
        .unwrap_or_else(|e| panic!("the committed corpus blob {name} must exist: {e}"))
}

#[test]
fn the_committed_dialects_are_byte_pinned() {
    // Integrity before parsing: a blob that drifted by one byte
    // refuses by digest (the manifest lane's own law, reader-side).
    for dialect in &CORPUS {
        let data = corpus_btf(dialect.blob);
        assert_eq!(
            blake3::blake3_hex(&data),
            dialect.blake3,
            "{} drifted from its committed digest",
            dialect.blob
        );
    }
}

#[test]
fn the_parser_reads_every_committed_dialect_whole() {
    // The regression lock: the parse derives EVERY committed
    // dialect's table, slot by slot, anchors included. A parser
    // change that misreads any committed kernel fails here on every
    // host.
    for dialect in &CORPUS {
        let data = corpus_btf(dialect.blob);
        let offsets =
            parse_btf_offsets(&data).unwrap_or_else(|e| panic!("{} must parse: {e}", dialect.blob));
        assert_eq!(offsets, dialect.offsets, "{} walked wrong", dialect.blob);
        let identity = parse_identity_offsets(&data)
            .unwrap_or_else(|e| panic!("{} identity must parse: {e}", dialect.blob));
        assert_eq!(
            identity, dialect.identity,
            "{} identity walked wrong",
            dialect.blob
        );
        let lane = btf_unlink::verify_unlink_lane_in(&data)
            .unwrap_or_else(|e| panic!("{} anchors must resolve: {e}", dialect.blob));
        assert_eq!(lane.dentry_arg, dialect.dentry_arg, "{}", dialect.blob);
        assert_eq!(
            lane.old_dentry_offset, dialect.old_dentry_offset,
            "{}",
            dialect.blob
        );
        // The where-did-it-go arm (night-frontier-Z13): the three
        // members, per committed kernel, frozen.
        let walk = lane
            .new_name
            .unwrap_or_else(|| panic!("{} must vouch the new-name walk", dialect.blob));
        let [new_dentry, d_name, qstr_name] = dialect.new_name.unwrap_or([0, 0, 0]);
        assert_eq!(walk.new_dentry_offset, new_dentry, "{}", dialect.blob);
        assert_eq!(walk.dentry_d_name_offset, d_name, "{}", dialect.blob);
        assert_eq!(walk.qstr_name_offset, qstr_name, "{}", dialect.blob);
    }
}

#[test]
fn the_committed_dialects_disagree_where_the_generations_moved() {
    // The corpus carries a RANGE, not a copy: five generations'
    // tables, every pair distinct. A parser change that normalized
    // them (or a fixture that duplicated one blob under two names)
    // would flatten this pin.
    for left in &CORPUS {
        for right in &CORPUS {
            if std::ptr::eq(left, right) {
                continue;
            }
            assert_ne!(
                left.offsets, right.offsets,
                "{} and {} walk the same table",
                left.blob, right.blob
            );
        }
    }
    // The f_path ladder is the documented story, now across three
    // eras: the pre-rework packing (16) holds through Debian's 6.1
    // point release, the anonymous-aggregate rework lands by 6.6
    // (152 - the offset the parser descends), and the 7.x line
    // re-packs it AGAIN (64 - a third layout no GA kernel ever
    // shipped). A parser pinned to any single era misreads another.
    let f_path: Vec<u64> = CORPUS.iter().map(|d| d.offsets[2]).collect();
    assert_eq!(f_path[0], 16, "5.15 rides the pre-rework packing");
    assert_eq!(f_path[1], 16, "6.1 still rides the pre-rework packing");
    assert_eq!(f_path[2], 152, "6.6 rides the rework packing");
    assert_eq!(f_path[3], 152, "6.8 rides the rework packing");
    assert_eq!(f_path[4], 64, "the 7.x line re-packed the aggregate");
    // f_inode rides with f_path through every migration: the pair
    // moved together, three times, never independently.
    let f_inode: Vec<u64> = CORPUS.iter().map(|d| d.offsets[3]).collect();
    for (path, inode) in f_path.iter().zip(f_inode.iter()) {
        assert_ne!(path, inode, "the pair never collapsed onto itself");
    }
    // task_struct.files - the fd-table anchor the write probe climbs
    // - marched with the kernel's own growth across the frozen span
    // (2928 -> 3048 -> 3056 -> 3080 -> 3552, strictly, in version
    // order). A parser change that sorted or normalized the rows
    // breaks this pin.
    for window in CORPUS.windows(2) {
        assert!(
            window[0].offsets[8] < window[1].offsets[8],
            "task_struct.files marched: {} -> {}",
            window[0].blob,
            window[1].blob
        );
    }
    // The mainline outlier: the frozen 6.6.95 build carries a
    // DIFFERENT struct inode than every distro kernel at the same
    // era - inode.i_ino at 80 (the GA builds ride 64) and
    // inode.i_sb at 56 (the GA builds ride 40). A parser tuned only
    // on distro-published offsets misreads the mainline dialect; the
    // corpus pins the outlier so that change fails here.
    let mainline = &CORPUS[2];
    for (index, dialect) in CORPUS.iter().enumerate() {
        if index == 2 {
            continue;
        }
        assert_ne!(
            dialect.offsets[1], mainline.offsets[1],
            "inode.i_ino: the mainline build is the outlier"
        );
        assert_ne!(
            dialect.offsets[12], mainline.offsets[12],
            "inode.i_sb: the mainline build is the outlier"
        );
    }
    // And the anchor that NEVER moved across the whole 5.15 -> 7.x
    // span: dentry.d_inode at 48, in all five dialects - the
    // stability the offsets law's runtime derivation leans on.
    for dialect in &CORPUS {
        assert_eq!(dialect.offsets[0], 48, "dentry.d_inode stayed");
    }
    // The unlink anchor stayed too: one dentry argument position (2,
    // the idmap+ kernels) and one renamedata old_dentry offset (16)
    // across all five dialects.
    for dialect in &CORPUS {
        assert_eq!(dialect.dentry_arg, 2, "the unlink anchor stayed");
        assert_eq!(dialect.old_dentry_offset, 16, "the rename anchor stayed");
    }
    // And the where-did-it-go walk's own migration, the whole reason
    // the arm rides the offsets law (night-frontier-Z13):
    // renamedata.new_dentry sits at 40 through the whole 5.15..6.8
    // span and the 7.x line re-packs it to 32 - a parser pinned to
    // one era would misread the other, silently, exactly the class
    // the offsets map exists to prevent.
    let new_dentry: Vec<u64> = CORPUS
        .iter()
        .map(|d| d.new_name.map(|w| w[0]).unwrap_or(0))
        .collect();
    assert_eq!(new_dentry[0], 40, "5.15 rides the wide packing");
    assert_eq!(new_dentry[3], 40, "6.8 still rides the wide packing");
    assert_eq!(new_dentry[4], 32, "the 7.x line re-packed new_dentry");
    // dentry.d_name and qstr.name never moved: 32 and 8 across the
    // whole span, the same stability dentry.d_inode carries - and the
    // reference 5.10 dialect below the floor agrees on both.
    for dialect in &CORPUS {
        assert_eq!(dialect.new_name.map(|w| w[1]), Some(32), "d_name stayed");
        assert_eq!(dialect.new_name.map(|w| w[2]), Some(8), "qstr.name stayed");
    }
}

#[test]
fn the_btf_corpus_derivation_tables() {
    // The derivation harness: prints the table a new corpus dialect
    // pins (cargo test the_btf_corpus -- --nocapture), so a newly
    // committed blob's pins are DERIVED from the blob, never guessed.
    // In the ordinary suite run it only proves every committed blob
    // still parses; the printed tables are the maintainer's to pin.
    for dialect in &CORPUS {
        let data = corpus_btf(dialect.blob);
        let offsets = parse_btf_offsets(&data).expect("the committed dialect parses");
        let lane = btf_unlink::verify_unlink_lane_in(&data).expect("the anchors resolve");
        println!("=== {} ===", dialect.blob);
        println!("blake3: {}", blake3::blake3_hex(&data));
        println!("offsets: {offsets:?}");
        println!(
            "dentry_arg: {} old_dentry_offset: {}",
            lane.dentry_arg, lane.old_dentry_offset
        );
        println!(
            "new_name: {:?}",
            lane.new_name.map(|w| {
                (
                    w.new_dentry_offset,
                    w.dentry_d_name_offset,
                    w.qstr_name_offset,
                )
            })
        );
    }
}

// ── night-frontier-Z7, D4: the off-path chains per dialect ───────────

#[test]
fn the_offpath_chains_derive_per_dialect() {
    // The dirty descent (page.mapping / address_space.host) and the
    // io_uring request hop, derived from every committed blob - the
    // off-path lanes' own corpus lock. The anchor ladder's verdict
    // rides with them: which dirty symbol each dialect's BTF vouches
    // for (the folio shape where the folio exists, the page shape on
    // the folio-less line).
    // The pin table, filled from the derivation harness below
    // (--nocapture), never guessed. The measured story across the
    // whole frozen span: page.mapping at 24 in EVERY dialect, and
    // address_space.host at 0 (the mapping's FIRST member) - the two
    // anchors the mmap-dirty truth rides are the most stable walk
    // values in the corpus, the dentry.d_inode-at-48 law's sibling.
    // io_kiocb.file rides an anonymous union at offset 0 in every
    // dialect that carries io_uring. And the ladder's verdict is the
    // version story itself: the folio-less 5.15 GA vouches
    // __set_page_dirty_nobuffers (the page shape), every folio-era
    // dialect vouches filemap_dirty_folio - both shapes prove real,
    // per kernel, from committed bytes.
    let pinned: [(&str, u64, u64, Option<u64>, &str); 5] = [
        (
            "5.15.0-25-generic.btf",
            24,
            0,
            Some(0),
            "__set_page_dirty_nobuffers",
        ),
        ("6.1.0-50-amd64.btf", 24, 0, Some(0), "filemap_dirty_folio"),
        (
            "6.6.95-060695-generic.btf",
            24,
            0,
            Some(0),
            "filemap_dirty_folio",
        ),
        (
            "6.8.0-31-generic.btf",
            24,
            0,
            Some(0),
            "filemap_dirty_folio",
        ),
        ("7.3.3-1-cachyos.btf", 24, 0, Some(0), "filemap_dirty_folio"),
    ];
    // The stability law: the dirty-descent pair NEVER moved across
    // the whole span - the runtime derivation's sturdiest chain.
    for (dialect, want) in CORPUS.iter().zip(pinned.iter()) {
        assert_eq!(want.1, 24, "{} page.mapping stayed", dialect.blob);
        assert_eq!(want.2, 0, "{} address_space.host stayed", dialect.blob);
        assert_eq!(want.3, Some(0), "{} io_kiocb.file stayed", dialect.blob);
    }
    for (dialect, want) in CORPUS.iter().zip(pinned.iter()) {
        assert_eq!(dialect.blob, want.0, "the pin table rides the corpus order");
        let data = corpus_btf(dialect.blob);
        let offpath = crate::ebpf::btf_offpath::parse_offpath_offsets(&data)
            .unwrap_or_else(|e| panic!("{} must derive the off-path chains: {e}", dialect.blob));
        assert_eq!(
            offpath.page_mapping,
            Some(want.1),
            "{} page.mapping",
            dialect.blob
        );
        assert_eq!(
            offpath.address_space_host,
            Some(want.2),
            "{} address_space.host",
            dialect.blob
        );
        assert_eq!(
            offpath.io_kiocb_file, want.3,
            "{} io_kiocb.file",
            dialect.blob
        );
        let anchor = crate::ebpf::btf_offpath::verify_dirty_anchor_in(&data)
            .unwrap_or_else(|e| panic!("{} must vouch for a dirty anchor: {e}", dialect.blob));
        assert_eq!(anchor.symbol, want.4, "{} dirty anchor", dialect.blob);
    }
}

#[test]
fn the_offpath_derivation_harness() {
    // The derivation harness (the corpus table's own shape): prints
    // every number a new dialect pins. Run with --nocapture.
    for dialect in &CORPUS {
        let data = corpus_btf(dialect.blob);
        let offpath = crate::ebpf::btf_offpath::parse_offpath_offsets(&data)
            .expect("the committed dialect derives");
        let anchor =
            crate::ebpf::btf_offpath::verify_dirty_anchor_in(&data).expect("the anchor resolves");
        println!("=== {} ===", dialect.blob);
        println!("page.mapping: {:?}", offpath.page_mapping);
        println!("address_space.host: {:?}", offpath.address_space_host);
        println!("io_kiocb.file: {:?}", offpath.io_kiocb_file);
        println!("dirty anchor: {}", anchor.symbol);
    }
}

// ── night-frontier-Z9, D6: the memory-backed chain per dialect ───────

#[test]
fn the_memory_backed_chains_derive_per_dialect() {
    // The memory-backed write truth's own corpus lock: the anchor
    // ladder's verdict and the three walk offsets
    // (vm_fault.page / super_block.s_type / file_system_type.name),
    // derived from every committed blob. The census's frozen story:
    // the shared-write funnel fault_dirty_shared_page vouches on the
    // 5.15-6.8 dialects (both fault arms behind one symbol); on the
    // 7.x line it is inlined past any symbol and the surviving
    // wp_page_shared arm carries the capability - the partial
    // coverage the attach summary names. vm_fault.page re-packs
    // exactly once across the span (72 -> 80, the 6.1 growth),
    // super_block.s_type re-packs on the 7.x line (40 -> 56), and
    // file_system_type.name stays at 0 (the type's FIRST member) in
    // every dialect - the dentry.d_inode-at-48 stability class.
    let pinned: [(&str, &str, u64, u64, u64); 5] = [
        (
            "5.15.0-25-generic.btf",
            "fault_dirty_shared_page",
            72,
            40,
            0,
        ),
        ("6.1.0-50-amd64.btf", "fault_dirty_shared_page", 80, 40, 0),
        (
            "6.6.95-060695-generic.btf",
            "fault_dirty_shared_page",
            80,
            40,
            0,
        ),
        ("6.8.0-31-generic.btf", "fault_dirty_shared_page", 80, 40, 0),
        ("7.3.3-1-cachyos.btf", "wp_page_shared", 80, 56, 0),
    ];
    for (dialect, want) in CORPUS.iter().zip(pinned.iter()) {
        assert_eq!(dialect.blob, want.0, "the pin table rides the corpus order");
        let data = corpus_btf(dialect.blob);
        let lane = crate::ebpf::btf_offpath::verify_membacked_lane_in(&data)
            .unwrap_or_else(|e| {
                panic!(
                    "{} must vouch for the memory-backed lane: {e}",
                    dialect.blob
                )
            })
            .unwrap_or_else(|| {
                panic!(
                    "{} must carry a vouchable shared-write-fault arm",
                    dialect.blob
                )
            });
        assert_eq!(lane.anchor, want.1, "{} memory-backed anchor", dialect.blob);
        assert_eq!(
            lane.vm_fault_page_offset, want.2,
            "{} vm_fault.page",
            dialect.blob
        );
        assert_eq!(
            lane.sb_type_offset, want.3,
            "{} super_block.s_type",
            dialect.blob
        );
        assert_eq!(
            lane.fst_name_offset, want.4,
            "{} file_system_type.name",
            dialect.blob
        );
    }
    // The version story, pinned as narrative: the funnel serves the
    // four GA/mainline dialects, the wp arm carries the 7.x line,
    // and vm_fault.page re-packed exactly once (the 5.15 -> 6.1
    // growth) - a parser pinned to one era misreads another.
    assert_eq!(pinned[0].2, 72, "5.15 rides the smaller vm_fault");
    assert_eq!(pinned[1].2, 80, "6.1 grew vm_fault");
    assert_eq!(
        pinned[4].1, "wp_page_shared",
        "the 7.x line rides the wp arm"
    );
}

#[test]
fn the_memory_backed_derivation_harness() {
    // The derivation harness (the corpus table's own shape): prints
    // every number a new dialect pins. Run with --nocapture.
    for dialect in &CORPUS {
        let data = corpus_btf(dialect.blob);
        let lane = crate::ebpf::btf_offpath::verify_membacked_lane_in(&data)
            .expect("the committed dialect derives");
        println!("=== {} ===", dialect.blob);
        match lane {
            Some(lane) => {
                println!("anchor: {}", lane.anchor);
                println!("vm_fault.page: {}", lane.vm_fault_page_offset);
                println!("super_block.s_type: {}", lane.sb_type_offset);
                println!("file_system_type.name: {}", lane.fst_name_offset);
            }
            None => println!("memory-backed capability named down (no vouchable arm)"),
        }
    }
}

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
