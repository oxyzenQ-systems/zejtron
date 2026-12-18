// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! The spec drift pin (night-improve-44): docs/EVIDENCE-LEDGER.md is
//! the citable contract - the Evidence Ledger Specification, at the
//! version the code's `LEDGER_VERSION` constant names - and this
//! file is the clamp that keeps the document and the code from
//! drifting apart. The pin reads the spec's machine-readable tier
//! block (the fenced ```ledger-tiers``` section) and demands exactly
//! the four [`Provenance`] tags, in tier order, and it reads the
//! spec's version line against the constant, so a version bump that
//! forgets the document's title fails the build instead of shipping
//! a doc that names a contract the code no longer speaks. The
//! kind-list pin (night-depth-cleanup-Z-2) clamps the same way: the
//! spec's own law says a new kind joins the code's enum, the list,
//! and a version line - never silently - and the pin reads the
//! enum's own `kind_word` output (never a hand-copied token list) and
//! demands the doc's kind list speak exactly that vocabulary, in
//! the enum's declaration order.
//!
//! The count of four is not only a runtime assertion: the
//! `tier_index` match below carries NO wildcard arm, so a fifth
//! `Provenance` variant is a compile error in this file before it
//! can be a format break anywhere else. A new source class fits
//! inside the four (the spec's law) or the author writes the next
//! specification version - there is no silent third option.

use super::EvidenceKind;
use super::Provenance;
use crate::evidence::json::LEDGER_VERSION;

/// The spec document, compiled into the test binary: the pin reads
/// the exact bytes the repository ships, not a copy.
const SPEC_MD: &str = include_str!("../../docs/EVIDENCE-LEDGER.md");

/// The tier's seat in the vocabulary, by exhaustive match - no
/// wildcard arm. Adding a variant without updating this match (and
/// the spec) does not compile; the drift pin bites at build time.
fn tier_index(provenance: Provenance) -> usize {
    match provenance {
        Provenance::Observed => 0,
        Provenance::Measured => 1,
        Provenance::Inferred => 2,
        Provenance::Unaccounted => 3,
    }
}

/// The code's tier vocabulary in tier order: strongest perception
/// to named absence. The declaration order of the enum and this
/// array are the same fact; the spec block must agree with both.
fn code_tier_tags() -> Vec<String> {
    [
        Provenance::Observed,
        Provenance::Measured,
        Provenance::Inferred,
        Provenance::Unaccounted,
    ]
    .into_iter()
    .map(|p| format!("[{}]", p.tag()))
    .collect()
}

/// The spec's machine-readable tier block: the fenced
/// ```ledger-tiers``` section, one bracketed tag per line.
fn spec_tier_block() -> Vec<String> {
    let marker = "```ledger-tiers";
    let start = SPEC_MD.find(marker).unwrap_or_else(|| {
        panic!("the spec carries no {marker} tier block; the drift pin has nothing to read")
    });
    let after_marker = &SPEC_MD[start + marker.len()..];
    let end = after_marker
        .find("```")
        .expect("the spec's tier block is never closed");
    after_marker[..end]
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect()
}

#[test]
fn the_spec_declares_the_version_the_code_speaks() {
    // The title line must name the constant's version - the pin is
    // version-proof (night-depth-cleanup-Z-1): a hand-copied v3 in
    // this assertion stayed green while the contract moved twice,
    // because the archived v3 section satisfied the contains check.
    // The constant is the single source of truth now.
    assert!(
        SPEC_MD.contains(&format!(
            "**Evidence Ledger Specification v{LEDGER_VERSION}**"
        )),
        "the spec's version line drifted - the citable contract is \
         v{LEDGER_VERSION} and the document's title must say so"
    );
    // The frozen versions stay citable history: the document names
    // each version it superseded, so a v1- or v2-pinned consumer
    // can find its contract.
    assert!(
        SPEC_MD.contains("v1 (Frozen)"),
        "the spec must keep naming the frozen v1 it supersedes"
    );
    assert!(
        SPEC_MD.contains("v2 (Frozen)"),
        "the spec must keep naming the frozen v2 it supersedes"
    );
}

#[test]
fn the_spec_block_and_the_code_agree_on_exactly_four_tags_in_order() {
    let block = spec_tier_block();
    assert_eq!(
        block.len(),
        4,
        "the vocabulary is exactly four tiers; the spec's block lists {}",
        block.len()
    );
    assert_eq!(
        block,
        code_tier_tags(),
        "the spec's tier block and the code's Provenance tags drifted apart"
    );
}

#[test]
fn every_code_tier_is_named_in_the_spec_prose() {
    for provenance in [
        Provenance::Observed,
        Provenance::Measured,
        Provenance::Inferred,
        Provenance::Unaccounted,
    ] {
        let tag = format!("[{}]", provenance.tag());
        assert!(
            SPEC_MD.contains(&tag),
            "the spec's prose never names {tag} - the definition is incomplete"
        );
        // The exhaustive-count pin rides along: tier_index refuses to
        // compile against a fifth variant, so this loop is where the
        // vocabulary's arity is enforced, not just asserted.
        let _ = tier_index(provenance);
    }
}

#[test]
fn the_code_round_trips_its_own_vocabulary() {
    // Every tag is distinct and every seat is where tier_index says:
    // the array order, the enum declaration order, and the spec's
    // tier order are one fact stated three ways.
    let tags = code_tier_tags();
    for (seat, provenance) in [
        Provenance::Observed,
        Provenance::Measured,
        Provenance::Inferred,
        Provenance::Unaccounted,
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(tier_index(provenance), seat);
        assert_eq!(tags[seat], format!("[{}]", provenance.tag()));
    }
    let unique = tags.iter().collect::<std::collections::BTreeSet<_>>();
    assert_eq!(unique.len(), 4, "two tiers render to the same tag");
}

/// One instance of every [`EvidenceKind`] variant, in the enum's
/// declaration order - the arity witness the kind-list pin reads.
/// The instances carry dummy payloads (the pin reads only each
/// variant's `kind_word`, the JSON kind token - never the fields),
/// and a new variant without its instance here is a red test the
/// moment it lands, before it can ship a spec that never lists it.
fn all_kinds() -> Vec<EvidenceKind> {
    vec![
        EvidenceKind::Type {
            file_type: String::new(),
        },
        EvidenceKind::SymlinkTarget {
            target: String::new(),
        },
        EvidenceKind::Size { bytes: 0 },
        EvidenceKind::Owner {
            user: String::new(),
            group: String::new(),
            uid: 0,
            gid: 0,
        },
        EvidenceKind::Permissions {
            octal: String::new(),
        },
        EvidenceKind::Inode { id: 0, dev: 0 },
        EvidenceKind::Modified { via: None },
        EvidenceKind::Accessed,
        EvidenceKind::Changed,
        EvidenceKind::Held { via: String::new() },
        EvidenceKind::Cwd { path: None },
        EvidenceKind::Runs {
            cmd: None,
            unit: None,
            container: None,
        },
        EvidenceKind::Opened,
        EvidenceKind::Wrote { via: None },
        EvidenceKind::Unlinked,
        EvidenceKind::Renamed,
        EvidenceKind::SplicedOut,
        EvidenceKind::VmsplicedOut,
        EvidenceKind::Peeked,
        EvidenceKind::JournalMention,
    ]
}

/// The spec's kind-list entries: the `- `token`` lines between the
/// "The kinds this version speaks:" lead and the "A new kind is a
/// specification event" law that closes the list.
fn spec_kind_entries() -> Vec<String> {
    let start_marker = "The kinds this version speaks:";
    let end_marker = "A new kind is a specification event";
    let start = SPEC_MD.find(start_marker).unwrap_or_else(|| {
        panic!("the spec carries no kinds-list lead; the drift pin has nothing to read")
    });
    let rest = &SPEC_MD[start..];
    let end = rest
        .find(end_marker)
        .expect("the spec's kind list is never closed");
    rest[..end]
        .lines()
        .filter_map(|line| line.trim().strip_prefix("- `"))
        .filter_map(|tail| tail.split('`').next().map(str::to_owned))
        .collect()
}

#[test]
fn the_spec_kind_list_speaks_exactly_the_code_s_vocabulary() {
    let code: Vec<String> = all_kinds()
        .iter()
        .map(|kind| kind.kind_word().to_owned())
        .collect();
    let doc = spec_kind_entries();
    assert_eq!(
        doc, code,
        "the spec's kind list and the code's EvidenceKind vocabulary \
         drifted apart - the doc lists {doc:?}, the enum speaks {code:?} \
         (the law: a new kind joins the enum, this list, and a version \
         line, never silently)"
    );
}
