// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Renderer pins for the Evidence Ledger (night-improve-3): the
//! locked output shape, all four sections, byte-deterministic, no
//! ANSI escape bytes ever. Wired from src/evidence/render.rs.

use super::super::row::{EvidenceActor, EvidenceKind, EvidenceRow, Provenance};
use super::super::{ChangesSection, Mode, UnaccountedEntry, Verdict};
use super::*;

const FIXED_SECS: i64 = 1_767_225_600; // 2026-01-01 00:00:00 UTC
const FIXED_LATER: i64 = 1_767_225_607; // +7s

fn sample_report() -> EvidenceReport {
    EvidenceReport {
        subject: "/etc/passwd".to_owned(),
        mode: Mode::Live,
        window_label: "10s".to_owned(),
        measured: vec![
            EvidenceRow::new(
                Some(FIXED_SECS),
                EvidenceKind::Held {
                    via: "fd 3 (rw)".to_owned(),
                },
                EvidenceActor::process("sshd", 1234, "root"),
                Provenance::Measured,
            ),
            EvidenceRow::new(
                Some(FIXED_SECS),
                EvidenceKind::Held {
                    via: "mmap rw-p".to_owned(),
                },
                EvidenceActor::process("python3", 77, "nightky"),
                Provenance::Measured,
            ),
        ],
        changes: ChangesSection {
            rows: vec![
                EvidenceRow::new(
                    Some(FIXED_LATER),
                    EvidenceKind::Opened,
                    EvidenceActor::process("cat", 9, "root"),
                    Provenance::Observed,
                ),
                EvidenceRow::new(
                    Some(FIXED_LATER),
                    EvidenceKind::Modified {
                        via: Some("audit log"),
                    },
                    EvidenceActor::process("cron", 123, "root"),
                    Provenance::Inferred,
                ),
            ],
            unavailable: false,
        },
        unaccounted: vec![UnaccountedEntry::new(
            2,
            "writes",
            "no visible PID - namespace boundary or exited before attribution",
        )],
        verdict: Verdict {
            supports: "the supports line".to_owned(),
            cannot_support: "the cannot-support line".to_owned(),
        },
    }
}

#[test]
fn the_locked_shape_renders_verbatim() {
    let out = render_report(&sample_report());
    // The custody row (night-frontier-Z15) rides LAST; the sixteen
    // lines above it stay the locked shape, verbatim.
    let mut lines = out.lines();
    let body: String = lines.by_ref().take(16).collect::<Vec<_>>().join("\n");
    assert_eq!(
        body,
        "Evidence report: /etc/passwd\n\
         Mode: live (window 10s)\n\
         \n\
         Evidence:\n\
         \x20 2026-01-01 00:00:00 (UTC)  held via fd 3 (rw)  sshd (pid 1234, root)  [measured]\n\
         \x20 2026-01-01 00:00:00  held via mmap rw-p  python3 (pid 77, nightky)  [measured]\n\
         \x20 Changes in the last 10s:\n\
         \x20 2026-01-01 00:00:07  opened  cat (pid 9, root)  [observed]\n\
         \x20 2026-01-01 00:00:07  modified (audit log)  cron (pid 123, root)  [inferred]\n\
         \n\
         Unaccounted:\n\
         \x20 2 writes (no visible PID - namespace boundary or exited before attribution)\n\
         \n\
         Verdict:\n\
         \x20 The evidence supports: the supports line\n\
         \x20 The evidence cannot support: the cannot-support line"
    );
    let custody = lines.next().expect("the custody row rides last");
    assert!(
        custody.starts_with("  custody: blake3 ") && custody.ends_with(" over 16 rows"),
        "the custody row names the algorithm, the digest, and the count: {custody}"
    );
    let digest = custody
        .trim_start()
        .strip_prefix("custody: blake3 ")
        .and_then(|rest| rest.split_whitespace().next())
        .expect("the custody digest rides the row");
    assert_eq!(digest.len(), 64, "the digest is a full blake3 hex");
    assert!(
        lines.next().is_none(),
        "the custody row is the LAST line - nothing rides after it"
    );
}

#[test]
fn only_the_first_timestamped_row_carries_the_utc_declaration() {
    let out = render_report(&sample_report());
    let lines: Vec<&str> = out.lines().collect();
    // Row 1 keeps the suffix; rows 2-4 are bare.
    assert!(lines[4].contains("(UTC)"));
    assert!(!lines[5].contains("(UTC)"));
    assert!(!lines[7].contains("(UTC)"));
}

#[test]
fn an_empty_window_and_an_absent_lane_are_different_truths() {
    let mut report = sample_report();
    report.mode = Mode::SnapshotNoLane;
    report.changes = ChangesSection {
        rows: Vec::new(),
        unavailable: true,
    };
    let out = render_report(&report);
    assert!(out.contains("  Changes in the last 10s:"));
    assert!(out.contains(
        "Changes in the last 10s: unavailable (this binary/run cannot capture events - \
         see zejtron doctor [eBPF])"
    ));
    // The available-but-empty-window shape (a lane that ran and found
    // nothing) is pinned by its own test; this one stays on the
    // absent-lane truth.
}

#[test]
fn empty_unaccounted_renders_none_observed() {
    let mut report = sample_report();
    report.unaccounted = Vec::new();
    let out = render_report(&report);
    assert!(out.contains("Unaccounted:\n  (none observed)"));
}

#[test]
fn a_lane_that_ran_and_found_nothing_still_prints_the_changes_section() {
    // The mode line promised a fallback; an empty window is a
    // finding, not a missing section - even when the measured rows
    // are empty too (a path no visible process holds).
    let report = EvidenceReport {
        subject: "/etc/passwd".to_owned(),
        mode: Mode::SnapshotJournal,
        window_label: "5s".to_owned(),
        measured: Vec::new(),
        changes: ChangesSection::default(),
        unaccounted: Vec::new(),
        verdict: Verdict {
            supports: String::new(),
            cannot_support: String::new(),
        },
    };
    let out = render_report(&report);
    assert!(out.contains("  Changes in the last 5s:\n  (no events in the window)"));
}

#[test]
fn sparse_evidence_renders_its_verdict_and_empty_sections_still_print() {
    let report = EvidenceReport {
        subject: ":8080".to_owned(),
        mode: Mode::SnapshotNoLane,
        window_label: "10s".to_owned(),
        measured: Vec::new(),
        changes: ChangesSection::default(),
        unaccounted: Vec::new(),
        verdict: Verdict {
            supports: "nothing visibly holds the socket now".to_owned(),
            cannot_support: "any change in the window (no event lane was available)".to_owned(),
        },
    };
    let out = render_report(&report);
    // No Changes subsection rides when there is nothing to name.
    assert!(!out.contains("Changes in the last"));
    assert!(out.contains("Evidence:\n\nUnaccounted:\n  (none observed)"));
}

#[test]
fn rendering_is_deterministic_same_report_same_bytes() {
    assert_eq!(
        render_report(&sample_report()),
        render_report(&sample_report())
    );
}

#[test]
fn no_ansi_escape_bytes_ever() {
    let out = render_report(&sample_report());
    assert!(
        !out.contains('\u{1b}'),
        "the ledger never colors, so NO_COLOR needs no honoring"
    );
}

// ── night-frontier-Z15: the chain-of-custody row ──────────────────

#[test]
fn the_custody_row_certifies_its_own_report_without_running_anything() {
    // The self-verifying report's own law: the rendered text carries
    // everything its verification needs. verify_custody re-folds the
    // lines above the row and compares - the due-diligence workflow,
    // zero tool runs.
    let out = render_report(&sample_report());
    crate::evidence::render::verify_custody(&out)
        .unwrap_or_else(|e| panic!("the report's own custody row must verify: {e}"));
}

#[test]
fn the_custody_digest_is_the_cross_implementation_golden_vector() {
    // The fold through the estate's own blake3, against the reference
    // b3sum 1.8.7 binary's digest of the SAME canonical bytes (the
    // sample report's sixteen plain lines, newline-joined, no
    // trailing newline - the join's own shape): one input, two
    // implementations, one digest. The corpus pins the hash over
    // megabytes; this pins the FOLD PATH the custody row speaks.
    let out = render_report(&sample_report());
    let lines: Vec<&str> = out.lines().collect();
    let canonical = lines[..16].join("\n");
    assert_eq!(
        crate::evidence::render::custody_digest_test_hook(&canonical),
        "adfb55d50fb0b91df0e5250a88d46225b825501b69dc6dcbfd97da5b4a492865"
    );
}

#[test]
fn the_custody_digest_is_mode_independent_by_construction() {
    // The strip is the identity in Mono (the wrappers are the
    // identity there) and the exact plain text on a terminal: the
    // SAME lines fold to the SAME digest under both renders. The
    // test drives the stripper over the estate's own wrapper shapes.
    let plain = "Verdict:\n  The evidence supports: x";
    let decorated = "\u{1b}[32mVerdict:\u{1b}[0m\n  \u{1b}[32mThe evidence supports:\u{1b}[0m x";
    assert_eq!(
        crate::evidence::render::strip_ansi(decorated),
        plain,
        "the stripper recovers the canonical text from the wrapped form"
    );
    // And a bare ESC (no CSI) consumes exactly one following byte -
    // the standard grammar's own shape, the mirror's own law.
    assert_eq!(crate::evidence::render::strip_ansi("\u{1b}xok"), "ok");
}

#[test]
fn the_custody_digest_changes_when_a_row_changes() {
    // The certificate's teeth: one byte of evidence moved, the
    // digest moves. Two renders of the same report agree (the
    // determinism certificate's own shape); a tampered report's
    // fold disagrees with the row it carries - the violation named.
    let out = render_report(&sample_report());
    let mut tampered = out.replace("the supports line", "the supports line.");
    // The tampered text keeps the ORIGINAL custody row - exactly the
    // filed-artifact class the verification exists for.
    match crate::evidence::render::verify_custody(&tampered) {
        Err(message) => {
            assert!(
                message.contains("fold does not match"),
                "the violation names itself: {message}"
            );
        }
        Ok(()) => panic!("a tampered report must not verify"),
    }
    // And a report whose custody DIGEST was doctored (the rows
    // untouched) fails the same way - the row is evidence too.
    tampered = out
        .lines()
        .enumerate()
        .map(|(i, line)| {
            if line.contains("custody: blake3") {
                line.replacen(
                    "custody: blake3 ",
                    "custody: blake3 0000000000000000000000000000000000000000000000000000000000000000 ",
                    1,
                )
            } else {
                line.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(crate::evidence::render::verify_custody(&tampered).is_err());
}

#[test]
fn the_custody_row_excludes_itself_from_its_own_fold() {
    // The fixed point, pinned as the negative: folding the rows ABOVE
    // the custody row reproduces its digest; folding the custody row
    // itself in would be a DIFFERENT digest - the row describes the
    // evidence, never itself.
    let out = render_report(&sample_report());
    let lines: Vec<&str> = out.lines().collect();
    let custody = lines.last().expect("the custody row rides last");
    let digest_in_row = custody
        .trim_start()
        .strip_prefix("custody: blake3 ")
        .and_then(|rest| rest.split_whitespace().next())
        .expect("the digest rides the row");
    let with_self = crate::evidence::render::custody_digest_test_hook(&lines.join("\n"));
    assert_ne!(
        with_self, digest_in_row,
        "the row's own bytes must not ride its fold - the fixed point's negative"
    );
}

#[test]
fn the_custody_verifier_names_a_report_without_a_row() {
    // A report without a custody row is not a self-verifying
    // artifact - the verifier refuses by name, never guesses.
    let no_row = render_report(&sample_report())
        .lines()
        .filter(|line| !line.contains("custody: blake3"))
        .collect::<Vec<_>>()
        .join("\n");
    match crate::evidence::render::verify_custody(&no_row) {
        Err(message) => assert!(
            message.contains("no custody row"),
            "the refusal names the class: {message}"
        ),
        Ok(()) => panic!("a report without a custody row must not verify"),
    }
}
