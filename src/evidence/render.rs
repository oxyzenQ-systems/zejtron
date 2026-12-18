// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
//
//! The Evidence Ledger renderer (night-improve-3): the locked
//! output shape, rendered byte-deterministically. The shape, once,
//! verbatim:
//!
//! ```text
//! Evidence report: <subject>
//! Mode: <live | snapshot | mixed> (window <N>s)
//!
//! Evidence:
//!   <UTC timestamp>  <action>  <actor>  [<provenance>]
//!   ...
//!   Changes in the last <N>s:
//!   ...
//!
//! Unaccounted:
//!   (none observed)
//!   <N> <category> (<reason>)
//!
//! Verdict:
//!   <one-line summary naming what the evidence supports>
//!   <one-line summary naming what the evidence cannot support>
//! ```
//!
//! Locked rules, all enforced here and pinned by test:
//! - UTC everywhere; the first timestamped row carries the `(UTC)`
//!   suffix that declares the column, every row after it stays bare.
//! - The shape is byte-deterministic per capability rung (night-
//!   improve-37 repainted the surface without changing the shape):
//!   the renderer's only environment read is the stdout capability
//!   probe (cached once per process), and in Mono - every pipe, every
//!   `NO_COLOR` run - the render is the exact plain bytes the shape
//!   shipped with, zero escape bytes. On a terminal the tiers ride
//!   the locked scheme: green section headers and verdict labels,
//!   grey mode lines, timestamps and hints, the provenance tags by
//!   evidence strength, and the values (actions, actors, counts,
//!   subjects) unwrapped - white, the terminal default. `NO_COLOR`
//!   needs no honoring beyond the ladder: the wrappers are the
//!   identity there.
//! - Deterministic ordering: the renderer never reorders (the
//!   callers sort), never iterates a hash map. Same rows in, same
//!   bytes out - per rung.
//! - The Changes subsection renders under the state rows: its rows
//!   when there are any, `(no events in the window)` when the window
//!   came back empty, and the named unavailability line (the same
//!   sentence port's window prints - one grammar, one source, two
//!   surfaces: this module owns the sentence, port speaks it from
//!   here) when no event lane could serve at all. An empty window
//!   and an absent lane are different truths.
//! - Unaccounted is always present; empty renders `(none observed)`.
//! - Verdict is always present, exactly two lines.
//! - The custody row (night-frontier-Z15): ONE trailing line - the
//!   self-verifying report. The digest is blake3 (the estate's own
//!   std-only implementation, the one hash family across the object
//!   pin, the release checksums, and the corpus digests) over the
//!   CANONICAL text of every line above it, in render order, joined
//!   by newline - the canonical text being each line with every ANSI
//!   CSI escape sequence removed (the estate's own tier wrappers are
//!   the only escapes the render adds, so a terminal render and a
//!   piped Mono render fold to the SAME bytes: the certificate is
//!   mode-independent by construction). The row is excluded from its
//!   own fold (a fixed point, not a paradox): the digest describes
//!   the evidence, never itself. The estate's render determinism is
//!   certified - same rows in, same bytes out - so the same evidence
//!   always carries the SAME digest, and two filed reports whose
//!   digests disagree are a certificate violation that travels out
//!   of CI and into the buyer's hands with the violation stamped in
//!   the artifact itself. A due-diligence team verifies a filed
//!   report WITHOUT running anything: strip the escapes, fold the
//!   lines above the custody row, compare - [`verify_custody`] is
//!   the reference implementation, pure and published beside the
//!   renderer it mirrors.

use super::EvidenceReport;

/// The unavailability line, the one source of the sentence (the
/// phase-2 grammar): the evidence renderer prints it here, and
/// port's window speaks it from this same function - one grammar,
/// one source, two surfaces. The layering is unchanged: the
/// evidence module still stands alone below the commands (nothing
/// here imports a command); port delegates down, so the sentence
/// can no longer drift between the two surfaces that print it.
pub fn unavailability_line(window_label: &str) -> String {
    format!(
        "Changes in the last {window_label}: unavailable (this binary/run cannot capture \
         events - see zejtron doctor [eBPF])"
    )
}

/// The Mode banner, the one source of the line (the buyer verification honesty
/// contract): `Mode: <base> (window <label><qualifier>)`, whole line
/// on the grey tier. The evidence renderer prints it for
/// holds/touch/why, and port's window speaks it from this same
/// function - the same one-grammar-one-source-two-surfaces law
/// [`unavailability_line`] already carries, so the banner cannot
/// drift between the surfaces that print it. `base` is the mode word
/// (the `Mode::base` vocabulary); `qualifier` is the lane qualifier
/// with its leading `, ` (the `Mode::lane_qualifier` vocabulary), or
/// empty for the lanes that need none.
pub fn mode_line(base: &str, window_label: &str, qualifier: &str) -> String {
    crate::output::grey_out(&format!("Mode: {base} (window {window_label}{qualifier})"))
}

/// Render the full report. Pure function of its input plus the
/// cached stdout capability (the one environment read); no clock
/// reads (the rows carry their own times). Mono renders the exact
/// plain bytes the shape shipped with.
pub fn render_report(report: &EvidenceReport) -> String {
    let mut lines: Vec<String> = Vec::new();

    // The header: subject, then the mode line with the window (and
    // the lane qualifier inside the same parentheses). Roles: the
    // report label rides green (the section header), the subject is
    // the value and stays unwrapped, the mode line rides grey (the
    // locked scheme's secondary content).
    lines.push(format!(
        "{} {}",
        crate::output::ok_out("Evidence report:"),
        report.subject
    ));
    lines.push(grey_mode_line(report));
    lines.push(String::new());

    // The Evidence block: the state rows first, then the Changes
    // subsection. The (UTC) suffix marks the first timestamped row
    // of the whole report - one declaration, bare rows after it.
    lines.push(crate::output::ok_out("Evidence:"));
    let mut utc_marked = false;
    for row in &report.measured {
        let line = row.render_line(should_mark_utc(row, &mut utc_marked));
        lines.push(format!("  {line}"));
    }
    // The Changes subsection rides whenever there is any event-lane
    // state to name: rows, the absent-lane unavailability, or a lane
    // that RAN and came back empty (the mode line just promised a
    // fallback; an empty window is a finding, not a missing section).
    // The one silent case is a report with no event-lane state at
    // all - the port targets, whose unaccounted block names the
    // inapplicability instead.
    let lane_ran = !matches!(report.mode, super::Mode::SnapshotNoLane)
        || report.changes.unavailable
        || !report.changes.rows.is_empty();
    if lane_ran {
        lines.push(crate::output::ok_out(&format!(
            "  Changes in the last {}:",
            report.window_label
        )));
        if report.changes.unavailable {
            lines.push(format!(
                "  {}",
                crate::output::grey_out(&unavailability_line(&report.window_label))
            ));
        } else if report.changes.rows.is_empty() {
            lines.push(format!(
                "  {}",
                crate::output::grey_out("(no events in the window)")
            ));
        } else {
            for row in &report.changes.rows {
                lines.push(format!(
                    "  {}",
                    row.render_line(should_mark_utc(row, &mut utc_marked))
                ));
            }
        }
    }
    lines.push(String::new());

    // Unaccounted: always present, `(none observed)` when empty.
    lines.push(crate::output::ok_out("Unaccounted:"));
    if report.unaccounted.is_empty() {
        lines.push(format!("  {}", crate::output::grey_out("(none observed)")));
    } else {
        for entry in &report.unaccounted {
            lines.push(format!("  {}", entry.render_line()));
        }
    }
    lines.push(String::new());

    // Verdict: always present, exactly two lines. The labels ride
    // green (the verdict is the report's primary content); the
    // verdict texts stay unwrapped - they are composed of the values
    // (names, PIDs, counts) the user came for.
    lines.push(crate::output::ok_out("Verdict:"));
    lines.push(format!(
        "  {} {}",
        crate::output::ok_out("The evidence supports:"),
        report.verdict.supports
    ));
    lines.push(format!(
        "  {} {}",
        crate::output::ok_out("The evidence cannot support:"),
        report.verdict.cannot_support
    ));

    // The custody row (night-frontier-Z15): the self-verifying
    // report's own line. The fold covers every line above, canonical
    // (escape-stripped), render order, newline-joined; the row
    // excludes itself - the digest describes the evidence, never
    // itself. blake3 is the estate's own std-only implementation (the
    // corpus pins its multi-chunk behavior against the reference
    // b3sum), zero new dependencies.
    let custody = custody_digest(&lines);
    lines.push(format!(
        "  {}",
        crate::output::grey_out(&format!(
            "custody: blake3 {custody} over {} rows",
            lines.len()
        ))
    ));

    lines.join("\n")
}

/// The canonical fold: every rendered line, escape-stripped, in
/// render order, newline-joined, through the estate's own blake3.
/// The one definition the custody row's digest and the verifier's
/// re-derivation both speak - a fold that drifted between the two
/// would certify nothing.
pub(crate) fn custody_digest(lines: &[String]) -> String {
    let canonical: String = lines
        .iter()
        .map(|line| strip_ansi(line))
        .collect::<Vec<_>>()
        .join("\n");
    crate::info::provenance::blake3::blake3_hex(canonical.as_bytes())
}

/// The test-side fold over an arbitrary canonical string: the
/// golden-vector and fixed-point pins drive it with the exact bytes
/// they want hashed (the reference b3sum's own input shape), never a
/// rendered report they would have to re-parse.
#[cfg(test)]
pub(crate) fn custody_digest_test_hook(canonical: &str) -> String {
    crate::info::provenance::blake3::blake3_hex(canonical.as_bytes())
}

/// Verify a rendered report's custody row WITHOUT running anything
/// (the due-diligence seam, night-frontier-Z15): find the custody
/// line, fold the canonical text of every line above it, and compare
/// against the digest the line carries. `Ok(())` is the filed
/// report's own proof; `Err` names exactly which part of the chain
/// disagrees - a missing row, a mis-parsed digest, or a fold that
/// does not match (the certificate violation, named). Pure: the
/// buyer's own tooling mirrors this function against the spec's fold
/// definition; the reference implementation is here so the mirror
/// has something to mirror. The binary itself never calls it - the
/// verification runs in the BUYER's tooling (that is the whole
/// point: the filed artifact verifies without the tool) - and the
/// test suite drives it end to end; the scoped allow names that
/// split, the events.rs BPF-side-constant precedent.
#[allow(dead_code)]
pub fn verify_custody(rendered: &str) -> Result<(), String> {
    let lines: Vec<String> = rendered.lines().map(|l| l.to_owned()).collect();
    let Some(index) = lines.iter().rposition(|line| {
        strip_ansi(line)
            .trim_start()
            .starts_with("custody: blake3 ")
    }) else {
        return Err("no custody row in the report - a report without one is \
                    not a self-verifying artifact"
            .to_owned());
    };
    let custody_line = strip_ansi(&lines[index]);
    let trimmed = custody_line.trim_start();
    let rest = trimmed
        .strip_prefix("custody: blake3 ")
        .expect("the prefix was matched above");
    let mut parts = rest.split_whitespace();
    let Some(digest) = parts.next() else {
        return Err("the custody row carries no digest".to_owned());
    };
    if digest.len() != 64 || !digest.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!(
            "the custody digest {digest:?} is not a 64-character hex blake3"
        ));
    }
    let Some(count_word) = parts.next() else {
        return Err("the custody row carries no row count".to_owned());
    };
    if count_word != "over" {
        return Err(format!(
            "the custody row's count word is {count_word:?}, not 'over' - the fold \
             definition moved; refusing rather than misreading"
        ));
    }
    let Some(count_part) = parts.next() else {
        return Err("the custody row carries no row count".to_owned());
    };
    let count: usize = count_part
        .parse()
        .map_err(|_| format!("the custody row count {count_part:?} is not a number"))?;
    if count != index {
        return Err(format!(
            "the custody row claims {count} rows above it but the report carries {index} - \
             the row count disagrees with the report it certifies"
        ));
    }
    let recomputed = custody_digest(&lines[..index]);
    if recomputed != digest {
        return Err(format!(
            "the custody fold does not match: the report carries {digest} but the \
             rows above fold to {recomputed} - the certificate violation, named"
        ));
    }
    Ok(())
}

/// Strip every ANSI CSI escape sequence from `text`: the canonical
/// text the custody fold speaks. The estate's tier wrappers are SGR
/// sequences (`ESC [ params m`), the only escapes the renderer adds,
/// and a piped Mono render wraps with the identity, so the strip
/// is the identity there and the exact plain text on a terminal: the
/// fold is mode-independent by construction. The state machine is
/// the standard CSI grammar (ESC [ ... final byte 0x40..=0x7e; a
/// bare ESC consumes one following byte), so a verifier re-derives
/// it with any standard ANSI stripper.
pub(crate) fn strip_ansi(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            match chars.peek() {
                Some('[') => {
                    chars.next();
                    // Consume the parameter bytes and one final byte.
                    while let Some(&n) = chars.peek() {
                        chars.next();
                        if ('\u{40}'..='\u{7e}').contains(&n) {
                            break;
                        }
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
            continue;
        }
        out.push(c);
    }
    out
}

/// The mode line: `Mode: <base> (window <label><qualifier>)`. The
/// whole line rides the grey tier - the locked scheme's secondary
/// content (mode lines). In Mono the wrap is the identity. Spoken
/// through [`mode_line`], the one source, since the buyer verification audit (port's
/// window joined the surfaces that print the banner).
fn grey_mode_line(report: &EvidenceReport) -> String {
    mode_line(
        report.mode.base(),
        &report.window_label,
        report.mode.lane_qualifier(),
    )
}

/// The (UTC) marking rule: the first row that carries a real
/// timestamp gets the declaration; rows before it (an `unknown` row
/// can precede it) and every row after it stay bare.
fn should_mark_utc(row: &super::row::EvidenceRow, marked: &mut bool) -> bool {
    if *marked {
        return false;
    }
    if row.unix_secs.is_some() {
        *marked = true;
        return true;
    }
    false
}

#[cfg(test)]
#[path = "../../test/evidence/render_tests.rs"]
mod tests;
