// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
//
//! The live lane's Unaccounted entry pins (night-frontier-Z2 moved
//! the builders here - a pure move; the pins moved with them).

use super::*;

#[test]
fn the_file_ring_drop_entry_is_count_backed() {
    // Zero renders nothing (the extend_stats_entries class: the
    // boundary exists only when it fired); a nonzero count rides
    // with the ring named and the window's exposure said plainly.
    assert!(file_ring_drop_entry(0).is_none());
    let entry = file_ring_drop_entry(7).expect("a nonzero drop count carries an entry");
    assert_eq!(entry.count, 7);
    assert_eq!(entry.category, "ring drops");
    assert!(
        entry
            .reason
            .contains("file_events reserve failures since attach"),
        "{}",
        entry.reason
    );
    assert!(entry.reason.contains("may be missing records the same way"));
}

#[test]
fn the_wall_skew_entry_names_the_signed_movement_and_the_bound() {
    let entry = wall_skew_entry(1_700_000_000);
    assert_eq!(entry.count, 1);
    assert_eq!(entry.category, "wall clock skew");
    // The signed movement: forward and backward both name their
    // direction (a clock stepped back is a different story from one
    // stepped forward).
    assert!(
        wall_skew_entry(1_700_000_000)
            .reason
            .contains("moved +1700000000 ns"),
        "{}",
        wall_skew_entry(1_700_000_000).reason
    );
    assert!(
        wall_skew_entry(-1_700_000_000)
            .reason
            .contains("moved -1700000000 ns"),
        "{}",
        wall_skew_entry(-1_700_000_000).reason
    );
    // The bound and the rows' exposure are said plainly.
    assert!(
        entry.reason.contains("beyond the 500 ms bound"),
        "{}",
        entry.reason
    );
    assert!(
        entry
            .reason
            .contains("can sit that far from the times the events happened at"),
        "{}",
        entry.reason
    );
}

// ── night-frontier-Z6, D3: the sleep blackout entry pins ─────────────

#[test]
fn the_sleep_blackout_entry_names_the_span_and_the_absence() {
    // The blackout arm: the span the host spent asleep inside this
    // capture, the mechanism (the stamps' clock does not run there),
    // and the proof-of-absence reading - the hole carried as
    // evidence.
    let entry = sleep_blackout_entry(852_000_000_000 + 7);
    assert_eq!(entry.count, 1);
    assert_eq!(entry.category, "sleep blackout");
    assert!(
        entry.reason.contains("spent 14m 12s asleep"),
        "{}",
        entry.reason
    );
    assert!(
        entry.reason.contains("no event can exist in that span"),
        "{}",
        entry.reason
    );
    assert!(
        entry
            .reason
            .contains("the rows above are the only evidence this window could have"),
        "{}",
        entry.reason
    );
}

#[test]
fn the_sleep_anomaly_entry_names_the_untrustworthy_pairing() {
    // The paravirt arm: a pairing that moved backwards cannot measure
    // a sleep honestly - the withheld measurement is named, never a
    // guessed blackout.
    let entry = sleep_blackout_entry(-300_000_000_000);
    assert_eq!(entry.count, 1);
    assert_eq!(entry.category, "sleep clock anomaly");
    assert!(
        entry.reason.contains("moved backwards by 5m 00s"),
        "{}",
        entry.reason
    );
    assert!(
        entry.reason.contains("paravirt clock resync"),
        "{}",
        entry.reason
    );
    assert!(
        entry.reason.contains("withheld rather than guessed"),
        "{}",
        entry.reason
    );
}

// ── The watch truth (night-frontier-Z10, D7) ────────────────────────

#[test]
fn the_watch_gap_entry_names_the_attach_instant_and_the_span() {
    // The input is the production shape: lane.rs feeds the
    // `format_unix_secs` render, whose trailing "(UTC)" is the only
    // one the entry carries (the seam night-dragon-lts-3, closed in
    // the night-dragon-fly-2 freeze window).
    let entry = watch_gap_entry(
        1_680_000_000_000,
        Some("2026-11-19 09:41:00 (UTC)".to_owned()),
    );
    assert_eq!(entry.count, 1);
    assert_eq!(entry.category, "pre-attach watch gap");
    assert!(
        entry
            .reason
            .contains("the camera was planted at 2026-11-19 09:41:00 (UTC)"),
        "{}",
        entry.reason
    );
    assert!(
        entry.reason.contains("began 28m 00s earlier"),
        "{}",
        entry.reason
    );
    assert!(
        entry
            .reason
            .contains("no event can exist in that span, because the camera was not watching"),
        "{}",
        entry.reason
    );
    assert!(
        entry
            .reason
            .contains("the rows above are the only evidence this window could have"),
        "{}",
        entry.reason
    );
}

#[test]
fn the_watch_gap_entry_degrades_when_the_wall_clock_is_unreadable() {
    let entry = watch_gap_entry(60_000_000_000, None);
    assert!(
        entry
            .reason
            .contains("the camera's attach instant is unreadable"),
        "{}",
        entry.reason
    );
    assert!(
        entry.reason.contains("began 1m 00s earlier"),
        "{}",
        entry.reason
    );
}

// The seam night-dragon-lts-3 rode its freeze window out
// (night-dragon-fly-2): the wrapper once appended its own "(UTC)"
// beside the caller's format_unix_secs suffix and the live render
// carried the doubled "(UTC) (UTC)" - three independent sightings
// across two hardware estates, pinned as a contract through the
// v80.0.0 freeze, then dropped deliberately in this freeze window,
// never a silent patch. The pin now holds the EXACT production
// render: the caller's "(UTC)" is the only one, and no doubling
// can return quietly.
#[test]
fn the_watch_gap_entry_pins_the_single_utc_render() {
    let entry = watch_gap_entry(
        1_680_000_000_000,
        Some("2026-11-19 09:41:00 (UTC)".to_owned()),
    );
    assert_eq!(
        entry.reason,
        "the camera was planted at 2026-11-19 09:41:00 (UTC); \
         the requested window began 28m 00s earlier - no event can exist \
         in that span, because the camera was not watching: the rows above \
         are the only evidence this window could have",
        "{}",
        entry.reason
    );
    // The anti-doubling guard: the wrapper must never re-append a
    // suffix the caller's render already carries.
    assert!(!entry.reason.contains("(UTC) (UTC)"), "{}", entry.reason);
}

#[test]
fn the_clocksource_switch_entry_names_both_regimes() {
    let entry = clocksource_switch_entry("tsc", "hpet");
    assert_eq!(entry.count, 1);
    assert_eq!(entry.category, "clocksource regime");
    assert!(
        entry
            .reason
            .contains("the kernel's clocksource switched across this capture (tsc -> hpet)"),
        "{}",
        entry.reason
    );
    assert!(
        entry
            .reason
            .contains("the stamps stay one CLOCK_MONOTONIC domain"),
        "{}",
        entry.reason
    );
}

// ── night-frontier-Z11: the silent-deletion entry pins ──────────────

#[test]
fn the_clock_step_entry_fine_arm_names_the_demonstrated_floor() {
    // The fine arm (night-frontier-Z14): every pair moved, so the
    // smallest observed step is the demonstrated floor - and the
    // entry's language never claims the clock's TRUE quantum (the
    // mult/shift arithmetic is not exposed to userspace), only what
    // this capture's loop demonstrated. The monotone guarantee is
    // the one non-observation clause, and it is the kernel's.
    let step = crate::info::clockstep::ClockStep {
        reads: 4096,
        zero_deltas: 0,
        min_step_ns: Some(41),
        max_step_ns: 900,
        mean_spacing_ns: 47,
    };
    let entry = clock_step_entry(&step, Some("tsc"));
    assert_eq!(entry.count, 1);
    assert_eq!(entry.category, "clock step");
    assert!(
        entry.reason.contains("the stamps' clock (tsc)"),
        "{}",
        entry.reason
    );
    assert!(
        entry.reason.contains("4095 adjacent reads"),
        "{}",
        entry.reason
    );
    assert!(
        entry
            .reason
            .contains("smallest step observed between adjacent reads was 41 ns"),
        "{}",
        entry.reason
    );
    assert!(
        entry
            .reason
            .contains("mean spacing between reads was 47 ns"),
        "{}",
        entry.reason
    );
    assert!(
        entry.reason.contains("ordered by the clock itself"),
        "{}",
        entry.reason
    );
    assert!(
        entry
            .reason
            .contains("ordering finer than 41 ns was not demonstrated by this capture"),
        "{}",
        entry.reason
    );
    // The regime seat is optional (an unreadable clocksource file is
    // the Z10 named absence): the wording stands without it.
    let bare = clock_step_entry(&step, None);
    assert!(
        bare.reason.contains("the stamps' clock was measured"),
        "{}",
        bare.reason
    );
    assert!(!bare.reason.contains("(tsc)"), "{}", bare.reason);
}

#[test]
fn the_clock_step_entry_coarse_arm_names_the_still_pairs() {
    // The coarse arm: pairs that stood still are the demonstrated
    // coarseness bound - the strongest resolution proof userspace
    // can make, and the entry says indistinguishable-by-stamp in the
    // same breath as the ordering fallback (capture order alone).
    let step = crate::info::clockstep::ClockStep {
        reads: 4096,
        zero_deltas: 37,
        min_step_ns: Some(390),
        max_step_ns: 12_000,
        mean_spacing_ns: 52,
    };
    let entry = clock_step_entry(&step, Some("hpet"));
    assert_eq!(entry.count, 1);
    assert_eq!(entry.category, "clock step");
    assert!(
        entry.reason.contains("the stamps' clock (hpet)"),
        "{}",
        entry.reason
    );
    assert!(
        entry.reason.contains("37 pairs returned the same instant"),
        "{}",
        entry.reason
    );
    assert!(
        entry.reason.contains("indistinguishable by stamp"),
        "{}",
        entry.reason
    );
    assert!(
        entry.reason.contains("ordered by capture order alone"),
        "{}",
        entry.reason
    );
    assert!(
        entry
            .reason
            .contains("demonstrated resolution is coarser than the 52 ns mean read spacing"),
        "{}",
        entry.reason
    );
}

#[test]
fn the_clock_step_entry_degenerate_shape_names_its_own_emptiness() {
    // The unreachable-on-the-live-path shape (a loop with no pairs):
    // the pure builder refuses to invent a floor - the entry says it
    // observed nothing, never a guessed quantum.
    let step = crate::info::clockstep::ClockStep {
        reads: 1,
        zero_deltas: 0,
        min_step_ns: None,
        max_step_ns: 0,
        mean_spacing_ns: 0,
    };
    let entry = clock_step_entry(&step, None);
    assert_eq!(entry.category, "clock step");
    assert!(
        entry.reason.contains("observed no adjacent read pairs"),
        "{}",
        entry.reason
    );
    assert!(!entry.reason.contains("smallest step"), "{}", entry.reason);
}

#[test]
fn the_silent_deletion_entry_names_the_lanes_disagreement() {
    // The input is the production shape: lane.rs feeds the
    // `format_unix_secs` render, whose trailing "(UTC)" is the only
    // marker (the hunt's catch, the same doubled-suffix family the
    // watch-gap seam carried - closed in the night-dragon-fly-2
    // window).
    let entry = silent_deletion_entry("2026-11-23 18:30:00 (UTC)");
    assert_eq!(entry.count, 1);
    assert_eq!(entry.category, "silent deletions");
    // The disagreement, with the log's record instant carried: the
    // log lane spoke, the ring did not.
    assert!(
        entry.reason.contains("the log lane recorded a deletion"),
        "{}",
        entry.reason
    );
    assert!(
        entry.reason.contains("at 2026-11-23 18:30:00 (UTC)"),
        "{}",
        entry.reason
    );
    // The anti-doubling guard: the caller's suffix is the only one.
    assert!(!entry.reason.contains("UTC) UTC"), "{}", entry.reason);
    assert!(
        entry
            .reason
            .contains("the event ring holds no unlink or rename for its inode"),
        "{}",
        entry.reason
    );
}

#[test]
fn the_silent_deletion_entry_names_both_readings_and_stays_honest() {
    let entry = silent_deletion_entry("2026-11-23 18:30:00 (UTC)");
    // The bypass reading and the replaced-path reading share the
    // shape - the entry says so, and hands the cross-validation to
    // the reader instead of claiming the rootkit word on its own.
    assert!(
        entry
            .reason
            .contains("a deletion the camera's hook did not see"),
        "{}",
        entry.reason
    );
    assert!(
        entry.reason.contains("bypassed or blocked"),
        "{}",
        entry.reason
    );
    assert!(entry.reason.contains("a replaced path"), "{}", entry.reason);
    assert!(
        entry.reason.contains("cross-validate with doctor"),
        "{}",
        entry.reason
    );
}
