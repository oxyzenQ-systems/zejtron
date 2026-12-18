// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! The live lane's Unaccounted entry builders (night-frontier-Z2
//! moved them here - a PURE move under the 600-LOC cap, the
//! json/gpu.rs sibling precedent): the count-backed drop-truth entry
//! and the state-backed wall-clock skew entry the evidence ledgers
//! (holds, touch, why) render. One module, one concern - the
//! boundaries the live lane names - so the ledger grammar's additive
//! entries live beside each other, not beside the row loop.

use crate::evidence::UnaccountedEntry;

/// The file ring's drop-truth entry (night-frontier-Z1): one
/// Unaccounted entry for the file_events reserve failures, `None`
/// when the count is zero (the count-backed boundary class - an
/// entry that says "0 drops" on every run would read as noise, and
/// the boundary exists only when it fired). Pure, so the wording and
/// the threshold are pinnable without a pinned map.
pub(crate) fn file_ring_drop_entry(drops: u64) -> Option<UnaccountedEntry> {
    (drops > 0).then(|| {
        UnaccountedEntry::new(
            drops as usize,
            "ring drops",
            "file_events reserve failures since attach - events the kernel \
             saw but the ring could not hold; the window above may be \
             missing records the same way",
        )
    })
}

/// The wall-clock skew entry (night-frontier-Z2): one Unaccounted
/// entry for a wall-clock movement measured across the capture
/// (beyond the half-second bound), the signed movement named and the
/// rows' exposure said plainly. Pure, so the wording and the shape
/// are pinnable without two live clock reads.
pub(crate) fn wall_skew_entry(skew_ns: i128) -> UnaccountedEntry {
    UnaccountedEntry::new(
        1,
        "wall clock skew",
        format!(
            "the wall clock moved {skew_ns:+} ns across this capture \
             (beyond the 500 ms bound) - the civil times above render \
             under the post-capture offset and can sit that far from \
             the times the events happened at"
        ),
    )
}

/// The sleep blackout entry (night-frontier-Z6, D3): the proof of
/// absence a moving BOOTTIME-MONOTONIC gap carries. A POSITIVE delta
/// is the blackout arm - the span the host spent asleep inside this
/// capture, where no event can exist because the stamps' clock does
/// not run there: the hole becomes evidence instead of an unexplained
/// gap. A NEGATIVE delta is the anomaly arm - the clock pairing
/// itself moved backwards (a paravirt resync), so the pairing cannot
/// measure a sleep honestly and the withheld measurement is named
/// instead of trusted. Pure, so the wording and the two arms are
/// pinnable without a live suspend.
pub(crate) fn sleep_blackout_entry(sleep_delta_ns: i128) -> UnaccountedEntry {
    if sleep_delta_ns > 0 {
        let span = crate::info::clock::format_sleep_span(sleep_delta_ns);
        UnaccountedEntry::new(
            1,
            "sleep blackout",
            format!(
                "the host spent {span} asleep inside this capture - \
                 CLOCK_BOOTTIME diverged from the stamps' CLOCK_MONOTONIC \
                 by the same span, and the stamps' clock does not run \
                 while the host sleeps: no event can exist in that span, \
                 and the rows above are the only evidence this window \
                 could have"
            ),
        )
    } else {
        let span = crate::info::clock::format_sleep_span(-sleep_delta_ns);
        UnaccountedEntry::new(
            1,
            "sleep clock anomaly",
            format!(
                "the sleep measurement moved backwards by {span} across \
                 this capture - the BOOTTIME-MONOTONIC pairing itself is \
                 untrustworthy here (a paravirt clock resync), so any \
                 blackout report for this window is withheld rather \
                 than guessed"
            ),
        )
    }
}

/// The watch-truth entry (night-frontier-Z10, D7): the proof of
/// absence the camera ITSELF causes - a requested window whose span
/// began before the camera existed. The drop census names the
/// kernel's failures (events seen but not held), the sleep blackout
/// names the host's (stamps the clock did not run through); the
/// pre-attach span is the third absence, the watcher's own - no
/// event can exist there because NOTHING was watching yet. The
/// wording carries the attach instant (wall time, UTC) and the gap
/// span, the Z6 language's third leg. `gap_ns` rides only past the
/// one-second materiality bound (the caller's bound - a sub-second
/// edge is the command's own startup cost), so a window fully
/// inside the camera's life adds NOTHING to the render: the
/// negative test pins the byte silence. `attach_wall` is `None`
/// when the wall clock was unreadable at stamp time - the row then
/// names the gap alone rather than guessing a clock.
///
/// The seam the audit records (night-dragon-lts-3): the only
/// production caller (lane.rs) feeds `format_unix_secs` output,
/// which already carries the trailing "(UTC)". The wrapper once
/// appended its own, and the live render carried the doubled
/// "(UTC) (UTC)" - observed on night-dragon-lts hardware under the
/// sudo lane, then re-observed twice more across two hardware
/// estates, and pinned as a frozen contract through the v80.0.0
/// freeze (the holds-seam law). This freeze window dropped the
/// wrapper's "(UTC)" deliberately (night-dragon-fly-2): the
/// caller's suffix is the only one now, the pin test holds the
/// exact single-UTC render, and the boundary change is recorded in
/// the audit doc and the changelog - never a silent patch.
pub(crate) fn watch_gap_entry(gap_ns: i128, attach_wall: Option<String>) -> UnaccountedEntry {
    let span = crate::info::clock::format_sleep_span(gap_ns);
    let planted = attach_wall
        .map(|t| format!("the camera was planted at {t}; "))
        .unwrap_or_else(|| "the camera's attach instant is unreadable; ".to_owned());
    UnaccountedEntry::new(
        1,
        "pre-attach watch gap",
        format!(
            "{planted}the requested window began {span} earlier - no event can exist in that span, because the camera was not watching: the rows above are the only evidence this window could have"
        ),
    )
}

/// The clocksource regime entry (night-frontier-Z10, D7): the
/// kernel's clocksource switched ACROSS the capture - the stamps'
/// CLOCK_MONOTONIC precision regime moved under the window (the
/// watchdog's tsc-unstable fallback, a boot-time hpet that settled
/// to tsc). The stamps stay ordered and comparable (one clock
/// domain), but the precision CLASS the durations ride changed, and
/// the row says so instead of letting a histogram read the two
/// regimes as one. Rides only when the regime demonstrably moved
/// (both ends readable and different) - the same materiality bound
/// every state-backed boundary carries.
pub(crate) fn clocksource_switch_entry(pre: &str, post: &str) -> UnaccountedEntry {
    UnaccountedEntry::new(
        1,
        "clocksource regime",
        format!(
            "the kernel's clocksource switched across this capture ({pre} -> {post}) - the stamps stay one CLOCK_MONOTONIC domain, but the precision regime the durations ride changed under the window: the kernel watchdog or the platform moved the source mid-capture"
        ),
    )
}

/// The silent-deletion entry (night-frontier-Z11): the two lanes'
/// disagreement about a deletion. The audit log recorded a successful
/// path-removing syscall (the unlink/rename family) naming this path
/// and this inode inside the window; the event ring - the camera's
/// own record of the same window - holds no unlink and no rename for
/// it. One of the kernel's two lanes saw what the other did not: a
/// hook the camera did not fire (bypassed or blocked) prints this
/// shape, and so does a replaced path that survived the probe's
/// inode guard. The entry records the disagreement and names what it
/// cannot distinguish - it never claims the rootkit word on its own.
/// Pure, so the wording is pinnable without a live audit trail.
/// The record instant rides the caller's `format_unix_secs` render,
/// whose trailing "(UTC)" is the only marker - the hunt's catch the
/// night-dragon-fly-2 window closed: the wrapper once appended its
/// own " UTC" and the live render carried the doubled suffix, the
/// same family seam night-dragon-lts-3 pinned for the watch-gap
/// entry.
pub(crate) fn silent_deletion_entry(record_wall: &str) -> UnaccountedEntry {
    UnaccountedEntry::new(
        1,
        "silent deletions",
        format!(
            "the log lane recorded a deletion of this path (at {record_wall}), \
             but the event ring holds no unlink or rename for its inode in this \
             window - the log's lane and the camera disagree; a deletion the \
             camera's hook did not see (bypassed or blocked) and a replaced \
             path read the same shape here - cross-validate with doctor and \
             the host's audit trail"
        ),
    )
}

/// The clock-step entry (night-frontier-Z14, the stamp's own error
/// bar): the resolution of the clock the stamps ride, measured by
/// this capture's own bounded loop and named in the Unaccounted
/// block - "nanosecond precision" as a per-capture fact with an
/// error bar, not a vendor claim. State-backed (like the wall-skew
/// entry): it rides whenever the measurement answered, because the
/// ordering resolution of the stamps is a fact of EVERY live window,
/// not an anomaly to be named only when it fires. Every clause is an
/// observation of the loop or a kernel guarantee (the monotone
/// clock orders differing stamps); the mult/shift quantum itself is
/// not exposed to userspace, and the entry claims only what the loop
/// DEMONSTRATED - the smallest step seen, never the clock's true
/// step. The clocksource regime name rides beside the numbers (the
/// Z10 regime row's own reader) so the physics is anchored: a tsc
/// floor and an hpet dwell read differently for a reason.
///
/// The coarse arm (pairs that stood still) is the strongest honest
/// coarseness proof userspace can make: two reads S ns apart that
/// returned the SAME instant prove the clock does not resolve
/// S-scale intervals - no inferred quantum, a demonstrated bound.
pub(crate) fn clock_step_entry(
    step: &crate::info::clockstep::ClockStep,
    clocksource: Option<&str>,
) -> UnaccountedEntry {
    let pairs = step.reads.saturating_sub(1);
    let regime = clocksource
        .map(|name| format!(" ({name})"))
        .unwrap_or_default();
    match (step.zero_deltas, step.min_step_ns) {
        // The fine arm: every pair moved, so the smallest observed
        // step is the demonstrated floor. The kernel's monotone
        // guarantee orders every differing pair - the one claim here
        // that is not an observation.
        (0, Some(floor)) => UnaccountedEntry::new(
            1,
            "clock step",
            format!(
                "the stamps' clock{regime} was measured at this window's open: \
                 across {pairs} adjacent reads of CLOCK_MONOTONIC (the userspace \
                 twin of the stamps' own bpf_ktime_get_ns domain) no two reads \
                 returned the same instant, the smallest step observed between \
                 adjacent reads was {floor} ns, and the mean spacing between \
                 reads was {} ns - rows whose stamps differ are ordered by the \
                 clock itself, while ordering finer than {floor} ns was not \
                 demonstrated by this capture",
                step.mean_spacing_ns
            ),
        ),
        // The degenerate guard: a loop with no adjacent pairs (and
        // none that stood still) observed nothing - the live path's
        // fixed 4096-read constant cannot reach this shape, and the
        // pure builder refuses to invent a floor for it.
        (0, None) => UnaccountedEntry::new(
            1,
            "clock step",
            "the clock-step measurement observed no adjacent read pairs - no \
             resolution fact rides this capture",
        ),
        // The coarse arm (every other shape carries standing-still
        // pairs): the strongest coarseness proof userspace can make -
        // two reads S ns apart that returned the SAME instant
        // demonstrate the clock does not resolve S-scale intervals.
        (zero, _) => UnaccountedEntry::new(
            1,
            "clock step",
            format!(
                "the stamps' clock{regime} was measured at this window's open: \
                 across {pairs} adjacent reads of CLOCK_MONOTONIC (the userspace \
                 twin of the stamps' own bpf_ktime_get_ns domain) {zero} pairs \
                 returned the same instant - the clock's output holds still \
                 between steps, so two events inside one step are \
                 indistinguishable by stamp (rows sharing a timestamp are \
                 ordered by capture order alone), and the demonstrated \
                 resolution is coarser than the {} ns mean read spacing",
                step.mean_spacing_ns
            ),
        ),
    }
}

#[cfg(test)]
#[path = "../../test/commands/lane_unaccounted_tests.rs"]
mod tests;
