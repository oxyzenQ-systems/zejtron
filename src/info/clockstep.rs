// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! The clock-step law (night-frontier-Z14, the stamp's own error
//! bar): every live capture measures and names the resolution of the
//! clock its own stamps ride. "Nanosecond precision" is a claim every
//! vendor prints and none measures; this module turns it into a
//! per-capture fact with an error bar, in the Z2/Z6/Z10 family's own
//! voice - every clause an observation or a kernel guarantee,
//! nothing inferred.
//!
//! WHAT IS MEASURED, AND WHAT IS HONESTLY NOT: the kernel converts
//! its raw counter (tsc, hpet, acpi_pm) into CLOCK_MONOTONIC
//! nanoseconds through per-clocksource mult/shift constants, and
//! THOSE CONSTANTS ARE NOT EXPOSED TO USERSPACE - no /sys or /proc
//! seat names them, and reading them would take a kernel module this
//! read-only tool will never carry. The honest observable is the
//! EMPIRICAL floor: a bounded loop of consecutive CLOCK_MONOTONIC
//! reads (the userspace twin of the stamps' own bpf_ktime_get_ns
//! domain - the same timekeeper, the same conversion pair, read
//! through the vDSO), folded into four facts:
//!
//! - the count of adjacent read pairs that returned the SAME instant
//!   (proof the clock's output holds still between steps: a
//!   demonstration that the resolution is COARSER than the read
//!   spacing, in the strongest possible direction - two reads S ns
//!   apart that agree prove the clock does not resolve S-scale
//!   intervals);
//! - the smallest NONZERO step ever observed between adjacent reads
//!   (the demonstrated resolution floor: no step smaller than this
//!   was ever seen, so ordering finer than this was not
//!   demonstrated - never claimed as the clock's true quantum,
//!   which the mult/shift arithmetic hides);
//! - the largest single step (the loop's own jitter ceiling, the
//!   number that keeps the other two honest - a preemption or a
//!   vDSO miss rides here, and the row's language never lets a
//!   jittered maximum masquerade as the floor);
//! - the mean spacing between reads (the loop's own cost, the scale
//!   the zero-delta arm's coarseness proof rides).
//!
//! THE CLAIMS THE ROW MAY AND MAY NOT MAKE (pinned by the wording
//! tests): the stamps ride a monotone clock, so two records whose
//! stamps DIFFER are ordered by the clock itself - that is the
//! kernel's guarantee, and the row may state it. Two records whose
//! stamps are EQUAL are ordered by capture order alone; how far apart
//! in real time they may be is bounded by the clock's own step,
//! which this capture did not pin from below (the dwell can exceed
//! the quantum) - so the row names only what the loop DEMONSTRATED,
//! never a simultaneity radius. The split is the whole honesty of
//! this entry: observation on one side, guarantee on the other, and
//! no bridge of inference between them.
//!
//! The fold is pure over the sample window (the Kani tier proves its
//! arithmetic for all legal domains - the partition identity, the
//! min/max ordering, the floor-division mean - through the include
//! law, the same bytes the binary runs), and the live measurement is
//! bounded by construction: a fixed sample count, no allocation, one
//! saturated i128 sum.

/// The number of consecutive CLOCK_MONOTONIC reads one measurement
/// takes. Fixed, not adaptive: the cost is bounded and identical on
/// every host (4095 adjacent pairs is far past the point where a
/// tsc-class clock's floor or an hpet-class clock's dwell has shown
/// itself), and a bounded instrument is one a capture can carry
/// without a cost story of its own. At the worst vDSO-miss rate this
/// stays well under a millisecond - noise beside the window it opens.
pub(crate) const CLOCK_STEP_SAMPLES: usize = 4096;

/// One clock-step measurement: the four observed facts above, over
/// `reads` consecutive reads with `reads - 1` adjacent pairs. Every
/// field is an observation of THIS capture's own loop - the struct
/// carries no inferred quantity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClockStep {
    /// The number of reads taken (the constant
    /// [`CLOCK_STEP_SAMPLES`] on the live path).
    pub reads: u64,
    /// Adjacent read pairs that returned the SAME instant. Zero on a
    /// clock whose every read moved; `reads - 1` on a clock that
    /// stood still for the whole loop. The coarse arm's proof.
    pub zero_deltas: u64,
    /// The smallest NONZERO step observed between adjacent reads -
    /// the demonstrated resolution floor. `None` when every pair
    /// returned the same instant (the floor is then bounded above by
    /// nothing the loop saw move).
    pub min_step_ns: Option<u64>,
    /// The largest single step observed between adjacent reads - the
    /// loop's own jitter ceiling (a preemption, a cache miss, a
    /// vDSO fallback). Carried so the row's language can keep the
    /// floor and the ceiling apart.
    pub max_step_ns: u64,
    /// The mean spacing between adjacent reads,
    /// `(last - first) / (reads - 1)` - the loop's own cost, the
    /// scale the zero-delta arm's coarseness proof rides. Zero when
    /// the loop is degenerate (fewer than two reads) or the clock
    /// stood still.
    pub mean_spacing_ns: u64,
}

/// The pure fold over a window of CLOCK_MONOTONIC stamps: the four
/// observed facts, computed with no clock reads. Separated from
/// [`measure_clock_step`] so the arithmetic is pinnable (and
/// provable, the Kani tier's for-all) without a live clock.
///
/// The domain is the kernel's own monotone guarantee: a non-decreasing
/// sequence. A decreasing pair (impossible from the source, possible
/// in a hostile slice) is CLAMPED to a zero delta for the statistics
/// (a documented defensive shape, never a panic, and the proven
/// theorems ride the legal non-decreasing domain).
pub(crate) fn fold_clock_step(samples: &[u64]) -> ClockStep {
    let reads = samples.len() as u64;
    let mut zero_deltas = 0u64;
    let mut min_step_ns: Option<u64> = None;
    let mut max_step_ns = 0u64;
    for pair in samples.windows(2) {
        // i128 throughout: the difference of two u64 values and the
        // running sum stay panic-free by construction (the clock.rs
        // discipline).
        let delta = i128::from(pair[1]) - i128::from(pair[0]);
        if delta <= 0 {
            // Zero pair, or the defensive clamp for a sequence the
            // monotone source cannot emit.
            zero_deltas += 1;
            continue;
        }
        let step = delta as u64;
        min_step_ns = Some(match min_step_ns {
            Some(min) => min.min(step),
            None => step,
        });
        if step > max_step_ns {
            max_step_ns = step;
        }
    }
    let mean_spacing_ns = if reads >= 2 {
        let span = i128::from(samples[samples.len() - 1]) - i128::from(samples[0]);
        // A non-decreasing domain keeps the span non-negative; the
        // clamp guards the hostile shape, and the u64 cast saturates
        // rather than wrapping.
        let span = span.max(0);
        let pairs = i128::from(reads - 1);
        u64::try_from(span / pairs).unwrap_or(u64::MAX)
    } else {
        0
    };
    ClockStep {
        reads,
        zero_deltas,
        min_step_ns,
        max_step_ns,
        mean_spacing_ns,
    }
}

/// The live measurement: [`CLOCK_STEP_SAMPLES`] consecutive
/// CLOCK_MONOTONIC reads, folded. `None` only when a read itself
/// failed (the honest absence - the entry that rides this fact
/// refuses to guess a floor it could not observe); the read is the
/// same libc pair every other clock surface in the tree rides.
pub(crate) fn measure_clock_step() -> Option<ClockStep> {
    let mut samples = [0u64; CLOCK_STEP_SAMPLES];
    for slot in &mut samples {
        *slot = crate::info::clock::clock_gettime_ns(libc::CLOCK_MONOTONIC)?;
    }
    Some(fold_clock_step(&samples))
}

#[cfg(test)]
#[path = "../../test/info/clockstep_tests.rs"]
mod tests;
