// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
//
// The clock-step law's unit pins (night-frontier-Z14): the pure
// fold's four facts over crafted windows (the fine arm, the coarse
// arm, the degenerate shapes, the defensive clamp), and the live
// measurement's own sanity bounds - the facts must describe a loop
// that really ran, never a frozen or runaway instrument. The
// `use super::*` shape is the clock_tests.rs discipline: the file is
// #[path]-wired from src/info/clockstep.rs and from the proofs
// crate's included copy alike, so `super::` reaches the module
// exactly like the inline tests did.

use super::*;

#[test]
fn fold_fine_arm_every_read_moved() {
    // A tsc-class window: every adjacent pair differs, the smallest
    // step is the demonstrated floor, the mean is the span over the
    // pairs.
    let step = fold_clock_step(&[100, 141, 190, 200, 260]);
    assert_eq!(step.reads, 5);
    assert_eq!(step.zero_deltas, 0);
    assert_eq!(step.min_step_ns, Some(10));
    assert_eq!(step.max_step_ns, 60);
    assert_eq!(step.mean_spacing_ns, (260 - 100) / 4);
}

#[test]
fn fold_coarse_arm_pairs_stood_still() {
    // An hpet-class window: the output holds still between steps -
    // three zero pairs of four, and the floor is the one step that
    // did move.
    let step = fold_clock_step(&[500, 500, 500, 640, 640]);
    assert_eq!(step.reads, 5);
    assert_eq!(step.zero_deltas, 3);
    assert_eq!(step.min_step_ns, Some(140));
    assert_eq!(step.max_step_ns, 140);
    // last - first == 140, four pairs: the mean spacing names the
    // loop's own cost scale, not the clock's step.
    assert_eq!(step.mean_spacing_ns, 35);
}

#[test]
fn fold_all_pairs_still_floor_absent() {
    // The frozen-clock shape: every pair returned the same instant,
    // so no nonzero step was ever observed - the floor is None, never
    // a guessed zero or a guessed one.
    let step = fold_clock_step(&[7, 7, 7, 7]);
    assert_eq!(step.reads, 4);
    assert_eq!(step.zero_deltas, 3);
    assert_eq!(step.min_step_ns, None);
    assert_eq!(step.max_step_ns, 0);
    assert_eq!(step.mean_spacing_ns, 0);
}

#[test]
fn fold_degenerate_windows() {
    // Fewer than two reads: no pairs, no floor, no mean - the total
    // shape (a panic here would be a panic the live path's constant
    // hides).
    for samples in [&[][..], &[42u64][..]] {
        let step = fold_clock_step(samples);
        assert_eq!(step.reads, samples.len() as u64);
        assert_eq!(step.zero_deltas, 0);
        assert_eq!(step.min_step_ns, None);
        assert_eq!(step.max_step_ns, 0);
        assert_eq!(step.mean_spacing_ns, 0);
    }
}

#[test]
fn fold_partition_identity_and_ordering() {
    // The law the Kani tier proves for all domains, sampled here:
    // zero pairs plus nonzero pairs is the pair count, and the floor
    // never exceeds the ceiling.
    let samples: Vec<u64> = (0..64u64)
        .map(|i| {
            let base = i * 13;
            // Every third pair stands still; the rest step 1..=5.
            if i % 3 == 0 { base } else { base + (i % 5) + 1 }
        })
        .collect();
    let step = fold_clock_step(&samples);
    let pairs = samples.len() as u64 - 1;
    let nonzero = step.zero_deltas + samples.windows(2).filter(|p| p[1] > p[0]).count() as u64;
    assert_eq!(nonzero, pairs);
    if let Some(min) = step.min_step_ns {
        assert!(min >= 1);
        assert!(min <= step.max_step_ns);
    }
}

#[test]
fn fold_defensive_clamp_never_panics() {
    // A decreasing pair cannot come from the monotone source; the
    // fold must stay total and treat it as the documented clamp (a
    // zero-class pair), never panic, never wrap.
    let step = fold_clock_step(&[100, 40, 40, 90]);
    // pair (100,40): clamped to the zero class; (40,40): zero;
    // (40,90): the one nonzero step.
    assert_eq!(step.zero_deltas, 2);
    assert_eq!(step.min_step_ns, Some(50));
    assert_eq!(step.max_step_ns, 50);
    // The hostile shape's span is last - first == -10; the clamp
    // guards it to zero, so the mean is zero - the documented
    // defensive shape, never a wrap and never a panic.
    assert_eq!(step.mean_spacing_ns, 0);
}

#[test]
fn fold_mean_is_floor_division() {
    // (last - first) / pairs, truncated: the division identity the
    // proofs tier proves exactly.
    let step = fold_clock_step(&[0, 1, 2, 4]);
    assert_eq!(step.mean_spacing_ns, 4 / 3);
}

#[test]
fn live_measurement_describes_a_real_loop() {
    // The live path's own bounds: the constant sample count, a mean
    // spacing inside sane instrument territory (a vDSO read costs
    // tens of ns; a syscall fallback costs a few us; a SECOND per
    // read means the instrument itself wedged and its facts must not
    // render), and the floor/ceiling ordering. The clock's own
    // values are host facts - the test pins the INSTRUMENT, never
    // the host's quantum.
    let Some(step) = measure_clock_step() else {
        // A failed read is the named absence the law allows; the
        // suite's hosts have never produced one.
        return;
    };
    assert_eq!(step.reads, CLOCK_STEP_SAMPLES as u64);
    // The partition identity's live shape: the zero pairs can never
    // exceed the pair count, and an absent floor means every pair
    // stood still.
    assert!(step.zero_deltas < step.reads);
    if step.min_step_ns.is_none() {
        assert_eq!(step.zero_deltas, step.reads - 1);
    }
    assert!(step.mean_spacing_ns < 1_000_000_000);
    if let Some(min) = step.min_step_ns {
        assert!(min >= 1);
        assert!(min <= step.max_step_ns);
        assert!(step.max_step_ns < 1_000_000_000);
    }
}

#[test]
fn clockstep_struct_is_the_four_facts() {
    // The struct carries no inferred quantity: constructing it by
    // hand round-trips through PartialEq, and the doc's field set is
    // the whole surface.
    let step = ClockStep {
        reads: 2,
        zero_deltas: 1,
        min_step_ns: None,
        max_step_ns: 0,
        mean_spacing_ns: 0,
    };
    assert_eq!(step, fold_clock_step(&[9, 9]));
}
