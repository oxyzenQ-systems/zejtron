// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
//
//! The detach half of the loader, split from loader.rs under the
//! 600-LOC no-mercy cap at night-frontier-Z13's wall fix (the
//! plant/attach.rs seam precedent: a pure move, gates green in
//! between). The failure protocol rides with it - the attach's own
//! cleanup is the detach law's first breath.

use std::path::Path;

use crate::ebpf::summary::detach_summary;
use crate::ebpf::{ALL_PINS, PIN_DIR, any_pin_present};
use crate::output::verbose::vlog;

/// The failure protocol: clean every pin this attempt planted (never
/// half-attached), then hand the original error back. Returns the
/// error text unchanged so the caller wraps it with the cleanup
/// report.
pub(super) fn fail(error: String) -> String {
    let removed = clear_pins();
    let _ = std::fs::remove_dir(PIN_DIR);
    // The prefix is load-bearing: a plant-layer failure (a kprobe the
    // host cannot attach, a verifier refusal) must read as an attach
    // refusal wherever the message lands - the suite's refusal specs
    // grep for it, and a plant error without the prefix reads as a
    // different class than it is.
    format!(
        "attach refused: {error} (cleaned {} pin(s) - nothing of zejtron remains half-attached)",
        removed
    )
}

/// Unpin everything (best-effort, idempotent). Link first - an
/// interrupted cleanup leaves a DETACHED probe. Returns the number of
/// pins actually removed.
pub(super) fn clear_pins() -> usize {
    ALL_PINS
        .iter()
        .filter(|p| std::fs::remove_file(p).is_ok())
        .count()
}

/// Detach the probe: unpin everything, then the sledgehammer - sweep
/// whatever else the pin directory holds (legacy pins from earlier
/// versions, foreign leftovers, partial states) and remove the
/// directory itself, so the next attach always starts fresh. The one
/// button that returns the estate to bare bpffs; no other tool or
/// manual rm is ever needed. Idempotent: if no pins exist and the
/// directory is gone, the honest "nothing to detach" (exit 0 through
/// the doctor's Ok).
pub fn detach() -> Result<String, String> {
    vlog!(
        "engine",
        "detach requested - sweeping the pin estate at {PIN_DIR}"
    );
    if !any_pin_present() && !Path::new(PIN_DIR).exists() {
        return Ok("nothing to detach - no pins present".to_owned());
    }
    let removed = clear_pins();
    // The sledgehammer step: our own pins are gone; count whatever is
    // left (legacy pin names from earlier versions, foreign files),
    // then remove the directory whole. PIN_DIR is zejtron's own
    // constant path - the one directory this tool owns - so nothing
    // outside zejtron's estate can be swept by it.
    let swept = std::fs::read_dir(PIN_DIR)
        .map(|entries| entries.filter_map(|entry| entry.ok()).count())
        .unwrap_or(0);
    match std::fs::remove_dir_all(PIN_DIR) {
        // The directory is gone (or never was): the clean end state,
        // whichever way it was reached.
        Ok(()) => {}
        // A failed remove that left nothing behind is still clean: the
        // guard is the state, not the call.
        Err(_) if !Path::new(PIN_DIR).exists() => {}
        Err(e) => {
            return Err(format!(
                "{PIN_DIR} could not be swept (is bpffs mounted?): {e}"
            ));
        }
    }
    Ok(detach_summary(
        removed,
        swept,
        crate::output::verbose::enabled(),
    ))
}
