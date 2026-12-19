// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! The loader's summary lane (night-frontier-Z7 moved it here - a
//! PURE move under the 600-LOC no-mercy cap, the lane_log.rs and
//! port/unaccounted.rs sibling precedents): the attach/detach
//! summaries and the estate classification the quiet-by-default law
//! serves. One module, one concern - the words the attach boundary
//! prints - so the orchestration half (loader.rs) and the words stop
//! competing for one file's line budget.

use std::path::Path;

use super::PIN_DIR;

// ── The summary lane (quiet by default, loud on request) ────────────

/// The estate's shape, classified from the pin base names: every pin
/// is a program, a link, or a map, and the naming contract carries
/// the role - `*_link` is a link, `probe` / `*_probe` is a program,
/// everything else is a map. The counts speak the pins PASSED IN:
/// the loader hands the exist-filtered ALL_PINS walk at the success
/// print, so the attach line counts the pins this host actually
/// planted - one vectorized-write arm (the record door decides
/// which of the lane's two arm pairs rides), one dirty anchor (the
/// BTF shape decides folio or page), the capabilities that rode -
/// never the array's whole vocabulary, because no host owns all
/// thirty-six entries. A line that says "attached" must count what
/// is attached. The loader_tests pin the classification against
/// the full array and the planted subsets, so a naming drift is
/// caught, not printed wrong.
pub(crate) fn estate_counts_of(pins: &[&str]) -> (usize, usize, usize) {
    let mut programs = 0;
    let mut links = 0;
    let mut maps = 0;
    for &pin in pins {
        let base = Path::new(pin)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(pin);
        if base.ends_with("_link") {
            links += 1;
        } else if base == "probe" || base.ends_with("_probe") {
            programs += 1;
        } else {
            maps += 1;
        }
    }
    (programs, links, maps)
}

/// The counter readback as a display label: `N=<events>` when the
/// pinned map answered, the honest unreadable note when it did not.
pub(crate) fn count_label(count: &Result<u64, String>) -> String {
    match count {
        Ok(n) => format!("N={n}"),
        Err(e) => format!("counter unreadable ({e})"),
    }
}

/// The fresh-attach success summary. Default: ONE quiet line - the
/// planted estate's shape and the camera's posture, no probe names,
/// no pin list (the quiet-by-default law; the details are one `-v`
/// away). Verbose: the full report the wall used to print by
/// default - every probe by name and role, the BTF verification
/// claims, the counter read, and the whole pin list, multi-line.
/// The counts and the pin list speak `present_pins` - the pins the
/// loader found on this host at the success print - so the summary
/// claims exactly what planted, never the array's vocabulary
/// (night-depth-cleanup-Z-3: the two writev arm pairs never
/// coexist, and a named-down capability leaves its pair absent;
/// the detach's real removal count then agrees with this line's
/// arithmetic on every host). The off-path
/// truth label rides EVERY shape (night-frontier-Z14, the
/// hunt-report law): the capability set is the attach's own honesty
/// contract, not a quiet-shape detail - a verbose summary that
/// omits it would leave every lane gate that reads the label blind
/// exactly when the full report runs.
pub(crate) fn attach_success_summary(
    count: &Result<u64, String>,
    writev_symbol: &str,
    writev_sys_arm: bool,
    offpath_mask: u64,
    present_pins: &[&str],
    verbose: bool,
) -> String {
    let (programs, links, maps) = estate_counts_of(present_pins);
    let offpath = offpath_caps_label(offpath_mask);
    if !verbose {
        return format!(
            "eBPF probes attached successfully ({programs} programs, {links} links, \
             {maps} maps; off-path truth: {offpath}). Lazy Camera is now recording."
        );
    }
    // The vectorized-write lane's arm (night-frontier-Z15): the
    // summary names WHICH arm rides - the BTF-verified interior
    // kprobe where its record door passed, the syscall-plane arm
    // where the door proved the interior anchor silent (the 7.x -O3
    // class). A camera that changed arms without saying so would be
    // the silent-drift class the estate refuses everywhere else.
    let writev_clause = if writev_sys_arm {
        "probes attached: tracepoints sched/sched_process_exec + \
         sock/inet_sock_set_state + sched/sched_process_exit (the post-mortem \
         exit probe) + raw_syscalls/sys_enter (the write probe, verified by its \
         own recorded write + the vectorized-write probe's syscall-plane arm, \
         verified by its own recorded writev - the interior anchor was silent \
         on this kernel), kprobes vfs_open + "
            .to_owned()
    } else {
        "probes attached: tracepoints sched/sched_process_exec + \
         sock/inet_sock_set_state + sched/sched_process_exit (the post-mortem \
         exit probe) + raw_syscalls/sys_enter (the write probe, verified by its \
         own recorded write), kprobes vfs_open + "
            .to_owned()
    };
    let writev_tail = if writev_sys_arm {
        " (the vectorized-write lane's interior kprobe was proven silent and \
         unplanted here)"
            .to_owned()
    } else {
        " (the vectorized-write probe, verified from this host's BTF)".to_owned()
    };
    // The pin list speaks the PRESENT set (night-depth-cleanup-Z-3):
    // the hardcoded 25-name enumeration this line carried went stale
    // the day the off-path estate grew past it, and the array-wide
    // walk that first replaced it swung the other way - it named the
    // whole 36-entry vocabulary while no host ever owns all of it
    // (the two vectorized-write arm pairs never coexist, a named-down
    // capability leaves its pair absent). The names ride the same
    // present set the counts above derive from - one source - so a
    // wall claiming "the whole pin list" names exactly the pins this
    // host planted, no more, and a future probe pair updates this
    // line without touching it.
    let pin_names: Vec<&str> = present_pins
        .iter()
        .map(|pin| {
            Path::new(pin)
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or(pin)
        })
        .collect();
    format!(
        "{writev_clause}{writev_symbol}{writev_tail} + \
         vfs_unlink + vfs_rename (the unlink/rename probes, verified from this \
         host's BTF), offsets verified from this host's BTF, off-path truth: \
         {offpath}, counter live; \
         events since attach: {}\npins: {PIN_DIR} ({})",
        count_label(count),
        pin_names.join(", ")
    )
}

/// The off-path capability set as one display word: the planted
/// classes named, `none` when the host named every one down (a
/// camera without the additive truths is still an honest camera).
pub(crate) fn offpath_caps_label(mask: u64) -> String {
    let mut caps = Vec::new();
    if mask & super::estate::OFFPATH_BIT_DIRTY != 0 {
        caps.push("mmap-dirty");
    }
    if mask & super::estate::OFFPATH_BIT_SPLICE != 0 {
        caps.push("splice");
    }
    if mask & super::estate::OFFPATH_BIT_IOURING != 0 {
        caps.push("io_uring");
    }
    if mask & super::estate::OFFPATH_BIT_MEMBACKED != 0 {
        caps.push("memory-backed");
    }
    if mask & super::estate::OFFPATH_BIT_RENAME_NAME != 0 {
        caps.push("rename-destination");
    }
    if mask & super::estate::OFFPATH_BIT_OPENPATH != 0 {
        caps.push("open-path");
    }
    if mask & super::estate::OFFPATH_BIT_VMSPLICE != 0 {
        caps.push("vmsplice");
    }
    if caps.is_empty() {
        "none".to_owned()
    } else {
        caps.join("+")
    }
}

/// The idempotent already-attached summary. Default: one quiet line
/// with the live counter; verbose: the same plus the core-pins-
/// present claim (the presence verdict's own law: the core camera's
/// pins answered; the optional lanes are exempt by design) and the
/// detach pointer.
pub(crate) fn attach_already_summary(count: &Result<u64, String>, verbose: bool) -> String {
    if !verbose {
        return format!(
            "eBPF probes already attached; nothing to do \
             (events since attach: {}).",
            count_label(count)
        );
    }
    format!(
        "probe is already attached - nothing to do (the core pins are \
         present; doctor --detach removes it); events since attach: {}",
        count_label(count)
    )
}

/// The detach summary. Default: one quiet line - the count that came
/// down, and the swept note only when the sledgehammer actually
/// swept something (a legacy or foreign leftover is an event worth
/// surfacing even quietly). Verbose: the same facts with the pin
/// directory named.
pub(crate) fn detach_summary(removed: usize, swept: usize, verbose: bool) -> String {
    if !verbose {
        return if swept > 0 {
            format!(
                "eBPF probes detached ({removed} pins removed, {swept} \
                 foreign entries swept)."
            )
        } else {
            format!("eBPF probes detached ({removed} pins removed).")
        };
    }
    if swept > 0 {
        return format!(
            "probes detached: unpinned {removed} pin(s), swept {swept} foreign \
             entr{}; {PIN_DIR} is gone",
            if swept == 1 { "y" } else { "ies" }
        );
    }
    format!("probes detached: unpinned {removed} pin(s); {PIN_DIR} is gone")
}
