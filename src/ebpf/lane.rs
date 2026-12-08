// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
//
//! The lane verdict module (the 600-line law's pure move from
//! mod.rs): the doctor's \[eBPF\] section lane verdict, computed from
//! the kernel facts and the pin state - a property of the HOST
//! alone. The verdict lives beside the floor label it names; the
//! kernel facts and pin state it reads stay in mod.rs, reached
//! through `super::` exactly like the inline shape did.

use super::{KernelFacts, all_pins_present, any_pin_present};

/// The doctor's \[eBPF\] section lane verdict, computed from the kernel
/// facts and the pin state - a property of the HOST alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaneVerdict {
    /// The binary carries the loader, the host allows attach, nothing
    /// is attached: `doctor --attach` plants the probe.
    Live,
    /// The binary carries the loader and every pin of a complete
    /// attach exists: the probe is counting. The event count and the
    /// attach moment are read separately (the count needs the map
    /// readback).
    LiveAttached,
    /// The lane cannot run here, and the string names exactly why
    /// (kernel below the floor, BTF absent, lockdown active,
    /// capabilities missing).
    Snapshot(String),
}

/// Classify the lane from the probed facts. The order is the doctor
/// contract's order: the kernel floor, lockdown, and the BTF file
/// first (a host that blocks eBPF or cannot vouch for struct offsets
/// blocks the lane whether or not something is attached), the pin
/// state second (an attached probe reports live even from an
/// unprivileged doctor - reading the pinned counter needs no
/// capabilities, only the bpffs walk), the capabilities last (they
/// gate ATTACH, not the read side). The BTF row is part of the
/// verdict, not only a reported fact: a kernel without
/// /sys/kernel/btf/vmlinux passes the floor with every capability
/// and still cannot attach (every probe walks kernel structs at
/// offsets the host's own BTF must vouch for - the offsets law in
/// the loader), so a Lane that says "live" on such a host is a
/// promise attach would refuse one step later (the 2026-12-08 field
/// report: a BTF-less sandbox classified "live", then attach refused
/// on the BTF read - the verdict and the refusal disagreed).
pub fn lane_verdict(facts: &KernelFacts) -> LaneVerdict {
    if !facts.kernel_meets_floor() {
        return LaneVerdict::Snapshot(format!(
            "kernel {} is below the {} floor",
            facts.release_label(),
            floor_label()
        ));
    }
    if facts.lockdown.blocks_bpf() {
        return LaneVerdict::Snapshot(format!("lockdown {} blocks eBPF", facts.lockdown.label()));
    }
    if !facts.btf_present {
        return LaneVerdict::Snapshot(
            "no /sys/kernel/btf/vmlinux - the probes' struct offsets cannot be verified".to_owned(),
        );
    }
    if all_pins_present() {
        return LaneVerdict::LiveAttached;
    }
    if any_pin_present() {
        // A partial pin set (an interrupted attach): the lane itself
        // is healthy, `doctor --attach` heals the set. Not "attached"
        // - the counter cannot be trusted from a half state.
        return LaneVerdict::Live;
    }
    if !facts.caps_sufficient() {
        // The reason rides caps_label alone (one truth, no drift): the
        // label already names exactly which capability is missing, so
        // re-stating "no CAP_BPF/CAP_PERFMON" above it repeated the
        // same fact and nested the doctor's Lane row three parens deep
        // (night-improve-43).
        return LaneVerdict::Snapshot(format!("{} - attach needs root", facts.caps_label()));
    }
    LaneVerdict::Live
}

/// The floor as a display label ("5.15").
pub fn floor_label() -> String {
    format!("{}.{}", super::KERNEL_FLOOR.0, super::KERNEL_FLOOR.1)
}
