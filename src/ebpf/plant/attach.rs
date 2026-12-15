// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
//
//! The per-program attach chain, split from plant.rs at the 600-LOC
//! cap (night-frontier-Z13, the same seam loader -> plant rode at
//! night-hunter-4 - a pure move, gates green in between): the two
//! generic planters every program rides, their doc comments verbatim.

use aya::Ebpf;
use aya::programs::KProbe;
use aya::programs::TracePoint;
use aya::programs::links::FdLink;

use crate::output::verbose::vlog;

/// Plant ONE kprobe program (night-improve-3): load, attach at the
/// symbol's entry (offset 0), pin the link first, then the program.
/// The aya 0.16 chain is the tracepoint's: take_link, `TryInto<FdLink>`
/// (a kprobe attach is fd-backed), FdLink::pin - a PinnedLink with
/// no detach-on-drop. An unknown symbol fails HERE, loudly, by name:
/// that is the attach-time honesty a kprobe buys over a hardcoded
/// offset (a wrong offset reads garbage silently; a missing symbol
/// refuses the attach).
pub(super) fn plant_kprobe(
    bpf: &mut Ebpf,
    program_name: &str,
    symbol: &str,
    prog_pin: &str,
    link_pin: &str,
) -> Result<(), String> {
    vlog!("engine", "attaching kprobe {symbol}");
    let program: &mut KProbe = bpf
        .program_mut(program_name)
        .ok_or_else(|| format!("the probe object carries no '{program_name}' program"))?
        .try_into()
        .map_err(|e| format!("'{program_name}' is not a kprobe program: {e}"))?;
    program
        .load()
        .map_err(|e| format!("the verifier refused the '{program_name}' program: {e}"))?;
    let link_id = program.attach(symbol, 0).map_err(|e| {
        format!("the {symbol} kprobe attach failed (is the symbol exported in this kernel?): {e}")
    })?;
    let link = program
        .take_link(link_id)
        .map_err(|e| format!("the attached link could not be taken: {e}"))?;
    let fd_link: FdLink = link
        .try_into()
        .map_err(|e| format!("the {symbol} link is not fd-backed (cannot pin): {e}"))?;
    fd_link
        .pin(link_pin)
        .map_err(|e| format!("the link pin {link_pin} failed: {e}"))?;
    program
        .pin(prog_pin)
        .map_err(|e| format!("the program pin {prog_pin} failed: {e}"))?;
    Ok(())
}

/// Plant ONE tracepoint program: load, attach, pin the link first
/// (the pin is what keeps the probe alive after this process exits),
/// then the program. aya 0.16's chain: take_link hands the link over
/// from the program's registry (dropping the wrapper would detach
/// it), the TracePointLink converts into its FdLink backing (a
/// tracepoint attach is fd-backed), and FdLink::pin consumes the fd
/// link into a PinnedLink - which, unlike the wrapper, has NO
/// detach-on-drop: once pinned, the link stays attached for exactly
/// as long as the pin file exists. Unlinking the pin (detach's
/// clear_pins) is what detaches the probe.
pub(super) fn plant_tracepoint(
    bpf: &mut Ebpf,
    program_name: &str,
    category: &str,
    event: &str,
    prog_pin: &str,
    link_pin: &str,
) -> Result<(), String> {
    vlog!("engine", "attaching tracepoint {category}/{event}");
    let program: &mut TracePoint = bpf
        .program_mut(program_name)
        .ok_or_else(|| format!("the probe object carries no '{program_name}' program"))?
        .try_into()
        .map_err(|e| format!("'{program_name}' is not a tracepoint program: {e}"))?;
    program
        .load()
        .map_err(|e| format!("the verifier refused the '{program_name}' program: {e}"))?;
    let link_id = program
        .attach(category, event)
        .map_err(|e| format!("the {category}/{event} attach failed: {e}"))?;
    let link = program
        .take_link(link_id)
        .map_err(|e| format!("the attached link could not be taken: {e}"))?;
    let fd_link: FdLink = link
        .try_into()
        .map_err(|e| format!("the {category}/{event} link is not fd-backed (cannot pin): {e}"))?;
    fd_link
        .pin(link_pin)
        .map_err(|e| format!("the link pin {link_pin} failed: {e}"))?;
    program
        .pin(prog_pin)
        .map_err(|e| format!("the program pin {prog_pin} failed: {e}"))?;
    Ok(())
}
