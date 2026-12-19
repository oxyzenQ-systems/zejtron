// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
//
//! The probe loader - attach and detach (night-improve-1, the
//! zylaxion orchestration lineage; every later era grew the chain -
//! the unlink/rename pair, the off-path set, the exit probe - and
//! taught attach to verify the struct offsets and the kprobe
//! anchors against the host's own BTF before planting).
//!
//! This is the privileged one-shot. `doctor --attach` first answers
//! the supply-chain question (night-netrunner-Z1): the camera anchor
//! gate (src/ebpf/camera_object.rs, the loader half of the D4
//! verdict) refuses the whole attach unless the embedded probe
//! object recomputes the BLAKE3 digest the build stamped over the
//! staged bytes. Only then it loads the
//! embedded probe object, loads the estate's programs, attaches each,
//! and pins EVERYTHING to bpffs - programs, links, maps - then writes
//! the BTF-parsed struct offsets into the `offsets` map, and the
//! process may exit, because the pinned links keep the probes alive
//! and the pinned maps keep the counters, the rings, the filter
//! map, and the offsets alive. After `attach` returns, nothing of
//! zejtron is resident in userspace. `doctor --detach` unpins
//! everything; the link pins go first so an interrupted cleanup
//! leaves a DETACHED probe, never a half-attached one.
//!
//! Idempotence and self-heal (the zylaxion contract): a complete pin
//! set is already-attached (a success shape - running attach twice is
//! fine); a partial pin set (a crashed attach, a manual rm) is
//! cleaned and replanted. A failed attach cleans every pin it planted
//! - no half state, ever.
//!
//! Every refusal names its reason: the kernel floor, the lockdown
//! mode, the missing capabilities, the unverifiable offsets. No
//! silent fallback.

use aya::Ebpf;

use super::btf;
use super::camera_object;
use super::plant;
use super::{LaneVerdict, PIN_DIR, any_pin_present, lane_verdict, probe_kernel};

// The BTF-lane verification's own module (night-frontier-Z15's split
// at the 600-LOC no-mercy cap - a pure move, the plant/offsets.rs
// sibling precedent).
mod lanes;
use crate::output::verbose::vlog;

// The detach half, split under the 600-LOC cap at night-frontier-Z13's
// wall fix (the plant/attach.rs seam precedent: a pure move, gates
// green in between): detach, the failure protocol, and the shared pin
// sweep. The re-exports keep every consumer's path as it was (the
// ebpf module's pub use and the attach chain's own fail call sites).
mod detach;
pub use self::detach::detach;
use self::detach::{clear_pins, fail};

/// Attach the probe: the privileged one-shot.
///
/// Returns a human-readable summary the doctor prints verbatim; every
/// failure is an error string that names its reason, and no failure
/// leaves a partial pin set.
pub fn attach() -> Result<String, String> {
    // 0. The camera anchor gate (night-netrunner-Z1): the loader
    //    refuses to plant an object that does not answer its
    //    build-stamped BLAKE3 digest - the camera_object module's own
    //    law (the D4 verdict as a plant-time gate, one implementation,
    //    fail-closed), run FIRST, before any probe, mount, or pin.
    let camera_anchor =
        camera_object::camera_anchor_gate().map_err(camera_object::attach_refusal)?;
    vlog!("engine", "camera anchor verified: {camera_anchor}");

    // 1. The gate: the same probe and the same verdict the doctor's
    //    [eBPF] section reads - one truth, no drift between surfaces.
    //    The LiveAttached shape is the idempotence case handled below.
    let facts = probe_kernel();
    vlog!(
        "engine",
        "kernel facts probed: release {}, lockdown {}, caps [CAP_BPF: {}, CAP_PERFMON: {}]",
        facts.release_label(),
        facts.lockdown.label(),
        facts.cap_bpf,
        facts.cap_perfmon
    );
    match lane_verdict(&facts) {
        LaneVerdict::Snapshot(reason) => {
            return Err(format!(
                "attach refused: {reason}. The eBPF lane needs kernel >= {} (probed: {}), \
                 lockdown inactive, and CAP_BPF + CAP_PERFMON in the effective set \
                 ({}); re-run under sudo on a capable host",
                super::floor_label(),
                facts.release_label(),
                facts.caps_label()
            ));
        }
        LaneVerdict::LiveAttached => {
            // Idempotence, proven (night-frontier-Z2): a complete pin
            // set IS attached only when its generation stamp says so
            // - same boot, same build. A foreign estate (another
            // build between attach and now, anything that left pins
            // under the one directory) refuses by name with the
            // remedy; a stamped estate is the honest already-shape.
            super::estate::verify_at_drain()?;
            let planted_mask = super::estate::read_offpath_mask()?;
            super::estate::mask_consistency_verdict(planted_mask, &|pin| {
                std::path::Path::new(pin).exists()
            })
            .map_err(|e| {
                format!(
                    "{e}. The estate's off-path mask must describe the pins exactly - \
                         the additive lanes' own law"
                )
            })?;
            let count = super::readback::read_events_counter();
            return Ok(attach_already_summary(
                &count,
                crate::output::verbose::enabled(),
            ));
        }
        LaneVerdict::Live => {
            // A partial pin set rides the same path: the pre-clean
            // below heals it.
        }
    }

    // 1.5. The offsets verification (night-improve-3): parse the
    //      struct offsets from the host's own BTF BEFORE anything is
    //      planted. A wrong hardcoded offset would read garbage
    //      silently - the loudest possible refusal is the only
    //      honest alternative, and it happens here, with zero pins
    //      touched.
    vlog!(
        "engine",
        "verifying struct offsets against the host's own BTF (/sys/kernel/btf/vmlinux)"
    );
    let offsets = btf::parse_probe_offsets().map_err(|e| {
        format!(
            "attach refused: cannot verify the struct offsets from BTF \
             ({e}). The file probes read kernel structs at offsets taken \
             from /sys/kernel/btf/vmlinux - a build without BTF cannot \
             verify them, and a guessed offset goes blind silently. \
             No probe is planted"
        )
    })?;
    // The [btf] trace (night-hunter-4): one line per resolved member,
    // the attach-time answer to "which offset did the host's BTF
    // actually vouch for". It rides the boundary, not the parser -
    // the fuzz harness path-includes btf.rs and compiles it
    // standalone, so the parser stays crate-import-free (the include
    // law in fuzz/Cargo.toml). The pair order mirrors btf.rs's
    // ProbeOffsets slots exactly; a length drift is a bug in this
    // trace table, caught before a line is printed.
    const OFF_TRACE: [(&str, &str); 13] = [
        ("dentry", "d_inode"),
        ("inode", "i_ino"),
        ("file", "f_path"),
        ("file", "f_inode"),
        ("vfsmount", "mnt_sb"),
        ("super_block", "s_dev"),
        ("path", "mnt"),
        ("path", "dentry"),
        ("task_struct", "files"),
        ("files_struct", "fdt"),
        ("fdtable", "max_fds"),
        ("fdtable", "fd"),
        ("inode", "i_sb"),
    ];
    debug_assert_eq!(OFF_TRACE.len(), offsets.len());
    for ((sname, mname), offset) in OFF_TRACE.iter().zip(offsets.iter()) {
        vlog!(
            "btf",
            "resolved struct {sname} -> {mname} at offset {offset}"
        );
    }

    let btf_data = std::fs::read("/sys/kernel/btf/vmlinux")
        .map_err(|e| format!("attach refused: cannot read /sys/kernel/btf/vmlinux: {e}"))?;
    // The BTF boundary's verdict (night-frontier-Z15's split at the
    // 600-LOC cap - the pure move, loader/lanes.rs): every lane's
    // shape derived from ONE read of the host's vmlinux. The core
    // lanes' facts refuse the attach here; the additive lanes ride
    // Options (named down, never guessed) - the orchestration half
    // below consumes exactly what the boundary vouched.
    let lanes::BtfLanes {
        identity_offsets,
        writev_symbol,
        unlink_lane: lane,
        dirty_anchor,
        offpath_offsets,
        iouring_lane,
        membacked_lane,
        openpath_lane,
    } = lanes::verify_btf_lanes(&btf_data)?;

    // 1.8. The mount prerequisites (night-improve-61): the tracepoint
    //      attaches resolve through tracefs and the pins live on
    //      bpffs, and a fresh server mounts NEITHER by default. The
    //      gate above already refused every host that cannot attach,
    //      so by this point a privileged process is expected - the
    //      ensure pair mounts what is missing (the bpftool precedent
    //      for pinned loads) and an unprivileged one gets the exact
    //      mount command in the refusal, not a library's "tracefs
    //      not found" after three programs were already planted.
    //      Refusals above this line touched no mount; a failure here
    //      leaves nothing behind either (the mounts are the kernel's
    //      own seats, not the pin estate).
    let tracefs_seat = super::mounts::ensure_tracefs().map_err(|e| {
        format!("attach refused: {e}. The three tracepoint probes resolve their attach points through tracefs")
    })?;
    vlog!("engine", "tracefs seat: {tracefs_seat}");
    // The io_uring tracepoint's seat (night-frontier-Z7, D4): the
    // BTF shape can vouch for the io_kiocb walk, and the event is
    // still absent on a kernel built without io_uring event tracing.
    // Availability is scanned at the attach boundary, by name.
    let iouring_seated = iouring_lane.is_some()
        && std::path::Path::new("/sys/kernel/tracing/events/io_uring/io_uring_submit_sqe").exists();
    if iouring_lane.is_some() && !iouring_seated {
        vlog!(
            "engine",
            "io_uring capability named down (the io_uring_submit_sqe tracepoint is absent on this kernel)"
        );
    }
    super::mounts::ensure_bpffs().map_err(|e| {
        format!(
            "attach refused: {e}. The probe estate pins its programs, links, and maps into bpffs"
        )
    })?;

    // 2. Self-heal: a partial pin set (a crashed attach, a manual rm)
    //    is cleaned before replanting; a stale pin directory (a prior
    //    mkdir that failed before planting) is removed the same way.
    //    Foreign entries refuse the attach - the sweep belongs to
    //    --detach (the sledgehammer); attach never deletes what it
    //    did not create.
    if any_pin_present() {
        vlog!(
            "engine",
            "partial pin set found - cleaning before replanting"
        );
        clear_pins();
    }
    match std::fs::remove_dir(PIN_DIR) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) if e.kind() == std::io::ErrorKind::DirectoryNotEmpty => {
            return Err(format!(
                "{PIN_DIR} holds entries zejtron did not create - run \
                 doctor --detach (the sledgehammer: it sweeps the whole \
                 pin estate) and re-run doctor --attach"
            ));
        }
        Err(e) => {
            return Err(format!(
                "{PIN_DIR} could not be removed (is bpffs mounted?): {e}"
            ));
        }
    }

    // 3. The pin directory must exist before anything pins into it.
    vlog!("engine", "pinning the probe estate at {PIN_DIR}");
    if let Err(e) = std::fs::create_dir(PIN_DIR) {
        return Err(format!("{PIN_DIR} (is bpffs mounted?): {e}"));
    }

    // 4. The alignment preflight (the AlignedElf contract):
    //    structurally impossible now, kept so a regression diagnoses
    //    in one line (the camera_object module's own seam).
    camera_object::camera_preflight()?;

    // 6. Load the tracepoint programs and the kprobes, attach each
    //    to its point, pin everything. Any failure past this point
    //    must clean the pins it planted - the fail() protocol.
    vlog!(
        "engine",
        "loading embedded BPF object ({} bytes)",
        camera_object::PROBE_ELF.len()
    );
    let mut bpf = Ebpf::load(camera_object::PROBE_ELF)
        .map_err(|e| fail(format!("the probe object failed to load: {e}")))?;
    vlog!(
        "engine",
        "probe object loaded - planting the program estate"
    );

    let attach_result = plant::plant(
        &mut bpf,
        writev_symbol,
        dirty_anchor.as_ref(),
        iouring_lane.as_ref().filter(|_| iouring_seated),
        membacked_lane.as_ref(),
        openpath_lane.as_ref(),
    );
    match attach_result {
        Ok(writev_sys_preloaded) => {
            // 6.5. Write the BTF-parsed offsets through the pin - the
            //     last planted piece, and the one the whole file lane
            //     rides on. A failure here cleans everything (the
            //     fail protocol); a probe whose offsets cannot be
            //     written is a probe that must not stay planted.
            if let Err(e) = plant::write_offsets(
                &offsets,
                &lane,
                offpath_offsets.as_ref(),
                iouring_lane.as_ref().filter(|_| iouring_seated),
                &identity_offsets,
                membacked_lane.as_ref(),
                openpath_lane.as_ref(),
            ) {
                return Err(fail(e));
            }
            // 6.6. The write probe's own verification (night-improve-59):
            //     record-verify or refuse. The offsets law and the
            //     writev symbol law verify the PARSE; this verifies
            //     the RECORD - a scratch file is tracked, one write
            //     is pushed through the probe, and the drained ring
            //     must carry the scratch's own (inode, device, op).
            //     A silent anchor - the failure class that took the
            //     vfs_write kprobe on the -O3 distro builds and the
            //     stub kprobe everywhere - cannot survive this
            //     door: the attach refuses and the fail protocol
            //     takes the pins down.
            if let Err(e) = super::verify_write::verify_write_probe() {
                // The exact census verdict rides the trace: the
                // furthest-drop stage is the whole point of -v.
                vlog!("engine", "write probe self-verification failed: {e}");
                return Err(fail(e));
            }
            // 6.65. The vectorized-write lane's record door
            //      (night-frontier-Z15, the out-hunt close): the
            //      writev symbol law verifies the PARSE (the
            //      BTF-verified vfs_writev / do_iter_write anchor);
            //      this verifies the RECORD - a real writev(2) on a
            //      tracked scratch must come back as op=4. Where the
            //      interior anchor RIDES, its record comes back and
            //      the kprobe arm keeps serving (kernel-internal
            //      vectorized writes keep their lane). Where the door
            //      proves it silent - the 7.x -O3 class: the symbol is
            //      BTF-present on every dialect and never executed
            //      there, the write probe's own first-generation
            //      story - the pins come down and the SYSCALL-PLANE
            //      arm plants instead: the same tracepoint, the same
            //      fd-table walk, the same record shape, the same
            //      tracked gate. One arm rides per host; the door's
            //      verdict decides, never a version string. A syscall-
            //      plane arm that ALSO stays silent refuses the attach
            //      - the core lane's own posture, the write door's
            //      doctrine: a lane that cannot record one vectorized
            //      write must not claim to be live.
            let mut writev_sys_arm = false;
            if let Err(kprobe_error) = super::verify_write::verify_writev_probe() {
                vlog!(
                    "engine",
                    "the writev kprobe arm stayed silent for its own record: {kprobe_error}"
                );
                if !writev_sys_preloaded {
                    return Err(fail(format!(
                        "the vectorized-write lane has no working arm on this kernel: the \
                         interior anchor ({writev_symbol}) stayed silent for its own record \
                         and the syscall-plane fallback was refused at load - the lane \
                         cannot record a single vectorized write, so the camera cannot \
                         promise one"
                    )));
                }
                super::plant::unplant_writev_kprobe_arm().map_err(fail)?;
                super::plant::plant_writev_sys_arm(&mut bpf).map_err(fail)?;
                vlog!(
                    "engine",
                    "the writev lane moved to its syscall-plane arm - the interior \
                     anchor is silent on this kernel; the record door decides the lane, \
                     not a version string"
                );
                if let Err(sys_error) = super::verify_write::verify_writev_probe() {
                    vlog!(
                        "engine",
                        "the writev syscall-plane arm stayed silent too: {sys_error}"
                    );
                    return Err(fail(sys_error));
                }
                writev_sys_arm = true;
            }
            // The off-path record verifications (night-frontier-Z7,
            // D4): every planted capability fires its real action on
            // a tracked scratch and must see its own record back.
            // A failure is NOT an attach refusal - the capability
            // unplants and NAMING carries it (the additive lanes'
            // own law: the core camera never depends on them).
            let dirty_planted = dirty_anchor.is_some() && offpath_offsets.is_some();
            let splice_planted = true; // the sys_enter anchor is the core write probe's own
            let iouring_planted = iouring_lane.is_some() && iouring_seated;
            let membacked_planted = membacked_lane.is_some();
            // The vmsplice direction arm (night-frontier-Z15): the
            // splice probe's own program carries it; the arm rides
            // when the host's BTF vouches the f_mode hop (the door
            // decides the capability, and a splice named-down carries
            // the arm with it - the door names both shapes).
            let vmsplice_planted = offpath_offsets
                .as_ref()
                .and_then(|offsets| offsets.file_f_mode)
                .is_some();
            let verdict = super::verify_offpath::verify_offpath_probes(
                dirty_planted,
                splice_planted,
                iouring_planted,
                membacked_planted,
                vmsplice_planted,
            )
            .map_err(fail)?;
            for reason in &verdict.named_down {
                vlog!("engine", "{reason}");
            }
            // 6.7. The where-did-it-go arm's record door (night-
            //      frontier-Z13): the slots ride only when a real
            //      rename's record carries its destination name -
            //      the write probe's door, killing the silent mis-walk
            //      class. A failure zeroes the slots: the field stands
            //      down, never the probe, never the attach - every
            //      rename record then names the honest absence. The
            //      door's verdict rides the capability mask (the
            //      off-path lanes' own law): carried -> the arm's bit
            //      is planted, named down -> the bit stays off so the
            //      drain-boundary compare skips the three zeroed
            //      slots (the named-down posture, not drift).
            let mut offpath_mask = verdict.mask;
            if lane.new_name.is_some() {
                match super::verify_rename::verify_rename_new_name() {
                    Ok(()) => {
                        offpath_mask |= super::estate::OFFPATH_BIT_RENAME_NAME;
                    }
                    Err(reason) => {
                        super::plant::zero_rename_name_slots().map_err(fail)?;
                        vlog!("engine", "rename new-name named down: {reason}");
                    }
                }
            }
            // The open-funnel door (night-frontier-Z14): a real O_PATH
            // peek of a tracked scratch must come back through the
            // probe before the capability is claimed - the write
            // probe's own record-verify doctrine, the silent-anchor
            // killer. A failure unplants the probe's pins and names
            // the capability down (the additive lanes' law), never an
            // attach refusal; the bit stays off so the drain-boundary
            // compare skips the zeroed slot (the named-down posture).
            if openpath_lane.is_some() {
                match super::verify_openpath::verify_openpath_probe() {
                    Ok(()) => {
                        offpath_mask |= super::estate::OFFPATH_BIT_OPENPATH;
                    }
                    Err(reason) => {
                        super::plant::unplant_offpath_capability(
                            super::estate::OFFPATH_BIT_OPENPATH,
                        )
                        .map_err(fail)?;
                        vlog!("engine", "open-path capability named down: {reason}");
                    }
                }
            }
            // 6.8. The mask write rides AFTER every record door
            //      settles - the estate's own law (estate.rs's
            //      GEN_SLOT_OFFPATH contract: "the mask is written
            //      after the record verifications settle, so the
            //      stamp always describes the estate that actually
            //      exists"), restored here: the rename door settles
            //      the fifth bit, then the whole mask stamps once.
            super::estate::write_offpath_mask(offpath_mask).map_err(fail)?;
            // 7. The fresh counter read: the verification battery's
            //    N=0 shape. A freshly attached counter reads zero
            //    (the kernel zeroes new maps); the readback proves
            //    the whole chain - the loader CAN read what the
            //    kernel holds. The summary the caller sees rides
            //    the verbosity lane: one quiet success line by
            //    default, the full probe/BTF/pin report under -v
            //    (the quiet-by-default law).
            let count = super::readback::read_events_counter();
            // The planted estate, read back from the pin directory
            // (night-depth-cleanup-Z-3): the door has already settled
            // which vectorized-write arm rides and the capability
            // doors have named their downs, so the exist-filtered
            // walk IS the planted truth - the summary's counts and
            // pin list speak these pins, never the array's whole
            // vocabulary (no host owns all thirty-six entries). A
            // line that says "attached" must count what is attached;
            // the detach's real removal count then agrees with this
            // line's arithmetic on every host.
            let present: Vec<&str> = super::ALL_PINS
                .iter()
                .copied()
                .filter(|pin| std::path::Path::new(pin).exists())
                .collect();
            Ok(attach_success_summary(
                &count,
                writev_symbol,
                writev_sys_arm,
                offpath_mask,
                &present,
                crate::output::verbose::enabled(),
            ))
        }
        Err(e) => {
            vlog!("engine", "plant failed: {e}");
            Err(fail(e))
        }
    }
}

use super::summary::{attach_already_summary, attach_success_summary};

#[cfg(test)]
#[path = "../../test/ebpf/loader_tests.rs"]
mod tests;
