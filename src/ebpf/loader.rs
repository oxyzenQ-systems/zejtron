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
use super::btf_offpath;
use super::btf_unlink;
use super::btf_writev;
use super::camera_object;
use super::plant;
use super::{LaneVerdict, PIN_DIR, any_pin_present, lane_verdict, probe_kernel};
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

    // 1.55. The identity walk's own parse (night-frontier-Z8, D5):
    //       the four offsets every record's netns identity rides,
    //       from the same host BTF. Identity is CORE - a failure is
    //       a hard attach refusal, by name, with zero pins touched:
    //       a record whose netns silently read garbage would be the
    //       failure class the offsets law exists to prevent (the
    //       off-path trio below is the additive contrast: named
    //       down, never a refusal).
    let btf_data = std::fs::read("/sys/kernel/btf/vmlinux")
        .map_err(|e| format!("attach refused: cannot read /sys/kernel/btf/vmlinux: {e}"))?;
    let identity_offsets = btf::parse_identity_offsets(&btf_data).map_err(|e| {
        format!(
            "attach refused: cannot verify the identity walk's offsets from BTF \
             ({e}). Every record carries the actor's network-namespace inode, \
             walked through task_struct.nsproxy -> nsproxy.net_ns -> net.ns -> \
             ns_common.inum at offsets taken from /sys/kernel/btf/vmlinux - a \
             kernel whose BTF cannot vouch for the chain cannot carry verified \
             identity, and a guessed offset reads garbage silently. No probe \
             is planted"
        )
    })?;
    vlog!(
        "btf",
        "identity walk verified from BTF: task_struct.nsproxy {}, nsproxy.net_ns {}, net.ns {}, ns_common.inum {}",
        identity_offsets[0],
        identity_offsets[1],
        identity_offsets[2],
        identity_offsets[3]
    );

    // 1.6. The writev symbol verification (night-improve-42): the
    //      vectorized-write probe probes a symbol whose first argument
    //      must be a pointer to struct file. The symbol and its
    //      argument shape are read from the same host BTF, before
    //      anything is planted - the argument-position sibling of
    //      the offsets law above. A kernel that carries neither
    //      vfs_writev nor do_iter_write under a verifiable shape
    //      refuses here, by name, with zero pins touched.
    let writev_symbol = btf_writev::verify_writev_symbol().map_err(|e| {
        format!(
            "attach refused: cannot verify the vectorized-write probe's attach \
             point from BTF ({e}). The writev probe probes vfs_writev (fallback \
             do_iter_write) at its first argument, and the host's BTF must \
             vouch for that argument being a pointer to struct file - a \
             guessed argument position reads garbage silently. No probe is \
             planted"
        )
    })?;
    vlog!(
        "btf",
        "writev attach symbol verified from BTF: {writev_symbol} (arg0: struct file)"
    );

    // 1.7. The unlink/rename anchor verification (night-frontier-2):
    //      the two forensic kprobes' argument shapes are read from
    //      the same host BTF, before anything is planted - the
    //      parameter-index sibling of the offsets law above. The
    //      vfs_unlink signature churned across the floor (mnt_userns
    //      in 5.12 moved dentry from arg1 to arg2), so the dentry
    //      argument position is DERIVED per host - a signature move
    //      re-derives instead of misreading, and an unrecognizable
    //      shape refuses here, by name, with zero pins touched.
    let lane = btf_unlink::verify_unlink_lane().map_err(|e| {
        format!(
            "attach refused: cannot verify the unlink/rename probes' anchors \
             from BTF ({e}). The unlink probe reads the dentry at the argument \
             position the host's BTF vouches for, and the rename probe walks \
             renamedata.old_dentry at the member offset the same BTF vouches \
             for - a guessed position reads garbage silently. No probe is \
             planted"
        )
    })?;
    vlog!(
        "btf",
        "unlink anchor verified from BTF: vfs_unlink's struct dentry * rides \
         argument {}; rename anchor verified: renamedata.old_dentry at offset {}; {}",
        lane.dentry_arg,
        lane.old_dentry_offset,
        if lane.new_name.is_some() {
            "new-name walk vouched (new_dentry + d_name + qstr.name)"
        } else {
            "new-name walk named down - the record rides the honest absence"
        }
    );

    // 1.75. The off-path lanes (night-frontier-Z7, D4): the mmap-dirty
    //       anchor ladder, the off-path offsets, and the io_uring
    //       shape, all from the same BTF blob the core parses rode.
    //       These lanes are ADDITIVE - a host that cannot vouch for a
    //       capability NAMES it down here and plants nothing for it;
    //       the core camera's five probes never depend on any of them.
    //       The hard refusals the core lanes carry (wrong-shaped
    //       symbols, missing BTF for the core walk) do not apply to
    //       the additive set: a present-but-moved io_kiocb is a
    //       named-down, not a dead camera.
    let dirty_anchor = match super::btf_offpath::verify_dirty_anchor_in(&btf_data) {
        Ok(anchor) => {
            vlog!(
                "btf",
                "dirty anchor verified from BTF: {symbol} (the mmap-dirty probe rides it)",
                symbol = anchor.symbol
            );
            Some(anchor)
        }
        Err(error) => {
            vlog!("btf", "mmap-dirty capability named down: {error}");
            None
        }
    };
    let offpath_offsets = match btf_offpath::parse_offpath_offsets(&btf_data) {
        Ok(offsets) => {
            vlog!(
                "btf",
                "off-path offsets verified: page.mapping {pm}, address_space.host {host}, io_kiocb.file {file}",
                pm = offsets.page_mapping.unwrap_or(0),
                host = offsets.address_space_host.unwrap_or(0),
                file = offsets.io_kiocb_file.unwrap_or(0)
            );
            Some(offsets)
        }
        Err(error) => {
            vlog!("btf", "the off-path offsets parse named down: {error}");
            None
        }
    };
    let iouring_lane = match super::btf_offpath::verify_iouring_lane_in(&btf_data) {
        Ok(Some(lane)) => Some(lane),
        Ok(None) => {
            vlog!(
                "btf",
                "io_uring capability named down (no io_kiocb in this kernel's BTF)"
            );
            None
        }
        Err(error) => {
            vlog!("btf", "io_uring capability named down: {error}");
            None
        }
    };
    // The memory-backed lane (night-frontier-Z9, D6): the shared-
    // write-fault anchor ladder and its walk chain, from the same
    // BTF blob. ADDITIVE like every off-path lane: a host whose BTF
    // carries no vouchable arm names the capability down and plants
    // nothing for it.
    let membacked_lane = match super::btf_offpath::verify_membacked_lane_in(&btf_data) {
        Ok(Some(lane)) => {
            vlog!(
                "btf",
                "memory-backed anchor verified from BTF: {anchor} (vm_fault.page {page}, \
                 super_block.s_type {sb_type}, file_system_type.name {fst_name})",
                anchor = lane.anchor,
                page = lane.vm_fault_page_offset,
                sb_type = lane.sb_type_offset,
                fst_name = lane.fst_name_offset
            );
            Some(lane)
        }
        Ok(None) => {
            vlog!(
                "btf",
                "memory-backed capability named down (no vouchable shared-write-fault arm in this kernel's BTF)"
            );
            None
        }
        Err(error) => {
            vlog!("btf", "memory-backed capability named down: {error}");
            None
        }
    };
    // The open-funnel lane (night-frontier-Z14, the O_PATH close):
    // the do_sys_openat2 FUNC seat and the f_flags member walk, from
    // the same BTF blob. ADDITIVE like every capability lane: a host
    // whose BTF carries neither vouchable fact names the capability
    // down and plants nothing for it.
    let openpath_lane = match super::btf_openpath::verify_openpath_lane_in(&btf_data) {
        Ok(lane) => {
            vlog!(
                "btf",
                "open-funnel anchor verified from BTF: do_sys_openat2 (file.f_flags at \
                 {flags}, the O_PATH filter's hop)",
                flags = lane.f_flags_offset
            );
            Some(lane)
        }
        Err(error) => {
            vlog!("btf", "open-path capability named down: {error}");
            None
        }
    };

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
        Ok(()) => {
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
            Ok(attach_success_summary(
                &count,
                writev_symbol,
                writev_sys_arm,
                offpath_mask,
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
