// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! The live lane's row-shaping helpers (split from lane.rs at the
//! 600-LOC no-mercy cap, night-frontier-Z14 - a pure move, gates
//! green in between, the lane_log/lane_pid/lane_unaccounted sibling
//! precedent): the op-to-kind mapping, the rename row's destination
//! note, and the record-comm reader - the three functions that turn
//! a drained FileEvent into an EvidenceRow, in one module so the
//! row grammar lives beside the lane that renders it.

use crate::evidence::row::EvidenceKind;

/// The event's action, typed from its op: the writev parenthetical
/// is the whole point of op=4 - the operator learns WHICH syscall
/// family the writer used. One mapping for both the live pass and
/// the post-mortem pass, so a row attributed from the exit ring
/// renders the same phrase a live-attributed row would.
pub(crate) fn event_kind(op: u8) -> EvidenceKind {
    match op {
        crate::ebpf::events::FILE_OP_OPEN => EvidenceKind::Opened,
        // The open-funnel record (night-frontier-Z14): a path-only
        // handle - its own word, never a widening of Opened (an
        // op=1 consumer's rows must never drift in meaning).
        crate::ebpf::events::FILE_OP_OPEN_PATH => EvidenceKind::Peeked,
        crate::ebpf::events::FILE_OP_WRITEV => EvidenceKind::Wrote {
            via: Some("writev"),
        },
        crate::ebpf::events::FILE_OP_UNLINK => EvidenceKind::Unlinked,
        crate::ebpf::events::FILE_OP_RENAME => EvidenceKind::Renamed,
        // The off-path write truths (night-frontier-Z7, D4): the via
        // qualifier names the path no write(2) crossed - the whole
        // point of the new vocabulary, the row tells the operator
        // WHICH silent path carried the bytes.
        crate::ebpf::events::FILE_OP_MMAP_DIRTY => EvidenceKind::Wrote {
            via: Some("mmap (dirty page)"),
        },
        crate::ebpf::events::FILE_OP_MMAP_MEMBACKED => EvidenceKind::Wrote {
            via: Some("mmap (memory-backed page)"),
        },
        crate::ebpf::events::FILE_OP_SPLICE_IN => EvidenceKind::Wrote {
            via: Some("splice (into)"),
        },
        crate::ebpf::events::FILE_OP_SPLICE_OUT => EvidenceKind::SplicedOut,
        // The vmsplice direction records (night-frontier-Z15): the
        // via qualifier names the direction the kernel's own dispatch
        // took - user memory INTO the tracked pipe, or the pipe's
        // content OUT to user memory - the splice grammar's own
        // direction law, one family over.
        crate::ebpf::events::FILE_OP_VMSPLICE_IN => EvidenceKind::Wrote {
            via: Some("vmsplice (into)"),
        },
        crate::ebpf::events::FILE_OP_VMSPLICE_OUT => EvidenceKind::VmsplicedOut,
        crate::ebpf::events::FILE_OP_IO_URING_WRITE => EvidenceKind::Wrote {
            via: Some("io_uring (async)"),
        },
        _ => EvidenceKind::Wrote { via: None },
    }
}

/// The rename row's note (night-frontier-Z13): the record's
/// destination name. COMPLETE renders it whole; UNCERTAIN marks the
/// fill edge (63+ bytes, possibly longer); ABSENT names the honest
/// absence on the row itself - never a guessed destination. `None`
/// on every other op's record.
pub(crate) fn rename_note(event: &crate::ebpf::events::FileEvent) -> Option<String> {
    use crate::ebpf::events::{
        FILE_NAME_ABSENT, FILE_NAME_COMPLETE, FILE_NAME_UNCERTAIN, FILE_OP_RENAME,
    };
    if event.op != FILE_OP_RENAME {
        return None;
    }
    let name = event
        .new_name
        .iter()
        .position(|b| *b == 0)
        .map(|end| String::from_utf8_lossy(&event.new_name[..end]).into_owned());
    match (event.new_name_state, name) {
        // No NUL in the field is the fill edge's own shape: the
        // buffer is whole name bytes, 63 of them.
        (_, None) => Some(format!("{}...", String::from_utf8_lossy(&event.new_name))),
        (FILE_NAME_ABSENT, _) => Some("(destination unavailable)".to_owned()),
        (FILE_NAME_UNCERTAIN, Some(name)) => Some(format!("{name}...")),
        (FILE_NAME_COMPLETE, Some(name)) => Some(name),
        // A state byte outside the vocabulary is corruption-class:
        // the row names the absence, never a guessed destination.
        _ => Some("(destination unavailable)".to_owned()),
    }
}

/// The record's own actor name (night-frontier-Z8, D5): the comm the
/// acting task carried at event time, when the field is populated -
/// the ladder's second arm, tighter than the exit ring (the same
/// probe read it in the same breath as the event, so no pid-reuse
/// rule is needed) and the answer that survives a /proc read the
/// actor already outlived. `None` when the field is zeroed - a
/// failed helper read - the honest hole the exit-ring pass still
/// serves.
pub(crate) fn record_actor_name(event: &crate::ebpf::events::FileEvent) -> Option<String> {
    // A real comm always starts with a name byte: the helper
    // NUL-terminates and zero-fills past the end, so a first byte of
    // zero means either the field was never written (the failed
    // helper read) or the bytes are malformed garbage - both are the
    // honest absence, never a guessed "unknown".
    (event.comm[0] != 0).then(|| crate::commands::doctor::memory::exits::comm_string(&event.comm))
}
