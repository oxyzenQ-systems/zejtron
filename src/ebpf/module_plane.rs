// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
//
//! The module plane reader (night-frontier-Z13): the kernel's two
//! module views reconciled - the ID plane's own doctrine (Z11, D8)
//! carried to the module set.
//!
//! The kernel names its loaded modules TWICE, through two
//! independent views: /proc/modules walks the kernel's `modules`
//! LIST (the seq_file iteration), while /sys/module reflects the
//! module KSET (every module's kobject, built-ins included). A
//! stealth mechanism that wants a module invisible to one view must
//! leave it missing from that view while the other keeps naming it
//! - and when one does, the two kernel views of the same module
//! disagree. That disagreement is what this reader records, with
//! the honest cautions beside it (a disagreement is also what a
//! kernel bug or a transitional load prints - the row says
//! cross-validate, never the rootkit word).
//!
//! THE BUILT-IN CLASS, NAMED (the divergence that is NOT a
//! disagreement): /sys/module carries every BUILT-IN module too -
//! compiled-in drivers have kobjects but no list entry, so
//! kset-minus-list is the EXPECTED shape, not an anomaly. The
//! distinguisher is the kernel's own: a loaded module's sysfs dir
//! carries an `initstate` attribute (the module.c modinfo set -
//! "live"/"coming"/"going"), a built-in one does not. A sysfs-only
//! entry WITH a live initstate is the list-hidden class; a sysfs-
//! only entry WITHOUT one is a built-in, counted, never flagged.
//! (Verified empirically against this repo's own runner kernel:
//! 108 built-in /sys/module entries, every one without initstate.)
//!
//! THE CAPABILITY HONESTY: both views are world-readable - unlike
//! the ID plane's CAP_SYS_ADMIN enumeration, this reader needs no
//! capability at all. The named absences are the unreadable views
//! themselves (a /proc/modules this container cannot read, a sysfs
//! without the module kset), never a guessed module set.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::path::Path;

/// The /proc/modules seat - the LIST view.
const PROC_MODULES: &str = "/proc/modules";
/// The sysfs module seat - the KSET view.
const SYS_MODULE: &str = "/sys/module";

/// One sysfs module entry's own classification: the initstate
/// attribute's presence and content, as the kernel wrote it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KsetState {
    /// No initstate attribute: a built-in module - no list entry,
    /// ever, and no load state to ask about.
    Builtin,
    /// initstate reads "live": a loaded module the list should name.
    Live,
    /// initstate reads "coming" or "going": a transitional state -
    /// the module is arriving or leaving, and either view may
    /// honestly lag the other mid-transition.
    Transitional,
}

/// The reconciliation verdict: what the two kernel views said about
/// the same module set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ModulePlaneVerdict {
    /// The views agree: every live module the kset names sits in the
    /// list, every listed module sits in the kset. The built-in count
    /// rides beside them - the expected sysfs-only shape.
    Verified {
        listed: usize,
        kset: usize,
        builtin: usize,
    },
    /// The views disagree: at least one live module the kset names
    /// is missing from the list (the list-hidden class), or a module
    /// the list names is missing from the kset (the kobject-removed
    /// class) - with the names beside them and the caution the
    /// verdict carries: cross-validate, never an accusation.
    Hidden {
        listed: usize,
        kset: usize,
        builtin: usize,
        list_hidden: Vec<String>,
        kset_hidden: Vec<String>,
    },
    /// The plane cannot be read by this caller - the reason names
    /// which view refused (an unreadable /proc/modules, an absent
    /// sysfs module tree).
    Unavailable { reason: String },
}

impl ModulePlaneVerdict {
    /// The row's verdict token and detail (unpainted - the doctor's
    /// row paints the token the way its siblings do).
    pub fn label_parts(&self) -> (&'static str, String) {
        match self {
            Self::Verified {
                listed,
                kset,
                builtin,
            } => (
                "verified",
                format!("({listed} live modules, {builtin} built-in, {kset} sysfs entries)"),
            ),
            Self::Hidden {
                listed,
                kset,
                builtin,
                list_hidden,
                kset_hidden,
            } => {
                let mut detail = String::new();
                if !list_hidden.is_empty() {
                    detail.push_str(&format!(
                        "live in /sys/module but not in /proc/modules: {}",
                        list_hidden.join(", ")
                    ));
                }
                if !kset_hidden.is_empty() {
                    if !detail.is_empty() {
                        detail.push_str("; ");
                    }
                    detail.push_str(&format!(
                        "in /proc/modules but not in /sys/module: {}",
                        kset_hidden.join(", ")
                    ));
                }
                (
                    "hidden",
                    format!(
                        "{detail} - the two kernel views disagree ({listed} live, \
                         {builtin} built-in, {kset} sysfs); cross-validate, never \
                         assume"
                    ),
                )
            }
            Self::Unavailable { reason } => ("unavailable", format!("({reason})")),
        }
    }
}

/// One sysfs module entry's kset state, read through the kernel's
/// own attribute set: `initstate` present with content "live" is a
/// live module, present with any other content is transitional, and
/// absent is the built-in class. The attribute's PRESENCE is the
/// kernel's own classifier - module.c writes it for loaded modules
/// and for nothing else.
fn kset_state_of(name: &str) -> KsetState {
    let initstate = Path::new(SYS_MODULE).join(name).join("initstate");
    let Ok(text) = std::fs::read_to_string(&initstate) else {
        return KsetState::Builtin;
    };
    match text.trim() {
        "live" => KsetState::Live,
        _ => KsetState::Transitional,
    }
}

/// The list view: every /proc/modules first token (the module name
/// the seq_file prints), bounded like every enumeration this estate
/// walks. A malformed line is named, not guessed past - the refusal
/// class the whole plane rides.
fn read_module_list() -> Result<BTreeSet<String>, String> {
    let text = std::fs::read_to_string(PROC_MODULES)
        .map_err(|e| format!("/proc/modules is unreadable: {e}"))?;
    let mut listed = BTreeSet::new();
    for line in text.lines() {
        let name = line.split(' ').next().unwrap_or_default();
        if name.is_empty() {
            return Err(format!(
                "a /proc/modules line carried no module name: {line:?}"
            ));
        }
        if !listed.insert(name.to_owned()) {
            return Err(format!("/proc/modules named the module {name} twice"));
        }
        if listed.len() > 100_000 {
            return Err("the /proc/modules enumeration did not terminate".to_owned());
        }
    }
    Ok(listed)
}

/// The kset view: every /sys/module entry with its own initstate
/// classification.
fn read_module_kset() -> Result<BTreeMap<String, KsetState>, String> {
    let entries =
        std::fs::read_dir(SYS_MODULE).map_err(|e| format!("/sys/module is unreadable: {e}"))?;
    let mut kset = BTreeMap::new();
    for entry in entries.flatten() {
        let name = match entry.file_name().into_string() {
            Ok(name) => name,
            Err(_) => continue,
        };
        kset.insert(name.clone(), kset_state_of(&name));
        if kset.len() > 100_000 {
            return Err("the /sys/module enumeration did not terminate".to_owned());
        }
    }
    Ok(kset)
}

/// The pure reconciliation (night-frontier-Z13): every LIVE module
/// the kset names must sit in the list, every listed module must sit
/// in the kset, and every sysfs-only entry without a live initstate
/// is the built-in class - counted, never flagged. A transitional
/// module (coming/going) is excluded from both anomaly classes:
/// mid-transition either view may honestly lag the other. Pure, so
/// the whole truth table is pinnable without a live host.
pub(crate) fn reconcile(
    listed: &BTreeSet<String>,
    kset: &BTreeMap<String, KsetState>,
) -> ModulePlaneVerdict {
    let mut list_hidden = Vec::new();
    for (name, state) in kset {
        if *state == KsetState::Live && !listed.contains(name) {
            list_hidden.push(name.clone());
        }
    }
    let mut kset_hidden = Vec::new();
    for name in listed {
        if !kset.contains_key(name) {
            kset_hidden.push(name.clone());
        }
    }
    let builtin = kset.values().filter(|s| **s == KsetState::Builtin).count();
    let counts = (listed.len(), kset.len(), builtin);
    if list_hidden.is_empty() && kset_hidden.is_empty() {
        ModulePlaneVerdict::Verified {
            listed: counts.0,
            kset: counts.1,
            builtin: counts.2,
        }
    } else {
        ModulePlaneVerdict::Hidden {
            listed: counts.0,
            kset: counts.1,
            builtin: counts.2,
            list_hidden,
            kset_hidden,
        }
    }
}

/// The plane reconciliation, end to end: both views read (each
/// refusal a named absence), the pure reconcile applied. No
/// capability gate - both views are world-readable; the honesty
/// limits are the views' own availability.
pub(crate) fn read() -> ModulePlaneVerdict {
    crate::output::verbose::vlog!("plane", "the module plane read begins");
    let listed = match read_module_list() {
        Ok(listed) => listed,
        Err(reason) => {
            return ModulePlaneVerdict::Unavailable { reason };
        }
    };
    let kset = match read_module_kset() {
        Ok(kset) => kset,
        Err(reason) => {
            return ModulePlaneVerdict::Unavailable { reason };
        }
    };
    crate::output::verbose::vlog!(
        "plane",
        "the module plane holds {} live and {} sysfs entries; reconciling",
        listed.len(),
        kset.len()
    );
    reconcile(&listed, &kset)
}

#[cfg(test)]
#[path = "../../test/ebpf/module_plane_tests.rs"]
mod tests;
