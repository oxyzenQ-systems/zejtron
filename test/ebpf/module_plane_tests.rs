// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
//
//! The module plane's pins (night-frontier-Z13): the pure
//! reconciliation's whole truth table, pinned without a live host -
//! the agree shape, the two disagreement classes, the built-in
//! expected shape, and the transitional exclusion that keeps a
//! mid-load module from reading as stealth.

use std::collections::{BTreeMap, BTreeSet};

use super::*;

fn set(names: &[&str]) -> BTreeSet<String> {
    names
        .iter()
        .map(|n| String::from(*n))
        .collect::<BTreeSet<String>>()
}

fn kset(entries: &[(&str, KsetState)]) -> BTreeMap<String, KsetState> {
    entries
        .iter()
        .map(|(n, s)| (String::from(*n), *s))
        .collect::<BTreeMap<String, KsetState>>()
}

#[test]
fn the_agreeing_views_verdict_is_verified_with_the_builtin_count() {
    // Three live modules the list and the kset both name, three
    // built-ins only the kset carries: the expected healthy host.
    let listed = set(&["ext4", "xfs", "nvme"]);
    let kset = kset(&[
        ("ext4", KsetState::Live),
        ("xfs", KsetState::Live),
        ("nvme", KsetState::Live),
        ("acpi", KsetState::Builtin),
        ("printk", KsetState::Builtin),
        ("8250", KsetState::Builtin),
    ]);
    match reconcile(&listed, &kset) {
        ModulePlaneVerdict::Verified {
            listed: 3,
            kset: 6,
            builtin: 3,
        } => {}
        other => panic!("the agreeing views verified, got {other:?}"),
    }
}

#[test]
fn a_live_module_missing_from_the_list_is_the_hidden_verdict() {
    // The list-hidden class: the kset carries a LIVE module the list
    // does not name - the disagreement, the module named.
    let listed = set(&["ext4"]);
    let kset = kset(&[("ext4", KsetState::Live), ("diamorphine", KsetState::Live)]);
    match reconcile(&listed, &kset) {
        ModulePlaneVerdict::Hidden {
            list_hidden,
            kset_hidden,
            ..
        } => {
            assert_eq!(list_hidden, vec!["diamorphine".to_owned()]);
            assert!(kset_hidden.is_empty());
        }
        other => panic!("the hidden module is named, got {other:?}"),
    }
}

#[test]
fn a_listed_module_missing_from_the_kset_is_the_hidden_verdict() {
    // The kobject-removed class: the list names a module the kset
    // does not - the disagreement's other direction.
    let listed = set(&["ext4", "vanished"]);
    let kset = kset(&[("ext4", KsetState::Live)]);
    match reconcile(&listed, &kset) {
        ModulePlaneVerdict::Hidden {
            list_hidden,
            kset_hidden,
            ..
        } => {
            assert!(list_hidden.is_empty());
            assert_eq!(kset_hidden, vec!["vanished".to_owned()]);
        }
        other => panic!("the kobject-removed module is named, got {other:?}"),
    }
}

#[test]
fn the_builtin_class_is_counted_never_flagged() {
    // A sysfs-only entry without an initstate is a built-in: the
    // healthy verdict holds, the count rides beside it.
    let listed = set(&["ext4"]);
    let kset = kset(&[
        ("ext4", KsetState::Live),
        ("acpi", KsetState::Builtin),
        ("8250", KsetState::Builtin),
    ]);
    match reconcile(&listed, &kset) {
        ModulePlaneVerdict::Verified {
            listed: 1,
            kset: 3,
            builtin: 2,
        } => {}
        other => panic!("built-ins stay the expected shape, got {other:?}"),
    }
}

#[test]
fn a_transitional_module_is_excluded_from_both_anomaly_classes() {
    // A "coming" or "going" module may honestly lag either view
    // mid-transition: it is excluded from both directions, counted
    // nowhere, and the verdict stays verified with it present.
    let listed = set(&["ext4"]);
    let kset = kset(&[
        ("ext4", KsetState::Live),
        ("arriving", KsetState::Transitional),
    ]);
    match reconcile(&listed, &kset) {
        ModulePlaneVerdict::Verified {
            listed: 1,
            kset: 2,
            builtin: 0,
        } => {}
        other => panic!("transitions are not stealth, got {other:?}"),
    }
}

#[test]
fn both_disagreement_classes_can_ride_one_verdict() {
    // Both directions in one window: both are named, in order.
    let listed = set(&["ext4", "vanished"]);
    let kset = kset(&[
        ("ext4", KsetState::Live),
        ("diamorphine", KsetState::Live),
        ("acpi", KsetState::Builtin),
    ]);
    match reconcile(&listed, &kset) {
        ModulePlaneVerdict::Hidden {
            list_hidden,
            kset_hidden,
            ..
        } => {
            assert_eq!(list_hidden, vec!["diamorphine".to_owned()]);
            assert_eq!(kset_hidden, vec!["vanished".to_owned()]);
        }
        other => panic!("both classes ride, got {other:?}"),
    }
}

#[test]
fn the_hidden_detail_names_both_views_and_the_caution() {
    // The row's own words: the names, the two views, and the
    // cross-validate caution - never the rootkit word.
    let listed = set(&["ext4"]);
    let kset = kset(&[("ext4", KsetState::Live), ("diamorphine", KsetState::Live)]);
    let verdict = reconcile(&listed, &kset);
    let (token, detail) = verdict.label_parts();
    assert_eq!(token, "hidden");
    assert!(
        detail.contains("live in /sys/module but not in /proc/modules: diamorphine"),
        "the class names itself, got: {detail}"
    );
    assert!(
        detail.contains("cross-validate"),
        "the caution rides, got: {detail}"
    );
    assert!(
        !detail.to_lowercase().contains("rootkit"),
        "the accusation never rides, got: {detail}"
    );
}

#[test]
fn the_verified_detail_carries_the_three_counts() {
    let listed = set(&["ext4"]);
    let kset = kset(&[
        ("ext4", KsetState::Live),
        ("acpi", KsetState::Builtin),
        ("8250", KsetState::Builtin),
    ]);
    let (token, detail) = reconcile(&listed, &kset).label_parts();
    assert_eq!(token, "verified");
    assert_eq!(detail, "(1 live modules, 2 built-in, 3 sysfs entries)");
}

#[test]
fn the_live_host_reconciles_the_two_real_views() {
    // The live twin of the pure pins (the lane's own law): on any
    // host with both views readable the real reconciliation runs -
    // this sandbox's own runner kernel (108 built-in /sys/module
    // entries, zero loaded) must answer verified with every one of
    // them the built-in class, and a CI runner with live modules
    // must answer verified with its own counts. An absent view (a
    // container without /proc/modules mounted) is the named absence,
    // never a guessed plane.
    let verdict = read();
    match verdict {
        ModulePlaneVerdict::Verified {
            listed,
            kset,
            builtin,
        } => {
            assert_eq!(
                listed + builtin,
                kset,
                "every sysfs entry is live or built-in"
            );
        }
        ModulePlaneVerdict::Unavailable { reason } => {
            assert!(!reason.is_empty(), "the absence names its view");
        }
        other => panic!(
            "the live host's own views must not disagree: {other:?} - \
             cross-validate before reading this failure"
        ),
    }
}
