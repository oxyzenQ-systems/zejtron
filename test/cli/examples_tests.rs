// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Pins for the examples layer (night-improve-35). The root-help
//! pins the old clap page carried moved to test/cli/reference_tests
//! when the root surface became the hand-rendered reference
//! (night-cybermaster-8); what stays here are the invocation
//! builders' own unit pins - the exact plain shapes both the
//! reference's annotated pairs and the Quick examples tail render
//! through.

use super::*;

/// The invocation builder's plain shapes: the exact strings the pipe
/// lane renders, pinned at the unit level.
#[test]
fn plain_invocation_shapes() {
    assert_eq!(plain_invocation("path", "sh"), "zejtron path sh");
    assert_eq!(plain_invocation("net", ""), "zejtron net");
}
