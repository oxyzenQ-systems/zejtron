// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! update unit pins. Lives under the single test/ tree
//! (night-improve-18, the discipline contract: every test
//! file belongs under test/) and is #[path]-wired from
//! src/update/mod.rs, so `super::` reaches the module exactly like the
//! inline tests did.

use super::*;

#[test]
fn extracts_tag_name() {
    assert_eq!(
        extract_tag_name(r#"{"tag_name":"v2.4.3"}"#),
        Some("v2.4.3".to_string())
    );
    // The extractor reads raw JSON bytes and does not decode escapes:
    // an escaped quote inside the tag ends the scan and leaves the
    // backslash in hand. This is why tag_is_safe refuses a backslash
    // (the pinned limitation, so the gate below never weakens by
    // accident) - a tag carrying a quote or a backslash is never
    // rendered as a cut or doubled name.
    assert_eq!(
        extract_tag_name(r#"{"tag_name":"v1\"2"}"#),
        Some("v1\\".to_string())
    );
}

#[test]
fn tag_safety_rejects_control_characters_and_accepts_printable() {
    // Every control class a terminal-attack payload would ride: ESC
    // (0x1b), newline, carriage return, tab, NUL, DEL.
    assert!(!tag_is_safe("\x1b]52;c;"));
    assert!(!tag_is_safe("v1\n.0"));
    assert!(!tag_is_safe("v1\r.0"));
    assert!(!tag_is_safe("v1\t.0"));
    assert!(!tag_is_safe("v1\0.0"));
    assert!(!tag_is_safe("v1\x7f.0"));
    // The C1 range (U+0080..U+009F, the char::is_control law the row
    // surfaces' sanitize_display neutralizes): CSI riding two UTF-8
    // bytes, NEL, and ST - the controls a UTF-8-speaking terminal may
    // act on. The pre-fix gate read bytes and let all of them pass.
    assert!(!tag_is_safe("v1\u{9b}31m.0"));
    assert!(!tag_is_safe("v1\u{85}.0"));
    assert!(!tag_is_safe("v1\u{9d}.0"));
    // Escape-shaped tags: the backslash is a JSON escape the
    // extractor did not decode - never the tag's own bytes.
    assert!(!tag_is_safe("v1\\.0"));
    assert!(!tag_is_safe("v1\\\".0"));
    // Honest tags pass, including non-ASCII multibyte (only control
    // characters fail - Latin letters above the C1 range ride UTF-8
    // legally).
    assert!(tag_is_safe("v80.0.0"));
    assert!(tag_is_safe("v11.0.0-beta.1"));
    assert!(tag_is_safe("v11.0.0-caf\u{e9}"));
    assert!(tag_is_safe("v11.0.0-caf\u{a0}"));
}

#[test]
fn compares_versions() {
    assert_eq!(compare_versions("2.4.3", "v2.4.3"), UpdateStatus::UpToDate);
    assert_eq!(
        compare_versions("2.4.2", "v2.4.3"),
        UpdateStatus::UpdateAvailable
    );
    assert_eq!(
        compare_versions("2.5.0", "v2.4.3"),
        UpdateStatus::CurrentIsNewer
    );
}
