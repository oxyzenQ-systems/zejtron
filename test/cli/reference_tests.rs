// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Pins for the root reference (night-cybermaster-8, the zyntralium
//! help.rs shape ported). The test harness classifies Mono (captured
//! streams), so every pin here reads the exact plain bytes the Mono
//! lane and every pipe render; the painted lane's byte shapes ride
//! the output ladder's own tier constants and the shared
//! stdout_paintable gate.

use crate::cli::help_command;
use crate::cli::reference::reference_text;

/// One verb's own clap page, rendered in the harness's Mono lane.
fn verb_page(name: &str) -> String {
    help_command()
        .find_subcommand(name)
        .expect("the verb's subcommand")
        .clone()
        .render_help()
        .to_string()
}

/// The CLI struct's own usage grammar for one verb, read from the
/// verb's page (the ` e.g ` teaching tail stripped) - the wording
/// authority the reference's synopsis table must mirror.
fn struct_usage_grammar(name: &str) -> String {
    let page = verb_page(name);
    let line = page
        .lines()
        .find(|l| l.starts_with("Usage: "))
        .unwrap_or_else(|| panic!("the verb page for '{name}' must carry a Usage: line"));
    let stripped = line
        .strip_prefix("Usage: ")
        .expect("the usage prefix")
        .to_owned();
    match stripped.split(" e.g ").next() {
        Some(head) => head.to_owned(),
        None => stripped,
    }
}

/// Every verb on the CLI carries its reference section - a verb
/// added to the enum without a row in the reference's groups fails
/// here, so the reference cannot go stale behind the grammar.
#[test]
fn every_verb_carries_a_section() {
    let text = reference_text();
    for sub in help_command().get_subcommands() {
        let name = sub.get_name();
        assert!(
            text.contains(&format!("zejtron {name} ")),
            "the reference must carry a section for verb '{name}'"
        );
    }
}

/// Each section's synopsis is the CLI struct's own usage grammar
/// minus the ` e.g ` tail - the same-pass sync pin: an
/// override_usage edit that leaves the reference's table behind
/// fails here.
#[test]
fn synopses_match_the_cli_structs() {
    let text = reference_text();
    for sub in help_command().get_subcommands() {
        let name = sub.get_name();
        let grammar = struct_usage_grammar(name);
        assert!(
            text.contains(&grammar),
            "the section for '{name}' must carry the struct's usage grammar {grammar:?}"
        );
    }
}

/// Every section teaches through at least one annotated pair - the
/// `#` note above, the verbatim invocation below.
#[test]
fn every_verb_carries_an_annotated_pair() {
    let text = reference_text();
    for sub in help_command().get_subcommands() {
        let name = sub.get_name();
        assert!(
            text.contains(&format!("\n    zejtron {name}")),
            "the section for '{name}' must carry at least one annotated pair"
        );
    }
}

/// The stamped `Example:` row never rides the reference - the verb
/// page teaches through that row, the reference through its pairs,
/// and the two never double-render the same teaching.
#[test]
fn the_example_row_stamp_never_rides_the_reference() {
    let text = reference_text();
    assert!(
        !text.contains("Example: zejtron"),
        "the reference teaches through annotated pairs, never the stamped Example row"
    );
}

/// The reference opens with the estate's frame and carries every
/// section in the zyntralium order: Usage:, Examples:, Commands:,
/// Global options:, then the Pro mode estate and the Quick examples
/// tail.
#[test]
fn the_reference_opens_with_the_estate_shape() {
    let text = reference_text();
    assert!(text.starts_with("━━━ zejtron — read-only evidence ledger for the Linux host ━━━\n\n"));
    let mut cursor = 0usize;
    for section in [
        "Usage:",
        "Examples:",
        "Commands:",
        "Global options:",
        "Pro mode:",
        "Quick examples:",
    ] {
        let at = text
            .find(section)
            .unwrap_or_else(|| panic!("the reference must carry the {section} section"));
        assert!(
            at >= cursor,
            "the {section} section must ride in order, after its predecessor"
        );
        cursor = at;
    }
}

/// The Quick examples block still closes the render, after the Pro
/// mode section, with the annotated pairs byte-adjacent - the tail
/// law the reference inherited from the clap page it replaced.
#[test]
fn help_closes_with_quick_examples() {
    let text = reference_text();
    let pro = text.find("Pro mode:").expect("Pro mode is pinned");
    let quick = text
        .find("Quick examples:")
        .expect("the Quick examples block must render");
    assert!(
        pro < quick,
        "Quick examples must close the render, after Pro mode"
    );
    for pair in [
        "# find a binary\n  zejtron path sh",
        "# who is listening on port 22?\n  zejtron port 22",
        "# what is running under my user?\n  zejtron proc --me",
        "# evidence report for a file\n  zejtron why /etc/passwd",
        "# why is everything slow?\n  zejtron doctor --symptom slow",
    ] {
        assert!(
            text.contains(pair),
            "Quick examples must carry the annotated pair {pair:?}"
        );
    }
    let tail = &text[quick..];
    assert!(
        !tail.contains("Commands:"),
        "no section may ride after the Quick examples block"
    );
}

/// The plain lane is escape-free: in the Mono classification of the
/// test harness the whole reference renders the exact plain bytes -
/// the same bytes a pipe renders (the painted lane embeds its tier
/// codes only when the shared gate opens, never in Mono).
#[test]
fn the_reference_renders_plain_in_mono() {
    let text = reference_text();
    assert!(
        !text.contains('\x1b'),
        "the Mono reference must be plain bytes end to end"
    );
}
