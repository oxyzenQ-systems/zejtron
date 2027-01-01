// SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! The root help reference (night-cybermaster-8, the zyntralium
//! help.rs shape ported): the root `-h`/`--help` and the bare
//! invocation print one hand-rendered end-to-end reference - the
//! estate's reference layout (Usage:, Examples:, grouped Commands:
//! sections with per-verb synopsis and annotated example pairs,
//! Global options:, then the Pro mode estate and the Quick examples
//! tail byte for byte) - while every per-verb `-h` page stays
//! clap's own render of that verb's lane (one help authority per
//! surface: the root reference owns the overview, the verb page
//! owns the verb).
//!
//! The wording authority is unchanged and stays single: each verb's
//! about is pulled LIVE from the CLI structs through clap's own
//! getter (`get_about`), each verb's synopsis is the struct's own
//! usage grammar minus the ` e.g ` tail and is pinned to that
//! grammar by the reference tests (the same-pass sync law), the
//! example pairs render through the examples layer's own invocation
//! builders (the two-color intent: grey grammar lead, status-green
//! verb token, grey arguments), and the tail sections are the
//! existing Pro mode and Quick examples builders verbatim. Only the
//! top's LAYOUT changed - the estate's reference shape, so zejtron's
//! help reads the way the sibling's does.
//!
//! Colors obey the same shared gate as every help section
//! ([`crate::cli::pro_mode::stdout_paintable`]): plain bytes on a
//! pipe and under NO_COLOR, the tier codes only when the gate
//! opens. The capability ladder wraps each tier token
//! individually, so the visible column geometry below is computed
//! from the unpainted spellings and holds on every lane.

use crate::cli::examples::quick_section;
use crate::cli::examples::{painted_invocation, plain_invocation};
use crate::cli::pro_mode::{painted, stdout_paintable};
use crate::output::{banner, brand_bold_out, grey_out};

/// One annotated example pair: the `#` note on its own line above,
/// the verbatim invocation below - real invocations with concrete
/// values, never placeholders (the examples layer's teaching law).
type Pair = (&'static str, &'static str, &'static str);

/// One verb section: the verb's name, its synopsis grammar (the
/// CLI struct's own usage line minus the ` e.g ` tail - pinned to
/// the struct by the reference tests, so the two cannot drift),
/// its extra example pairs (beyond the one row the examples layer
/// stamps on every verb), and its prose lines (the about is pulled
/// live from the struct; the prose here only carries what the about
/// cannot).
struct Verb {
    name: &'static str,
    synopsis: &'static str,
    prose: &'static [&'static str],
    pairs: &'static [Pair],
}

/// One group of verb sections: the group heading (brand purple
/// bold, the estate's Commands grouping law) and its verbs.
struct Group(&'static str, &'static [Verb]);

/// The reference's per-verb sections, grouped the way the README's
/// own tour groups the ten surfaces. The abouts are NOT here - they
/// ride live from the CLI structs (get_about), and the synopses are
/// pinned to the structs' own usage lines by the reference tests
/// (the same-pass sync law the whole help estate obeys).
const GROUPS: &[Group] = &[
    Group(
        "the read surfaces — path, recent, port, proc",
        &[
            Verb {
                name: "path",
                synopsis: "zejtron path <command> or [options]",
                prose: &[
                    "The PATH question: every directory the shell's own",
                    "search path would visit, the winner named, the",
                    "resolution order preserved.",
                ],
                pairs: &[
                    ("the PATH question", "path", "sh"),
                    ("the typed JSON lane", "path", "sh --print-json"),
                ],
            },
            Verb {
                name: "recent",
                synopsis: "zejtron recent [path] or [options]",
                prose: &[
                    "The recency question: files modified since a",
                    "duration, newest first.",
                ],
                pairs: &[("what changed in the last hour", "recent", "--since 1h")],
            },
            Verb {
                name: "port",
                synopsis: "zejtron port [port] or [options]",
                prose: &[
                    "The socket census: listening and bound sockets",
                    "with their owners, optionally TCP or UDP only,",
                    "grouped or flat - and, with the camera attached,",
                    "the live event window.",
                ],
                pairs: &[
                    ("listening TCP sockets, grouped", "port", "--tcp --group"),
                    (
                        "the live event window (root, camera attached)",
                        "port",
                        "--since 60s",
                    ),
                ],
            },
            Verb {
                name: "proc",
                synopsis: "zejtron proc [user or --me] or [options]",
                prose: &[
                    "The process tree: your own families or the whole",
                    "forest, searchable, depth-bounded.",
                ],
                pairs: &[
                    ("my families, one level deep", "proc", "--me --depth 1"),
                    ("find the ssh families", "proc", "--find ssh --depth 2"),
                ],
            },
        ],
    ),
    Group(
        "the evidence ledger — holds, touch, why",
        &[
            Verb {
                name: "holds",
                synopsis: "zejtron holds <target> or [options]",
                prose: &[
                    "The ledger's first verb: the holders of a file,",
                    "port, or device, named with their opens - and,",
                    "attached, the recorded events inside the window.",
                ],
                pairs: &[
                    ("who holds the resolver config", "holds", "/etc/resolv.conf"),
                    ("who holds port 53", "holds", "53"),
                ],
            },
            Verb {
                name: "touch",
                synopsis: "zejtron touch <path> or [options]",
                prose: &[
                    "The ledger's time question: the last changes to",
                    "a path, the journal's record beside the",
                    "kernel's own stamps.",
                ],
                pairs: &[("when hosts last changed", "touch", "/etc/hosts")],
            },
            Verb {
                name: "why",
                synopsis: "zejtron why <target> or [options]",
                prose: &[
                    "The whole ledger in one report: the subject, the",
                    "mode line, the observed/measured/inferred rows,",
                    "the unaccounted block, the verdict.",
                ],
                pairs: &[
                    (
                        "the report, trace explained",
                        "why",
                        "/etc/passwd --since 30s --trace",
                    ),
                    ("the typed JSON lane", "why", "/etc/passwd --print-json"),
                ],
            },
        ],
    ),
    Group(
        "readiness — doctor, net",
        &[
            Verb {
                name: "doctor",
                synopsis: "zejtron doctor [options]",
                prose: &[
                    "The readiness census and the symptom lanes (cpu,",
                    "ram, disk, network, slow) - plus the camera's",
                    "own verbs, --attach and --detach.",
                ],
                pairs: &[
                    ("the readiness census", "doctor", ""),
                    ("the RAM symptom lane", "doctor", "--symptom ram"),
                    ("plant the camera (root)", "doctor", "--attach"),
                ],
            },
            Verb {
                name: "net",
                synopsis: "zejtron net [options]",
                prose: &[
                    "The interface census: addresses, states, and the",
                    "routing table as the kernel prints it.",
                ],
                pairs: &[
                    ("interfaces and routes", "net", ""),
                    ("the typed JSON lane", "net", "--print-json"),
                ],
            },
        ],
    ),
    Group(
        "verification — sig",
        &[Verb {
            name: "sig",
            synopsis: "zejtron sig [options]",
            prose: &[
                "The depth-matrix self-check: the build's provenance",
                "depths verified against the artifact's own bytes,",
                "exit 1 on any failed depth.",
            ],
            pairs: &[("the depth-matrix self-check", "sig", "")],
        }],
    ),
];

/// The first-taste block: the four verb invocations a new user
/// meets first, rendered at the section's two-space margin (the
/// version line rides after them as grammar - a flag spelling).
const LEAD_EXAMPLES: &[(&str, &str)] = &[
    ("path", "sh"),
    ("port", "--tcp --group"),
    ("why", "/etc/resolv.conf --since 30s"),
    ("doctor", "--attach"),
];

/// The root about, pulled live from the CLI struct (the single
/// wording authority).
fn root_about() -> String {
    crate::cli::help_command()
        .get_about()
        .map(|s| s.to_string())
        .unwrap_or_default()
}

/// One verb's about, pulled live from its clap subcommand with the
/// examples layer's stamped `Example:` row stripped: the verb page
/// teaches through that row, the reference teaches through its
/// annotated pairs - one about, two renderers.
fn verb_about(name: &str) -> String {
    let about = crate::cli::help_command()
        .find_subcommand(name)
        .and_then(|sub| sub.get_about().map(|s| s.to_string()))
        .unwrap_or_default();
    match about.split("\nExample: ").next() {
        Some(head) => head.to_owned(),
        None => about,
    }
}

/// One example invocation through the examples layer's own
/// builders - the two-color intent on the painted lane, the exact
/// plain bytes otherwise.
fn invocation(verb: &str, args: &str) -> String {
    if stdout_paintable() {
        painted_invocation("zejtron ", verb, args)
    } else {
        plain_invocation(verb, args)
    }
}

/// The complete root reference as one plain-or-painted string - the
/// exact bytes `print_reference` writes.
pub(crate) fn reference_text() -> String {
    let mut out = String::new();
    out.push_str(&banner(
        "zejtron — read-only evidence ledger for the Linux host",
    ));
    out.push_str("\n\n");
    out.push_str(&root_about());
    out.push_str("\n\n");
    out.push_str(&brand_bold_out("Usage:"));
    out.push('\n');
    out.push_str("  ");
    out.push_str(&grey_out("zejtron <command> or [options]"));
    out.push_str("\n\n");
    out.push_str(&brand_bold_out("Examples:"));
    out.push('\n');
    for (verb, args) in LEAD_EXAMPLES {
        out.push_str("  ");
        out.push_str(&invocation(verb, args));
        out.push('\n');
    }
    out.push_str("  ");
    out.push_str(&grey_out("zejtron -V"));
    out.push('\n');
    out.push('\n');
    out.push_str(&brand_bold_out("Commands:"));
    out.push_str("\n\n");
    for group in GROUPS {
        out.push_str("  ");
        out.push_str(&brand_bold_out(group.0));
        out.push_str("\n\n");
        for verb in group.1 {
            out.push_str("  ");
            out.push_str(&grey_out(verb.synopsis));
            out.push('\n');
            out.push_str("    ");
            out.push_str(&verb_about(verb.name));
            out.push('\n');
            for line in verb.prose {
                out.push_str("    ");
                out.push_str(line);
                out.push('\n');
            }
            for (note, v, args) in verb.pairs {
                out.push_str("    # ");
                out.push_str(note);
                out.push('\n');
                out.push_str("    ");
                out.push_str(&invocation(v, args));
                out.push('\n');
            }
            out.push('\n');
        }
    }
    out.push_str(&brand_bold_out("Global options:"));
    out.push('\n');
    flag_row(
        &mut out,
        "-h, --help",
        "This end-to-end reference; each verb's own -h shows its lane",
    );
    flag_row(
        &mut out,
        "-V, --version",
        "Print complete version and build information",
    );
    flag_row(
        &mut out,
        "-v, --verbose",
        "Print engine diagnostics to stderr (stdout stays ledger-clean)",
    );
    flag_row(
        &mut out,
        "--check-update",
        "Check the latest upstream release",
    );
    out.push('\n');
    // The tail sections, byte for byte the builders the clap page
    // always carried: the complete options estate, then the Quick
    // examples that close the render.
    out.push_str(&painted());
    out.push_str(&quick_section());
    out
}

/// Print the root reference and exit 0 - the bytes `zejtron`,
/// `zejtron -h`, and `zejtron --help` all write.
pub(crate) fn print_reference() -> ! {
    print!("{}", reference_text());
    use std::io::Write;
    let _ = std::io::stdout().flush();
    std::process::exit(0)
}

/// One global flag row: the grey spelling at its fixed column, the
/// description verbatim from the CLI struct's help string. The
/// padding is computed from the UNPAINTED spelling, so the visible
/// column holds on every capability lane.
fn flag_row(out: &mut String, spelling: &str, description: &str) {
    out.push_str("  ");
    out.push_str(&grey_out(spelling));
    let pad = 19usize.saturating_sub(spelling.len());
    out.push_str(&" ".repeat(pad + 2));
    out.push_str(description);
    out.push('\n');
}

#[cfg(test)]
#[path = "../../test/cli/reference_tests.rs"]
mod reference_tests;
