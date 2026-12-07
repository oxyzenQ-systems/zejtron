<!--
  SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
  SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
-->

# night-zen-lts-Z - the depth-hardening and all-infra audit record

Task date: 2026-12-01. This document is the audit record for the
night-depth-hardening-gems-1 / night-zen-lts-Z-3 / night-zen-lts-Z-4
chain: the five mandated sweeps (stability and crash, code hygiene,
optimization, security hardening, LTS stability) run over the whole
root repo, with the P1 wave's landing verified first. The method is
perstage, not full-scan: each sweep went where the risk was, and every
verdict below carries the evidence that produced it - the command, the
count, or the commit. Three fixes landed from the sweeps; everything
else returned peak-with-a-reason, per the mandate to skip what is
already at peak.

## Baseline verification (the P1 wave landed before this session)

The working tree audited here is head `5e5e686` - the P1 wave was
already landed by the preceding session and CI carried it green
(30/30 check-runs):

- R-7 (container attribution): `50d8112` - the typed `container`
  object, the Evidence Ledger Specification's v5.
- R-8 (drain-loop NDJSON documentation): `20a1d3c` - the scripted
  drain loop documented, the batch consumption contract named.
- R-4 (ledger_version harmonization): `ff5e38b` + `5e5e686` - every
  `--print-json` line opens with a typed `ledger_version`, the three
  per-surface jq pins ride 5, the estate sweep found no other stale
  pin.

## The proof-of-work battery (complete works, not gimmick)

Run locally on the pinned toolchain (1.98.1, the dated eBPF nightly
`nightly-2026-09-18`, bpf-linker 0.11.1 - all three exact pins the
tree names):

- `cargo test --locked`: **836/836 passed** at the baseline (the P1
  wave's six additions ride in), 838 after this session's fixes.
- `cargo clippy --locked --all-targets`: zero warnings, zero errors.
- `cargo fmt`: clean.
- Help determinism: `-h` twice, byte-identical on stdout AND stderr.
- The JSON contract probe across eleven verbs: every `--print-json`
  line jq-valid single-line JSON (the rootless absences - `holds`,
  `touch`, `why` - are the honest clap contracts, verified by hand).
- Forced-color probes: `CLICOLOR_FORCE=1` piped renders carry zero
  ANSI bytes; the forced-color JSON line stays jq-clean.
- Hostile-env determinism: `TZ=Pacific/Auckland`, `LC_ALL=tr_TR.UTF-8`,
  `LC_ALL=C`, `LANG`, `TZ=UTC`, `TZ=Asia/Jakarta` - every diff was the
  process's own pid (live data legitimately changing), nothing else.
- NO_COLOR vs plain: byte-identical piped renders (the Mono law).
- SIGPIPE citizenship: `doctor | head -1`, `proc --print-json | head`
  exit clean, no print-panic (the SIG_DFL reset holds).
- The self-attestation: two independent release builds of the same
  tree print the same depth-matrix (`fp=7e9ff677aac06508`, the blake3
  anchor) - the D0-D3 layer verdict is deterministic per source tree.

## Sweep 1: stability and crash - peak, one finding class closed

The dragon hunt for crashes: symlink loop (`path` names the loop
`-> loopB -> loopA -> loopB -> ...` and exits 0), a `/dev/zero` special
file (`why` returns, no hang), an empty file (honest report), an
invalid-UTF-8 operand (clap's named refusal), a 100KB operand (the
refusal echo rides `display_operand`'s 96-char cap with the `...`
naming the cut), hostile environment (`env -i`, nonexistent `HOME` and
`TMPDIR`), 50-way concurrent `why` invocations (50/50 exit 0), and a
rapid-fire flag-permutation battery over `doctor` (unaccounted
failures: 0; every exit inside the 0/1/2 contract). Zero crashes, zero
coredumps, zero hangs.

The one real stability-class finding was the security sweep's Z-1
(below): a hostile cgroup name could forge rendered evidence. Fixed
in the same session.

## Sweep 2: code hygiene - two findings, both fixed

- **Z-1, the only real code defect of the session** - the
  cgroup-sourced enrichment strings (`extract_systemd_unit`, the v5
  container attribution's id) reached rendered rows without
  `sanitize_display`, the terminal-safety neutralizer whose own
  docstring has claimed cgroup units since the night-total-lts-3 pass.
  Proof-first: two hostile-name tests failed on the pre-fix tree
  (an ESC byte rode the unit and the LXC payload id raw), pass on it
  now; a live end-to-end check created a file literally named with an
  ESC byte and `recent` rendered it as the printable escape form.
  Landed `adad0b6`; the Evidence Ledger Specification's `runs` row and
  the changelog document the law.
- **Z-3, the same-file discipline duplication** -
  `read_systemd_unit` and `read_container_attribution` each carried
  their own copy of the five-line `/proc/<pid>/cgroup` line
  discipline, both docstrings naming the other as "the same line
  discipline". The exact drift class the ledger version pins bit in
  the P1 wave (three surfaces carrying their own copies, two stale).
  One reader (`read_last_cgroup_path`) now owns it; landed `ab7e956`,
  behavior-identical.
- The dead-code census: every `#[allow(dead_code)]` in the tree is
  scoped and documented - the provenance tier's fourth seat, the mode
  ladder's mixed seat, the spinner's ASCII fallback style (test-pinned
  frame law), the kernel-side device-token mirror. No zombie code, no
  TODO/FIXME markers, no `unwrap`/`panic!` outside tests, LOC caps
  hold (max file 600, the razor).

## Sweep 3: optimization - peak, skip with the numbers

Every hot verb timed cold-start: `proc --me`, `proc`, `net`, `port`
at 1 ms; `doctor` at 8 ms; `recent /usr/bin` at 22 ms; `why` at
11-12 ms. The CWE-150 fix's A/B (five runs before/after with the
stash) sat inside run-to-run noise. The scale-audit harness's budget
(500 ms) is exceeded by 15x-45x margin. No hot-path work is justified
by any measurement this session could produce - optimizing nothing is
the correct move.

## Sweep 4: security hardening - two findings, both fixed

- **Z-2** - the rpm and apk package-ownership backends handed the
  path operand as the last bare argument; dpkg already rode the `--`
  separator. An operand beginning with `-` (--stdin, -e, -r) could be
  parsed as backend options - self-inflicted at worst (the operand is
  the caller's own argv, no privilege boundary crossed), but wrong
  data handling in the lane whose whole job is naming a
  caller-supplied path. Both ride `--` now; landed `32c0d5d`.
- The full spawn census (`Command::new`): journalctl (fixed probe +
  hand-escaped PCRE metacharacters including `-`), dpkg (has `--`),
  doctor's systemctl (fixed args), the update check (fixed probe
  paths against PATH substitution, fixed arg list, fail-closed tag
  safety). `unsafe` census: four sites, each carrying a SAFETY note
  (the SIGPIPE reset, `clock_gettime`, the netlink socket pair). The
  update lane's parsing is fail-closed end to end (non-UTF-8,
  malformed split, bad status, unparsable tag, hostile tag - all
  named errors, `unwrap_or(0)` keeps the status parse panic-free).
  The journalctl regex escaper was read line by line: complete.

## Sweep 5: LTS stability - one finding class, fixed

The hidden-failure-mode hunt found one: **the read-only claim's
wording drift**. The README's Read-only section and
`verify_write.rs`'s doctrine disclose the camera's attach-verification
scratch precisely (one tracked, self-removing file in the tool's own
process-named temp directory - the whole write surface), but the
README's Security section ("zejtron writes nothing"), the servers
paragraph ("no writes to disk"), QA.md's Q1 ("the claim is literal"),
and FAQ.md's privacy answer ("no writes to disk") still spoke the
absolute form. A release claim must not be stricter than the binary's
behavior; all four now carry the disclosed exception in one shared
sentence shape. Landed `469dee2` (docs only).

Everything else returned peak: the update lane fail-closed end to end;
the all-infra sweep (Z-3) found the toolchain pins consistent across
all four manifests (80.6.3, the mirror law gated by
`check-version-family-sync.sh`), every external action SHA-pinned
(the three `@v4` codeql pins are that action's own documented
rotation policy), 17 named gates self-enforcing the laws, and the
ebpf-prebuilt manifest digest chain (schema 2, blake3) intact.

## The capture-trap note (the `[m` artifact)

This session's captured output showed the documented `easured]`
artifact (AI_AGENTS_READ_THIS.md's capture-trap warning). A byte-level
census was run before touching anything: 92 correct `[measured]`
sites on disk; the only non-prefixed hits are the four intentional
mentions inside the trap-warning doc itself and the historical
mentions in the changelog and two prior audit records. No "fix" was
applied - the tree was correct and the capture pipeline was lying,
exactly as the warning predicts.

## The residual (honest, small)

- `cargo-deny`, `codespell`, and the musl shape compile are not
  installed in this sandbox; the full `check-all` was killed at the
  two-minute budget (cold musl build) and the heavy legs ride CI -
  the wholesale Gate-keepers leg and the supermassive matrix on the
  pushed heads carry exactly those checks, and this session watched
  them.
- The Kani/proptest/miri/fuzz instruments were not re-run locally
  (nightly-toolchain time budget); CI runs them on every push and
  the eight Kani theorems were green on the audited baseline.
- The build.sh check-all's codespell leg was exercised through
  SKIP_CODESPELL (the tool missing in the sandbox); the language
  gate itself was run standalone (415 files, 0 findings).

<!-- ZEJTRON-DISCLAIMER -->
<!--
  Documentation Disclaimer — read before relying on any data point.

  This document may contain stale data, hardcoded counts, or outdated
  file paths and symbol names. Maintainers update source code but may
  forget to sync every doc — perfect sync across every .md file is a
  known maintenance burden with diminishing returns.

  Source code (`src/**/*.rs`) is the single source of
  truth. Always cross-check against the actual source files before
  relying on any specific number (target count, LOC, rate bound),
  file path, function name, or config key.

  If you find a discrepancy, please open a PR — the doc is wrong, not
  the source.
-->
