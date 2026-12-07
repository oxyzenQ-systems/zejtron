<!--
  SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
  SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
-->

# The Honesty Audit: real weaknesses, named boundaries, and the claims that held

**night-focus-2, 2026-11-29.** This document is the pre-LTS honesty
pass: a fresh, adversarial sweep over the repository's own claims,
run by the maintainer's agent with the same rules an outside auditor
would apply. Every entry carries its proof and its reproduction
command, so no reader has to take a sentence on faith. It registers
three kinds of facts and keeps them apart on purpose: the claims that
**held** under re-verification, the **findings** this pass caught
(imprecise sentences, fixed in the same change that adds this file),
and the **real weaknesses** that remain - stated plainly, with their
mitigations and their residual risk. The intentional limits live in
their own section, because a chosen boundary is not a flaw, and a
reader who cannot tell the two apart will misread the whole project.

## 1. Method

Nothing below was assumed from memory. Each claim was re-derived
against the working tree at commit `f5fd6db` and against the remote
state through the GitHub API. The verification surface: structure
greps over `src/` (31,475 lines) and `test/` (20,054 lines), the
dependency graph in `Cargo.toml` and `deny.toml`, the command enum in
`src/cli/mod.rs`, the program entrypoints in `ebpf/src/*.rs`, the
blake3 registry in both lanes, and the full CI check-run set for the
head commit (46 runs, fetched server-side). The reproduction commands
are printed beside each claim so the whole register is re-runnable by
anyone with the repository.

## 2. The register of claims that held

| Claim | Where it lives | Proof, and how to reproduce it | Verdict |
|---|---|---|---|
| Runtime graph is exactly three crates (`clap`, `aya`, `libc`) | `README.md` the dependency section; `Cargo.toml` | `sed -n '/\[dependencies\]/,/^\[/p' Cargo.toml` shows `clap =4.6.7`, `aya =0.16.0`, `libc =0.2.191` and nothing else | held |
| `chrono`, `serde`, `serde_json` and their split packages are banned | `deny.toml` | `grep -n "name = \"chrono\"\|name = \"serde\"" deny.toml` - both bans present with reasons, the serde family named explicitly because of the 1.0.228 package split | held |
| Zero `unwrap()` / `expect()` in the runtime | `README.md`, the sharpness section | `grep -rn "\.unwrap()\|\.expect(" src/ --include='*.rs'` returns 0 hits across 31,475 lines | held |
| Zero real TODO/FIXME debt markers in `src/` | house rule | `grep -rniE "TODO\|FIXME\|XXX\|HACK" src/ --include='*.rs'` returns exactly one hit, the word "hacked" inside a `signature.rs` comment - not a marker | held |
| No file over the 600-line cap | `RULES.md`, the LOC cap law | `find src -name '*.rs' -exec wc -l {} + \| awk '$1>600'` is empty | held |
| One binary, ten surfaces | `README.md` | `src/cli/mod.rs:169` `pub enum Commands` carries exactly ten variants: `Path`, `Recent`, `Port`, `Proc`, `Holds`, `Touch`, `Why`, `Doctor`, `Net`, `Sig` | held |
| The test estate lives beside the code, not inside it | house structure | `grep -rn "#\[test\]\|#\[rstest\]\|#\[tokio::test\]" test/ --include='*.rs'` returns 819 test attributes across 20,054 lines; `src/` itself carries none, so the shipped binary ships no test code | held |
| Deterministic output, proven every push | `README.md`, the determinism paragraph | the `night-frontier-Z2` certificate leg runs in CI on every push (byte diff over two independent invocations of canonical fixtures); the corpus under `corpus/` pins real GA kernel BTF dialects | held, CI-verified |
| Performance has a working harness with honesty rules | `scripts/bench/scale-audit.sh` | the script spawns a synthetic busy host, times the three core readers cold, gates against a 500 ms wall-clock budget, reports the WORST of three runs, and prints every scaledown as a named note - a budget miss is a hard fail | held |
| The asset registry verifies in both lanes | `assets/signature-assets.md`, `assets/signature.b3sum` | `b3sum -c assets/signature.b3sum` answers OK on every line, and the doc-side twin (`grep -E '^[0-9a-f]{64}  ' assets/signature-assets.md \| b3sum -c`) agrees | held |
| CI is green on the audited commit | branch ruleset `main-quality-oxyzenQ` | the check-run set for `f5fd6db` fetched through the API: 46 runs, 46 `success`, 0 failures, 0 pending - including the required check `build.sh check-all -q` | held |
| The panic-macro surface is three sites | this audit's own catch | `grep -rnE "panic!\(\|unreachable!\(\|assert!\(\|assert_eq!\(" src/` returns exactly three: one `debug_assert_eq!` (compiles out of release builds) and two `unreachable!` arms each guarded by a KNOWN gate above them | held, named below |

One deliberate reading note: the dated audit documents carry test
counts from their own nights (`709/709` in `LTS_DEPTH_AUDIT.md`,
`758/758` later in the same file, a `480-test` CI run inside
`LTS_FORTRESS_AUDIT.md`). They are dated records, not live claims;
the estate has grown since. Nothing in them is false - the numbers
are pinned to their date, and the Z11 green baseline does the same.

## 3. The findings register: what this pass caught

Two sentences in the repository's prose were imprecise under this
sweep. Both are fixed in the change that adds this file. They are
recorded here so the fix is auditable and so future sweeps know the
bar.

**F1 - the blanket "never writes" sentence.** `README.md` said "the
tool never writes", and `docs/INNOVATIONS.md` repeated the blanket
("zejtron never writes, never guesses"). The intent is true and the
implementation backs it for every query surface: the ledger lane
reads evidence and prints, and there is no evidence mutation anywhere
in `src/`. But the attach path has one deliberate, disclosed write:
`verify_write::create_scratch()` creates a scratch file in a
process-named temp directory (ownership-checked, random name), and
the attach pushes exactly one tracked write through the probe, then
demands that record back and removes the scratch
(`src/ebpf/loader.rs:461-485`, `src/ebpf/verify_write.rs:20-27`,
`src/ebpf/verify_offpath.rs:140-155`). A tool that creates and writes
a scratch - even a tracked, self-removing one - does not satisfy a
blanket "never writes" sentence without the boundary named beside it.
The fixed wording keeps the promise and names the one exception
explicitly, which is strictly stronger than the blanket was.

**F2 - the program count.** `README.md` said the eBPF lane
"cross-compiles into twelve programs". The object in fact carries
**thirteen** program entrypoints: eight core probes (the
`sched_process_exec`, `sched_process_exit`, `inet_sock_set_state`,
`vfs_open`, `vfs_writev`, `vfs_unlink`, `vfs_rename` probes and the
`raw_syscalls/sys_enter` write probe) plus five capability-gated
off-path entrypoints (`filemap_dirty_folio`,
`__set_page_dirty_nobuffers`, the splice-class `sys_enter`,
`io_uring_submit_sqe`, and the membacked `fault_dirty_shared_page`
anchor). The "twelve" was defensible only under one reading: on any
given host the folio and folio-less dirty anchors are
dialect-selected at attach and only one of the pair plants, so a
specific attach runs at most twelve programs across four off-path
capabilities. Both readings are now stated, so the count is wrong
under neither.

## 4. The register of real weaknesses

These remain true after the audit. A repository that hides them is
less credible than one that pins them, and an asset worth protecting
needs its residual risks written down.

**W1 - the trust anchor is a single key and a single person.** The
bus factor is one. The maintainer key `assets/gpg/` pins the release
identity, the asset registry, and the eBPF object verification; the
ruleset bypass actor is the owner alone. The mitigations are real:
releases are reproducible (two independent builds must agree on
bytes), the asset registry double-verifies, the D5 verifier refuses a
re-keyed anchor by name, and the registration law documents key
rotation. The residual risk is unchanged by all of that: if the
maintainer loses the key, or stops, the chain of trust stops with
them. That is the honest shape of a single-maintainer IP project, and
it is the reason the reproducibility machinery exists - it is what
lets a future successor re-derive the truth without the original
key's holder. Status: accepted, documented, mitigated where physics
allows.

**W2 - the CI trust rides GitHub's runners and GitHub's
availability.** Every gate that guards `main` executes on
GitHub-hosted infrastructure. The mitigations: every gate is locally
re-runnable by design (`./scripts/gate-keepers.sh`,
`./scripts/build.sh check-all`), the gates pin their tool versions,
and the workflows harden DNS. The residual: a compromised or
unavailable runner plane is outside the project's control. Status:
accepted; the local-runnability is the load-bearing mitigation.

**W3 - prose documents can drift from source between sweeps.** The
project states this itself - the documentation disclaimer travels at
the bottom of the core docs. The drift pins automate the most
dangerous drift (the Evidence Ledger spec's tier vocabulary is read
by a test that fails the build on disagreement), but the prose
surface is larger than the pin's reach. This audit is the compensating
control: a scheduled honesty pass that re-derives the flagship claims
against the tree. Status: partially automated, swept periodically,
disclosed.

**W4 - the performance gate is a wall-clock budget, not a regression
history.** `scale-audit.sh` fails a lane over its 500 ms budget and
names every scaledown, but there is no continuous performance
database; a slow across-runs erosion under the budget gate would not
be caught by CI alone. This is a chosen simplicity - the audit's
worst-of-three methodology exists precisely because a noisy
per-run dashboard lies. Status: intentional, named, revisit only if
an erosion is observed in practice.

**W5 - the eBPF lane's coverage is honest but partial on the newest
kernels.** The 7.x line's non-present fault arm is inlined past any
vouchable symbol, so a first store through a fresh PTE on a 7.x host
stays outside the membacked record there; the write-protection arm
still sees the faults, the corpus pins the ladder's verdict, and the
capability plants only where a real record proves it. The README
names this boundary in the live-file-probes section - it is recorded
here because a named boundary is still a boundary: on the newest
kernels, one record class is partial. Status: named in the product
itself, kernel-dependent, bounded by the corpus.

## 5. The intentional limits register

These are chosen boundaries, not weaknesses, and the distinction
matters to any fair reading of the project. Each one exists because
deepening the existing surface was judged more valuable than widening
it; the maintainer's own words are the record: expand features
later if ever, deepen the high-value core now, keep the project in
one pair of hands and one identity.

- **Linux only.** zejtron is a Linux introspection tool; the header
  of `scripts/gate-keepers.sh` states it. A port is out of scope by
  design.
- **Kernel 5.15 floor for the eBPF lane**, with the parser corpus
  holding real dialect bytes down to 5.10. Below-floor hosts get the
  snapshot lanes, not a fake camera.
- **The lazy camera.** No always-on daemon, no agent, no stream, no
  backend - the eBPF lane arms and disarms at the operator's command.
  This is the product's defining honesty choice, not a gap.
- **The three-crate ceiling.** New runtime dependencies require a
  documented ban-lift in `deny.toml`, not a convenience install; the
  JSON serializer is hand-written for the same reason.
- **Bounded structures with named refusals.** The 1024-question map,
  the 32-pid attribution sample, the bounded rings and their drop
  census - every bound is printed when it is hit, never silently
  swallowed. The bounds are the design.
- **The feature freeze in `ROADMAP.md`.** Surfaces are closed, not
  growing; new capability requests land in the roadmap, not the
  binary.
- **House discipline laws.** Pure-English tracked text, no emoji, the
  644/755 permission law, the 600-line Rust cap and the 1000-line
  scripts cap, SPDX headers everywhere. The gate-keepers enforce all
  of them on every commit.

## 6. The advisory for shallow readers

If you have read one file and are ready to conclude something about
this repository, slow down. The project's claims are dense and
deliberately worded, and almost every sentence that sounds
absolute has its boundary named in a nearby line or in a dedicated
document. The cheapest honest path: run the reproduction commands in
section 2 yourself - they take minutes, they need no trust in this
document, and they either reproduce the register or hand you a
finding worth more than an opinion. If you have more time, read in
this order: `README.md` (the product), `docs/EVIDENCE-LEDGER.md` (the
contract), `docs/EBPF_LIFECYCLE.md` (the camera), `docs/RULES.md`
(the laws), and the CI runs on the head commit (the proof). Complaints
based on a skim are cheap; this document exists so they can be
checked instead of argued with.

## 7. Verdict

The flagship claims held under re-derivation: the dependency
ceiling, the zero-`unwrap` discipline, the surface count, the test
estate's separation, the determinism proof leg, the asset registry's
dual-lane verify, the performance harness's honesty rules, and a
fully green 46-run CI set on the audited commit. Two prose sentences
were caught being imprecise and are fixed in this same change, which
is the audit working as designed. The remaining weaknesses are
structural and accepted: a single-person trust anchor with
reproducibility as the succession plan, CI riding hosted runners
with every gate locally re-runnable, prose drift held down by pins
and periodic sweeps, a wall-clock budget instead of a regression
database, and a named partial record class on the newest kernels.
None of them hides, all of them are bounded, and the repository can
be audited by a stranger with the commands in this file. That is the
state the LTS rest was waiting for.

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
