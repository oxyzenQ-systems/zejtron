<!--
  SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
  SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
-->
# night-cybermaster — the rebrand and estate-alignment record (2026-12-31)

The owner's asks, as the night received them: the commit-toolchain
probe (test the sandbox's hooks with a real commit; a tool vendor's
`Co-Authored-By` line must never ride one - disable and re-test if
it does); the rebrand laws (every CI Guard name reads oQs Guard;
every bot name reads oQs-BW1, oxyzenQ-systems Bot Work 1; the
architecture and its eBPF supercharger engine carry one name,
oQs-ZADC, Zenlysium Adaptive Dynamic Curiosity); the Rust pin moves
to 1.101.0 as minimum and default; the help surface's style matches
the mature reference zyntralium end to end; the gitignore hardens
against the junk classes of the future; the README's philosophy
carries "Natural growth, No marketing, No hype"; the release page
stays GitHub's own default; the ebpf-prebuilt directory and the
rules/laws estate match the reference; a CI lane runs the suites on
kernel 7.4 (7.5 checked for, the frontier held at 7.4 until it
ships); the docs stay same-pass synced; the CI is watched to all
green. Every claim below names what it was checked against.

## 0. The commit-toolchain probe

The sandbox's hook inventory read clean (no templates, no
prepare-commit-msg, no GIT_* machinery), and the empirical probes
ran on throwaway commits never pushed: a message carrying the
vendor trailer was REFUSED by the new commit-msg gate with the
offending line named and HEAD unchanged; a clean message landed
byte-for-byte with zero sandbox-injected trailers. The gate itself
landed as night-cybermaster-1 (the zenictra night-cybermaster-2
shape ported whole): git's own trailer parser, an anchored vendor
denylist, a ten-fixture self-test matrix (10 passed, 0 failed)
riding gate-keepers section 0, and the `.githooks/commit-msg` shim
under the shell quad. The vendor-line guard over unpushed commits
read clean on every push of the night.

## 1. The rebrand laws

- **oQs Guard**: zejtron's lane names never carried a Guard shape
  (they are project-named - "zejtron - Miri" - the zyntralium
  convention); the three live Dragon Guard sites (the Miri job
  name and title comment, the CodeQL analyze job) and the triage
  lane's ad-hoc "Triage Guard" now read oQs Guard. The frozen dated
  records keep history (the d7ed309 precedent).
- **oQs-BW1**: the sentinel's protocol rebranded whole - the three
  python modules rename with their import
  (scripts/ci/oqsbw1_{probe,resolve,refresh}.py), the sentinel
  banners and the all-caps escalation form sign the new name, the
  front door renames (docs/oQs-BW1.md) with the one lineage note
  naming the former AXP1-ZnQ (Architect's eXecution Protocol 1),
  and the five consumer workflows, SECURITY.md, the maintenance
  record, the rules, the CI estate doc, the docs index and the
  gitignore comment ride the first-mention expansion law. The
  zero-residual sweep reads one old-name mention in the live tree:
  the lineage note itself.
- **oQs-ZADC**: the one-name statement lands at the two heads that
  own the naming (the README's Architecture section and the
  EBPF_LIFECYCLE head, its docs index line riding along). The old
  ecosystem engine name the law replaces (oxyzenQ-77ADC, Adaptive
  Dynamic Curiosity) appears nowhere in this tree - the statement
  is the law's zejtron seat. The recording doctrine's own name
  (the Lazy Camera) and the v80.0.0-frozen CLI rows that speak it
  keep their bytes by the LTS contract.

## 2. The toolchain and the estate

The Rust pin moved to 1.101.0 in every site the sync gate policed
(rust-toolchain.toml, Cargo.toml's MSRV, every workflow pin shape,
the docs lines); the re-issued pass caught the one seat the gate did
not police and closed both (night-cybermaster-11): the Z11 pidhide
fixture's own `rust-toolchain.toml` had stayed at the former 1.98.1
although its comment promises the root's channel - the fixture now
pins 1.101.0 and the gate's new section 5 holds it equal to the root,
the planted former channel failing with the site named. The same
pass read the warning-denial law against docs/RULES.md's "every
seat" and closed three seats the law had missed
(night-cybermaster-12): the kernel-witness lane's two certificate
test builds, the arm64 E2E leg's native-twin build, and the nested
eBPF builds under lanes that ride no RUSTFLAGS env - the forced
object rebuild under the new token lands byte-identical to the
staged prebuilt. The new
clippy fired twice on real code
(unnecessary_lazy_evaluations on the doctor's busy_pct and
iowait_pct - the then_some suggestion would have answered a
zero-tick window with Some(NaN/inf) instead of absence, so both
sites became the explicit if/else) and once on the help port
itself (redundant_static_lifetimes). The check-all ladder ran
green on the host before every push of the night. The gitignore
hardened with the owner's credential law and the future junk
classes (verified with a planted probe set read through
`git status --ignored`). The rules/laws estate was compared
law-by-law against the reference: the same discipline family
(LOC caps, warning = failure, tell-once, language, name casing,
disclaimers, release honesty, anti-tautology), each enforced by
its own gates - zejtron's RULES.md is the one home of its laws,
not a copy of the sibling's organization.

## 3. The UX surfaces, compared against the reference on the host

- `-V/--version`: byte-for-byte the estate template (verified
  side-by-side against a built zyntralium: brand header, Build,
  Build-time, Signature, Depth-matrix, Copyright, License,
  Source).
- `--check-update`: the failure lane answers with the sibling's
  exact error bytes (the sandbox's API quota refused both
  identically).
- The doctor banner joins the estate's dotted shape
  ("zejtron diagnostics report · doctor"); the sig and Update
  Check banners were already byte-identical.
- `-h/--help`: the root surface became the hand-rendered
  reference (night-cybermaster-8, the zyntralium help.rs shape
  ported) - Usage:, Examples:, grouped Commands: sections with
  grey synopses and annotated example pairs, Global options:,
  then the Pro mode estate and the Quick examples tail. Bare ==
  -h byte-identical; every verb's own -h page stays clap's render
  of its lane; the pipe stays plain bytes; 902 tests green.

## 3b. The kernel 7.4 frontier witness

kernel.org was read live (releases.json and the kdist feed) on the
re-issued pass: 7.4 is the newest mainline (released 2026-12-20),
7.3.11 the stable line, and 7.5 does not exist yet (linux-next
20261229 is the only thing past 7.4) - so the frontier stays on 7.4,
as the owner directed for the not-yet-released 7.5. The tree had no
7.4 seat at all: the moving-latest cachyos witness resolves 7.3.9
today, and no lane booted mainline's newest. The seat landed as
night-cybermaster-13: the packer's `mainline-7.4` family witness
(Canonical's mainline PPA, the v7.4* directories with the rc builds
excluded, the newest 7.4.x winning, the .ver sidecar re-read on
every call so a point release is walked onto and 7.5 never is), the
kernel-witness matrix's seventh leg on the best envelope, and the
cross-dialect certificate's seventh dialect. Proven on the host:
the self-test matrix (five new frontier checks, one of which caught
the base release mis-keyed as a point release on its first run) and
the live resolver - `file` reads the staged image as
"bzImage, version 7.4.0-070400-generic", the sidecar cache path and
a planted stale sidecar re-resolution both answer as designed. The
boot itself is CI's proof (no KVM on the box), and CI gave it: the
kernel-witness run on 65ac1e8 (run 52915724535) booted
`Linux version 7.4.0-070400-generic (kernel@balboa)` under KVM and
read PASS on every row - the kernel direction (at/above the 5.15
floor), BTF readable, the tracepoint id, `-V` on the kernel, the bpf
syscall, the full supermassive low leg, the cross-dialect render
(rc=0), and the Z11 legs a and b - with the cross-dialect certificate
counting seven dialects green. One CI red was this pass's own doing
and closed the same hour (night-cybermaster-20): the eBPF rustfmt
seat's first run reported a formatting drift that did not exist,
because the Gate-keepers job did not install the crate's dated
nightly - the workflow installs it now and the seat hears a missing
toolchain as a named skip.

## 3c. The reference's missing walls, read law by law

The re-issued pass compared zejtron's gate inventory against the
zyntralium reference's and found seats the first pass had read as
"the same discipline family" but that had no gate here. They land
one commit each, each proven with planted probes:

- The tracked-names gate (night-cybermaster-14, the reference's own
  night-cybermaster-1 ported): the second wall behind .gitignore -
  a git-TRACKED file may carry neither a secret name nor a junk
  name, whatever path it took into the index. The ignore file gained
  the reference's future-junk block (node_modules, .cache, the CMake
  trees, compile_commands.json) and the remaining python classes at
  the same time. Proven: twenty planted junk classes read ignored,
  two forced junk adds and one forced secret add fail the gate with
  the paths named, the staged ebpf-prebuilt object stays tracked.
- The CI runtime caps gate (night-cybermaster-15, the reference's
  night-zen-2 / night-fly-1 law ported): every job capped inside the
  [10, 15] window outside the exempt set, no schedule on a test lane.
  The first run named nine violations the tree had carried under the
  looser local wording - six five-minute caps below the floor, and a
  weekly cron on the audit and CodeQL lanes - all closed with the
  gate: the caps sit at the floor, the scanners ride every push, the
  Sunday maintenance sentinel keeps the advisory DB watch.
- The Python lint gate (night-cybermaster-16, the reference's ruff
  section with its `.ruff.toml` contract): the tree had never been
  linted by ruff - eighteen findings and six unformatted files on the
  first run, all closed with the gate; the bytecode-guard import
  blocks keep their design and carry the E402 exemption told once per
  file.
- The Markdown tidying gate (night-cybermaster-17, the reference's
  docs seat with its `.markdownlint.json` contract): fifty-three
  findings over eighteen files on the first run, every one closed.
  Most were whitespace; the rest were real rendering defects - a
  lone `-` line that turned the eBPF lifecycle's second item into a
  giant setext H2, a protocol page whose SPDX header rendered as
  two H1 headings, a lifecycle list that restarted at 4, heading
  levels that skipped, a mid-sentence line that parsed as a list.
  Three fixes were refused by hand where the fixer would have
  changed meaning (the license's dollar amounts, two spec literals
  that begin with a space).
- The eBPF formatting seat (night-cybermaster-18, the reference's
  rustfmt section): the detached crate had no formatting gate
  anywhere, and the reference's exact CI command found five files
  drifted on its first run (filelane.rs, membacked.rs, offpath.rs,
  openpath.rs, unlink.rs - the commit message named the set wrongly;
  the tree and this record are the truth) - reformatted, the staged
  object's bytes unchanged.
- The secret-name gate (night-cybermaster-19, the reference's
  night-dragon-maintenance-4 ported): the four-name inventory held
  canonical repo-wide, aliases contained, every managed secret live
  in a workflow and documented in the maintenance record's new
  inventory table; the pre-rotation signing names stay legal only
  inside the frozen fortress audit, as a named exemption.
- The docs index coverage gate (night-cybermaster-21, the reference's
  check-audits-index recipe): every tracked doc under docs/ must
  carry a docs/README.md row - the first run found the archive
  directory linked without rows for its two frozen records; both
  rows landed.
- The assets signature sidecar's owner (night-cybermaster-22, the
  reference's night-art-master-1 lesson): `assets/signature.b3sum`
  - "the whole protocol" per its own doc - was verified by hand once
  and owned by nothing; the evidence gate now verifies its five
  rows and holds the doc's registry block byte-identical to it.
- The price one-home law (night-cybermaster-23, the reference's
  night-master-hardening-1 gate ported): the README echoed the tier
  matrix in four seats and the retired Individual price beside it;
  the figures were cut, the pointer kept, and
  `check-readme-prices.sh` holds the cut.
- The test-tree discipline (night-cybermaster-24, the reference's
  NIGHT-hunt-17 rule): every .rs test file under the single test/
  tree, no tests/ directory, every [[test]] target under test/ - the
  tree already held the law; the seat keeps it. The reference's
  #[path] rule is not ported (zejtron's wirings are module layout).

## 4. Findings reported, not silently fixed

- The release page was verified ALREADY GitHub-default via the
  API: `generate_release_notes: true`, no custom body pipeline,
  the three latest releases' bodies are the natural What's-Changed
  render. Nothing was changed.
- The ebpf-prebuilt directory EXISTS and verifies (manifest.toml
  plus the one embedded object, the parity gate green on every
  commit of the night); zejtron ships one object by design where
  the sibling ships two - the manifest's [contract] block carries
  the thirteen attach targets.
- The commit gate's actions-pin automatic seat healed four stale
  SHA pins (codeql-action's init/autobuild/analyze, and
  action-gh-release) riding night-cybermaster-8's commit - the
  gate's designed behavior, named here so the pin movement reads
  in its own commit's diff.
- The one yamllint warning the first pass reported (maintenance.yml's
  checkout comment, one space short of the config's `comments`
  rule) was fixed on the re-issued pass (night-cybermaster-10): the
  full-tree yamllint sweep reads zero findings.
- The CLI battery's A10 expectation prose describes a
  CLICOLOR_FORCE lane the capability ladder never honored -
  pre-existing prose, captured as it renders.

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
