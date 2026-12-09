<!--
  SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
  SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
-->

# night-cyber-blade-6 - the organization-transfer link audit record

Task date: 2026-12-08. This document is the audit record for the
repository's move from the personal namespace
(`github.com/oxyzenQ/zejtron`) to the organization
(`github.com/oxyzenQ-systems/zejtron`): the tree-wide sweep for
stale personal-namespace addresses, the funding lane's move to the
organization's Open Collective, and the complete-works-not-gimmick
verification pass that rides the same task. The method and every
verdict carry the evidence that produced it - the command, the
count, or the live check.

## The sweep (what was stale, and what was not)

The detector walked every tracked file (no directory excluded,
`.github/`, `docs/`, `scripts/`, `src/`, `test/`, `test-fixtures/`,
`proofs/`, `ebpf/`, `IP-EVIDENCE/` alike) for the pattern
`github.com/oxyzenQ(?!-systems)` and its three URL families
(`github.com`, `raw.githubusercontent.com`, `api.github.com`). The
classification rule, applied before any edit: an address that names
the project (`oxyzenQ/zejtron`, in any URL family) is stale the
moment the transfer lands; an address that names the person
(`github.com/oxyzenQ` alone) is not - the personal account still
exists and is no part of the transfer; a dated record is frozen
history and keeps its era's truth unless it is an instruction a
reader runs today.

Findings, all fixed in one pass:

- **Twenty-four project addresses across sixteen files** - the five
  manifest `repository` fields (the root, `ebpf/`, `proofs/`, and
  the two pidhide fixture manifests), the update lane's
  `GITHUB_API_URL` and `RELEASES_URL` constants with its 404
  message, the info lane's Source line with the `info_tests.rs`
  assertion that pins it, the install and uninstall scripts'
  `REPO_URL`, NOTICE, TRADEMARK's repository line, the README's
  raw-asset, clone, and download addresses, and the branding,
  licensing FAQ, and malice-audit references. Every one now names
  the organization.
- **`REPO_OWNER` in scripts/release/verify-release.sh** - the
  release verifier downloads from the organization now; the
  personal-namespace redirect would have kept it working, but the
  verifier should say the canonical owner.
- **The GitHub funding file** - `ko_fi: rezky` becomes
  `open_collective: oxyzenQ-systems`, and the living docs that name
  the support channel (the README's two sponsor badges, its
  Support and Public-policy sections, the commercial license's
  Payment section, the licensing FAQ's payment answer) name the
  organization's Open Collective in the same pass, so the sponsor
  button and the docs claim one channel.

Kept as-is, deliberately:

- The five personal-profile addresses (TRADEMARK's owner line, the
  README's trademark contact, the commercial license's contact
  section twice, the maintainer key's source note
  `github.com/oxyzenQ (gpg_keys)`): the personal account is live
  (HTTP 200, checked 2026-12-08) and is the maintainer identity,
  not the repository.
- The frozen records: this changelog's history, `docs/archive/`,
  and the 2026-12-01 audits' findings text keep their era's
  wording. The one edit inside a frozen record is the malice
  audit's reproduction appendix clone command - an instruction a
  reader runs today says the canonical address; its findings text
  (including the Ko-fi wording that was true on its date) is
  untouched.

## The live checks (the new addresses answer)

Every claim above was verified against the network, not assumed:

- `https://github.com/oxyzenQ-systems/zejtron` - HTTP 200; default
  branch main; the transfers carried releases whole: latest is
  v80.6.3 (published 2026-11-29) with its assets served from the
  organization's download URLs.
- `https://raw.githubusercontent.com/oxyzenQ-systems/zejtron/main/assets/zejtron-original-logo-2026.png`
  - HTTP 200.
- The update lane's API target,
  `https://api.github.com/repos/oxyzenQ-systems/zejtron/releases/latest`,
  answers v80.6.3 - the binary's update check now talks to the
  organization and finds the release.
- `https://github.com/oxyzenQ/zejtron` - HTTP 301: the transfer
  redirect works, which is why the old links never broke - and why
  the tree should still say the canonical address, which is the
  change this record documents.
- `https://opencollective.com/oxyzenQ-systems` - HTTP 200 against
  a 404 control probe on a deliberately-missing collective slug:
  the funding target exists.

## The works-not-gimmick battery (run locally, on the pinned tools)

The full local verification, on the exact pins the tree names
(toolchain 1.98.1, the dated eBPF nightly `nightly-2026-09-18`,
bpf-linker 0.11.1, b3sum 1.8.7):

- `cargo fmt --check`: clean.
- `cargo clippy --all-targets` (musl, the only shape the gate
  touches): zero warnings, zero errors.
- `cargo test` (musl): **838 passed, 0 failed** - the eBPF object
  source-builds under the dated nightly and embeds (the lane is
  real: a missing bpf-linker fails the build before this pass, as
  the first local attempt proved).
- The binary runs and answers: `--version` stamps the build
  (`Build: local-linux-amd64-musl`), the Depth-matrix anchor, and
  the Source line now reads
  `https://github.com/oxyzenQ-systems/zejtron` from the changed
  constant - the fix is live in the built artifact, not just in the
  tree.
- `-h` twice: byte-identical on stdout and stderr (4797 bytes).
- Rootless real use: `proc --me` renders the live process tree of
  its own session (checked by eye against the shell's own pids);
  `holds /etc/hostname` renders the snapshot mode with the journal
  fallback - the honest degradation lane below the eBPF floor
  works as documented.
- The CI estate baseline before this change: head `58df9bd`
  carried **34/34 green check runs** (CI, gate-keepers, docs, fuzz,
  proofs, miri, the six supermassive lanes, reproducible release,
  security audit, CodeQL family - the two `skipped` CodeQL triage
  legs are matrix no-op legs, not failures).

Honest residuals, stated plainly:

- The eBPF attach lanes were not exercised at runtime locally:
  this host is rootless and has no `/dev/kvm` (the micro-VM floor
  harness under scripts/sandbox/ needs it). The kernel-witness
  lanes in CI (supermassive-kernel-floor, supermassive-kernel-
  witnesses, built with KVM on hosted runners) carry exactly that
  verdict, and the 34/34 baseline shows them green.
- The scale benchmark (scripts/bench/scale-audit.sh) was not run:
  this change touches URL string constants and documentation, no
  performance surface; the CI scale lanes carry the budget verdict
  unchanged.

## The found flake (the wholesale gate's silent SIGPIPE death)

Running the wholesale gate as this task's local verify found a bug
the tree's own history had not yet named. Section 21 (package size
cap) failed with no output at all on consecutive wholesale runs,
while the same script passed when run alone - the signature of a
race, not a regression. The trace: `tar -tvzf | awk | sort -rn |
head -5` runs under `set -euo pipefail`; head closes the pipe after
five lines while sort still has bytes to write; sort dies on
SIGPIPE (exit 141); set -e ends the script mid-assignment with no
verdict printed. Measured before the fix: three exit-141 deaths in
nine solo runs, and both wholesale invocations failed on the seat.
The class sweep then walked every pipefail script in scripts/ for
the same early-closing-head shape:

- **healed (five sites)** - the size-cap seat itself, the
  version-anti-pattern gate's two violation printers, the corpus
  extractor's two kernel-image finders, and the build suite's
  warning printer. Each head became a stream-complete sed
  (`sed -n '1,5p'` shapes) with a comment naming the class.
- **safe by design (left as they are)** - the `|| true`-guarded
  head sites (repro-build's diff printer, the package installer's
  find, version-to's two junk reporters), and the single-line
  `sed | head -1` readers (one short line, then EOF - no writer
  left to kill when head exits).

Verified after the fix: the healed seat passed fifteen consecutive
solo runs (it died in four of the nine before), the
version-anti-pattern gate passes its normal path over 192 source
files, and every touched script holds its shfmt and bash -n shape.

## The verdict

Complete works, not gimmick: the organization move found its one
real debt - twenty-four stale addresses, one stale owner constant,
one funding lane - and the sweep heals all of it in one pass with
the canonical address live in the built binary, the funding target
verified to exist, and the local battery green on the pinned
toolchain. The same battery went hunting past its mandate and
found the wholesale gate's silent SIGPIPE flake; the class is
healed tree-wide with the evidence above. Nothing else in the
tree names the personal namespace for the project; the
personal-profile links that remain are the maintainer's own
identity, checked live and kept on purpose.

## The follow-up finding (night-independent-1, 2026-12-09): exists is not accepts

The re-verification one day later caught what the HTTP-200 seat could
not see: `https://opencollective.com/oxyzenQ-systems` still answers
200 (the 404 control probe still answers 404), but the page banner
reads "Collective pending approval. Awaiting approval from Open
Source Collective" - no donate button, no contribution tiers, no
tax-deductibility wording anywhere on the page. The funding target
exists; it cannot accept contributions yet. The README's support
section named that boundary in the same breath as the claim, and the
tax-deductibility claim stayed withheld. The
`.github/FUNDING.yml` lane was parked for one commit and then
returned to active by owner decision, same day: the pending approval
is the owner's business, the lane stays live while it is handled.
The owner then took the lane one step simpler, same day: the user-
facing docs drop the pending boundary entirely and the badges go
dynamic - shields.io reads the backers-and-sponsors count live from
the Open Collective API, so the README needs no edit as the lane
comes up; this record keeps the honest page state (pending approval,
no donate button, no tiers as of 2026-12-09) so the boundary is not
lost, only moved off the storefront.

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
