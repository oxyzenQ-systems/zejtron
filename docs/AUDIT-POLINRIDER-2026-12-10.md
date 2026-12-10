<!--
  SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
  SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
-->

# Supply-Chain Audit: PolinRider Posture (2026-12-10)

Audited-by: rezky_nightky (oxyzenQ)
&lt;130107241+oxyzenQ@users.noreply.github.com&gt;
Scope: `oxyzenQ-systems/zejtron` @ `main` (`efbd0a6cee`), both
repository rulesets, the maintenance automation lane, and every
tracked lockfile. Method: mechanical only - the scan commands and
their raw outcomes are recorded below, live GitHub REST reads taken
2026-12-10 with the owner's token, no trust in claims. This report
rides the same change set it audits (the zero-secret ship lane and
the serde-family freeze), so the remediation column names the exact
commit that carries each fix.

The threat model is PolinRider-class supply-chain compromise
(North-Korean actor stealing developer tokens and CI secrets via
malicious forks, padded JS payloads, and Python loader stowaways in
copied repositories). This tree generates its own test suites and
takes no copied code, but posture is proven mechanically, never
assumed.

## Task 1: File-system anomaly scan

| # | Check (command shape) | Result | Verdict |
|---|---|---|---|
| 1 | Suspicious Python loaders: `grep -rE "(ethereum|eth_|web3|helloipbot|subprocess.*(node|deno|bun)|os\.system)" --include="*.py" .` | zero hits across every tracked `.py` | PASS |
| 2 | Padded JS/TS/JSON payloads: `awk 'length > 500'` over every `*.js *.ts *.mjs *.json` | zero hits; no JS/TS sources exist in the tree at all | PASS |
| 3 | `.vscode/tasks.json` with `runOn: folderOpen` | no `.vscode/` directory exists | PASS |
| 4 | `package.json` postinstall / `conftest.py` stowaways | neither file exists anywhere in the tree | PASS |
| 5 | Remote-fetch pipe-to-shell: `curl ... | sh` patterns in scripts | one hit: `scripts/setup.sh:114` installs rustup from `https://sh.rustup.rs` with `--proto '=https' --tlsv1.2` - the canonical rust-lang.org installer, TLS-pinned, no third-party host. Reviewed and accepted; it is the documented bring-up command, not a payload fetch | PASS (reviewed) |

## Task 2: Git forensics and branch protection

### Commit signatures and attribution (last 8 commits on `main`)

| Commit | Author | Signature | Attribution |
|---|---|---|---|
| `efbd0a6cee` | rezky_nightky (oxyzenQ) | verified, valid | attributed |
| `434b4ffc2d` | rezky_nightky (oxyzenQ) | unsigned | attributed |
| `3e70512a45` | rezky_nightky (oxyzenQ) | unsigned | attributed |
| `01553a9d4a` | rezky_nightky (oxyzenQ) | unsigned | attributed |
| `0c7b74f588` | rezky_nightky (oxyzenQ) | unsigned | attributed |
| `47fce04546` | rezky_nightky (oxyzenQ) | unsigned | attributed |
| `1cfea34f39` | rezky_nightky (oxyzenQ) | unsigned | attributed |
| `24dd915812` | rezky_nightky (oxyzenQ) | verified, valid | attributed |

Every commit author email is the GitHub-linked noreply form
(`130107241+oxyzenQ@users.noreply.github.com`) or the bot's - zero
unattributed commits, the exact shape the "additional approval for
unattributed changes" rule exists for. The weekly bot commits
(`github-actions[bot]`, e.g. `677f7b514c`) are unsigned and
attributed - see Finding 3.

### Branch protection (live rulesets, read 2026-12-10 14:0x UTC)

| Rule | `main-quality-oxyzenQ` (id 28302881) | `main-safety-oxyzenQ` (id 28302892) |
|---|---|---|
| Target | `refs/heads/main`, active | `refs/heads/main`, active |
| Pull request required | yes; required approvals = **0**; allowed merge methods = **merge, rebase** (squash excluded) | - |
| Required status checks | `build.sh check-all -q` (the ci.yml fast-lane job, integration 15368 = GitHub Actions) | - |
| Bypass list | **empty** (verified: `bypass_actors: []`, `current_user_can_bypass: never`) | **empty** |
| Force pushes / deletions | - | blocked (`non_fast_forward`, `deletion`) |

The retired architecture is confirmed dead: nothing can push to
`main` directly, and no actor - including the owner - can bypass
the pull-request gate. Historical rewrites cannot be detected from a
shallow clone; from 2026-11-29 (ruleset creation) forward they are
structurally impossible.

## Task 3: Dependency and supply-chain surface

- Root runtime graph is exactly three crates, exact-pinned and
  matching the committed lock: `clap =4.6.7`, `aya =0.16.0`,
  `libc =0.2.191` (manifest and `Cargo.lock` agree byte-for-byte).
- Zero `git = "http..."` sources in any `Cargo.toml`; `deny.toml`
  denies unknown registries and unknown git sources outright.
- All six workspace lockfiles are tracked and committed (root,
  `ebpf/`, `fuzz/`, `proofs/`, both `test-fixtures/pidhide/` trees).
- `deny.toml` bans the serde family (the hand-written JSON lane in
  `src/evidence/json.rs` replaces it), the time crates, and the
  2026-08-20 arrayref-incident name cluster (including the
  `proc-macro1` payload carrier and its typosquats).
- Every external workflow action is SHA-pinned (zero tag-pinned
  `uses:` in the estate); every workflow declares a permissions
  block.

## Findings (honest, with remediation)

1. **The "require additional approval for unattributed changes"
   toggle did not land.** The owner's stated setting is ON; the
   live ruleset reads `require_extra_approval_for_unattributed_changes:
   false`. It has no effect on the automation lane (bot commits are
   attributed), but it is the one net the owner believes is set.
   Remediation: flip it in the UI (Settings > Rules > Rulesets >
   main-quality-oxyzenQ); it cannot be verified or set through the
   audit token (no administration scope).
2. **Repo-level merge methods are inconsistent with the ruleset.**
   `allow_squash_merge` is still `true` at the repository level
   while the ruleset allows only merge and rebase. The ruleset wins
   on `main` (squash is blocked), so this is cosmetic - flip squash
   off in Settings > General for one source of truth.
3. **Commit signatures are voluntary, not enforced.** The owner
   signs release commits (valid GPG); working commits and the bot
   commits are unsigned, and no ruleset requires signatures.
   Enforcing signatures would lock the weekly lane out (a job
   token cannot sign) - the trade-off is documented here instead of
   changed: signatures stay the owner's release-time guarantee.
4. **The MAINTENANCE_PAT deletion is not directly verifiable with
   the audit token** (the secrets API answers 403). What is
   verifiable: after this change set no workflow references any
   secret, the ship lane runs on the job token alone, and the old
   PAT-consuming push path is structurally dead - so even a stale
   secret has no consumer.
5. **The weekly sweep moved the banned serde family** - the
   2026-12-09 bot commit `677f7b514c` carried 18 serde-family diff
   lines across three lockfiles (the aya-build and proptest
   carve-out passengers). Remediation shipped here: the
   serde-family freeze in `scripts/ci/refresh-cargo-deps.sh`
   (night-independent-5), proven mechanically below.
6. **The pull-request fast lane could never go green** - a
   structural trap caught live by this change set's own pull
   request: the `pull_request`-event run checks out GitHub's
   synthetic merge commit (web-flow signed), the signature
   matrix's D5 depth refuses a signature the pinned maintainer
   key does not cover, the test battery reports TAMPERED, and the
   failed PR-event check supersedes the passing push-event check
   (the latest concluded check run for a required context wins -
   both behaviors verified empirically on pull request #4). With
   the required status check armed on the ruleset, no pull
   request could ever merge. Remediation shipped here: the fast
   lane checks out the branch head (the commit a rebase-merge
   repo actually ships), never the ephemeral merge ref, and the
   ship script approves its own pending PR-event run - the
   ruleset counts a required check only from the pull request's
   own check suite, so the dispatched backstop alone left the
   lane blocked until the approval landed (proven live on the
   first zero-secret lane pull request).

## The remediation carried by this change set

- **Zero-secret ship lane (night-independent-4):** the maintenance
  workflow no longer pushes to `main` with a stored PAT. It pushes
  a lane branch, opens a pull request, dispatches the fast lane on
  the branch (the documented answer to the approval-required state
  a job-token pull request lands in), arms auto-merge (rebase), and
  a watchdog merges on green, closes and deletes on red. No stored
  token, no bypass actor, no manual click.
- **The serde-family freeze (night-independent-5), proven:** on a
  scratch copy with the committed ebpf family set to the real older
  `1.0.228`/`1.0.155` set, the control sweep (the committed script,
  no freeze) moved the family to `1.0.230`/`1.0.157`; the freeze
  script held it at `1.0.228`/`1.0.155` with zero family diff
  lines, and held `cpufeatures 0.3.1` the same way when added to
  the hold list. A frozen version that upstream yanks (serde
  `1.0.229` is yanked today) fails the lane loudly on purpose -
  that state is the owner's decision, never the bot's.

## Verdict

No PolinRider-class artifact exists in this tree: no loader
stowaways, no padded payloads, no package-manager hooks, no
pipe-to-shell from untrusted hosts, no unattributed commits, no
bypass actors, no stored CI token left with a consumer. The one
real regression the audit found (the banned family moving in the
weekly lane) and the one real automation gap (the dead direct-push
lane) are both fixed and proven by this same change set. Posture:
clean, with Finding 1 and 2 left as one-click owner actions.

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
