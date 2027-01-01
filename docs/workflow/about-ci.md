<!--
  SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
  SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
-->

# Release Workflow

This project uses GitHub Actions for CI and GitHub Releases.

## CI

CI runs on every push and every pull request - no path filter, no
branch filter (the owner's unfiltered-CI simplification: the filter
spelling's sync tax across every workflow cost more than the runner
minutes it saved). The publish lanes (`release.yml`, `crates-io.yml`)
are the estate's one deliberate exception: they wake only on the
owner-pushed `v*` tag, never blind.

It installs stable Rust with `rustfmt` and `clippy`, installs `codespell`, restores the Rust cache, and runs:

```sh
./scripts/build.sh
```

The fast lane is also the warning-denial law's CI seat (night-cafe-3,
the NIGHT-strict-3 estate completion): a build lane that outputs a
warning is a failed lane. The gate exports `RUSTFLAGS="-D warnings"`
over its compile lanes and sweeps each lane's captured output for any
remaining `warning:` line - the shapes rustc's flag cannot express
(cargo-level notices, build-script emissions) fail the lane too, with
the offending lines and the remedy named. The law lives in
`scripts/build.sh` itself, so a local `check-all` enforces exactly
what CI enforces; the deliberate exceptions (the lint-free x86
`pro-native-musl` dev alias - its arm64 twin is a CI build shape and
carries the denial (night-cybermaster-12), the miri lane, the runtime
battery's own reported `warning:` data lines) are documented in
[docs/RULES.md](../RULES.md) and at each seat.

## Gate-keepers (the wholesale gate)

The `zejtron - Gate-keepers` workflow runs `scripts/gate-keepers.sh`
wholesale on every push and every pull request - the same blind posture
as the fast lane - with every tool it probes installed and pinned
(version plus sha256, the bytes-are-the-pin contract), because a check
that silently skips behind a missing tool is a check that does not
exist. The pins ride the release CDN directly - no api.github.com
resolve sits in the install path, so the unauthenticated rate-limit
failure class (a busy shared egress pool outliving any retry window)
has no seat in the install steps. The 32 sections cover the shell quad, the workflow linters, TOML
syntax, the repo-discipline gates (headers, permissions, emoji,
language, the LOC caps), the pin-sync guards, the fuzz include law
(section 18), and the documentation disclaimer's placement (section
19: every living .md carries the stale-data warning as its bottom
block - a block pasted mid-file or under a header is relocated to the
last lines, the sibling's legacy marker migrates to the house marker,
and CHANGELOG.md with docs/archive/ stay frozen). Section 20 is the
dependency-ban lock read, and section 21 (night-cafe-mclaren-5)
measures the registry tarball's real byte size against crates.io's
documented upload cap - the 413 Payload Too Large class now fails in
the gate in seconds, with the five largest members named on failure,
instead of at the registry. Section 16 is the
push-time seat of the prebuilt verdict: the one writer's read-only
`--check` verdict (`scripts/dev/regenerate-ebpf-prebuilt.sh`) runs
fail-closed in CI, so the
ebpf/ tree pin, the staged object's blake3 and size, the toolchain pin,
and the version mirror must all agree on the pushed tree. The
commit-time hook enforces the same verdict on every commit of a wired
clone (the first wholesale run self-installs `core.hooksPath=.githooks`),
and the build-time arm (`build/ebpf.rs`) auto-heals a stale lane for
every local cargo build - but a heal inside a CI runner would leave the
pushed manifest stale and the run green, which is exactly the gap
section 16 closes: what the developer heals locally, CI verifies.
Section 24 (night-cybermaster-14, the zyntralium reference's gate
ported) is the second wall behind `.gitignore`: no git-TRACKED file
may carry a secret name or a junk name, whatever path it took into
the index - `git add -f`, a rename, a tool writing into the tree -
and the two lists mirror `.gitignore` by design (a pattern added there
joins the gate in the same change). Section 25 (night-cybermaster-15,
the zyntralium reference's gate ported) is the CI runtime law's
enforcement: every job declares a `timeout-minutes` cap inside the
[10, 15] floor-and-ceiling window outside the exempt set
(release, reproducible-release, maintenance, crates-io, the lane
janitor - the publish- and maintenance-critical lanes keep larger
caps and still carry the floor), and no test lane rides a schedule -
docs/RULES.md "CI Runtime Caps" is the rule's home. Section 26
(night-cybermaster-16, the zyntralium reference's section) is the
Python twin of the shell quad: `ruff check` + `ruff format --check`
over every `.py` under `scripts/`, the rule set and line-length
living in `.ruff.toml` as an explicit select (pinned findings only).
Section 27 (night-cybermaster-17, the zyntralium reference's docs
seat) is the Markdown twin: markdownlint-cli2 over every `.md`
outside the frozen records (CHANGELOG.md, docs/archive/), the repo's
`.markdownlint.json` as the contract (line-length off, so the
prose-heavy docs breathe). Section 28 (night-cybermaster-18, the
reference's own formatting seat) is rustfmt over the detached eBPF
crate - `cd ebpf && cargo fmt --all -- --check` on the crate's own
dated nightly, the one tree the fast lane's `cargo fmt --all` never
reaches. Section 29 (night-cybermaster-19, the reference's
night-dragon-maintenance-4 gate ported) is the secret-name law: the
repository's secret surface is exactly four names (`GITHUB_TOKEN`,
`CRATES_IO_TOKEN`, `GPG_SUBKEY_SEC`, `GPG_SUBKEY_PW`), every
`secrets.<name>` reference resolves to that inventory (a retired name is
legal only inside the frozen record that documents it as history),
the crates.io alias spellings are contained, and every managed secret
is live in a workflow and documented in `docs/MAINTENANCE.md`'s
inventory table. Section 30 (night-cybermaster-21, the reference's
check-audits-index recipe) is the map's coverage law: every tracked
`.md` under `docs/` - the index itself excepted - carries a
`docs/README.md` link row; a stale-reference sweep checks that the
map's links resolve, this seat checks that the map covers the
directory it maps. Section 31 (night-cybermaster-23, the reference's
night-master-hardening-1 gate ported) is the price one-home law: every
tier price lives in `COMMERCIAL_LICENSE.md` and nowhere else; the
README keeps the pointer, and a tier figure - current or retired -
re-echoed into it reds the push. Section 32 (night-cybermaster-24, the
reference's NIGHT-hunt-17 rule) is the test-tree discipline: every
`.rs` test file lives under the single top-level `test/` tree - no
`tests/` autodiscovery directory, no test module files under `src/`,
every `[[test]]` target under `test/`. Section 17 gives the actions-pin sweep its strict seat - the one place
where the network is always there and the `GITHUB_TOKEN` is native, so
the freshness verdict upstream actually returns turns the push red (see
Actions-Pin Health below).

## Fuzz (the reliability lane)

The `zejtron - Fuzz` workflow runs on every push and every pull request - the same blind posture as the fast lane. It is the continuous proof behind the parser claim: three `cargo-fuzz` targets, one per critical input surface, each driven with libFuzzer for a bounded 60 seconds per run. The harnesses path-include the parser sources (see `fuzz/Cargo.toml`) instead of adding a library target to the bin-only crate - the fuzzer compiles the same bytes the binary ships, so a guarantee the lane proves is a guarantee the binary carries.

The three targets:

- `btf_parser` - the BTF parser (`src/ebpf/btf.rs`) driven through `parse_btf_offsets` and `verify_writev_symbol_in`: hostile bytes in, a named error out, never a panic.
- `proc_parser` - the /proc and /etc raw parsers (`src/system/mod.rs`): the cmdline byte grammar plus the passwd, status, and cgroup string grammars behind the same UTF-8 gate the real readers sit in.
- `sanitize_display` - the terminal-safety neutralizer, asserted on every input: no control character survives into a rendered row (the CWE-150 gate), and honest data comes back byte-identical.

The lane's corpus starts from committed seed anchors
(night-improve-50, `fuzz/seeds/`): hand-built BTF blobs - the
kernel 6.18 unnamed-union shape, a two-level anonymous nest, and
the direct-member layout carrying a verifiable `vfs_writev` - that
the workflow copies into the working corpus before every run. A
coverage-guided fuzzer starting from an empty corpus
must first rediscover a valid BTF header byte by byte before it
can touch the anonymous-descent paths night-improve-49 added; the
seeds put the first input inside those paths from run one, so the
60-second budget buys depth where the parser actually walks
today. The seeds are the lane's definition and travel with the
repo (the same law as the targets and the manifests); the grown
corpus stays out of git (the `fuzz/` gitignore) - each run seeds
from the committed anchors, and a crash reproduces from the crashing
input in the log.

There is no scheduled session: the owner's commit-driven CI law
(night-fly-1) retired the weekly slot and its calendar kin - a test
lane runs when a commit lands, never from a schedule. The
then-five-minute job law had already retired both the old daily
sweep and the old 15-minute deep blob (measured 15-16 minute wall
clocks, 2026-11-09); the per-push 60-second regression net carries
the depth now, and the run-id-keyed corpus cache retired with the
sweep (the committed seed anchors are the corpus).

The lane rides nightly Rust - the fuzzer's standard toolchain - with the main crate's stable pin untouched: the override is env-scoped to the fuzz lane's cargo invocations, the other lanes never see it. Each run seeds its working corpus from the committed anchors (the grown corpus stays out of git and out of any cache - the churn-prone run-id-keyed cache retired with the schedule); a crash fails CI with the crashing input in the log, and the fix is a parser that returns the named error. The eBPF kernel-side code is deliberately not fuzzed: it runs behind the kernel verifier, not in userspace.

## Miri (the UB lane)

The `zejtron - Miri` workflow is the undefined-behavior verification
of the pure-Rust core, on every push and pull request. The runner
logic lives in the repo (`scripts/lib/miri.sh`, dispatched by
`./scripts/build.sh miri`); the workflow only installs the toolchain
and calls it - a contributor runs the same command locally, and the
stamp-file contract (`target/miri-stamp`) keeps CI's verdict and the
local banner on one source of truth. Miri interprets every
instruction, so the full suite would take 30+ minutes and several
test families spawn external binaries or read host files - shapes
miri cannot run; the runner restricts to the five pure-Rust test
families (the civil clock, the color ladder, the version report, and
their siblings).

## Dependency Maintenance

The `zejtron - Dependency Maintenance` workflow runs every Sunday at 10:00 WIB (03:00 UTC, the estate's one clock) and can also be run manually. It checks out the default branch, runs `cargo update` in every workspace (the refresh script `scripts/ci/refresh-cargo-deps.sh` auto-detects each committed `Cargo.toml` - root, `ebpf/`, `fuzz/`, and any future subfolder workspace), then re-probes the `repos-for-ci/` address catalog through the oQs-BW1 (oxyzenQ-systems Bot Work 1) refresher (`scripts/ci/oqsbw1_refresh.py`, night-learning-into-darkness-1 - the tested address pool, see [oQs-BW1.md](../oQs-BW1.md)), then proves the prebuilt lane through the ONE WRITER (the parity rider: the read-only verdict first, a rebuild only when the manifest pin lags the swept tree - see the sweep-staled prebuilt lane class in `MAINTENANCE.md`), executes `./scripts/build.sh`, and ships the validated dependency lane - every workspace `Cargo.lock`, `ebpf-prebuilt/`, and the re-probed `repos-for-ci/` catalog - through a lane pull request with auto-merge armed (night-independent-4): merged automatically when the required check concludes green, closed with the branch deleted automatically when it goes red, closed with an explanatory comment by the lane expiry pass when it outlives its one-day TTL (night-independent-8, riding the daily lane janitor run), never a direct commit to the default branch (this sentence described the retired MAINTENANCE_PAT era's direct push until 2026-12-11).

Maintenance workflow commits carry the lane's own identity (the
estate's bot law): the author is `oQs-BW1`
(`130107241+oxyzenQ@users.noreply.github.com`) with a matching
`Signed-off-by:` DCO line, and the REBASE auto-merge preserves that
author onto main while the merge's own actor (`github-actions[bot]`)
stays the committer.

## Lane Janitor

The `zejtron - Lane Janitor` workflow is the merged-lane linger fix
(night-independent-4): GitHub's "Automatically delete head branches"
setting never fires for a merge the job token performs - the
GITHUB_TOKEN is an app installation token, and the setting honors
user and merge-queue merges only (lane pull request #8, 2026-12-10,
proven live: merged green, the branch left standing; lane pull
request #18, 2026-12-19, proved the second edge: the required
check outlived the ship's embedded watchdog window and the merge
landed with no workflow left alive). The post-ship witness
(scripts/ci/lane-watchdog.sh, night-master-infra-1's zylaxium
alignment port - the maintenance workflow's witness job with its
own 20-minute budget) deletes the branch with its own hand on the
merge it observes; the janitor owns every merge that outlives the
witness window -
daily at 03:00 UTC (the estate's one clock hour) and on manual
dispatch, it deletes every lane branch matching the exact dated
shape `chore/deps-weekly-YYYY-MM-DD` (a full match against the
family regex, never a bare prefix) that no open pull request
claims, guarded by the open-pull rule (a live
lane is never touched) and a 90-minute tip-age floor (a mid-flight
ship is never bitten). The branch contract lives in
`scripts/ci/lane-janitor.sh`; both passes are verdict-less hygiene -
the run carries no report for the owner's Sunday, only expired lane
pull requests and deleted branches.

night-independent-8, the lane expiry: the same daily run opens
with a second pass (`scripts/ci/lane-expiry.sh`) that owns what no
other seat could reach - an open lane pull request whose required
check never concludes (the approval-required state whose approval
was refused, an auto-merge arming that never fired, a witness that
died) once lingered until the next Sunday supersede: up to a week.
The pass closes every open lane pull request of the exact dated
family shape `chore/deps-weekly-YYYY-MM-DD` (a full match against
the family regex - never a bare prefix, never a human one) older
than the expiry TTL - 86400 seconds, one day - with an explanatory
comment,
and the branch sweep riding the same run deletes its head branch:
the never-linger law holds day-by-day, not week-by-week. Three
guards keep the pass from biting a live lane: the lane-prefix
guard, the draft guard (a draft is the owner's parking brake), and
the TTL clock itself (a healthy lane resolves in minutes to hours,
so a lane older than a day is always a dark state, never a slow
one). The manual dispatch accepts an `expiry_sec` override - the
owner's instant lever for a forensic close beside the instant
branch cleanup. The second seat (night-master-infra-1): the weekly
maintenance workflow's queue-reset job runs the same two passes
over the open queue on every maintenance run - changed week or
no-change week alike - so the never-linger law holds even on a
scheduler-silent day.

## CLA/DCO Gate

The `zejtron - CLA/DCO Gate` workflow (night-master-hardening-1)
runs on every pull request - opened, synchronized, reopened, or
edited - and enforces the contribution acceptance CLA.md section 6
names: every pull request must carry a `Signed-off-by:` line on
every commit (DCO style) or the author's own "I have read the CLA
and I agree" comment on the thread or in the body. Before the lane,
the acceptance was verified by nothing: a pull request without
either could merge, leaving a chain-of-title hole in the commercial
relicensing of that code. Three exemptions ride by design: the
owner's own pull requests (the licensor needs no CLA with itself),
bot-authored pull requests (a bot cannot accept legal terms), and
the `cla-exempt` label (the owner-granted lane - grant it
deliberately). The verdict lives in `scripts/ci/cla-dco-gate.sh`
and is fixture-proven rootless: `--self-test` drives the same
verdict function over an 11-case matrix (the exemptions, the DCO,
comment, and body passes, and the three red shapes), so the lane's
logic is never vacuous. The lane is read-only (contents and
pull-requests read; nothing is written, ever) and rides the Actions
job token alone.

## Security Audit

The `zejtron - Security Audit` workflow scans advisories on every
push and pull request, unfiltered (the owner's unfiltered-CI
simplification); the advisory DB re-checks on every push. The weekly
scheduled watch is retired by the night-fly-1 law (no schedule on
test lanes - night-cybermaster-15): the signal no change event can
carry, a new advisory against an unchanged tree, is the Sunday
maintenance sentinel's lane. Red in the run list is the owner's
signal.

## CodeQL

The `zejtron - CodeQL` workflow is the security-analysis lane,
pinned to `rust` - zejtron's surface is one Rust binary reading
/proc, sysfs, and the filesystem. It runs on every push and pull
request (the path filters retired with the unfiltered-CI
simplification - their sync tax cost more than the runner minutes
they saved); the weekly scheduled scan is retired by the same
night-fly-1 law (no schedule on test lanes). Shell and Python
tooling scripts are covered by the shell quad and the language
discipline via the wholesale gate-keepers job instead.

## CodeQL triage

The `zejtron - CodeQL triage` workflow closes the standing false
positive by rule, mechanically, right after each completed analysis

- and doubles as the enforcement backstop if the scan-time exclusion
in `.github/codeql/codeql-config.yml` is ever reverted. The
cleartext-logging finding on the command render prints is a triaged
false positive (SECURITY.md, hardening posture): the flagged data is
kernel-exposed paths, usernames, uids, pids, and process metadata
printed to the invoking user's own terminal - the ls(1)/ps(1)
disclosure class - not a persisted log. CodeQL has no inline
suppression for Rust, and every render refactor that shifts a print
used to re-open the finding as a fresh alert, so the lane re-applies
the verdict mechanically instead of by hand.

## Docs CI

The `zejtron - Docs CI` workflow is the spelling lane (`Docs
Spelling Check`), unfiltered like the fast lane: every push and
every pull request burns it. The publish lanes are the only filtered
seats left in the estate, and theirs is a tag trigger (v*), not a
path filter.

## Release

Release builds run for tags matching `v*`. The workflow builds:

- `x86_64-unknown-linux-musl` (the only shape; fully static)

Release archives use a flat layout:

- `zejtron`
- `README.md`
- `LICENSE`

Example release asset flow:

```sh
TAG=v80.10.1
cargo build --release --locked --target x86_64-unknown-linux-musl
```

The release workflow uploads `zejtron-${TAG}-linux-amd64-{v3,v4}-musl.tar.gz` (the two-leg matrix, both fully static) and matching checksum files.

## Reproducible Release

The `zejtron - Reproducible Release` workflow proves WHAT an artifact
is, not just WHO shipped it: checksums and signatures answer the who,
reproducibility answers the what - the hash the release page publishes
must be the hash anyone can rebuild from source. Two independent
runners build the pinned release shape (linux-amd64-v3-musl, the
release lane's exact flag composition plus the redacted path
prefixes) from the same commit with the same SOURCE_DATE_EPOCH pin.
The full contract lives in `docs/VERIFY_RELEASE.md` (section 4a, the
reproducible release chain).

## crates.io (the registry lane)

`zejtron - crates.io publish` is the registry arm (the sibling's
tag-means-publish contract, night-improve-58): the owner-pushed `v*`
tag - the same filter `release.yml` carries - IS the publish command.
The ship-set verification runs first (`cargo package --list --locked`
inventory plus a full `cargo package` dry run against the exact tree
the tag names), and the publish job uploads straight after: the tag
must match Cargo.toml's version (`scripts/dev/version-to.sh` is the
bump tool), the `CRATES_IO_TOKEN` repository secret must be set (the
lane derives cargo's own registry-token variable from it - the mapping
lives in the workflow, the secret name is the one spelling), and an
already-published version
skips the upload instead of failing - the idempotency probe, because
crates.io rejects duplicate versions and a re-pushed tag or re-run
must stay safe. The manual dispatch lane is retired (the manual
first-publish instruction with it): pushing a tag is the owner's
deliberate act. Code-surface pushes and pull requests never wake this
lane - the fast lane (`zejtron - CI`) owns those. The publish lanes
are the estate's one deliberate exception to the unfiltered-CI
posture: every other lane burns on any change, while a publish waits
for the owner's tag.

## Version Bump Flow

```sh
./scripts/dev/version-to.sh v80.10.1
./scripts/build.sh
```

The script rewrites every version surface in one pass: every versioned
`Cargo.toml` in the tracked-or-uncommitted tree and every riding
`[[package]]` entry in every walked `Cargo.lock` (the census is detected,
never listed - the root crate, the detached `ebpf/` probe workspace, the
`proofs/` and `fuzz/` harnesses, and the `test-fixtures/pidhide` pair
today; a drifted manifest is healed, never skipped), the prebuilt
manifest's version mirror (the one writer runs when an `ebpf/` surface
changed; otherwise its read-only verdict must be green), the release
examples in `README.md` and this document, and the `CHANGELOG.md`
ledger - the bumped version is recorded as a bare line under
`## [Released]`, newest first, above `## [Unreleased]`. The ledger
writer enforces the ledger laws: exactly one of each section heading,
Released above Unreleased (a pure Released block sitting below
Unreleased relocates), the bare-version-lines-only shape inside
Released, and a version line stranded outside Released is deleted and
re-spliced inside; every write is verified after the fact and a write
that cannot verify restores the file. A missing file, a duplicate
heading, or a non-standard section shape refuses loudly rather than
claiming a rewrite that did not happen, and the script's final
verification fails if the ledger line for the new version is absent.
The pass carries the release lane's full tag shape: the input accepts a
stable or pre-release version (`vX.Y.Z` or `vX.Y.Z-rc.1`, the optional
suffix shape `release.yml` validates before flipping the GitHub
release's prerelease flag), and every rewrite consumes an optional
old-version suffix, so a tree sitting on an rc cut bumps to the next rc
or to stable with no stale `-rc.N` tail on any rewritten surface.

## Proofs (the proven datapath)

The `zejtron - Proofs` workflow runs on every push and pull request -
the per-push verdict vehicle for the decidable instruments. Three
jobs, one checks list: **Proptest exhaustion** (4096 shrinkable cases
per law, stable, rootless), **Kani bounded model checking** (eight
totality theorems, FOR ALL INPUTS in each harness's domain, one
invocation per harness so a verdict is never lost to a sibling's
budget - the whole tier measured 40 seconds against the 15-minute
job ceiling), and the **Loom concurrency census** (the signed census
verdict's standing absence guard - a per-push scan that fails the day
a location-backed atomic lands outside the designated files or loom
enters without a standing lane; a guard, not a lane). The proof
targets are the leaf law files wired through `#[path]` - the SAME
bytes the binary builds, the fuzz harnesses' include law - so a
theorem the lane verifies is a theorem the datapath runs. The full
record lives in `docs/PROOFS.md`: the theorem table with its measured
budgets, the armed 30-minute split rule, why no night lane exists,
and the signed loom verdict.

## Release Command Flow

```sh
./scripts/dev/version-to.sh v80.10.1
./scripts/build.sh
git add .
git commit -m "chore: prepare v80.10.1 release"
git push origin main
git tag -a v80.10.1 -m "v80.10.1"
git push origin v80.10.1
```

## Actions-Pin Health

The workflows' `uses:` pins are kept fresh by a contributor-carried
gate (the sibling project's actions-pin contract, the zylaxion
engine's final form, night-cafe-2):

```sh
./scripts/gates/check-actions-pins.sh               # read (warn, advisory)
./scripts/gates/check-actions-pins.sh --strict      # strict read (exit 1 on stale)
./scripts/gates/check-actions-pins.sh --apply       # heal stale pins in place
./scripts/gates/check-actions-pins.sh --refresh-cache
```

The gate reads every `uses:` reference against GitHub's latest stable
release (with a semver-tags fallback), classifies it, and - under
`--apply` - heals in place. A tag pin behind its major (v3 vs upstream
v4) heals to the moving major tag; an exact pin behind its own release
(v4.2.0 vs v4.12.1) heals to the exact latest; a SHA pin whose comment
carries a version token (`# v7, SHA pin`) is verified against the
latest release's commit SHA and re-pinned when upstream moved - the
pin's identity is the SHA, so a pin already sitting on the release
commit is current in every form its token takes. MAJOR moves ride the
table for a human call: reported, never auto-healed. Branch pins (the
`dtolnay/rust-toolchain@stable` shape) and SHA pins without a version
token are reported as skips for a human decision, never healed by a
guess.

The verdict is cached under `$GIT_DIR/zejtron/actions-pins/`, keyed on
the workflows' content hash (any workflow edit re-checks) with a six
hour TTL (upstream releases re-check even without edits), so a healthy
estate costs zero API calls per read; a cached non-current verdict
re-verifies cold before anything may act on it - upstream truth can
move under a TTL-old cache. One `--apply` converges: the next read
reports every pin current. The heal is guarded: the pre-apply
`workflows/` tree is backed up and restored on any failure, the line
rewrite verifies the target line still matches the swept content
(drift fails the heal instead of corrupting), and nothing outside
`.github/workflows/` may appear new after the apply.

Four seats, one engine. The automatic seat is the pre-commit hook:
`check-commit-gate.sh` delegates to the engine on every commit of a
wired clone (gate-keepers self-installs `core.hooksPath=.githooks`),
advisory - it reports and never blocks, because pin freshness is a
remote fact and a commit must not hinge on one. The binding seat is the
Gate-keepers CI lane: section 17 runs the sweep with `--strict` and the
runner's `GITHUB_TOKEN`, so the verdict upstream actually returns turns
the push red - the one seat where the remote fact is always reachable,
and the only red it can produce (every skip reason stays a skip there
too). The offline full gate
(`scripts/build.sh check-all`) carries no seat at all: a check that
needs the network has no place in a check that must stay fast. The
on-demand seats are the read and the maintainer heal: `--apply`
rewrites stale pins in place and fails closed if anything outside
`.github/workflows/` changes, and `GITHUB_TOKEN` (optional, standard
convention; the engine falls back to `GH_TOKEN`, `gh auth token`, then
the machine's own git credential helper - no new standing secret)
lifts the unauthenticated API quota, while every read - authenticated
or bare - pins the API contract date with the
`X-GitHub-Api-Version: 2022-11-28` header.

## Supermassive (the heavy lane)

`zejtron - Supermassive` is the wide cross the fast lane deliberately
does not run: `{MSRV 1.101.0, stable} x {host, musl}` - four legs, each
verifying its shape end to end. The host legs run the full gate
(`./scripts/build.sh check-all -q`) on their own toolchain, so the
pinned MSRV floor is proven on itself instead of assumed from a
stable-lane pass. The musl legs build the static pro-v3 shape
through the `cargo pro-linux-amd64-v3-musl` alias - the release
page's amd64-v3 static binary, never a bare `cargo build --release
--target` (the owner's from-source law, night-improve-52; the
parity gate `scripts/gates/check-release-parity.sh` binds the
alias's -C tokens to the release matrix's rustflags verbatim) -
and then run the CLI battery against the leg's own binary via
`ZEJTRON_BIN_PATH`, closing the honest gap where the shipped musl
binary had never executed the runtime battery. The alias links
through rust-lld (the pinned toolchain's own linker, the
`.cargo/config.toml` contract), so the musl legs install no
musl-tools package any more. Triggers: every
push - no path filter, no branch filter (the owner's unfiltered-CI
simplification retired the estate-wide spelling; the filter's sync
tax across every workflow cost more than the runner minutes it saved)

- plus `workflow_dispatch`; the weekly schedule stays retired
(night-improve-28). No pull_request trigger, because `zejtron - CI`
owns PRs.
`scripts/build.sh battery` is the lane's reusable entry point: the
runtime battery alone, no compile, against whatever binary
`ZEJTRON_BIN_PATH` names.

## Supermassive E2E (the surface lane)

`zejtron - Supermassive E2E` owns the per-surface end-to-end depth:
every surface, every flag, every error path, exercised against the
REAL compiled binary through `scripts/supermassive/` (that suite's
README is the contract's home). Two legs run the IDENTICAL check
depth - the low-spec leg on the MSRV floor (85s wall budget) and
the best-spec leg on the stable frontier (300s wall budget); the
budget buys headroom, never depth. Both legs build the binary
through the `cargo pro-linux-amd64-v3-musl` alias - the release
page's amd64-v3 shape, never a bare `cargo build --release` (the
owner's from-source law, night-improve-52): the depth suite
exercises the exact shape the release ships. Triggers: every push
(no path filter, no branch filter - the owner's unfiltered-CI
simplification), plus `workflow_dispatch`; no `pull_request`
trigger (the fast lane owns PRs).

## Supermassive Container E2E (the container lane)

`zejtron - Supermassive Container E2E` proves the container claim
the doctor makes: the static musl binary runs inside a REAL docker
container (alpine 3.20, pinned by manifest digest - the actions-pin
discipline applied to the test substrate) and must report container
evidence, render the [eBPF] section with the container's own facts,
and exit clean on every read-only surface. The lane's docker is
unprivileged by design: the eBPF lane's privileged attach belongs
to the host kernel, not a container namespace, so the container
lane pins the honest refusal rendering (the attach itself found its
CI seat in the kernel-floor lane below). Triggers: every push and
every pull request (no filters - this lane is cheap enough for the
PR path), plus `workflow_dispatch`.

## Supermassive Alpine (the musl smoke lane)

`zejtron - Supermassive Alpine` proves the two claims only a
musl-native, systemd-free rootfs can prove: the shipped shape is a
fully static musl binary (a file(1) tripwire runs before any
container does), and the tool degrades honestly where systemd is
absent - alpine runs OpenRC, so `systemctl` and `journalctl` do not
exist there, and the doctor must warn, never fail and never fake.
The proof is `scripts/supermassive/surfaces/alpine-smoke.sh`, a
standalone ten-probe surface (deliberately NOT in the harness's
ALL_SURFACES - the glibc host legs would fail T0 by definition)
executed inside the digest-pinned alpine:3.20 rootfs: the -V musl
identity, help, the doctor's warn-not-fail readiness, apk package
ownership through `path`, the JSON lanes (port, proc, doctor
--symptom ram, why), the honest-error path, and a standing panic
sweep. The lane is a smoke, not a 502-probe re-run: the binary is
static, so the kernel-facing behavior is already covered by the host
legs. The rootfs is stepped INTO with docker (the container lane's
proven shape - JavaScript actions cannot run inside a musl
container). Triggers: every push and every pull request, plus
`workflow_dispatch`.

## Supermassive Kernel Floor (the micro-VM lane)

`zejtron - Supermassive Kernel Floor` boots the REAL documented
floor kernel - the jammy GA release-day image,
linux-image-unsigned-5.15.0-25-generic from the LIVE archive's
jammy main pocket (frozen by archive policy; the weekly
jammy-updates ABI bumps are deliberately not configured) - in a KVM
micro-VM on the runner, and runs the FULL supermassive low leg
inside it, as root, on exactly the oldest kernel zejtron promises
to run on. No stock GitHub runner ships a 5.15 kernel (the ubuntu
images ride 6.x HWE kernels), so every other lane proves the floor
only as an at/above agreement check against a newer kernel; this
lane boots it. What it proves that nothing else can: the at-floor
direction of the kernel-floor agreement, LIVE; the privileged
attach lifecycle for real (root + BTF + the floor kernel is the
one CI place attach can succeed - the doctor surface's
success-direction specs); the sleep blackout's real-suspend arm
(night-frontier-Z12: the q35 boot carries ACPI S3 unmasked, the
guest suspends mid-window on an RTC wakealarm and resumes, and
`scripts/sandbox/suspend-proof.sh` asserts the reported blackout
span against the wall span the guest measured - the one arm no
harness seat could carry before); and the whole suite on the floor
userland shape (ubuntu, the suite jammy itself shipped with). The
VM: direct kernel boot, KVM host-passthrough, no disk, no modules
(every filesystem the suite touches is built into the Ubuntu
generic kernel), a RAM-resident initramfs (ubuntu:24.04 container +
the checkout + the binary, the same assembly the sibling projects'
lanes use), the dynamic low envelope (quarter cores / eighth RAM,
floored at 1 vCPU / 1024 MB), panic=-1 + -no-reboot + an outer
timeout so a wedged guest cannot burn the job budget, and qemu's
isa-debug-exit port device as the deterministic guest exit (the
verdict relays through SANDBOX-* sentinel lines on the serial
console - the VM cannot relay exit codes through qemu). The local
twin is `scripts/sandbox/zejtron-sandbox.sh` (the same boot shape,
rootless-packed by `scripts/sandbox/rootfs-pack.py`, KVM when
`/dev/kvm` is writable, TCG software emulation otherwise). The
same twin grew the arbitrary-kernel lane: `--kernel PATH` boots
any local vmlinuz under the same discipline, and the init
switches to report mode (a marker packed at `.sandbox/lane`,
only present when `--kernel` takes a PATH): the floor guard
becomes the floor DIRECTION row (at/above or below the 5.15
floor - the same number the suite's capability computation
reads), the substrate probes report instead of gate, and the
payload's exit code is the verdict. The CI lane stays
floor-strict by construction (it packs no lane marker); the
arbitrary lane is the local operator's instrument for any kernel
zejtron is asked to prove itself on, from either side of the
floor line. Triggers:
every push (no path filter, no branch filter - the owner's
unfiltered-CI simplification), plus `workflow_dispatch`; no
`pull_request` trigger (the fast lane owns PRs).

## Supermassive Kernel Witnesses (the report lane)

`zejtron - Supermassive Kernel Witnesses` boots the GA kernels on
either side of the floor line - focal 5.4.0-26 (below), jammy
5.15.0-25 (at, report mode), noble 6.8.0-31 (above), bookworm's
6.1.0-N amd64 (the Debian 6.1 LTS line, night-runner-3), and the
frozen mainline 6.6 LTS build (night-runner-3; the two LTS lines
the owner's boot checklist carried with no runtime record - every
LTS line the docs name now has a named lane that records it) -
plus the
moving-latest witness, the cachyos leg (night-improve-53): the
owner's own distro line, unpinned - the packer resolves the repo's
CURRENT flagship kernel (linux-cachyos, the newest line the repo
ships) and re-checks the repo index on every call through the .ver
sidecar, so the witness can never boot a stale "latest" - plus the
frontier family witness, the mainline-7.4 leg (night-cybermaster-13,
the owner's ask: a CI lane that runs the suites on kernel 7.4):
Canonical's mainline PPA, anchored to the 7.4 family (the v7.4*
release directories, the rc builds excluded, the newest 7.4.x
winning), the build directory named in the .ver sidecar so a 7.4.y
point release is walked onto the day it ships - and when 7.5 becomes
mainline the leg STAYS on the 7.4 family (kernel.org read
2026-12-31: 7.4 the newest mainline, 7.5 unreleased). The GA
legs ride the low envelope (the low-spec leg's math); the
cachyos and mainline-7.4 legs ride the BEST envelope - every core
/ three quarters of the runner's RAM - the newest-software half of
the low/best span the suite's own leg vocabulary carries. All seven
witnesses run the FULL supermassive low leg inside each, in
report mode: the init reports the floor direction instead of
gating the identity, and the payload's exit code is the verdict.
The lane runs the OPERATOR'S OWN INSTRUMENT
(`scripts/sandbox/zejtron-sandbox.sh --kernel SUITE --battery`)

- the same entrypoint, packer, and init as the local twin, so CI
cannot drift from the operator's tool: they are one code path.
The witness cache (the suite's GA kernel deb, the base tarball,
the iproute2 closure) rides `actions/cache` keyed by the
packer's hash; the initramfs itself is rebuilt every run. The
payload is the STATIC pro-v3 musl shape, built through the
`cargo pro-linux-amd64-v3-musl` alias (night-improve-52: the
release page's amd64-v3 static binary, rust-lld carrying the link
so no musl-tools rides the lane) - the twin's userland is the
ubuntu:22.04 base (glibc 2.35) and a glibc-2.39 runner build
refuses to execute there (the lane's first run found exactly
that); the floor lane rides the same static shape (night-badass-1,
the GNU purge: every lane is musl). The
one CI-only proof this lane owns: the privileged attach
lifecycle in the success direction on 6.8 GA under KVM (BTF
readable above the floor), and the below-floor refusal direction
- a kernel no stock runner can host. Triggers: every push (the
unfiltered-CI posture), plus `workflow_dispatch`; no
`pull_request` trigger (the fast lane owns PRs).

## netrunner-night-C77 (the critical-usage simulation lane)

`netrunner-night-C77` is the pre-critical-infrastructure gate
(night-total-hardening-1): the whole estate runs end to end as a
forensic tool - every verb, every JSON lane, the -V/-h sweep, the
safety battery, the stream law, and the UX honesty battery - under
BOTH identities. The root leg attaches the live eBPF chain and
proves the forensic pair for real: create -> unlink ->
"who deleted this file?" renders exactly one row and drains
exactly one op=unlink record (the single-publish law), and the
rename proof carries the same contract. The non-root leg asserts
the refusal direction - the attach MUST refuse naming its reason,
never fake a success. The third leg boots the same simulation
inside the floor micro-VM (the jammy GA 5.15.0-25 kernel, the
`Supermassive Kernel Floor` lane's own machinery). The simulation
itself is ONE script (`scripts/netrunner/critical-sim.sh`),
uid-adaptive, its last line the verdict
(`NETRUNNER-C77: PASS|FAIL (n checks)`) and its exit code the
gate; the workflow only makes the legs run. Triggers: every push and
`workflow_dispatch` (the weekly slot retired with the owner's
commit-driven CI law, night-fly-1).

## realtime resource contract (the McLaren bench lane)

`zejtron - realtime resource contract test`
(.github/workflows/resource-contract.yml) is the resource gate
(night-cyber-blade-4): the shipped binary's realtime cost is
measured with high precision end to end across the three lifecycle
phases the owner's contract names - cold start (the first full
invocation's one-time cost), warmup (a rotation over the whole verb
surface - port, proc, holds, path, recent, why, net, sig), and high
operational (a sustained window of back-to-back rotations under a
REAL load worker driving the kernel surfaces zejtron reads: process
exec/exit churn, loopback socket state, file create/write/rename/
unlink). Every invocation is sampled on a 2 ms cadence from /proc
(VmRSS and utime+stime), and the run verifies twelve contract rows

- the observer gate (`doctor --attach` rc), the cold wall clock and
RSS, the warm median wall, the operational RSS peak, the RSS leak
slope per run, the per-run CPU cost, the exit-code law (sig's 0|1
verdict pairing aside), the throughput floor, and the zero-resident
post-state - ending in one machine-greppable sentinel
(`RRC-VERDICT: PASS|FAIL`) whose exit code is the gate. The
measurement is bounded by law: cold + warmup + operational never
exceed 300 s (a phase plan past it is refused before anything
runs), the first-season bounds are provisional the sibling lane's
way with the full JSON report riding every run as the artifact (a
threshold re-derivation reads fleet evidence, never a guess), and
the engine refuses to run at all without root (a runner that cannot
carry the eBPF observers would measure a dormant binary, so the run
fails by name instead of lying). The lane rides the e2e family's
stage/contract shape (the build runs once, the measurement job
downloads the payload) so each job stays inside the runtime caps
law. Triggers: every push and `workflow_dispatch`, no
`pull_request` (the fast lane owns PRs).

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
