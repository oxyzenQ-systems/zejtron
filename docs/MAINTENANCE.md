<!--
  SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
  SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
-->

# Maintenance Record (owner)

The incident classes this tree has already armed itself against, and
the one ritual each class demands when it resurfaces. Everything here
is either already automated (this page names where the automation
lives and what it does when it fires) or carries a one-command
recovery. A maintenance task that needs a decision made from scratch
is a signal to write the decision down here first and only then act.

## The root-owned `__pycache__` class (fixed, night-dragon-maintenance-T1)

The family field report (2026-10-30, the zelynic tree): a normal
non-root `rm -rfv zelynic` died with `Permission denied` on
`scripts/__pycache__/zelynic_harness_lib.cpython-314.pyc` and two
siblings. Root cause: CPython caches the bytecode of every IMPORTED
module beside its source, so a harness run under `sudo` (the eBPF
work needs the privilege) wrote `.pyc` files owned by root; the later
non-root teardown could not remove them. The files were never
tracked — `.gitignore` carried `__pycache__/` — the damage was
purely local, which is exactly why it sat unnoticed until a teardown
hit it.

The shipped fix removes the phenomenon instead of documenting around
it: every python entry point under `scripts/` sets
`sys.dont_write_bytecode = True` immediately after its import guard
and before any repo-local import (see `scripts/gates/check-name-case.py`
and `scripts/sandbox/rootfs-pack.py`), so no repo-local bytecode is
written at any privilege level. The cost is a per-run recompile of
imported modules — milliseconds, invisible next to the work the
harnesses drive. `.gitignore` additionally ignores both shapes of the
artifact (`__pycache__/` and `*.pyc`), so even a host that writes
them anyway never tracks them.

The rule going forward: a new python file under `scripts/` copies the
guard block before its first repo-local import; a python file that
imports repo-local code without the guard is a regression of this
class. A checkout already poisoned by pre-fix root-owned caches
recovers with one sudo cleanup:

```
sudo find . -name __pycache__ -type d -prune -exec rm -rf {} +
```

after that the tree is normal-user-owned again and the guard keeps it
that way.

One structural note: `scripts/sandbox/rootfs-pack.py` (the
kernel-floor provisioner) sat at exactly the 1000-line scripts cap
before the guard landed, so the guard's lines pushed it over and the
file now carries the `# LOC_EXEMPT:` marker — tracked migration debt,
visible at the file's top. The exemption is not laziness: splitting
the provisioner into local modules would create the exact
imported-under-sudo `__pycache__` class the guard exists to prevent,
so the one-file shape IS the fix for that class. The marker retires
the day the provisioner learns a split that imports nothing
repo-local (or the cap discipline demands it).

## The in-tree artifact staging class (fixed, night-zen-1 hotfix)

The field report (2026-11-12, the bot commit `9708883`): the weekly
maintenance lane's commit job downloaded its validated lockfile
artifact into an IN-TREE staging directory (`.auto-update/`), and the
`git add ':(glob)**/Cargo.lock'` sweep matched the staged copies
too — the commit landed three lockfiles at their staging paths
(`.auto-update/Cargo.lock`, `.auto-update/ebpf/Cargo.lock`,
`.auto-update/fuzz/Cargo.lock`) on top of the real ones, a 724-line
diff a later pull surfaced as "what is this new big file?".

The shipped fix removes the phenomenon at three layers:

1. the artifact now lands OUTSIDE the work tree
   (under `${RUNNER_TEMP}`, named `validated-dependency-lane` since
   night-zen-2), so no staging copy can
   ever exist at a tracked path;
2. the commit job stages the EXACT lockfile set derived from the
   manifest walk (each `Cargo.toml` path rewritten to its sibling
   `Cargo.lock`) — never a glob, so nothing outside the walked set
   can match;
3. `.gitignore` ignores `.auto-update/`, so even a future edit that
   moves the download back in-tree cannot track the staging tree.

The recovery for a checkout already carrying the leak is one command:

```
git rm -rq .auto-update
```

The rule going forward: a workflow that downloads an artifact before
committing lands it under `RUNNER_TEMP`, never in-tree; and a
`git add` in a bot lane stages an explicit path list, not a glob.

## The sweep-staled prebuilt lane class (fixed, night-zen-2)

The field report (2026-11-12, the bot commit `9708883`): the first
full multi-workspace sweep moved `ebpf/Cargo.lock` (a transitive
1.0.18 -> 1.0.19 and syn 3.0.9 -> 3.0.10 rode the refresh), which
changed the git-tracked `ebpf/` tree, so the prebuilt manifest's
`ebpf_tree_blake3` pin lagged HEAD the moment the bot pushed. The
tree's own defenses never saw it coming: the pairing gate lives in
the pre-commit hook, and the bot's ephemeral runner carries no hook;
the build-time arm (`build/ebpf.rs`'s auto-heal) did rebuild the lane
on the runner, but the dependency artifact carried only lockfiles,
so the healed lane was discarded with the workspace. The next
wholesale gate-keepers run would have gone red on check 16 (the
push-time parity seat) with nobody left to heal it - the exact shape
the zelynic tree already fixed there.

The shipped fix is the parity rider, ported from the sibling: the
maintenance validate job runs the ONE WRITER right after the manifest
walk, where the full toolchain already lives - the read-only verdict
first, the writer only when the pin lags, and a writer failure fails
the job, so a sweep never ships a lane it cannot prove. The healed
lane rides the widened artifact (the validated dependency lane: every
workspace lockfile plus `ebpf-prebuilt/`) to the commit job, which
has no toolchain and must never rebuild: the lane is mirrored over
the checkout with `rsync --delete` (a retired object cannot linger)
and staged explicitly, while both allow-lists widen to exactly the
paths the sweep owns - lockfiles plus the prebuilt lane.

The rule going forward: the sweep and the lane move together or not
at all - no lockfile refresh may leave the prebuilt pin behind, and
no allow-list may admit paths the sweep does not own. A checkout
already carrying a staled pin recovers through the validated
pipeline:

```
./scripts/dev/regenerate-ebpf-prebuilt.sh && git add ebpf-prebuilt
```

## The unknown commit id class (armed since night-improve-5)

A binary that cannot name its commit prints `unknown` in the version
report's `Build:` line — the incident class a sibling project hit on
its registry-installed binary (`Build: linux-amd64-gnu (unknown)`):
`~/.cargo/bin/<tool>` came from `cargo install` off crates.io, the
tarball extract has no `.git` directory, and the build script's git
probe correctly refused to lie — but no fallback existed to recover
the commit cargo itself had recorded at packaging time.

zejtron is armed against it: `build.rs`'s commit-sha resolution chain
answers in three steps, first hit wins:

1. `git rev-parse --short=7 HEAD` — local and CI checkouts.
2. the `GITHUB_SHA` env var — CI environments that carry no `.git`.
3. `.cargo_vcs_info.json` — the registry lane: cargo materializes the
   file beside the manifest when it packs the crate, carrying the sha1
   of the commit the crate was packaged from, so a
   `cargo install zejtron` build recovers the real commit with no
   toolchain beyond stable.

The shared normalizer (`normalize_short_sha`) rejects anything that
is not 7..=40 ASCII hex — a detached submodule answering the literal
`HEAD`, a truncated sha, non-hex noise — so every source renders one
canonical lowercase 7-char shape, and a genuinely unanswerable build
prints the honest `unknown` rather than a guess. The chain is
watched for staleness via `cargo:rerun-if-changed` on both `.git/HEAD`
and `.cargo_vcs_info.json`, so a dev checkout and a registry extract
never share one stale verdict.

## The married hardcoded server class (armed since night-learning-into-darkness-1)

The field report (the kernel-floor lane, night-T-4, recorded in its
workflow): the runner's azure apt mirror degraded mid-flight - DNS
healthy, the qemu download stalled silently past any timeout, one
runner out of five - and the lane's fallback re-pointed at a second
hardcoded hostname, `archive.ubuntu.com`. Two hardcoded servers in
one fallback chain are one bad hour away from zero: when both sink,
the lane has nowhere to go and the repair is a human editing a
workflow under outage pressure.

The shipped fix removes the hardcoding, not the outage: oQs-BW1
(Architect's eXecution Protocol 1, [oQs-BW1.md](oQs-BW1.md)) keeps
a tested address pool at `repos-for-ci/*.txt` - 12 apt mirrors at
arming time, each probe-verified before it shipped - and the failover
resolver (`scripts/ci/oqsbw1_resolve.py`) hands any lane the first
address that actually answers. The Sunday maintenance pass re-probes
the whole catalog after the dependency update and writes the
survivors back (`scripts/ci/oqsbw1_refresh.py`), the dead left as
dated tombstones in place, so the pool stays a tested pool and the
next week's failover starts from reality.

The guards that make it LTS-safe:

- the never-empty guard: a catalog with zero live addresses is NOT
  rewritten - a flaky probe can never erase the owner's pool; the
  lane warns (`::warning::`) and names CALL THE OWNER, the one
  critical the bot escalates;
- survivors keep their authored order (the owner's trust ranking),
  never a latency reshuffle;
- the 100-line cap prunes the OLDEST tombstones first; an active
  address is never pruned;
- freshness: an index older than 14 days (the `Date:` header the
  InRelease file itself carries) is STALE and fails the write -
  alive but frozen is a lie the catalog must not keep.

The recovery ritual, one command: a human-readable verdict of the
whole pool is

```
python3 scripts/ci/oqsbw1_resolve.py \
  --file repos-for-ci/apt-mirrors.txt \
  --probe-path dists/noble/InRelease
```

and reviving a tombstoned address is deleting its one `# down` line -
the next Sunday pass re-judges it. A `::warning::` naming CALL THE
OWNER is the only state that needs a human decision: the whole pool
went dark from the runner's network, and the catalog is deliberately
left untouched until the owner says otherwise.

The rule going forward: a new lane that needs an external server
adopts the resolver (swap the hardcoded address for a resolver call -
no new machinery), and a new address family gets its own
`repos-for-ci/*.txt` catalog file.

## The secret inventory (armed since night-cybermaster-19)

One secret, one name, everywhere - the workflows, the docs, and this
table - held by `scripts/gates/check-secret-names.sh` on every push
(gate-keepers section 29): a differently-named secret reads as the
empty string inside an Actions run and fails nothing loudly, which is
the silent no-op the gate exists to catch. The repository's secret
surface is exactly these names, and a retired name (the pre-rotation
`GPG_PRIVATE_KEY` / `GPG_PASSPHRASE` pair) stays legal only inside the
frozen record that documents it as history:

| secret | consumed by | what it is | rotation |
|---|---|---|---|
| `GITHUB_TOKEN` | every workflow, the automatic per-job token | the bot identity itself, scoped by each workflow's `permissions:` - never stored | nothing to rotate; scope it per workflow |
| `CRATES_IO_TOKEN` | `crates-io.yml`, the publish-update lane | the crates.io token; cargo's consumption variable is derived from it inside the workflow, never stored under another spelling | cut a new token at the registry, replace the repository secret, run the lane's dispatch probe |
| `GPG_SUBKEY_SEC` | `release.yml`, the isolated signing seat | the ASCII-armored export of the SIGN-CI subkey alone - the primary's secret never leaves the owner's vault | a new SIGN-CI subkey (the dated LTS rotation class `docs/VERIFY_RELEASE.md`'s GPG section records), its export replacing this value in the same change as the pinned certificate |
| `GPG_SUBKEY_PW` | `release.yml`, the isolated signing seat | the signing subkey passphrase | travels with the subkey - the pair rotates together |

## The ship credential (night-simple-2, retired by night-independent-4)

The field report (2026-11-30, the sibling's Sunday lane): the job
token's identity (`github-actions[bot]`) cannot enter any ruleset
bypass list, so every push it made to `main` was evaluated as the bot
and rejected - first through the pull-request gate (run 46364076567),
then as a remote-rejected direct push even under a dispatch by the
very user the bypass names (run 46376783688 - the ruleset evaluates
the push identity, not the dispatch actor). zejtron's first fix was
the MAINTENANCE_PAT era: a repo-scoped fine-grained PAT stored as a
secret, checked out by the commit job, pushing as the quality
ruleset's always-bypass user - direct to `main`, no pull request.

The owner retired that architecture whole (2026-12-10): the bypass
list is empty on both rulesets, the MAINTENANCE_PAT secret is
deleted from the repository, and the stored-token class it belonged
to is closed - a token that cannot leak cannot be stolen (the
PolinRider posture). The Sunday lane now ships through the same wall
every human ships through, with the job token alone:

- the ship job pushes the validated lane to a lane branch
  (`chore/deps-weekly-<date>`), opens a lane pull request, and arms
  auto-merge (REBASE, one of the two methods the ruleset allows);
- three GitHub facts carry the automation: a pull request the job
  token opens lands its `pull_request` events in the
  APPROVAL-REQUIRED state (a write-access human would have to click
  them alive - the exact manual step the owner refused), while
  dispatched events always create runs - so the ship dispatches the
  fast lane (ci.yml) on the lane branch, and its job (named after
  the quality ruleset's required status check) arms auto-merge.
  The pending pull_request run is APPROVED BY THE SHIP ITSELF: the
  ruleset counts a required check only when it comes from the pull
  request's own check suite, so a green check run on the head SHA
  from any other event (a dispatch, a push) leaves the pull request
  blocked - proven live when the first zero-secret lane's dispatched
  green run still answered 'Required status check
  "build.sh check-all -q" is expected' until the pending run was
  approved. Since the fast lane's head-ref checkout (ci.yml,
  night-independent-4) the approved run proves the branch head - the
  unsigned commit a rebase-merge repo actually ships - and goes
  green; a dispatched run stays as the backstop that reports even
  when the approval is refused. The same head-ref fix closed the
  human lane's trap: the pull_request event once checked out
  GitHub's synthetic web-flow-signed merge commit, the signature
  matrix's D5 depth rightly refused it, and no pull request could
  ever go green (this change set's own first pull request proved
  both behaviors live). And GitHub's "Automatically delete head
  branches" setting never fires for a merge the job token performs
  - the GITHUB_TOKEN is an app installation token, and the setting
  honors user and merge-queue merges only - so the branch goes by
  the post-ship witness's own hand on the merge it observes
  (scripts/ci/lane-watchdog.sh, night-master-infra-1's zylaxium
  alignment port - the maintenance workflow's witness job with its
  own 20-minute budget and 1050-second wall), and by the lane
  janitor's daily pass when the merge outlives the witness window
  (lane pull request #8, 2026-12-10, proved the first gap live:
  merged green, branch left standing; lane pull request #18,
  2026-12-19, proved the second: the required check outlived the
  ship's embedded watchdog window, the merge landed with the run
  already gone, and the branch lingered - the observation window
  moved out of the ship job's budget into the witness job);
- the post-ship witness (scripts/ci/lane-watchdog.sh, the
  maintenance workflow's witness job) watches both endings of the
  lane from the moment the ship ends: merged means done - and the
  branch goes with it, deleted by the witness's own hand on both
  merge paths, because GitHub's auto-delete setting never fires
  for a job-token merge - a green check auto-merge somehow missed
  means a direct merge after three green polls (the ruleset
  evaluates it identically, and the witness deletes the branch the
  same way), a red required check closes the pull request, deletes
  the branch and fails the lane loudly (CALL OWNER - the owner
  decides the sweep, never the bot), a closed pull request another
  actor ended is confirmed and left, and a lane neither merged nor
  armed inside the witness window fails visibly instead of parking
  (the zero-parked-PR law). A merge under the github-actions[bot]
  identity may fire no push lanes on main, so the witness also
  dispatches the estate gate (ci.yml) onto the landed commit when
  its check runs are empty;
- the supersede pass keeps at most one lane pull request alive: a
  failed pass may leave one behind, the next pass closes and
  deletes every stale lane pull request and branch before shipping.
  The branch's third deletion seat covers the one gap the two
  passes cannot reach - a merge that happens after the witness run
  is gone (a required check that outlives the witness window, as lane
  pull request #18's did on 2026-12-19): the lane janitor
  (.github/workflows/lane-janitor.yml, scripts/ci/lane-janitor.sh,
  daily 03:00 UTC on the estate's one clock hour, plus a manual
  dispatch) deletes every lane branch no open pull request claims -
  merged, closed or orphaned - guarded by the open-pull rule (a
  live lane is never touched) and a 90-minute tip-age floor (a
  mid-flight ship is never bitten), so a merged branch lingers at
  most a day instead of a week. The pull request side of the
  never-linger law (night-independent-8): the same daily janitor run
  now opens with the lane expiry pass (scripts/ci/lane-expiry.sh),
  which closes every open lane pull request older than the expiry
  TTL (86400 seconds, one day) with an explanatory comment - an
  approval-required lane nobody clicks alive, an arming that never
  fired, a witness that died can no longer sit open until the next
  Sunday supersede: an unresolved lane pull request lingers at most
  a day, not a week. Three guards keep the pass from biting a live
  lane: the lane-family guard (only the exact dated shape
  chore/deps-weekly-YYYY-MM-DD is judged - a full match against the
  family regex, never a bare prefix, so a human branch can never
  collide with the family by prefix luck), the draft guard (a
  draft is the owner's parking brake) and the TTL clock itself (a
  healthy lane resolves in minutes to hours, so a lane older than a
  day is always a dark state, never a slow one). The second seat
  (night-master-infra-1): the weekly maintenance workflow's
  queue-reset job runs the same two passes over the open queue on
  every maintenance run - changed week or no-change week alike - so
  the never-linger law holds even on a scheduler-silent day.

The serde-family freeze (night-independent-5) rides the same lane:
the weekly sweep may move every lockfile except the serde family -
the refresh script re-pins every family member back to its committed
version after `cargo update`, so the banned family's carve-out
passengers (ebpf/ and the detonation fixture via upstream
aya-build -> cargo_metadata, proofs/ via upstream proptest) can
never move in a weekly diff again. Moving a frozen crate is a
deliberate, reviewable pull request (the exact-pin law the root
Cargo.toml already carries); an advisory on a frozen version is the
oQs-BW1 verdict's Scenario B - CALL OWNER.

The recovery rituals, one decision each:

- a stuck lane pull request (checks pending, auto-merge armed, the
  witness already gone): dispatch the lane again - the supersede
  pass closes it, and a fresh sweep ships a fresh one;
- an aged lane pull request (open past its day, the expiry pass
  closed it and the branch sweep deleted the branch): nothing to
  recover - the next Sunday sweep ships a fresh lane, or dispatch
  the maintenance workflow any day to ship one now;
- a red Sunday (the required check failed): the pull request is
  already closed and the branch already deleted - read the red
  fast-lane run and the oQs-BW1 verdict in the validation run,
  fix the cause, dispatch the lane again;
- a merged lane branch that outlived its witness run (the bot-merge
  auto-delete gap): one dispatch of the lane janitor deletes it,
  or the daily 03:00 UTC pass does - nothing else is wrong and
  nothing waits on a human;
- nothing shipped: the sweep found no drift - the run log says so
  before the ship job is ever entered.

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
