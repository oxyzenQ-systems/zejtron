<!--
  SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
  SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
-->

# The zejtron Innovation Ledger

This page records the mechanisms that define zejtron's investigative
core. It is written simple on purpose, so a new maintainer (or a
curious competitor) can learn the whole engine in one sitting. Each
entry names the problem it kills, the mechanism in one breath, the
file where the truth lives, and the proof that pins it. The canonical
version-by-version history is `CHANGELOG.md`; this page is the map,
not the ledger - facts told here link to their canonical home and
are never restated into drift.

One law runs through everything below: **read-only, kernel-truth,
refusal-with-a-name.** zejtron never writes to evidence or host
state, never guesses, and never fakes: every row carries exactly one
provenance tier
(`[observed]`, `[measured]`, `[inferred]`, `[unaccounted]`), every
degraded lane names itself, and a mechanism that cannot verify
against the host refuses by name instead of planting a hope. The
one-surface expression of the law is the Evidence Ledger; the
one-kernel expression is the Lazy Camera.

## The estate, in dependency order

**1. The Evidence Ledger** (`src/evidence/` - `row.rs`, `render.rs`,
`json.rs`). The hole: an investigation fragments across five tools
speaking five dialects, none deterministic. The ledger is the one
grammar: a subject, a mode line, an Evidence block, an Unaccounted
block, a two-line verdict - every row carrying exactly one
provenance tag, the tag being the truth about the source. The render
shape is locked and byte-deterministic; piped output carries zero
escape bytes; timestamps render UTC by the civil clock only. The
typed JSON lane (`--print-json`, `ledger_version: 5`) hand-writes
its serializer to keep the runtime graph at three crates. The
canonical spec (the block grammar, the tier definitions, the frozen
v3) lives in [EVIDENCE-LEDGER.md](EVIDENCE-LEDGER.md); the four-tier
law is pinned by `test/evidence/`. And the report's civil times are
honest down to the sample they came from (night-frontier-Z2): every
row renders under the ONE wall offset the renderer sampled at its
start (two rows can never disagree because an NTP step fell between
their reads), and the offset the capture started with is re-read at
render time - a wall clock that moved more than half a rendered
second across the capture is NAMED in the Unaccounted block, the
signed movement beside the rows' exposure, instead of riding the
rendered times silently. The bound and the compare are pure and
pinned by `test/info/clock_tests.rs`. And night-frontier-Z6 (D3,
the sleep blackout) names the dimension Z2 could only imply - WHY a
window is empty: the record stamps ride CLOCK_MONOTONIC, which does
not run while the host sleeps, while the kernel's CLOCK_BOOTTIME
does; their divergence IS the kernel's own suspend accounting, so
the delta of two gap samples across a capture names exactly the
span the host spent asleep inside it - a wall step cannot fake it
(the gap is the difference of two kernel clocks read in one breath,
wall-independent) and an awake host cannot trip it (the materiality
bound is one rendered second). The Unaccounted block renders the
blackout as proof of ABSENCE - "the host spent 14m 12s asleep
inside this capture; no event can exist in that span" - turning the
anti-forensic shape (suspend, manipulate, resume) from an
unexplained hole into named evidence; a pairing that moves
BACKWARDS (a paravirt resync) is named as the anomaly arm instead
of being trusted. The sampling is cross-pinned LIVE on every kernel
the suite runs on (clock_gettime BOOTTIME against /proc/uptime, the
boottime domain's two independent sources); the suspend-class arm's
real-VM seat (ACPI S3 + RTC wakealarm) CLOSED by night-frontier-Z12
(see entry 30 - the kernel-floor lane's micro-VM suspends mid-window
and the reported span is asserted against the wall span the guest
measured), and the awake-host negative runs
per push on every root CI leg
(`scripts/netrunner/critical-sim.sh`, the sleep-gap leg). Pinned by
`test/info/clock_tests.rs`, `test/commands/lane_unaccounted_tests.rs`,
`test/commands/port/events_tests.rs`.

**2. The Lazy Camera** (`src/ebpf/plant.rs`, `loader.rs`,
`ringbuf.rs`, `events.rs`). The hole: forensics tools either run an
always-on userland agent (Sysdig, Datadog) or miss the event. The
camera is planted on the operator's command (`doctor --attach`):
programs and links pin under `/sys/fs/bpf/zejtron`, the kernel
records into bounded rings, nothing streams to userspace, and the
CLI wakes only to drain the window it was asked for, then exits.
Attach is a one-shot that may exit; the pins keep the camera alive.
`--detach` sweeps the whole pin estate, legacy and foreign entries
included - no manual `rm` is ever needed. And the camera's own
footprint is honest: the watcher's self-exits are facts about the
observer, counted beside the evidence (`observer_excluded`), never
laundered into the host's record. The doctrine (why none of
it is monitoring) lives in [EBPF_LIFECYCLE.md](EBPF_LIFECYCLE.md);
the lifecycle is pinned by `test/ebpf/loader_tests.rs` and
`test/ebpf/ringbuf_tests.rs`. And the camera proves it is
who it says it is (night-frontier-Z2, the generation stamp): the
estate stamps its boot identity, its probe object identity, and the
attach instant into a pinned `generation` map at attach, and every
recording boundary re-derives the live facts and compares - a
foreign boot or a foreign build refuses by name with the remedy.
And the camera's own failures are honest (night-frontier-Z1, the
drop truth): a full ring's failed
reservation is counted - one `drop_census` slot per ring, bumped
in-kernel at the exact failure, read back through its pin - and the
draining surface's Unaccounted block names how many events the
kernel saw but could not hold. The kernel cannot remember what it
did not record; counting the failures is the honesty the kernel
itself allows, and it is the last silent boundary the ledger does
not own. And night-frontier-Z3 proves the census itself: the
suite's loss-certificate surface floods one tracked window past
the file ring's capacity with a storm the generator counts
OUTSIDE the camera, then asserts the conservation identity -
delivered records + drop_census == ground truth - in all four
directions (delivered beyond truth = fabrication; truth beyond
delivered + drops = silent loss; an overload with a zero census =
a lying census; exact equality over a real overload = the
certificate issues). A census that undercounted would fail the
suite, not the host. The exactness rests on the drain window: the
rolling cap is 8192 - above either ring's whole take - so the render
carries every record the ring held and no cap can hide a census
error (the live runs proved the need: a 4096 cap left a 1365-record
residue a census lie could hide inside). And night-frontier-Z5
counts the camera's own refusals at the question source: a
tracked_inodes insert the kernel refuses for capacity (the map
full, E2BIG) bumps a pinned census slot in the stats map, and the
refusing command's error names the camera, the cumulative count,
and the remedy - the question map obeys the census law like every
bounded resource the camera owns, and the conservation identity
(accepted + refused == attempts) is proven live by the
question-census leg in `scripts/netrunner/critical-sim.sh`: 1024
stale-key fills, two named refusals, the counts read back
consecutive. Pinned by
`test/ebpf/readback_tests.rs`, `test/ebpf/tracked_tests.rs`, the surfaces' builder pins
(`test/commands/lane_tests.rs`, the doctor and port JSON pins), and
the suite self-test's stub-camera matrix
(`scripts/supermassive/selftest.sh` - all seven seats, no kernel
needed).

**3. BTF-verified attach** (`src/ebpf/btf.rs`, `btf_writev.rs`,
`verify_write.rs`, `readback.rs`). The hole: a kprobe's struct
offsets are compiled at build time, but the host's kernel moved
them - and 6.18 wraps members in anonymous unions besides. The
answer is data, not code: every struct offset, the fd-walk positions,
and the vectorized-write symbol are verified against the host's own
vmlinux BTF at attach, descending the anonymous aggregates modern
kernels use, and the verified offsets are written whole into the
offsets map. The write probe verifies itself before planting; a
shape that cannot be verified refuses at attach, by name, before
anything is planted - the refusal echoes what it checked. night-frontier-Z1 closes the
verification loop around the recording boundary: the file ring's
drain re-derives the planted walk table - all fifteen offsets-map
slots, the two BTF-derived anchors included - from the host's
CURRENT vmlinux BTF before one record is trusted, refusing by slot,
planted value beside the current word (`src/ebpf/reverify.rs`).
Only the file ring is gated, and that is the honesty: the sock
probe's records ride verified tracepoint-context constants and the
exit probe's ride helpers alone, so a drift cannot corrupt them -
a refusal on records it cannot corrupt would be a refusal that
lies. night-frontier-Z2 freezes the
range itself: the .BTF sections of two REAL GA kernels (the floor's
jammy 5.15.0-25 and noble 6.8.0-31) are committed whole under
`corpus/btf/` and their derived walk tables are pinned slot by slot

- including the disagreement (f_path 16 -> 152, f_inode 32 -> 168,
task_struct.files 2928 -> 3080), so a parser change that would
misread either dialect fails the suite on every host, forever.
Pinned by `test/ebpf/btf_tests.rs`,
`test/ebpf/btf_flatten_tests.rs`, `test/ebpf/reverify_tests.rs`,
`test/ebpf/btf_corpus_tests.rs`, `test/ebpf/readback_tests.rs`.
And night-frontier-Z3 freezes the SPAN: five REAL dialects committed
whole under `corpus/btf/` - jammy 5.15.0-25, Debian bookworm's
current 6.1 point release (6.1.0-50), the frozen mainline 6.6.95
build, noble 6.8.0-31, cachyos 7.3.3 (the 7.x line) - extracted by
the committed instrument (`scripts/ci/corpus-extract-dialect.sh`,
one implementation, two seats: the maintainer's capture and the
witness lane's per-push re-digestion), their walk tables pinned slot
by slot WITH the migration history (f_path 16 -> 152 -> 64, three
packings; task_struct.files 2928 -> 3552) and the mainline build's
struct inode outlier pinned too; the pre-BTF 5.4 dialect is pinned
as a named absence the witness lane asserts per push.

**4. The unlink/rename forensic pair** (night-frontier-2;
`src/ebpf/btf_unlink.rs`, `ebpf/src/unlink.rs`). The ledger's oldest
named hole: "who deleted this file?" - the README's Limitations
carried "does not see unlink events" for eras because the
`vfs_unlink` signature churned across the kernel floor (the dentry
moved from arg1 to arg2 in 5.12) and a kprobe argument position is
compiled, so no single compiled position served the range. The
answer is per-host data: a BTF parameter scan derives the dentry
argument index at attach (2 on the idmap+ kernels, 1 before them),
and `vfs_rename`'s `old_dentry` member offset resolves through the
same anonymous-aggregate descent. One unlink(2) renders exactly one
`unlinked` row and drains exactly one `op=unlink` record; one
rename(2) the renamed twin - and since night-frontier-Z13 the
record also answers WHERE it went (entry 31, the where-did-it-go
arm closing this entry's own stated half-truth). The rings are
gated by the `tracked_inodes` filter - only inodes an operator
asked about enter the record, so the camera's cost stays bounded
by the questions, not by the host's file activity. Pinned by
`test/ebpf/btf_unlink_tests.rs`;
hostile input is a fuzz surface (`fuzz/fuzz_targets/btf_parser.rs`,
night-frontier-3, with the committed seeds driven through the real
verifiers by unit test). Live proof, one command:
`sudo scripts/labs-exp/zejtron-forensic-proof.sh`; CI proof:
`scripts/netrunner/critical-sim.sh` on the floor VM
(night-verify-1).

**5. The anchor identity law** (`src/commands/why/ledger.rs`). The
hole: the watched path can vanish mid-scan - the very event the
operator is investigating deletes the subject. The walk rides the
anchor's identity, the inode the scan started on: a path that
vanished or was replaced still answers for that inode, its
deleted-but-open holders stay visible, and the split is named in the
Unaccounted block (`the path vanished during the scan`) instead of
corrupting the report.

**6. The lane ladder** (`src/commands/lane.rs`). The hole: an event
window on a host where the kernel lane cannot run would either lie
or crash. The ladder degrades honestly: live (the kernel lane
watched) to journal fallback (the log lane answers) to snapshot
(metadata only), every degradation named in the report's `Mode:`
banner with the reason - `Mode: live`, `Mode: snapshot (journal
fallback)` - so a degraded window always introduces itself. The
ladder is pinned by `test/ebpf/lane_tests.rs`.

**7. The UX bridge** (`src/cli/ux.rs`). The hole: a forensic CLI
must answer muscle memory, not punish it - typos, case-variant
spelling (`zejtron PORT`), retired verb names (`whoholds`,
`whyopen`), and hostile argv bytes all reach the parser. The bridge
runs four enrichers in a fixed order over clap's error (unknown-arg
suggestion, removed-subcommand redirect, subcommand-flag redirect,
the case-insensitive fallback that fires only where clap was
silent), shares one `jaro_ci` matcher between the flag and
subcommand lanes so the two cannot drift, collects argv lossy so
non-UTF-8 bytes render the usage error instead of a panic, and
enforces the one-tip contract (a rescued error carries exactly one
tip - clap's own survives, the fallback never doubles) and the
exit-code law (help 0, usage error 2, runtime 1). Pinned by
`test/cli/ux_tests.rs`; live proof, one command:
`sudo scripts/labs-exp/zejtron-cli-ux-verify.sh`.

**8. Pro mode** (`src/cli/pro_mode.rs`, `src/cli/examples.rs`). The
hole: flags scattered across per-verb help pages, aliases hidden.
One `--help` carries the complete options estate grouped by the verb
that owns it, every alias disclosed, every verb closing with its
example rows - and coverage tests fail the build if a flag, an
alias, or a verb escapes the surface (the pro-mode estate is
exhaustive by construction, not by discipline). Pinned by
`test/cli/cli_tests.rs` and `test/cli/examples_tests.rs`.

**9. The dependency & wrapper doctrine** (`deny.toml`, `src/info/clock.rs`,
`src/evidence/json.rs`, `src/system/`). The hole: forensic tools
that carry LLVM, Lua, or a framework, and wrappers that shell out to
the tools they claim to replace. The runtime graph is exactly three
crates - `clap`, `aya`, `libc` - with `serde` banned outright,
`chrono` replaced by Howard Hinnant's `civil_from_days` on
`std::time` only (no timezone database, no local guesses in
containers), and no regex crate at any size (the pattern filter is
std-only substring matching). And the ten surfaces read `/proc`
and `/sys` directly - delete `ss`, `lsof`, and `ps` from the system
and zejtron still answers byte for byte; the external-binary census
is short (`curl`, `journalctl`, `dpkg`/`rpm`/`apk`, `uname`), every
entry an optional lane that degrades honestly when absent - the Arch
pacman database is read straight from `/var/lib/pacman`. The full
justification ledger and the rules going forward
live in [DEPENDENCY_AUDIT.md](DEPENDENCY_AUDIT.md); the ban lane
runs in CI (`cargo-deny`, `cargo-audit`).

**10. The doctor's symptom estate** (`src/commands/doctor/`). The
hole: "the machine is slow" needs four tools sampling four windows
at four moments. The doctor reads readiness and symptoms in one
grammar: the `ram`, `cpu`, `disk`, `network`, and `gpu` lanes, and
the `slow` umbrella composing the cpu, disk, memory, and network
lanes over ONE shared 1.0-second window (one sleep, simultaneous
evidence) plus the swap rate, ranked into one severity-ordered
answer. The ram lane drains a 5-second exit ring when the camera is
attached. Lanes are snapshots, never monitors - stated in the
README's Limitations, not fixed in code.

**11. Root-honest surfaces** (`src/update/`). The hole: tools that
reach the network as root silently. `--check-update` - the one
network surface in the binary - refuses sudo by name before any
network I/O, and tag verification is fail-closed. The refusal is a
feature: a read-only investigator must never let a version check
become the incident.

**12. The kernel matrix, two seats** (night-frontier-4;
`scripts/sandbox/kernel-matrix.sh`, `.github/workflows/supermassive-kernel-witnesses.yml`).
The hole: kernel-shape drift is discovered by a user's bug report.
Seven witnesses burn per push - focal 5.4.0 below the floor, jammy
5.15.0 at it, noble 6.8.0 above it, bookworm and mainline-6.6 as the LTS witnesses, cachyos as the moving-latest
witness (the line that caught the 6.18 anonymous union live),
mainline-7.4 as the frontier family witness (the newest v7.4.x
mainline build, night-cybermaster-13) - and
the same ladder runs on the operator's own box through the same
sandbox code path, one command, one verdict table. One
implementation, two seats: the local instrument cannot drift from
what CI proves, and the witnesses lane's 5-minute budgets stay the
only CI burn.

**13. The supermassive estate** (`.github/workflows/supermassive*.yml`,
`.github/workflows/netrunner-night-c77.yml`,
`scripts/netrunner/critical-sim.sh`). The hole: a claim that only
the release notes verify. Every lane proves the whole estate end to
end - the e2e legs (MSRV floor and stable frontier), the container
leg, the alpine musl smoke proof, the kernel floor micro-VM on the
exact jammy GA 5.15.0-25 kernel the floor documents, and
netrunner-night-C77, which runs the whole tool as a forensic
instrument under both identities: the root leg attaches the live
chain and proves the forensic pair for real; the non-root leg
asserts the refusal direction - the attach MUST refuse, naming its
reason, never faking a success. How the estate is shaped and why
lives in [workflow/about-ci.md](workflow/about-ci.md).

**14. The verifier-first release doctrine** - and night-depth-
hardening-Z1 deepens it into a REPRODUCIBLE release chain: the
release lane pins the build stamp to the commit timestamp
(SOURCE_DATE_EPOCH, honored by build.rs in ZEJTRON_BUILD_TIME) and
redacts the builder's HOME and checkout path from the embedded path
strings (--remap-path-prefix folds them to `redacted`), so the hash
the release page publishes is the hash ANYONE can rebuild from
source. The standing proof runs per push
(.github/workflows/reproducible-release.yml): two INDEPENDENT
runners, no shared cache, one flag composition, byte identity via
cmp; scripts/release/repro-build.sh re-verifies locally with two
cold builds. The verify recipes and the honest scope live in
[VERIFY_RELEASE.md](VERIFY_RELEASE.md) (section 4a).
(`scripts/package/install-on-my-machine.sh`, `ebpf-prebuilt/manifest.toml`,
`docs/VERIFY_RELEASE.md`). The hole: shipping shapes nobody tested.
x86-64 only ships exactly what the Supermassive E2E suite proves on
real hardware (the verifier-first doctrine; other architectures
build from source by the same rule), the release matrix ships two
fully static musl shapes (x86-64-v3, v4) with SHA-512, BLAKE3,
SHAKE256, and a GPG signature each, and the registry lane carries
the maintainer-built eBPF object so a `cargo install` target needs
no nightly and no bpf-linker. The pre-LTS real-usage audit
([REAL_USAGE_AUDIT.md](REAL_USAGE_AUDIT.md)) drove the release
binary end to end - every verb, every JSON lane strict-parsed, the
degradation lanes below the eBPF floor, a 400-run stability loop -
before the freeze was declared.

**15. The depth-matrix signature** (night-signature-1, the masked
night-signature-advanced-1 scheme; `src/info/provenance.rs`,
`src/info/signature.rs`, `src/commands/sig.rs`,
`scripts/release/generate-provenance-words.py`,
`docs/VERIFY_RELEASE.md`). The hole: identity claims that only the
license files carry can be copied verbatim by a thief, and a rebuilt
or hacked binary claims whatever its `-V` report says - worse, a
plaintext claim inside the artifact hands the thief the exact grep
target to strip. The answer is the masked provenance scheme: the
ownership claim exists in the binary ONLY as opaque XOR-masked
64-bit words (a splitmix64 stream over two independent layers - the
identity manifest and the Copyright authors), no printable run of
four bytes survives anywhere in `.rodata`, and `strings | grep
rezky` finds nothing. The claim materializes to plaintext only at
runtime: one unmask pass per render feeds both the display and the
integrity fold (the single-pass invariant), the words pass through
`std::hint::black_box` so LLVM cannot fold the recompute back into
the constants, and three verifications must all hold - the FNV-1a 64
fingerprints (const-evaluated at compile time, `fp=` on the status
line), the identity binding between the two layers, and the BLAKE3
anchor over the framed payload (the estate's own std-only BLAKE3,
zero new dependencies). `-V` carries the status line
(`Depth-matrix: fp=... status=verified anchor=b3:... layers=...`, the
report's green provenance seat on a terminal, plain bytes in a pipe)
and `zejtron sig` renders the whole six-depth matrix with the dual
fingerprint row and the honest self-hash note - and since
night-frontier-Z5 the matrix carries D4, the camera object: the
runtime re-hashes the embedded eBPF probe object (the one artifact
that executes at ring 0) against the digest the build stamped over
the same bytes as it staged them (build/ebpf.rs, both lanes), so a
camera patched after the build refuses from the binary alone - the
D3 self-hash needs a published hash to compare against, D4 needs
nothing but itself. And since night-netrunner-Z1 the matrix carries
D5, the commit signature (the zelynic night-solid-defense-2
lineage): build/gpg.rs verifies at build time that the commit being
built from carries a GPG signature by the pinned maintainer key
(the repo's own tracked public key, an isolated throwaway keyring -
never the building user's), and the runtime row refuses
fail-closed on every state except a verified match, binding the
`commit` line to the key -> tag -> commit -> binary chain - the
depth a MITM'd release channel could previously replay past. The constants come
from the generator script - the committed truth source, carrying the
identity once the way NOTICE does. The verify recipes and the honest
limits (what AUTHENTIC proves and what only the pinned D3 hash
proves) live in [VERIFY_RELEASE.md](VERIFY_RELEASE.md).

**16. The proof rig** (night-frontier-Z2;
`test/evidence/certificate_tests.rs`,
`scripts/ci/determinism-certificate.sh`, `corpus/`). The hole: the
deep laws - "two conformant runs diff to empty", "the parsers read
every kernel dialect we promise" - are claims a competitor can copy
into their own README as words. The proof rig turns the claims into
verified artifacts a buyer can audit. The determinism certificate
renders three canonical fixtures (the full Evidence Ledger grammar,
the doctor's ram report, the port event section) in TWO INDEPENDENT
cargo test invocations on every push, diffs the two directories,
and issues the certificate only when the diff is empty - the digest
and the commit ride the artifact; hermeticity is the fixtures' own
law (every camera consultation enters as an explicit None, every
civil time renders only where the shape names it absent - a flaky
certificate is not a certificate). And night-frontier-Z4 widens the
proof across the kernel span: the witness legs pack the musl
certificate test binary, render the SAME hermetic fixtures on the
BOOTED kernel (focal 5.4 -> cachyos 7.x - no camera, no wall clock,
so the render cannot depend on the host), relay the per-file digests
through the SANDBOX-RENDER sentinel rows, and the cross-dialect
verdict job diffs every leg against the host render - the law holds
cross-dialect, cross-decade, or the run page carries the
mismatching kernel and file by name. The kernel dialect corpus is the
parser lock made concrete: real kernel bytes (five BTF dialects
spanning 5.15 -> 7.x, a real /proc bundle captured one dialect BELOW
the attach floor, the pre-BTF 5.4 dialect pinned as a named
absence), committed whole, digests pinned through the tree's own
blake3, the derived walk tables pinned slot by slot - and the
DIFFERENCE between dialects pinned too, because a corpus that
carried one blob twice would prove nothing. The moving kernels stay
locked live on the witness legs; the corpus freezes the dialects
themselves, and the witness lane re-digests the frozen GA/mainline
packages on every push so the freeze cannot drift from the boots. The
provenance of every file lives in [corpus/README.md](../corpus/README.md);
the certificate pins are `test/evidence/certificate_tests.rs` and
`test/ebpf/btf_corpus_tests.rs`, `test/corpus/proc_corpus_tests.rs`.

**17. The camera cost contract** (night-frontier-Z4;
`src/ebpf/cost.rs`, `scripts/supermassive/surfaces/camera-cost.sh`,
[docs/CAMERA-COST.md](CAMERA-COST.md)). The hole: "lightweight" is
a word every tool prints and none can prove. The cost contract
publishes arithmetic instead: the eBPF instruction count per program
(walked from the committed prebuilt object - a pure std ELF64 section
walk; the per-program census and the whole-camera total live in the
cost contract's own table, never restated here), the kernel-side ring
bytes (scanned from the BPF SOURCE so a resize moves the sum; the ring
table rides the same home), and the runtime budgets (attach
<= 2000 ms, userland address space <= 64 MiB enforced with
`ulimit -v`, shipped binary <= 16 MiB) asserted live per push on
every root CI leg. Every derived number is pinned by a test - a
probe that grows, a ring that resizes, or a binary that balloons
fails the suite until the contract is consciously re-pinned in a
commit that says why. Pinned by `test/ebpf/cost_tests.rs`; the
live budgets by the camera-cost surface on the witness kernels.

**18. The actor identity in every record** (night-frontier-Z8, D5;
`src/ebpf/events.rs`, `ebpf/src/identity.rs`, the parse split
`src/ebpf/btf.rs` ([`parse_identity_offsets`]), the attribution
ladders `src/commands/lane.rs` / `src/commands/port/events.rs` /
`src/commands/port/json.rs`, [docs/CAMERA-COST.md](CAMERA-COST.md)).
The hole: the records carried `pid` - a number that answers nothing
on its own. The file rows resolved the actor's NAME through a /proc
round-trip at render time, and a short-lived writer that finished
and died inside the window left the row to the exit ring's mercy;
and no record knew WHERE its actor ran: in a container estate
(kube pods, systemd slices) the question "pid 8123 - who is that,
and from where" had no answer the camera could give. The close: every
`FileEvent` and every `SockEvent` now carries the actor's own
identity block, read by the kernel at event time - the cgroup id
(`bpf_get_current_cgroup_id`, the kernfs inode stat(2) reports for
the cgroup's directory - the number the pod spec names; helper-stable
under the kernel floor, no BTF walk), the comm (`bpf_get_current_comm`,
the ProcExitEvent precedent), and the network-namespace inode (the
ns_common.inum walk `task_struct.nsproxy` -> `nsproxy.net_ns` ->
`net.ns`, the integer /proc's ns/net symlink prints - the identity
lsns names, derived per host at attach and refused by name when a
field is absent - identity is CORE, not an additive capability). The
name the textbook order would guess (`nsproxy.net`) is proven absent
on every real dialect the corpus carries: the member is `net_ns`, and
the independent corpus pass is the reason the guess died before a
host met it. The record grew 40 -> 72 / 32 -> 64 bytes - the cost
contract re-pinned CONSCIOUSLY: the file ring doubled to 512 KiB so
the held-record window GREW under the wider record (6553 held at the
80-byte aya stride versus the 5461 the old contract measured; the
sock ring stays 256 KiB, its filter bounds it to transitions too rare
to need the memory), and the instruction table moved with the inline
identity fill (the whole camera 2165 -> 3416). The render carries the
depth: the raw lane names `comm=`, `cgroup=`, `netns=` per record,
and the attribution ladders gained an arm - a dead actor whose record
names it is attributed from the record itself (zero pid-reuse risk,
no /proc round-trip to outlive the actor), the exit ring only for the
failed-helper-read hole, the JSON lane typing the same story
(`"attribution":"recorded"` - the parity law holds). The legacy head
of both records never renumbers; the vocabulary's append-only law
holds, and the offsets map grew by four slots (18..21) written
EXPLICITLY, never by array position - the night-hunter-3 lesson is
the reason the identity parse rides its own slots. Pinned by
`test/ebpf/file_events_tests.rs` and `test/ebpf/ringbuf_tests.rs`
(the layout pins, every offset), `test/ebpf/btf_corpus_tests.rs`
(the identity chain per REAL dialect - nsproxy marches with the
kernel, net.ns re-packs on the 7.x line, inum 16 -> 88 on cachyos),
`test/ebpf/cost_tests.rs` (the conscious re-pin), and the new
attribution pins in `test/commands/lane_tests.rs`,
`test/commands/port/events_tests.rs`, and
`test/commands/port/json_tests.rs` (the record-comm arm, the
zeroed-comm hole, and the JSON parity).

**19. The off-path write truth** (night-frontier-Z7, D4;
`ebpf/src/offpath.rs`, the record-verification lane
`src/ebpf/verify_offpath.rs`, the anchor ladder
`src/ebpf/btf_offpath.rs`, [docs/EBPF_LIFECYCLE.md](EBPF_LIFECYCLE.md)
section 5). The hole: the Limitations line that stood for eras -
"they do not see mmap'd writes, async kiocb (io_uring/AIO),
splice-class copies" - was THE attacker's map: write a file through
a MAP_SHARED mapping and every kprobe write camera (this one
included) renders silence. The close is three lanes on the camera
the estate already runs, at the cost model no permanent monitor
ships: the kernel's own page-dirty path anchors the mmap truth
(the ladder `filemap_dirty_folio` -> `__set_page_dirty_nobuffers`
is chosen from the host's BTF at attach - the corpus proves BOTH
shapes across 5.15 -> 7.x: the folio-less 5.15 GA vouches the page
anchor, every folio-era dialect vouches the folio one - and the
descent's two hops, page.mapping at 24 and address_space.host at 0,
are the sturdiest walk values in the whole corpus), the splice
truth rides the write probe's own syscall tracepoint with BOTH
descriptors resolved through the fd-table walk (the direction
named: into the file, or the content moving away - the
exfiltration half the write-class records cannot express), and the
io_uring truth rides the submit tracepoint with the request
descended through BTF-walked offsets and the write-class opcode
filter (a tracked file's async READ never renders as a write).
Everything rides the tracked_inodes gate - the cost is bounded by
QUESTIONS, not host activity, the combination no per-syscall
monitor can copy without rebuilding its whole cost story. Every
capability is record-verified at attach (a REAL mmap store, a REAL
splice, a REAL raw-syscall io_uring write must come back through
the probe - the verify_write doctrine carried whole), named in the
attach summary, and a capability the host cannot vouch for is
unplanted and named down: the generation stamp's fourth slot
carries the capability mask, the presence law reads it, and a
named-down capability is never mistaken for a crashed attach. The
vocabulary grows append-only (ops 6-9; the rows name the silent
path: "wrote (mmap (dirty page))", "wrote (splice (into))",
"spliced out", "wrote (io_uring (async))"), the splice-out row is
its own kind, the cost table re-pinned consciously (the shared
text 346 -> 653 - the walks became bpf2bpf subprograms; that shape
was found live by the C77 root leg and reverted under THE INLINE
LAW - every walk inlined again, `docs/CAMERA-COST.md` owns the
cost table), and the
named residuals stay named: tmpfs/ramfs pages are never clean (an
mmap write to a memory-backed file stays outside the dirty
record), vmsplice's direction is flags-dependent, O_PATH peeks
never reach vfs_open (and the tmpfs/ramfs residual the dirty-record
sentence above names is the one night-frontier-Z9 closes - see
entry 20). Pinned by `test/ebpf/btf_offpath_tests.rs`
(the ladder's decision law, synthetic), `test/ebpf/btf_corpus_tests.rs`
(the off-path chains per real dialect), `test/ebpf/estate_tests.rs`
(the mask verdict), `test/ebpf/cost_tests.rs` (the conscious
re-pin), and the C77 root leg's live windows (a real mmap store and
a real splice inside real why windows, the rows demanded by name).

**20. The memory-backed write truth** (night-frontier-Z9, D6;
`ebpf/src/offpath.rs` (`membacked_fault_probe`), the ladder
`src/ebpf/btf_offpath.rs` (`verify_membacked_lane_in`), the memfd
record-verification door `src/ebpf/verify_offpath.rs`
(`verify_membacked_capability`), the offsets-map slots 22..24,
[docs/CAMERA-COST.md](CAMERA-COST.md)). The hole: the Z7 estate's
own named residual - "tmpfs/ramfs files keep no clean page to dirty,
so an mmap write to a memory-backed file stays outside the record
class" - was still an attacker's map: `memfd_create` secrets,
`/dev/shm` staging, any MAP_SHARED store to a memory-backed file
rendered silence, because the kernel SKIPS the dirty call for
no-writeback mappings and the two dirty anchors never fire there.
The close is the fault path itself, the one mechanism such a store
cannot skip: the shared-write fault funnel is the anchor
(`fault_dirty_shared_page`, arg0 `vm_fault`, on the 5.15-6.8
dialects; the surviving `wp_page_shared` arm on the 7.x line, where
the funnel is inlined past any symbol - the corpus pins the ladder's
verdict per dialect, ONE program serves both shapes), and the
probe's gate is the kernel's own registration table read at event
time: `inode.i_sb.s_type.name` must be `tmpfs` or `ramfs` - data,
never a compiled guess, and the reason a regular file's fault (which
crosses the same anchor) stays silent here while the dirty anchor
records it: one store, one record, whichever class the kernel put
the file in. The walk (vm_fault.page -> page.mapping ->
mapping.host -> the tracked_inodes gate, then the class gate) rides
the three new offsets-map slots 22..24, written explicitly like
every appended tail; the capability is record-verified at attach
with a REAL memfd (two store arms: the fresh-mapping store, and the
read-then-store ride for the write-protection arm), named in the
attach summary, and a host that cannot demonstrate its own record
carries the capability named down - the additive lanes' law. The
named residual narrows honestly: the 7.x line's non-present fault
arm is inlined past any vouchable symbol, so a FIRST store through a
fresh PTE there stays outside the record (the write-protection arm
still sees its faults; the coverage is partial, the corpus pins it,
and the capability plants only where the memfd door proves it).
The vocabulary grows append-only (op 10, the row "wrote (mmap
(memory-backed page))"), the cost contract re-pinned consciously
(one program, 287 instructions, zero new maps, zero new rings; .text
547 -> 583). Pinned by `test/ebpf/btf_corpus_tests.rs` (the ladder's
verdict and the walk chain per REAL dialect), the synthetic ladder
pins in `test/ebpf/btf_offpath_tests.rs`, the layout pins
(`test/ebpf/file_events_tests.rs`, the drift law's slots and names
in `test/ebpf/reverify_tests.rs`, the mask bit in
`test/ebpf/estate_tests.rs`, the conscious re-pin in
`test/ebpf/cost_tests.rs`), and the C77 root leg's live memfd window
(the row demanded by name where the capability proved itself, the
named-down direction asserted where it did not).

**21. The watch truth - the absence triad completes** (night-
frontier-Z10, D7; the generation map's fifth slot
`src/ebpf/estate.rs` ([`GEN_SLOT_ATTACHED_MONOTONIC`],
[`attach_facts`]), the pre-breath struct `src/ebpf/fileprobe.rs`
([`PreBreath`]), the materiality and the reader `src/info/clock.rs`
([`material_watch_gap_ns`], [`current_clocksource`]), the builders
`src/commands/lane_unaccounted.rs`, the drain wiring
`src/commands/lane.rs` ([`collect_live`])). The hole the triad's
first two legs left: the drains name the kernel's absences (the
drop census, Z1 - events the kernel saw but could not hold) and
the host's (the sleep blackout, Z6 - spans the stamps' clock did
not run through), but not the WATCHER's own - `why /x --since 30m`
on a camera planted two minutes ago read 28 minutes of silence
with every banner honest, because the one thing that can prove
"no event can exist there" is the attach instant, and nothing
compared it. The close is one compare in the stamps' own domain:
the generation map grows its fifth slot (append-only, the Z2 law)
carrying the attach instant in CLOCK_MONOTONIC nanoseconds - the
same clock the records stamp with, so the compare is
wall-independent (an NTP step can never invent a gap, a wall step
can never hide one) - and the capture's pre-breath grew from the
Z2 tuple to the `PreBreath` struct (four readings of one instant:
wall offset, sleep gap, monotonic stamp, clocksource regime). The
materiality bound is the one-second order (a sub-second edge is
the command's own startup cost), so a window fully inside the
camera's life adds NOTHING - the negative test pins the byte
silence - and a pre-Z10 estate (no monotonic slot) degrades to a
verbose trace, never a guessed gap. The detach-symmetric shape is
inherently named: a window that outlives the camera cannot drain
(the pins are gone), and the refusal IS the name. With this leg
the triad reads as one sentence no monitor vendor publishes:
**drop truth + sleep truth + watch truth = no silent absence** -
every span the render cannot account for is carried as evidence,
never as a hole.

**22. Clocksource regime honesty** (night-frontier-Z10, D7, the
same era; `src/info/clock.rs` [`current_clocksource`], the
`PreBreath` struct's fourth reading, the builder
`src/commands/lane_unaccounted.rs`
[`clocksource_switch_entry`]). Not one byte in the tree touched
the clocksource before this - and the stamps' precision is
delivered by the kernel's active clocksource (`tsc` vs
`hpet`/`acpi_pm`), which the watchdog can switch MID-CAPTURE (the
tsc-unstable fallback). The two-breath pairing the estate already
runs (wall offset Z2, boottime gap Z6) grew its third reading:
the regime at the window's open, re-read at render. A
demonstrable switch renders as an Unaccounted row ("the kernel's
clocksource switched across this capture (tsc -> hpet) - the
stamps stay one CLOCK_MONOTONIC domain, but the precision regime
the durations ride changed under the window"); a steady regime
adds nothing. Pure honesty, zero surface, one family with Z2/Z6.

**23. The reproducible release chain** (night-depth-hardening-Z1,
the cosmostrix D4 lineage; `.github/workflows/reproducible-release.yml`,
`scripts/release/repro-build.sh`, `build.rs`,
[VERIFY_RELEASE.md](VERIFY_RELEASE.md) section 4a). The hole: a
published hash proves an artifact is UNMODIFIED SINCE PUBLICATION -
it proves nothing about what the build process was; a modified
build (a tampered toolchain, a patched dependency, a flag drift)
ships a perfectly self-consistent hash of the wrong bytes. The
chain pins PROCESS identity: two independent CI runners build the
release shape from the same commit - same pinned toolchain (the
repo's rust-toolchain.toml and the nested eBPF nightly), same
SOURCE_DATE_EPOCH (the commit timestamp, honored by the build stamp),
same flag composition (the release matrix's own, plus the redacted
path prefixes), NO shared cache - and the verify job fails unless
the two artifacts are byte-identical (cmp). A rebuild on any machine
rides the same recipe (scripts/release/repro-build.sh, two cold
builds, one command), and the local proof has passed: two cold
builds byte-identical, the nested eBPF object included. Zero new
CLI surface: the knobs are build-time environment and CI; the
parity gate's -C token law is untouched (the redaction rides
--remap-path-prefix, not a -C token).

**24. The lazy loading helix** (night-ux-orion-1;
`src/output/spinner.rs`, wired into `src/update/mod.rs`). The hole:
an indeterminate wait and a hang were indistinguishable - the
update fetch blocks up to its 15 s curl ceiling with a silent
terminal, and the Ctrl+C a frozen-looking terminal invites is a bug
of perception. The close: a loading lane whose first frame lands
only after the operation crosses 100 ms (a fast path never draws -
silence stays byte-for-byte), then shows the DNA helix, two braille
strands running the same ten-frame sweep in opposite directions -
`HELIX[i]` pairs the sweep's `i`-th cell with its `(9-i)`-th, the
strands never collide because `i = 9 - i` has no integer answer,
and the two anti-parallel streams are the fetch itself: the request
out, the answer back. The fallbacks are detection, never flags: a
NO_COLOR terminal or a non-UTF-8 locale drops automatically to the
rotating ASCII dash (`- \ | /`), the paint rides the grammar-tier
grey ladder (bright black on Color16, the theme's own grey), the
line shares the countdown's bracket grammar and \r clear contract,
and a piped stderr stays silent - all pinned pure (frame tables,
style ladder, lazy slot clock) in `test/output/spinner_tests.rs`.
Zero new dependencies: std threads, two AtomicBools (the stop flag
and the drawn flag the clear rides), and tables of literals. Pinned
by `test/output/spinner_tests.rs` (the counter-phase table, the
style ladder's truth table, the lazy clock's 99/100/199/200 ms
boundaries).

**25. The loading helix's estate** (night-ux-orion-2;
`src/commands/proc.rs`, `src/commands/doctor.rs`, wired from the
`src/output/spinner.rs` loading lane). The hole orion-1 closed for
the one network fetch stayed open on the two local surfaces a
loaded host actually punishes: the proc scan's walk of the
subject's /proc entries (containers, a busy CI runner) and the
doctor sweep's back-to-back readiness reads crossed the 100 ms lazy
threshold with a frozen-looking terminal - the same perception bug,
the Ctrl+C it invites still a bug of perception. The close is the
anti-overengineering move: ZERO new machinery - both sites arm the
same Spinner with the same HELIX table (byte for byte the orion-1
frames), the same lazy threshold, the same style ladder, the same
clear contract; the arm/finish bracket wraps exactly the scan call
in the text and the JSON lane alike, and a fast scan never draws
(the fast path's stderr stays byte for byte silent, a pipe and a
pty alike). The estate's loading face is now ONE shape everywhere a
large-data load happens. Pinned by the supermassive loading surface
(the piped and pty silence laws in three environment ladders, the
draw arm's frame legality against the tree's own tables, the clear
contract, the honest network exit set) beside the unit battery.

**26. The silent-deletion reconciliation** (night-frontier-Z11,
phase a, D8; the deletion probe `src/commands/touch/audit.rs`
([`try_audit_deletion`], [`audit_deletion_in_log`],
[`audit_event_is_deletion`]), the builder
`src/commands/lane_unaccounted.rs` ([`silent_deletion_entry`]), the
live-lane wiring `src/commands/lane.rs` ([`collect_live`])). The
hole: the ladder is exclusive - the live lane never consults the
log lane - so the two lanes' deletion truths were never compared,
and a deletion the audit log SAW while the camera's ring holds no
unlink or rename (a hook bypassed or blocked - the bypass class a
rootkit hunt would want) printed nothing anywhere. The close keeps
the rows single-lane (the ladder's exclusivity is a law, and the
rows never blend lanes) and adds the comparison as a BOUNDARY: when
the ring's raw window holds no unlink and no rename, the audit log
is asked the same question the snapshot lane would answer - the
latest successful path-removing syscall (the unlink/rename family,
arch-tabled: x86_64's rename/unlink/unlinkat/renameat/renameat2,
aarch64's asm-generic unlinkat/renameat/renameat2) naming the path
inside the window - and a yes renders as the "silent deletions"
Unaccounted entry, the log's record instant carried and the honest
cautions beside it. The anti-false-positive guard is the
anchor-inode compare: a PATH record naming the target path carries
its own inode, and one that disagrees with the scan's anchor
describes a DIFFERENT object that wore the same name - the
delete-and-recreate shape is held out, and the entry still says
cross-validate, never the rootkit word. Pinned by
`test/commands/touch/audit_tests.rs` (the fixture-log probe: match,
rename match, failed syscall, different inode, out-of-window,
modify-syscall, the arch predicate) and
`test/commands/lane_unaccounted_tests.rs` (the wording pins).

**27. The recorded-pid compare** (night-frontier-Z11, phase a, D8; the
classifier `src/commands/lane_pid.rs` ([`classify_pid`],
[`attribute_pid`], [`proc_listing`]), the birth reader
`src/commands/proc.rs` ([`starttime_boot_ns_from_stat`]), the
builders `src/commands/lane_pid.rs` ([`hidden_pid_entry`],
[`recycled_pid_entry`]), the live-lane wiring
`src/commands/lane.rs` ([`collect_live`])). The hole: a pid the
kernel recorded was attributed through one direct
`/proc/<pid>/status` read, and a failed read wrote ONE message for
THREE different truths - exited, namespace boundary, or hidden -
while a SUCCESSFUL read could render a recycled pid's new holder as
the actor. The close is one readdir and one stat-line field: the
window's listing (`proc_listing`, one getdents pass shared by every
event; an unreadable listing degrades every pid to listed - never a
hidden verdict invented from an absence) and the stat starttime
(field 22, boot-relative ticks; the event's CLOCK_MONOTONIC stamp is
the other half, both clocks frozen through a suspend) split the
truths into a pinnable table. The recycle compare runs first - a
process born more than one /proc tick after the recorded event is
the WRONG identity, whatever the listing says - so a recycled
holder's name never renders as the actor (the record's own comm and
the exit ring answer instead) and the count-backed "recycled pids"
entry says what the /proc name would have lied about; a directory
the direct lookup resolves while the listing omits it is the
"hidden pids" entry, the getdents view and the lookup view of one
namespace disagreeing (the live lane runs root, where hidepid cannot
explain it away - the entry still names the hidepid shape and says
cross-validate, never the rootkit word). `lane.rs` shed
`pid_context` and its one-message shrug; `lane_pid.rs` owns the
table. Pinned by `test/commands/lane_pid_tests.rs` (the truth
table, the one-tick recycle boundary, the wording pins) and
`test/commands/proc_tests.rs` (the starttime field-22 parse).

**28. The public ID plane reader and the detonation proof**
(night-frontier-Z11, phase b and c, D8; the reader
`src/ebpf/plane_reader.rs` ([`read`], [`classify_pid`],
[`reconcile`], the `bpf(2)` attr discipline), the landing row
`src/commands/doctor/ebpf.rs` ([`id_plane_row`], the JSON lane's
`id_plane_state`/`id_plane_detail`), the fixture
`test-fixtures/pidhide/` (the fentry program, the loader), the legs
`scripts/sandbox/detect-rootkit.sh`, the lane
`.github/workflows/supermassive-kernel-floor.yml`). The hole: the
kernel names every live bpf object TWICE - per-object through the
pin (BPF_OBJ_GET + BPF_OBJ_GET_INFO_BY_FD on the bpffs path) and
publicly through the id enumeration (BPF_PROG_GET_NEXT_ID and
siblings, the plane `bpftool` prints) - and nothing compared the
two. A stealth mechanism that hides a program from `bpftool` must
hide it from the enumeration while the object keeps living through
its pin, and the pin estate was the one witness that could name the
disagreement - the doctor's own section already walked the pins, but
never asked the enumeration's opinion. The close is one bpf(2)
caller (no `bpftool` subprocess, no new crate - the libc syscall
trampoline the dependency law already carries): the attr arms are
zero-initialized as whole bytes (the FileEvent explicit-pad
discipline) with the uapi offsets pinned by `offset_of!` tests, the
object id reads at offset 4 of every info shape the estate pins
(prog, map, and link info all open `__u32 type; __u32 id;` - one
read, no per-type guessing), the pin classification derives from the
estate's own constants (the map pins' base names, the `_link`
suffix), and the reconciliation is a pure truth table: every
RESOLVED pin id must sit in its class's public set, an unresolved
pin rides the verdict's own detail without flipping it (the
refusal named beside the counts, `; unresolved: name (reason)`),
an estate where nothing resolved at all is the named absence -
`unavailable (the estate walk resolved no pin (...))`, never
`verified` over zero proof - and the row reads
`verified (N pins, M public ids)` / `hidden (Z cloaked: names) - N
pins, M public ids` / `unavailable (...)`. THE CAPABILITY HONESTY:
the enumeration is privileged in a stricter way than the pin walk -
`CAP_SYS_ADMIN` even to enumerate - so a reader without the bit gets
the named absence, never a guess and never a panic. THE VERIFIER:
phase c detonates the phase-a detector against a REAL stealth
mechanism - the fixture's fentry program on `filldir64` (the
per-entry callback every getdents64 call drives) absorbs one pid's
dirent into its predecessor's record length before the syscall
returns (the classic directory-listing hide, one bounded write,
every bound explicit; the first shape walked the whole batch and
the verifier refused it on both lanes' kernels - the 5.15 floor's
state-line flood killed the load's own log write, EFAULT over the
verdict, and 6.18 blew the complexity limit, E2BIG - so the walk
is gone: the kernel hands the program the entry's own name and
length as arguments, and one parse per callback converges), the
camera still records the
hidden actor's write (hiding from the listing does not hide from the
kprobe), the direct lookup still resolves, the listing no longer
names the pid, and `why` must render the "hidden pids" entry -
inside the kernel-floor lane's own 5.15.0 KVM micro-VM, with the
negative control proving the detector does not cry wolf. A green CI
log is the public evidence; the id-plane cloaking itself can only be
simulated in the pure verifier (no fixture can hide a program from
the kernel's own enumeration without a kernel-level rootkit), and
the docs say so plainly. THE WRONG-NUMBER ERA (closed D9, the
night after): the reader's first landing rode two constants that
had drifted from the uapi enum - `BPF_OBJ_GET` as 1
(MAP_LOOKUP_ELEM, every pin resolving as EBADF) and
`BPF_LINK_GET_NEXT_ID` as 30 (LINK_GET_FD_BY_ID, a command that
answers with an fd and never writes `next_id` - the link walk
spun on its own zeroed field, the exact wedge the D8 guards
chased and bounded but never named). The fix rides the enum's own
order (7 and 31, verified against v5.15, v6.18, and the Ubuntu
jammy floor source), the echo guard closes the start=0 hole
(kernel idr ids start at 1 - an answer of 0 names a command that
never wrote the field), and a regression pin in the attr-layout
test family holds all five command numbers to the uapi enum so
the drift cannot land silently again. THE READ-BACK SURVIVOR
(closed the same D9 night): the number fix left two defects
standing in the walk the enumerations fed - `resolve_one` read
its fd from the attr arm the kernel never writes (BPF_OBJ_GET
answers through the syscall's own return value, and the arm's
`bpf_fd` is a one-way input the v6.18 source rejects when
nonzero), so fd 0 rode to the info walk and every pin resolved
as a refusal; and the refusal notes were built and never read,
so the all-refusal estate printed `verified` over zero proof.
The fd now rides the return, the notes ride the verdict's
detail, and the every-refusal estate is the named absence. THE
WRITE-BACK SEAT (closed after the first live host run): the
numbers right, the machine still named `the id enumeration echoed
(start 0, answer 0)` on an estate whose programs demonstrably
lived - the signature of a read-back with no seat: `sys_bpf` held
the attr as a shared-reference derivation (`*const`), so the
kernel's answer write (the whole attr is the uapi's in-out seat,
copied back on every success) had no place in the memory model
and the caller read its own zeroed bytes back as the answer. The
seat is `*mut` now (one syscall site, every call site with it),
the echo and step-bound refusals name their class
(`the prog id enumeration echoed (...)`), and the machine-side
cross-check is one command - a refusal that survives `bpftool
prog list` is a genuine kernel-level anomaly, and the row says so
with the class named. The same night closed leg c's own seat: the
synthetic audit trail rode a CWD-relative `audit.log` no reader
opens - it rides /var/log/audit/audit.log, the lane's one seat,
now. And the detonation's leg b gained the host lane's fixture
seat: the loader and the bpfel object resolve from the repo's
fixture build tree when no rootfs seat is packed
(`scripts/sandbox/build-fixtures.sh` runs CI's exact recipe by
hand), so the proof is no longer a CI-only verdict. Pinned by
`test/ebpf/plane_reader_tests.rs` (the attr layout, the command
numbers, the classification, the reconciliation table, the row
wording) and the section shape pins; detonated by
`scripts/sandbox/detect-rootkit.sh` in the floor lane and, with
the fixture tree built, on the host lane.

**29. The for-all completion and the matrix proofs** (night-netrunner-Z2;
`proofs/src/kani_cores.rs`, `proofs/src/property_tests.rs`,
`.github/workflows/proofs.yml`, [docs/PROOFS.md](PROOFS.md)). The
hole: the proof layer's prose contract - "the camera refuses to
invent a gap when the window rides wholly inside its life" (the
watch-truth materiality, night-frontier-Z10 D7) and "the sleep
delta's SIGN is the story - blackout above the bound, paravirt
anomaly below zero" (night-frontier-Z6 D6) - were claims a unit
test samples and a competitor copies as words; and the Kani tier
ran its theorems sequentially in one job, so a wedged harness
consumed the whole job's ceiling and starved every sibling's
verdict. The depth lands three records, all measured first: the
two decision laws ride the for-all tier as solver verdicts over
their full legal domains (the watch-truth table over all
Option<u64> pre stamps, all u64 attach stamps, and the clamped
window range [1s, 1h] the parser's clamp guarantees reach the
function - the absence arm, the one-second materiality bound, the
unstamped and unreadable arms, and the exact-arithmetic identity
each named; the sleep sign law over all u64 stamp pairs - None on
unreadable stamps, Some iff |delta| exceeds the SLEEP_BOUND, the
exact delta, never zero), both compiling the SAME clock.rs bytes
through the include law (a theorem the lane verifies is a theorem
the datapath runs); the ring-record contract upgrades from size
pins to the byte-layout law (the full field-by-field offset table
for SockEvent and FileEvent, the legacy head's end pinned forever -
32 and 40 - and the identity block's append-only tail riding
strictly beyond it, the zelynic Z7 D3 shape at the estate's own
single-era scale, so a repr(C) change that moves any named byte
fails the theorem lane, not just the unit test); and the Kani tier
is the matrix of one-harness jobs now - eight theorems, one verdict
per job, fail-fast false, the zelynic proofs lane's shape - a
wedged harness consumes its own 15-minute ceiling and can never
starve a sibling's verdict. The census discipline rides the record:
the zelynic Z12 lever (lemma decomposition) stays armed, not
triggered - its own lesson is to decompose only the wall classes a
census MEASURES, and zejtron's slowest harness measured 39.7
seconds against a 15-minute ceiling, so the budget stays the
non-lever. The same depth carried the concurrency census's full
inventory (the zelynic Z17 shape - the interleaving theorem over a
budget core's CAS composition - examined and returned a signed
SKIP: zejtron is a camera, not a limiter, the tree's atomic sites
are set-once statics, OnceLocks, invariant-free UI flags, and
per-slot monotonic counters, and proving counter exactness would
prove the fetch_add primitive, not zejtron's bytes; the
loom-census guard mechanically enforces the reopen). The sampled
bridges ride beside (proptest, 4096 cases
per law): the two decision laws' sampled forms, shrinking witnesses
on any drift. Pinned by `proofs/src/kani_cores.rs` (the harness
docs name each domain and budget class) and `proofs/src/
property_tests.rs`; the vehicle is `proofs.yml`'s matrix (the
check-name discipline carries the engine: "Kani bounded model
checking (<harness>)"); the record is [docs/PROOFS.md](PROOFS.md).

**30. The real-suspend seat** (night-frontier-Z12, D3;
`scripts/sandbox/suspend-proof.sh`, the lane
`.github/workflows/supermassive-kernel-floor.yml` (the q35 boot
carries `-global ICH9-LPC.disable_s3=0`), the payload seat the
workflow's rootfs step packs, [docs/EBPF_LIFECYCLE.md](EBPF_LIFECYCLE.md)
section 5, the boundaries list). The hole the Z6 arm left open, named in the docs'
own words since the era it shipped ("until such a seat exists"):
the sleep blackout's math was pinned pure and the awake-host
negative ran per push, but the POSITIVE direction - a real host
suspending mid-window, the blackout row rendering over a REAL
freeze - had no seat anywhere in the estate, because no harness
guest exposed ACPI power management. The close is the recipe
itself, run for real inside the kernel-floor micro-VM: the lane's
q35 machine boots with S3 unmasked, the camera attaches on the
floor kernel, a `why` window opens on a subject, and the guest
SUSPENDS - the RTC wakealarm armed +15 seconds out,
`echo mem > /sys/power/state`, the whole guest freezing inside
the open window - then wakes itself on the alarm and the drain
must answer with the evidence of both truths: the sleep-blackout
Unaccounted entry whose reported span is asserted against the
wall span the guest itself measured around the freeze (an
independent clock - CLOCK_REALTIME rides the RTC through the
sleep, not the BOOTTIME arithmetic the report computed its span
with), AND one write recorded AFTER the resume (the whole chain -
programs, links, rings, the generation stamp - survived the sleep
in RAM, and the camera still records on the far side of it), with
the detach sweeping the pin estate clean afterwards. The
assertions carry numbers, not vibes: the reported span sits
inside [10s, 30s] and agrees with the wall span inside 3s, the
measurement rows print to the boot log, and a leg that cannot
even run - a kernel without the S3 substrate, a refused
wakealarm arm, a failed suspend write - FAILS loudly by name,
never a decorative skip. The substrate leg is the honesty law
applied to the seat itself: `/sys/power/state` carrying `mem`
and `/sys/class/rtc/rtc0/wakealarm` being writable are CHECKED
before anything spends the boot's budget, and their absence is
the failure the log names. Three legs, one verdict row, the same
SANDBOX-RESULT contract the Z11 detonation rides, appended to
the same boot (low leg, detonation, suspend - one micro-VM, one
kernel, three proofs). Pinned live by the kernel-floor lane per
push; the pure math stays where it was pinned
(`test/info/clock_tests.rs`), and the awake-host negative stays
per push on every root CI leg
(`scripts/netrunner/critical-sim.sh`, the sleep-gap leg) - the
seat is the third leg of Z6's proof triangle, not a replacement
for either of the other two.

**31. The rename record's where-did-it-go arm** (night-frontier-Z13;
`src/ebpf/btf_unlink.rs` + `ebpf/src/unlink.rs` + the record tail
`src/ebpf/events.rs`). The forensic pair's own half-truth, named in
entry 4 since night-frontier-2: the rename record answered WHO moved
the watched file and WHEN, never WHERE it went - "the new name is a
path - metadata the record contract deliberately does not carry".
The close keeps the doctrine's every law while breaking its one
half: the destination is carried as DATA, the same way the actor's
comm is. At `vfs_rename` entry the destination dentry already lives
in the aggregate (`renamedata.new_dentry`), so the probe walks it
through THREE more BTF-derived offsets - new_dentry (40 on the
5.15..6.8 dialects, 32 on the 7.x line: the member MOVED, which is
exactly why it is data), the embedded `dentry.d_name` qstr seat (32,
never moved across the whole span), and `qstr.name` (8) - and the
kernel's own string helper copies the destination name into the
record's appended tail at event time: 64 bytes, every NAME_MAX name
up to 63 characters whole, the 63+ fill edge riding its own marked
UNCERTAIN state, and a failed hop or an unvouchable host leaving the
field at its zeros - the honest named absence, the comm discipline,
never a guessed destination and never a dropped rename. The record
grew 72 -> 144 bytes (the append-only tail; the layout is pinned
field by field), and the ring doubled 512 KiB -> 1 MiB so the
held-record window GROWS under the wider record (6898 records at the
152-byte stride versus 6553 at the 80-byte - D5's own precedent
applied again, the cost contract consciously re-pinned). The arm is
a FIELD capability, not a probe: the rename probe still rides its
old-side anchors, and a host whose BTF cannot vouch the three
members (or whose record-verify fails) leaves the slots zero and
every rename record still rides. The verify door is the write
probe's own doctrine: at attach a REAL rename(2) of a tracked
scratch must come back carrying its own destination name - op=5,
the scratch's (inode, device), COMPLETE state, the exact bytes - or
the three slots zero through the pin and the arm is named down, the
silent mis-walk class killed at the door it enters. The combined
rename chain's stack frame measures 372 bytes against the 5.15
verifier's 512-byte wall (the objdump proof at the object level;
the kernel-floor lane re-proves it per push on the real verifier).
Pinned by `test/ebpf/btf_unlink_tests.rs` (the synthetic blobs, the
folds, the refusal names), `test/ebpf/btf_corpus_tests.rs` (the
five-dialect offsets, the 7.x move), `test/ebpf/
file_events_tests.rs` (the 144-byte layout), and the cost pins;
live proof rides the kernel-floor lane's attach door per push, the
renamed row rendered `renamed -> <destination>` with the actor
beside it - "where did it go" answered beside "who moved it" at
last.

**32. The module plane row** (night-frontier-Z13;
`src/ebpf/module_plane.rs`, the doctor's `[eBPF]` section). The ID
plane's own doctrine (Z11, D8) carried to a second plane: the
kernel names its loaded modules TWICE, through two independent
views - `/proc/modules` walks the kernel's `modules` LIST (the
seq_file iteration), while `/sys/module` reflects the module KSET
(every module kobject, built-ins included). A stealth mechanism
that wants a module invisible to one view leaves it missing from
that view while the other keeps naming it - and when one does, the
two kernel views of the same module set disagree. The reader
reconciles them with the built-in class NAMED (the expected
divergence): a compiled-in driver has a kobject and no list entry,
and the kernel's own `initstate` attribute is the classifier - a
loaded module's sysfs dir carries it (live/coming/going), a
built-in one does not (verified empirically against this repo's own
runner kernel: 108 built-in entries, every one without it). A
sysfs-only entry WITH a live initstate is the list-hidden class; a
listed module missing from the kset is the kobject-removed class;
both name their modules on the doctor's row beside the caution the
verdict carries - cross-validate, never an accusation, the same
posture as the ID plane and the silent-deletion reconciliation. No
capability needed (both views world-readable, unlike the ID
plane's privileged enumeration); the absences are the views' own
availability. Pinned by `test/ebpf/module_plane_tests.rs` - the
whole truth table (agree, both hidden classes, the built-in
expected shape, the transitional exclusion that keeps a mid-load
module from reading as stealth), plus the live twin reconciling
the running host's real views. The row rides the doctor's eBPF
section as its twelfth row, additive: `Modules: verified (0 live
modules, 108 built-in, 108 sysfs entries)` on this repo's own
module-less runner, the hidden verdict bold red beside the ID
plane's own vocabulary.

**33. The open-funnel close - the O_PATH peek truth** (night-
frontier-Z14; `ebpf/src/openpath.rs` - the kretprobe, the BTF lane
`src/ebpf/btf_openpath.rs`, the record door `src/ebpf/verify_openpath.rs`,
the offsets-map slot 28 `src/ebpf/events.rs`, the row
`src/evidence/row.rs` - the `peeked` word). The hole the estate's
own funnel archaeology named (night-frontier-Z13, recorded in the
README's Limitations): an open(2)/openat(2)/openat2(2) carrying
O_PATH installs a descriptor that can neither read nor write, and
the path-only fd crosses no `vfs_open` - the interior anchor every
kprobe open camera (this estate included) rides. The silent class
is the attacker's own toolkit: a scanning loop that O_PATH-probes
paths pays no read cost and trips no atime, an exfil-staging handle
holds a file invisibly, a permission probe maps the reachable
surface without touching it. The close is the one funnel the
committed corpus proves present on every dialect 5.15 through 7.3:
a KRETPROBE at `do_sys_openat2`'s return - the anchor class no
argument-position scan needs, because the probe reads NO argument
at all (the 5.15-era `const char __user *filename` churned to
`struct filename *` across the span, and a lane that never reads an
argument is a lane the churn cannot touch). The return value is the
installed fd; the fd walks the estate's own BTF-verified fd-table
chain to the struct file; the file's own `f_flags` - the number
fcntl(F_GETFL) returns, the userspace-observable truth - carries the
O_PATH filter BEFORE the tracked gate's inode walk, so a normal open
pays the fd descent plus one member read and leaves (the write
probe's own cost shape, one syscall class over); the gate bounds the
ring traffic by questions; and the record is the same 144-byte
contract with op=11 - a NEW word in the append-only vocabulary
(`peeked`, the raw lane's `open (path-only)`), never a widening of
op=1, so an existing "opened" consumer's rows can never drift in
meaning to include path-only handles. The offsets map grows slot 28
(`file.f_flags`, the corpus pinning three packings across the span:
64 on 5.15/6.1, 72 on 6.6/6.8, 40 on the 7.x rework - the member
moves exactly the way every walk in this estate moves, which is why
it is data); the drain-boundary re-derivation and the drift compare
ride the slot behind the new `OFFPATH_BIT_OPENPATH` mask bit (the
off-path family law: a host whose BTF cannot vouch the symbol or
the walk names the capability down, the probe unplanted, never an
attach refusal); and the record door at attach fires a REAL O_PATH
peek of a tracked scratch through openat(2) and demands op=11 with
the scratch's own identity back - the write probe's record-verify
doctrine, the silent-anchor killer, at the one boundary every
capability rides. The cost table re-pins consciously (one program,
370 instructions, programs 3174 -> 3544, the whole camera 3897 ->
4267, zero new maps, zero new rings) - and the re-pin caught a real
defect before it shipped: the census's section walker knew
`kprobe/` and `tracepoint/` but not `kretprobe/`, and the new
program rode the object invisible to the cost contract until the
walker learned the prefix (a program the census cannot see is a
program the cost contract silently drops - the exact class this
table exists to prevent). The residual narrows honestly: a FAILED
open carries no fd and no inode to gate on, so attempts stay
unrecorded; the flags beyond O_PATH (O_NOFOLLOW, O_DIRECTORY,
O_CLOEXEC) do not ride the record - the op word IS the class; and
the kernel-internal plane (filp_open and friends) stays the
vfs_open probe's own truth, one funnel per plane, neither
double-recording the other. Pinned by `test/ebpf/btf_openpath_tests.rs`
(the synthetic blobs: the happy shape, the four refusal arms by
name), `test/ebpf/btf_corpus_tests.rs` (the lane per REAL dialect,
all five vouching, the three f_flags packings frozen as the
migration history), `test/ebpf/verify_openpath_tests.rs` (the door's
predicate), `test/ebpf/estate_tests.rs` and the pin-order battery
(the mask bit, the presence law's
core split), `test/ebpf/cost_tests.rs` (the conscious re-pin);
detonated live by the C77 root leg's open-funnel window (a real
O_PATH peek inside a real why window, the row demanded by name,
mask-aware both directions) and asserted on the kernel-floor lane's
own attach (the 5.15.0 corpus vouches the lane, so a named-down
there is a door failure the floor refuses to carry silently).

THE HUNT-REPORT CORRECTION (honesty is the estate's own law, so
the ledger names its own wound): the census verdict the hunt built
surfaced through the lanes and caught the record door's own defect
before any capability ever stamped - the door stat'd a scratch FILE
the hardened creator never creates (the creator makes the
directory; the write door's own write makes the file), so the door
refused on EVERY host ("stat(2) failed: No such file or
directory"), the capability rode no host, and the floor lane's
first assertion carried a false pass (a naive substring grep
matching the named-down trace line's own words - the exact
silent-anchor class the door exists to kill, riding the lane
itself). Three pieces close it, each its own law: the door creates
its own empty substrate (`File::create`, zero bytes - the create's
open crosses `vfs_open` BEFORE the key is tracked, so no record
rides it) and removes its scratch unconditionally on every leg
(the write door's cleanup law - the old door leaked a directory
per attach); the attach summary's off-path truth label rides EVERY
shape (a verbose wall that dropped it left every lane's label gate
blind exactly when -v ran - the capability set is the attach's
honesty contract, not a quiet-shape detail); and the floor
assertion reads the MASK SHAPE (the label line carrying open-path
AND no `open-path capability named down` in the trace) - a green
verdict now requires the capability's own honest seat, never a
refusal's words. And the board the fix rode in on is the proof
BOTH directions - the thing the estate's verification doctrine is
for: the capability rides and the real path-only row renders on
5.15.0 (the floor micro-VM and the jammy witness), 6.1, 6.6, 6.8
(the noble witness and the C77 root lane's live window, clock-step
21 ns beside it), while on the 7.3.9 -O3 line the census names the
boundary in the door's own words - the seat check passes (the ring,
the gate, the identity math all proven by the op=1 record that came
back) and `census ran=0`: the kretprobe at do_sys_openat2 never
fires there, the anchor-silent class the write probe's own history
carries, named by the instrument instead of guessed at. The floor
assertion now speaks per-dialect: the absolute law on 5.15.0 (the
corpus vouches it, the capability MUST ride), the carried verdict -
ride or named-down-with-census - everywhere else, and a summary
carrying neither is a drift the leg refuses. The lesson rides
beside the fix: a verification
door must be able to PASS or FAIL, and only the record itself is
the proof - a lane that reads any substring a failure can also
print has not verified anything.

**34. The stamp's own error bar - the clock-step truth**
(night-frontier-Z14; the measurement `src/info/clockstep.rs`, the
entry `src/commands/lane_unaccounted.rs`
([`clock_step_entry`]), the capture seat `src/ebpf/fileprobe.rs`
(the measurement rides beside the PRE breath), the theorem
`proofs/src/kani_cores.rs`
(the `clock_step_fold_is_the_documented_arithmetic_for_all_monotone_windows`
harness),
the live leg `scripts/netrunner/critical-sim.sh` - the clock-step
leg). The hole: "nanosecond precision" is a claim every vendor
prints and none measures - the stamps' resolution regime was
unnamed, and a buyer could not tell a 1ns tsc floor from a coarse
hpet dwell by reading any report the estate rendered. The close is
the per-capture measurement: a bounded 4096-read loop over
CLOCK_MONOTONIC (the userspace twin of the stamps' own
bpf_ktime_get_ns domain - the same timekeeper, the same mult/shift
pair, read through the vDSO; the conversion constants themselves
are NOT exposed to userspace, and the row says so - no kernel
module this read-only tool will ever carry), folded into four
observed facts: the adjacent read pairs that returned the SAME
instant (the strongest coarseness proof userspace can make - two
reads S ns apart that agree demonstrate the clock does not resolve
S-scale intervals), the smallest NONZERO step observed (the
demonstrated resolution floor - never claimed as the clock's true
quantum), the largest single step (the loop's jitter ceiling, the
number that keeps the other two honest), and the mean read spacing.
The row rides the Unaccounted family on EVERY live window
(state-backed like the wall-skew entry: the ordering resolution of
the stamps is a fact of every live capture, not an anomaly to name
only when it fires), the clocksource regime named beside the
numbers, both arms in the family's own voice - the fine arm (rows
whose stamps differ are ordered by the clock itself - the kernel's
monotone guarantee, the one claim that is not an observation - while
ordering finer than the floor was not demonstrated by this capture)
and the coarse arm (two events inside one step are
indistinguishable by stamp, ordered by capture order alone). The
fold is pure (i128 throughout, total on hostile slices via a
documented clamp) and rides the for-all tier: the Kani matrix's
ninth theorem proves the partition identity, the floor's presence
law and value, the ceiling law, and the floor-division mean over
all 8-read monotone windows inside the observed-quantum class (the
proofs crate seats the live loop's one clock read through a path
shim onto the SAME included clock_core bytes - the include law,
wired the only way a second crate can), the proptest bridge samples
the wide domain (arbitrary u64 deltas, windows to 64 reads) with
shrinking witnesses, and the critical simulation's clock-step leg
asserts the row rendered with sane instrument numbers on every root
CI lane - the nanosecond-precision claim verified live per capture,
never a vendor word. Pinned by `test/info/clockstep_tests.rs` (the
fold's four facts, the degenerate shapes, the defensive clamp, the
live loop's own sanity bounds), `test/commands/lane_unaccounted_tests.rs` (both arms' wording, the regime seat, the
degenerate guard), and the proofs tier's own record
([PROOFS.md](PROOFS.md)).

**35. The vmsplice direction resolution - the pipe-traffic truth**
(night-frontier-Z15; the arm `ebpf/src/offpath.rs` (the splice
probe's own program), the dispatch hop `src/ebpf/btf_offpath.rs`
(the soft `file_f_mode` member), the slot
`OFF_SLOT_FILE_F_MODE` in `src/ebpf/events.rs`, the ops
`FILE_OP_VMSPLICE_IN`/`FILE_OP_VMSPLICE_OUT` in
`src/ebpf/events/ops.rs`, the door `src/ebpf/verify_offpath.rs`
(the `verify_vmsplice_capability` both-arms pipe door), the
render grammar `src/commands/lane_rows.rs` + `src/evidence/row.rs`
(the `vmspliced-out` kind), the away-direction filter fix
`src/commands/lane.rs`). The hole: vmsplice(2)'s ONE descriptor is
always a pipe - the kernel refuses anything else with EBADF
(`get_pipe_info` gates both arms) - so the splice probe's own
direction grammar (descriptor POSITION names the direction:
fd_out tracked is INTO, fd_in tracked is OUT OF) cannot read a
vmsplice at all, and the residual rode the Limitations since
night-frontier-Z7: "vmsplice's direction is flags-dependent, not
descriptor-shaped". The close refuses the temptation the
residual's wording invites: the syscall's `flags` argument
(SPLICE_F_GIFT names the actor's INTENT, and a giftless
vmsplice_to_pipe still works) does NOT determine the direction -
the kernel's own dispatch reads the passed file's `f_mode`
(`FMODE_WRITE` selects `vmsplice_to_pipe`, its absence with
`FMODE_READ` selects `vmsplice_to_user`), so the probe reads the
SAME bits the kernel's dispatch reads: the fd resolves through
the estate's own BTF-verified fd-table walk, one BTF-derived hop
later (`file.f_mode`, derived per host - the corpus pins the
member's own migration ladder 68/68/20/20/4 across the five
dialects, a DIFFERENT migration than the f_flags ladder's 64/72/40,
the pair's disagreement the proof the offsets are data never
constants), and the direction a record carries is the direction
the kernel itself took - op=12 for the user-memory-to-pipe arm,
op=13 for the pipe-to-user arm, NEW words never a widening of the
splice pair (the append-only law's contract-safety arm, the op=11
precedent; the spec's kind list carries `vmspliced-out` beside
`spliced-out`, the drift pin enforcing the pair). The tracked
object is the pipe itself - the same (inode, device) the stat of
the pipe fd reports, the same tracked_inodes gate bounding the
ring traffic by questions - and the door fires BOTH arms at
attach (a real user-to-pipe vmsplice, then a real pipe-to-user
vmsplice over the bytes it pinned; one direction without the
other is half a proof, the guess class), the field stand-down on
failure zeroing the f_mode slot so the probe's zero-gate turns
the naming off while the splice lane keeps serving (the rename-
name law, one slot over). And the door's grammar review caught a
dead word the ledger had carried since Z7: the away-direction
records (splice-out op=8) mapped to a row kind NO filter ever let
through - the exfiltration half the README names rendered only in
the raw section, never as a typed row - so the change class joins
them beside the forensic pair (op=8 and op=13 ride the Both
filter with unlink and rename; the Writes filter keeps its
content-ENTERING meaning with op=12 beside the write family).
Pinned by `test/ebpf/btf_corpus_tests.rs` (the f_mode ladder per
dialect + the derivation harness), `test/ebpf/file_events_tests.rs`
(the ops and the slot), `test/ebpf/estate_tests.rs` (the bit),
`test/evidence/json_tests.rs` and `test/evidence/spec_tests.rs`
(the kind words and the spec's list), and the cost re-pin
(`test/ebpf/cost_tests.rs`, `docs/CAMERA-COST.md`: 4504 -> 4881,
the arm riding one program).

**36. The writev syscall-plane arm - the door decides the lane**
(night-frontier-Z15, the out-hunt; the arm
`ebpf/src/write.rs` (`writev_sys_probe`), the door
`src/ebpf/verify_write.rs` (`verify_writev_probe` - a real
writev(2) on a tracked scratch must come back as op=4), the
loader's arm choice `src/ebpf/loader.rs`, the optional-lane
classification `src/ebpf/estate.rs` (`optional_lane_pin`), the
summary's arm naming `src/ebpf/summary.rs`). The hole was found
live by the CI board the same night it was hunted: the Supermassive
Kernel Witnesses leg on the CachyOS 7.3.9 kernel failed the writev
proof legs - no `wrote (writev)` row - while the write door's own
op=2 records proved the ring, the fd-table walk, the filter gate,
and the identity math all ALIVE on that same kernel. The class: the
writev lane's interior anchor (vfs_writev, fallback do_iter_write)
is BTF-vouchable on every committed dialect (the corpus pins the
FUNC) yet never executed on the 7.x -O3 line - the compiler inlines
the call into its syscall stub, and a kprobe at a name the code
never reaches is the write probe's own first-generation story
(night-improve-59's three generations, the moving-latest witness's
finding) reborn one lane over. The close is the estate's own
precedent carried forward, not a new idea: night-improve-57 moved
the write(2) anchor to the syscall plane for exactly this class.
The lane now carries TWO arms and ONE decider - the record door:
the interior kprobe arm keeps serving where its door passes
(kernel-internal vectorized writes keep their lane, the coverage
never narrows anywhere); where the door proves it silent, its pins
come down (the detach law's own order) and the syscall-plane arm
plants - the same sys_enter tracepoint, the same BTF-verified
fd-table walk, the same record shape, op=4 for the whole
vectorized family (writev=20, pwritev=296, pwritev2=328, the ABI
itself). One arm rides per host; the door's verdict decides, never
a version string - the same per-dialect lesson the Z14 boundary
wrote, made structural by giving the lane a second anchor instead
of a wider assertion. The sys arm carries its own door (the
silent-anchor class cannot survive attach, anywhere in the lane),
the arm's pins are OPTIONAL in the presence verdict
(`optional_lane_pin`: a verdict that demanded either pair would
read every fallback host as unattached - the exact false-negative
class night-zen-lts-Z's core-camera law exists to prevent), the
attach summary names WHICH arm rides (a camera that changed arms
without saying so would be the silent-drift class), and a
syscall-plane arm that also stays silent refuses the attach (the
core lane's own posture). The honest narrowing is the write
probe's own, named not hidden: a syscall-entry arm sees
syscall-origin vectorized writes only. Pinned by
`test/ebpf/loader_tests.rs` (the arm naming, both shapes),
`test/ebpf/lane_tests.rs` (the optional-lane law, the pin order),
`test/ebpf/cost_tests.rs` + `docs/CAMERA-COST.md` (the sys_enter
section 1912 -> 2624 - compile-time size only: a rides-nowhere arm
costs pin slots and bytes, never cycles - the whole camera 4881 ->
5593), and the witness estate itself: the leg that found the gap
is the leg that proves the close.

**37. The self-verifying report - the chain-of-custody row**
(night-frontier-Z15; the row and the fold `src/evidence/render.rs`
(the `custody_digest` fold, the `verify_custody` reference
verifier, the canonical `strip_ansi` seam), the hash
`build/blake3.rs` shared verbatim through
`src/info/provenance.rs` - the estate's own std-only BLAKE3, the
ONE hash family across the object pin, the release checksums, and
the corpus digests, zero new dependencies; the spec
`docs/EVIDENCE-LEDGER.md` section 2 carries the fold definition).
The hole: the README's own promise ("deterministic UTC output...
filed as a compliance record") stopped at determinism - a filed
report was a PILE OF TEXT whose integrity depended on the filing
process, and a due-diligence team had two choices, both weak:
re-run the tool (a run cannot reproduce a past capture) or trust
the file (trust is not a verification). The close is one additive
row, the render's LAST line: `custody: blake3 <digest> over <N>
rows` - the digest over the CANONICAL text of every line above it,
in render order, newline-joined, no trailing newline; canonical
meaning every ANSI CSI escape stripped (the estate's own tier
wrappers are the only escapes the render adds, so a terminal
render and a piped Mono render fold to the SAME bytes: the
certificate is mode-independent by construction - the determinism
the render already certified, now stamped INTO the artifact). The
row is excluded from its own fold - the fixed point: the digest
describes the evidence, never itself, and the negative is pinned
(folding the row in yields a DIFFERENT digest). The math law is
the estate's own determinism certificate pointed outward: same
evidence, same digest - so two filed reports whose digests
disagree are a certificate violation that travels OUT of CI and
into the buyer's hands with the violation stamped in the artifact
itself, and one byte of tampering (a row, a verdict, a digest
doctored in place) fails the report's OWN row - the tamper-evidence
rides the filing, not the filing process. The due-diligence
workflow needs zero tool runs: strip the escapes, fold the lines
above the custody row, compare - and `verify_custody` is the
published reference implementation (pure, beside the renderer it
mirrors), its refusals naming every class: no row, a non-hex or
wrong-length digest, a count that disagrees with the report it
certifies, and the fold mismatch itself. The golden vector is a
CROSS-IMPLEMENTATION pin: the fold's digest is pinned against the
reference b3sum 1.8.7's own digest of the same bytes (one input,
two implementations, one digest - the corpus pins the hash over
megabytes; this pins the fold path the row speaks). The row is
additive at the render's tail (the JSON lane untouched - a JSON
extension is its own spec event, named here for the next owner);
the spec's grammar section carries the shape and the fold
definition, and the drift pin's kind list is untouched (the row is
a grammar line, not an evidence kind). Pinned by
`test/evidence/render_tests.rs` (the verbatim tail, the self-
certification round trip, the golden vector, the tamper arms, the
fixed point's negative, the no-row refusal, the stripper's
standard grammar).

**38. The fresh-PTE funnel archaeology - the 7.x silence answered**
(night-frontier-Z15, the pure research rung - zero production
code, the verdict institutionalized in the corpus tests
`test/ebpf/btf_corpus_tests.rs`
(`the_fresh_pte_funnel_archaeology_verdict`, the negative control
beside it) and the README Limitations). The question: the Z9
residual said the 7.x line's non-present fault arm is "inlined past
any vouchable symbol", so a FIRST store through a fresh PTE on a
7.x host stays outside the memory-backed record - is that silence
TERMINAL at this kernel's physics, or is there a non-inlined,
BTF-vouchable funnel under the shared-write fault that the census
method can name? The method is the estate's own (the Z13 funnel
archaeology, run this time against the whole write-fault plane):
enumerate the committed BTF bytes' FUNC records per dialect
(the binary walk mirrors `src/ebpf/btf_decode.rs` - kind in bits
24..28, the kind_flag's 10-bit vlen, the per-kind payload table the
corpus tests pin), resolve each candidate's FUNC_PROTO to its
first parameter's type through the typedef chain, and read the
plane's survival table. THE FINDINGS, pinned per dialect: the
dirty-accounting funnel (`fault_dirty_shared_page`) survives on
5.15/6.1/6.6/6.8 and is inlined away on the 7.x line - the
residual's own cause, now pinned as a negative control; and the
whole static neighborhood is gone with it on 7.3.3 (`do_fault`,
`do_read_fault`, `do_cow_fault`, `do_shared_fault`, `do_set_pte`,
`wp_page_copy`, `maybe_mkwrite` - every one absent from the FUNC
set) - BUT `finish_fault`, the PTE-installation funnel, survives
OUTLINED with `arg0 = struct vm_fault *` on EVERY committed
dialect, 5.15 through the 7.x line - the same plane the dirty
funnel served (the fault that installs the fresh PTE, before the
first store crosses), one anchor over from the membacked probe's
own walk. THE VERDICT: the silence is NOT terminal - the residual
closes by design, not by dream: the membacked lane's non-present
rung rides `finish_fault`, gated by `FAULT_FLAG_WRITE`
(`vm_fault.flags`, the ABI-class bit - a read fault installs a PTE
too, and recording one as a store would be the guess class) and
the same tmpfs/ramfs class gate the wp arm reads
(`vm_fault.page -> mapping -> host -> inode -> i_sb -> s_type ->
name`, the mapping low-bit guard holding the COW arm's anonymous
page out - the walk is the membacked probe's own, unchanged). The
ladder's shape: the dirty funnel stays the non-present arm where
it vouches (5.15-6.8; planting finish_fault there too would
double-record the same store); on the 7.x line the wp arm keeps
the write-protection plane and the finish_fault rung gains the
fresh-PTE plane - the two arms COMPLEMENT, the door's own
both-arms shape (the fresh-mapping store and the read-then-store
ride) already demanding exactly that coverage. The instrument's
own story: three parse bugs caught by the instrument's own
sanity checks before they could poison the verdict (the type
record's 12-byte stride, the VAR payload's four bytes, the
kind_flag's 10-bit vlen - each a wrong count that made names empty
or FUNC counts impossible, each visible in the totals the harness
prints), which is the reason the census runs from the committed
bytes through a walk the corpus tests pin: a parser that lied
would fail the suite before it failed the verdict. The rung's
implementation is the next era's record (the design above is the
whole spec: one anchor, one slot for vm_fault.flags, one gate
pair, one corpus pin per dialect); this entry is the research
deliverable - the answer the owner asked for, proven from bytes
the repository already carries.

**39. The introspection row - the audit surface's own verification
pointer** (night-masterclass-elegance-1; the row
`src/commands/doctor/ebpf.rs` (the `introspect_value` one-source
function, the `[eBPF]` section's closing row), the JSON lane's
`introspect` field `src/commands/doctor/json/mod.rs`). The
elegance audit against the sibling's status-output lesson (the
zylaxion `status --verbose` shape the owner held up as the
masterclass bar) found the estate already speaking four of the
five patterns DEEPER than the sibling does: the pin inventory is
documented per pin in planting order (the Pins row names the
whole set, attach prints it, detach removes exactly it), the
accumulated telemetry carries its since-moment (`N=X events since
<attach instant>`, the window context the sibling was asked to
add), the kernel verdict refuses with a name instead of gating on
an allowlist (the corpus is a CI instrument, not a runtime gate -
labeling a working kernel "unverified" would be the guess class),
and the defaults are the compile-time contract rows. The one
pattern the estate did not SAY was the sibling's closing
introspection hint: the pointer that hands the auditor the
independent verification path instead of only the tool's own
answer. The close is ONE additive row, the section's LAST line -
`Introspect:  bpftool map dump pinned /sys/fs/bpf/zejtron/stats
(one invocation per map pin; every estate map answers verbatim)`

- host-independent like the Probes row (the hint is the binary's
own contract: where IT pins, standing even while the estate is
absent - the Pins row above names the absence), the pin path
riding the `PIN_MAP_STATS` constant so a pin-path drift fails the
test rather than pointing the auditor at a stale seat, and the
named map chosen so the cross-check is EXACT: the stats counter
is the one map the Lane row's own `N=` reads through - dump it,
compare the array against the row, and the tool's honesty about
its counter is proven or broken without running zejtron again.
The estate plants eight maps (stats, sock_events, proc_events,
tracked_inodes, file_events, offsets, drop_census, generation),
every one under the one pin directory, every one answering the
same walk - the parenthetical says the class, the path says the
example. The JSON lane carries the same plain bytes (the
night-lts-p0 R-1 law: no tier wrapper routes into the data lane a
jq pipeline parses). The row is additive at the section's tail:
thirteen rows is the new contract, the allow count honestly
moved, the shape pins updated in the same commit. Pinned by
`test/commands/doctor/ebpf_section_tests.rs` (the verbatim row in
the section shape pin, the live section's row count 14 -> 15, the
constant-riding contract pin with the escape-byte law) and
`test/commands/doctor/json_tests.rs` (the JSON field's plain-bytes
pin).

## How a newcomer reads this tree

This page for the shape, [EVIDENCE-LEDGER.md](EVIDENCE-LEDGER.md)
for the output contract, [EBPF_LIFECYCLE.md](EBPF_LIFECYCLE.md) for
the kernel lane, [docs/RULES.md](RULES.md) for the laws a change
lands under, [workflow/about-ci.md](workflow/about-ci.md) for the
proof estate, and `CHANGELOG.md` for what changed when. The labs the
owner runs before closing an era live in `scripts/labs-exp/`.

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
