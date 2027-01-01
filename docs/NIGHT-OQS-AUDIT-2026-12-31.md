<!--
  SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
  SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
-->
# night-oQs-1 - the depth audit for LTS (2026-12-31)

Task date: 2026-12-31. This document is the audit record for the
night-oQs chain: the five mandated sweeps run over the whole root
repo - stability and crash, code hygiene, optimization, security
hardening, LTS stability and scale - with every verdict carrying the
evidence that produced it: the command, the count, or the commit. The
owner's ask framed them: a depth audit over all infra and the
sharpest skill, for precision, deterministic output, and depth
hardening of every existing innovation toward LTS use - honest, and
perstage rather than full-scan. The standing rule shaped every
verdict: a sub-task already at peak is skipped and named here with
the reason. Five findings landed as six commits (night-oQs-1 through
night-oQs-6); everything else returned peak-with-a-reason.

The commit tooling was checked first and holds: the trailer probes of
the cybermaster record (same day) still read clean - a vendor
`Co-Authored-By` line is refused by the commit-msg gate with the line
named, a clean message lands byte-for-byte, the sandbox injects
nothing, and zero vendor lines ride the pushed history. The remote
had moved by one bot commit (495446f) and was fast-forwarded before
any edit.

## Sweep 1: stability and crash - peak

The crash class over the runtime tree (124 `src/` files, 94 test
files, 10 `ebpf/` files):

- The panic census, non-test: `unwrap` 0; `expect` + `panic!` +
  `unreachable!` 26 sites - 23 of them build-time (`build.rs` and
  `build/`: the preflight refusals that name a missing toolchain, a
  damaged object, or an unverified commit - the build must stop, by
  design), two `unreachable!` arms in `doctor/symptom.rs` that the
  tests pin as unreachable, and one `expect` in `evidence/render.rs`
  whose guard ran on the line above.
- The `unsafe` census: 91 sites, non-test, every one in
  `ebpf/src/*` (the kernel-side reads the verifier proves at load)
  or at a libc boundary (`commands/net/addr.rs`'s netlink socket
  pair, `info/clock.rs`'s `clock_gettime`, `main.rs`'s SIGPIPE
  reset), each with a SAFETY note. The netlink path was read line by
  line this pass: the fd guard closes on Drop, the struct length is
  exact, a one-second receive timeout bounds the wait, and every
  message-length and attribute-length read is bounds-checked before
  the slice (`len >= 16`, `offset + len <= buf.len()`, payload `>= 8`
  before the four-byte reads).
- A one-off clippy run with the restriction lints (never in CI - an
  audit instrument only) reported 938 findings, 680 of them outside
  tests: 324 arithmetic, 243 indexing, 38 range slicing, 26 string
  slicing, 49 narrowing casts. Every panic-capable class was triaged
  by hand. The 26 string slices all take their index from a
  `find`/`rfind` of an ASCII needle, an `ends_with`/`strip_prefix`
  guard, or the last char's `len_utf8()` - always a char boundary.
  The 38 range slices are all guarded (the BTF header's 24-byte
  floor before any read, `checked_add` on every section end, the
  netlink and ELF readers' length checks, the NUL-position cuts).
  The 154 variable-index sites are all the `write_array(len)`
  serializer contract, an `enumerate`, or a bounded loop. One site
  is theoretical only: `short_fpr` truncates a fingerprint by byte
  length, and the string is the build-time stamp gpg emits as hex by
  protocol - no change.
- Arithmetic: the release profile sets `overflow-checks = false` by
  decision, so a wrap is silent rather than a panic - which makes the
  subtraction class the one to read. 43 subtraction sites and 21
  multiplication sites, all guarded by a comparison on a neighbor
  line, by construction (`parsed == files.len()` returns first, the
  pro-mode pad is `longest + 2 - spelling`), or in `i128` (both clock
  offsets). The internal windows are constants (5 and 2 seconds).
- The kernel-byte parsers, read whole this pass: `ebpf/btf.rs`
  (header floor, `checked_add` per section end, `pos + 12 + extra <=
  end` before every record read, an 8-hop typedef chain, a 1024-visit
  member-walk budget, a depth guard), `commands/net/addr.rs`, and
  the build-time ELF validator (the header's static offsets under a
  64-byte floor, the section table `checked_add`ed before the loop,
  every section end bounded against the file).
- The repo's own scale audit ran on the sandbox: 606 fake
  processes (the host's `threads-max` 925 capped the requested 1000
  and the script named it - a note is not a pass), worst of three
  runs `proc --me` 20 ms, `holds` 55 ms, `doctor --symptom ram`
  307 ms, all inside the 500 ms budget. The eBPF lanes cannot load
  here (no CAP_BPF on the sandbox); the KVM witness lanes own that
  proof in CI.
- The crash battery of the night-zen-lts-Z record (symlink loops,
  special files, hostile environments, the concurrent and
  flag-permutation runs) stands unrepeated: nothing this pass
  touched those paths.

Verdict: peak. No crash-class defect was found in the product; the
one crash-class event of the night was a test's own race (below).

## Sweep 2: code hygiene - nine groups, eight retired, one kept by design

A normalized-body scan over the non-test tree (two thresholds, so no
short helper could hide) found nine groups of exactly duplicated
function bodies:

- `write_array` and `write_opt_u64` - the doctor JSON lane carried
  private copies of the two evidence serializer primitives whose own
  doc names them "the one array shape every JSON lane shares". One
  home now, `evidence/json.rs`; the lane imports, its submodules
  reach through `super::`. Landed night-oQs-2.
- `render_verdict` - five doctor sections (cpu, disk, gpu, network,
  slow) each carried the same five lines. One shared renderer in
  `commands/doctor.rs` takes the verdict lines; the memory ledger
  keeps its own, whose absence verdict rides grey. Landed
  night-oQs-2. Behavior-identical by A/B on the host: every doctor
  document renders the same key structure and the same verdict
  block; the only differences are the values the host decides
  between two runs, and the same binary renders both sides of every
  one of them under idle and under a CPU burner.
- `event_pid_name` - two private copies in the port lanes. Retired by
  the security sweep's fix (Sweep 4), graduated into
  `system::status_name`. Landed night-oQs-3.
- `unix_now` - the one stale shape of the night. Three ledgers
  (holds, touch, why) collapsed a pre-epoch wall clock to `0`, while
  `info/clock.rs::unix_secs` documents itself as "the conversion the
  ledgers' row stamps now share" and returns the negative seconds;
  touch and why carried both shapes in the same file (`stamp_of` on
  the new law, `unix_now` on the old) - three seats the
  night-dragon-lts-T1 pass missed. The five call sites ride the
  shared converter now. Landed night-oQs-5.
- `parse_socket_inode` and `resolve_username` - each an exact twin in
  holds and port, left beside the very parsers the night-total-lts-3
  dedupe collapsed into `system/`. Both graduate into that module,
  the law its own header states for a second consumer. Landed
  night-oQs-5 (`resolve_username` surfaced only at the lower scan
  threshold).
- `port/render.rs`'s private `plural` - a twin of
  `output::noun_for`, whose doc reads "one helper, both forms, every
  count-noun site speaks it". Gone; the five call sites speak it.
  Landed night-oQs-5.
- Kept by design: `touch/audit.rs`'s `extract_kv_u64` and
  `extract_kv_u32` are idiomatic typed wrappers over one parse, not a
  copy to collapse.

The A/B for night-oQs-5 (holds and port, text and JSON, release
binary before and after): identical key sets, the only differing
values the host's own process and fd counts and the custody digest
that covers them.

- The dependency graph is at its floor and clean: three runtime
  crates (clap, aya, libc), every direct dependency exact-pinned, the
  dev graph empty, `deny.toml` guarding the bans. No unused dependency
  exists to remove.
- The dead-code census stands: every `#[allow(dead_code)]` is scoped
  and load-bearing (the `ebpf/events.rs` cluster is the proofs
  crate's private `#[path]` include), the 55 event constants are all
  referenced, no TODO/FIXME/HACK marker rides the Rust tree, and the
  LOC caps hold (`port/events.rs` sat at exactly 600 before the
  night; it reads 591 now).

## Sweep 3: optimization - peak, skipped with the numbers

No profiler exists on the sandbox (perf, valgrind, flamegraph all
absent) and the repo carries no criterion bench, so no profile could
justify hot-path work. The measurements that exist: the scale audit
above (20/55/307 ms against 500), and the cold-start battery of the
night-zen-lts-Z record (1-22 ms per verb). The one surface this pass
re-read for cost, `commands/port/render.rs`'s group index, already
carries its O(N*G)-to-O(N) rewrite. The two neutralizers this night
added to the name paths (`sanitize_display` inside `comm_string`,
the shared `read_status_name` in `status_name`) are the same
one-scan-or-rebuild shape every other hostile-sourced string already
paid. Optimizing nothing is the correct move.

## Sweep 4: security hardening - two findings, both fixed

- **OQS-1, the update check's tag gate was narrower than its own
  law.** `sanitize_display` - the terminal-safety neutralizer every
  hostile-sourced row string passes - documents itself as
  neutralizing "every Unicode control character (C0, DEL, and the C1
  range - `char::is_control`)" and names the update check's
  `tag_is_safe` as refusing the same class. It did not: the gate read
  raw bytes and refused only `< 0x20` and `0x7f`, so a release tag
  carrying a C1 control (U+009B, CSI, riding two UTF-8 bytes) passed
  the gate and reached the terminal - and a UTF-8-speaking terminal
  may act on a C1 control the way it acts on ESC. A MITM'd or
  proxy-injected response could forge output on exactly the surface
  the gate exists to hold. The gate now reads chars under the same
  `char::is_control` predicate - one law, two seats, no drift. The
  second gap sat in the same function: the extractor reads raw JSON
  and never decodes escapes, so a tag carrying a quote was cut at the
  escaped quote with a backslash left in hand (`v1"2` rendered as
  `v1\`). A backslash in the raw scan now fails the gate too: the
  bytes in hand are not the tag's bytes, and a cut or doubled tag is
  never rendered as the release's name. Fail-closed, never
  sanitized, never printed. Proof-first: the C1 CSI pin failed on the
  pre-fix tree. Landed night-oQs-1; `SECURITY.md` carries the law.
- **OQS-2, the event lanes' attribution never joined the zero-escape
  law.** The CWE-150 pass (night-total-lts-3) neutralized the four
  `Name:` readers of its day. The port lanes' live event attribution
  (`event_pid_name`, two private copies born three days before that
  pass) read the status `Name:` field raw, and the exit-ring comm
  shaper (`comm_string`, the post-mortem work that came after the
  pass) was lossy-and-trimmed only. A local process controls its own
  comm byte for byte and `event_row` formats the attributed name
  straight into the text row - so a `prctl(PR_SET_NAME)` carrying
  escape bytes forged the evidence stream on the port event rows, on
  every record-comm and exit-ring `[observed]` row across the file
  lanes (they all route through `comm_string`), and on the doctor's
  exits section. The file lanes' live context was already
  neutralized; these rungs were not. Proven on the host before the
  fix: a live child executed from a `sleep` copy whose basename
  carries ESC (the kernel copies the basename into comm at exec) was
  attributed as `sleep<ESC>[31mX`, and `comm_string` returned the raw
  ESC. Now the live name rides `system::status_name` - the whole
  neutralized Name the owner rows already read - and `comm_string`,
  the one boundary every record-comm and exit-ring row crosses, runs
  the neutralizer. Honest names stay byte-identical; a control byte
  renders as its printable `\u{1b}` escape form, in the text and
  JSON rows alike (the convention the Name readers already carry).
  The two pins failed on the pre-fix tree and pass now. Landed
  night-oQs-3; `SECURITY.md`'s threat row carries the new seat.
- The CI surface, swept whole: 23 workflows, 23 top-level
  `permissions:` blocks, zero `pull_request_target`, zero tag-only
  action references (every action pinned to a SHA, gate-kept), zero
  `persist-credentials: true`. The Python under `scripts/` carries
  no `shell=True`, no `os.system`, no unsafe `yaml.load`; the two
  `eval('$expr')` sites in the labs-exp manual battery are the
  scripts' own literal filter expressions over `json.loads` data -
  not a path from tool output to code. The eight `Command::new`
  spawn sites are the known census (journalctl, dpkg, rpm, apk, the
  doctor's systemctl, the update check's fixed curl probes), each an
  argv array, the three package backends behind `--` since
  night-zen-lts-Z.

## Sweep 5: LTS stability and scale - one finding class, fixed

- The scale instrument on the sandbox (Sweep 1) passed every lane it
  could reach. Its own notes are the honest limit: a host whose
  `threads-max` sits under the requested scale runs below it and says
  so.
- The release profile's silent wrap (Sweep 1) is safe only while
  every subtraction keeps its guard - this pass read all 43 and
  found them held; the guards are the contract to keep when a future
  edit touches those lines.
- The pre-epoch clock collapse of the three ledgers (Sweep 2) is the
  one hidden failure mode this sweep found: a host whose wall clock
  has not yet been set (an RTC at the epoch) stamped its
  `[measured]` rows `0` where the clock module could have named the
  fact. It rode the hygiene fix, night-oQs-5.
- The release binary was never rebuilt by hand this night: every
  commit rode `./scripts/build.sh check-all -q` to green under the
  two-minute cap (93, 95, 93 and 93 seconds warm) before it landed.

## The test's own race (night-oQs-4)

The pin night-oQs-3 added read the child's name the instant
`spawn()` returned. The kernel sets an exec's new comm a beat after
the exec wakes a vfork-style parent (musl's `posix_spawn` is
vfork-based), so under a loaded suite the read could race it and see
the spawning thread's own comm - green alone, red once in the first
full run after the landing. The pin now polls until the hostile comm
is in place (bounded to one second) before it asserts; the product
reads names long after the fact and never races that window. Five
runs under two CPU burners: five green.

## The commits of the night

- night-oQs-1 (90f4722) - the update check's tag gate reaches the
  law its own doc claimed: C1 parity with `sanitize_display`,
  escape-shaped tags refused.
- night-oQs-2 (bf9861e) - the doctor render lanes' duplicated
  helpers land one home each.
- night-oQs-3 (ae38fbc) - the event lanes' attribution joins the
  zero-escape law.
- night-oQs-4 (f2f6771) - the hostile-comm pin waits for the exec's
  comm to land.
- night-oQs-5 (10c7534) - the ledgers' three stale clock readers and
  three more exact twins land one home each.
- night-oQs-6 - this record.

## The residual (honest, small)

- The C1 parity is scoped to the two seats that gate untrusted text
  by control character. The Unicode format characters (`Cf` - a
  right-to-left override among them) are not control characters and
  ride every hostile-sourced string as themselves, on every surface:
  a tag or a comm carrying an override can still reorder how a line
  reads. The law never claimed them, and no terminal executes them -
  noted so the next hardening pass knows the edge.
- The eBPF lanes' runtime behavior was not exercised locally (no
  CAP_BPF on the sandbox); the KVM lanes in CI own that proof.
- CI is commit-driven: each superseding push cancels the runs of the
  sha before it, so the night's CI proof is the final sha's run -
  watched after the record's own push, outside this file.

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
