<!--
  SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
  SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
-->

# Internal Security Audit (night-internal-audit-1, 2026-12-01)

The malice audit. One question, answered end to end against the
tracked tree: does zejtron carry malware, spyware, ransomware, a
backdoor, telemetry, or any other hidden harmful behavior? The
question is not "is the code high quality" (the depth audits own
that: [LTS_DEPTH_AUDIT.md](LTS_DEPTH_AUDIT.md),
[MCLAREN-DEPTH-AUDIT-2026-11-27.md](MCLAREN-DEPTH-AUDIT-2026-11-27.md),
[NIGHT-ZEN-LTS-Z-AUDIT-2026-12-01.md](NIGHT-ZEN-LTS-Z-AUDIT-2026-12-01.md))
and not "is the supply chain clean" (that ledger has its own home:
[DEPENDENCY_AUDIT.md](DEPENDENCY_AUDIT.md), the `deny.toml` bans,
the weekly AXP1-ZnQ lockfile verdict). This record is the internal
trust document for the long term: what the binary does, what it
never does, and the commands any reader can run to re-verify every
claim below.

- Audited tree: commit `de3332820bfbb6e6680887e4a2cd1f00d1f9237a`
  (main, 2026-12-01), 456 tracked files, 217 Rust source files.
- Shipped surface (the code that compiles into the released
  binary): `src/`, `ebpf/`, `build/`, `build.rs` - 127 files.
  Repo tooling (`scripts/`, `.github/`, docs, corpus, fixtures) is
  read as infrastructure and classified wherever it touches trust.
- Method: ten static evidence sweeps over the whole tracked tree,
  a deep read of every hit that could matter, and cross-references
  to the live-proof records (the CI lanes and the release audits)
  instead of re-running them. Every number below was measured on
  the audited tree; the reproduction appendix re-runs the sweep in
  one pass.

## The verdict table

| Malice class | Shipped-surface result | Verdict |
|---|---|---|
| Spyware / phone-home (network egress) | Zero socket APIs. One opt-in metadata fetch (`--check-update`), root-refused, upload-free | Clean |
| Backdoor / dropper (process execution) | Seven external commands, all local read-only evidence queries or build tooling, all argv-array | Clean |
| Ransomware / persistence (filesystem writes) | Own verification scratch only; own pin estate only; zero home/config/system writes at runtime | Clean |
| BPF rootkit (kernel-write primitives) | Zero `bpf_probe_write_user` / redirect / skb-write in shipped code; the 12 programs are pure observers | Clean |
| Privilege escalation / anti-analysis | Zero. Every sudo mention is a refusal guard or an operator hint | Clean |
| Cryptominer / encryption primitives | Zero at runtime; `chacha20` rides only the dev proof graph (proptest RNG), classified below | Clean |
| Daemon / background service | No daemon, no config files; exactly one UX thread, the spinner's render tick, scoped to a print | Clean |
| Data harvesting beyond the mandate | Reads only kernel-exposed host state for the invoking user; with zero egress, collection cannot leave the machine | Clean |
| Embedded opaque payloads | Two embedded items, both pinned and hash-verified (the BPF ELF, the maintainer fingerprint) | Clean |
| Live crypto receive addresses | Zero. Only the withdrawal warning narrative remains (the night-business-1 landing) | Clean |

## The sweeps

### 1. Network egress (spyware, phone-home)

Sweep: `rg -n 'TcpStream|TcpListener|UdpSocket|to_socket_addrs|
reqwest|hyper|ureq|wget' src/ ebpf/ build/ build.rs`.

Measured on the shipped surface: zero listening or connecting
sockets. `std::net` appears once, as the `Ipv4Addr`/`Ipv6Addr` type
import a port parser needs to render addresses
(`src/commands/port/parser.rs:7`). The one real egress is the
update check, deep-read in its own section below. The `net` verb
opens an `AF_NETLINK`/`NETLINK_ROUTE` socket
(`src/commands/net/addr.rs`) - that is a local kernel address-table
query, the same channel `ip addr` uses, not an internet connection;
no `AF_INET` socket exists anywhere in the shipped surface.

### 2. Process execution (backdoor, dropper)

Sweep: `rg -n 'Command::new' src/ ebpf/ build/ build.rs`.

Every external invocation, exhaustively: `curl` (the update check
only), `journalctl` (touch evidence, lane log replay, the doctor's
availability check), `systemctl` (the doctor's availability check),
`dpkg` / `rpm` / `apk` (path ownership queries), `git` (build-time
commit hash), `bash` + `cargo` (the build's eBPF staging lanes),
`gpg` (the build's commit-signature verification). All ride argv
arrays - no shell interpolation, no string-built command lines -
and every runtime one is a read-only evidence query that prints to
the operator. Nothing spawns, installs, or chains.

### 3. Filesystem writes (ransomware, persistence)

Sweep: `rg -n 'fs::write|File::create|OpenOptions|remove_file|
remove_dir|set_permissions' src/`.

At runtime the shipped binary writes to exactly two places: the
self-verification scratch (a random-named directory under the
system temp dir, created with atomic `mkdir(2)`, ownership-checked
against the effective uid before any byte is written, removed on
every exit path - `src/ebpf/verify_write.rs`,
`src/ebpf/verify_offpath.rs`) and the opt-in eBPF pin estate under
`/sys/fs/bpf/zejtron` (planted by `doctor --attach`, removed by
`doctor --detach` and the loader's own cleanup). The build-side
writes (staging the eBPF object into `OUT_DIR`, a throwaway
`GNUPGHOME` with mode 0700 for the build-time signature check) run
at compile time on the maintainer's machine, not on the user's.
The rename/unlink primitives a ransomware family needs are absent;
the only `remove_dir_all` calls consume the tool's own scratch and
its own pin directory.

### 4. Kernel-side primitives (BPF rootkit)

Sweep: `rg -n 'bpf_probe_write_user|bpf_redirect|skb_store_bytes|
bpf_kallsyms' src/ ebpf/ build/ build.rs`.

Measured: zero. The twelve eBPF programs (exec, sock-state,
vfs-open, sys-write, writev, unlink, rename, exit, and the
capability-gated dirty-folio/off-path estate) are pure observers:
they read kernel structures at BTF-verified offsets and emit
bounded records into ring buffers the userspace drains and prints.
No helper in the shipped object writes to user memory, redirects
traffic, mutates skbs, or resolves arbitrary kernel symbols. The
single `bpf_probe_write_user` in the tree belongs to the stealth
fixture - finding F-1 below, named, bounded, and proven
non-shipping.

### 5. Privilege and anti-analysis

Sweep: `rg -n 'ptrace|TracerPid|setuid|seteuid|pkexec|sudo' src/
ebpf/ build/ build.rs`.

Measured: 26 mentions in the shipped surface, every one protective.
The root-refusal guard (the network surface refuses euid 0 before
any network I/O, with a "do not use sudo" tip); operator hints when
evidence is permission-truncated ("try sudo for complete holder
details" - the tool de-privileges itself and hands the elevation
decision to the human); a register-ordering comment citing the
ptrace header. No self-elevation, no debugger detection that
changes behavior, no anti-VM tricks. The stance is the inverse of
malware: when the tool cannot read something, it says so.

### 6. Malware primitives (mining, encryption)

Sweep: `rg -n 'encrypt|decrypt|aes|chacha|salsa|ransom|stratum|
randomx|cryptonight|xmrig|nicehash' src/ ebpf/ build/ build.rs`.

Measured on the shipped surface: zero. The only cryptographic
material in the product is integrity verification: the std-only
BLAKE3 the build lanes hash with (`build/blake3.rs`), the release
artifact digests, and the pinned GPG fingerprint compiled into the
sig surface. Nothing encrypts user files, nothing mines, nothing
phones a pool. The `chacha20` lockfile entry lives in the dev
verification graph - finding F-2 below.

### 7. Persistence and background service

Sweep: `rg -n 'crontab|\.bashrc|\.zshrc|init\.d|rc\.local|
autostart' src/ ebpf/ build/ build.rs`.

Measured: zero. The binary is a foreground CLI: no daemon, no
config files, no install-time hooks, exactly one background thread
in the whole shipped surface - the spinner's render tick
(`src/output/spinner.rs:440`), which exists only inside a
spinner's arm/finish bracket and dies with the process. The module
doc comments say "no daemon" and the code honors it.

### 8. Data harvesting (spyware collection)

The environment reads in the shipped surface are:
`HOME` and `XDG_DATA_HOME` (the pathguard's deny-list resolution -
protection), `NO_COLOR`/`CLICOLOR`/`CLICOLOR_FORCE` (render mode),
and `PATH` (the path verb's display). Nothing token-shaped is
sought, nothing aggregates, and since the egress surface is empty,
collection structurally cannot leave the machine. What the tool
reads is the kernel-exposed host state its verbs render for the
invoking user - exactly what `ls` and `ps` print, per the
SECURITY.md disclosure verdict.

### 9. Embedded bytes (hidden payloads)

Sweep: `rg -n 'include_bytes!|include_str!' src/ build/ build.rs
ebpf/`.

Measured: the shipped binary embeds exactly two things - the eBPF
ELF object and the pinned maintainer GPG fingerprint
(`assets/gpg/pinned-maintainer-fpr.txt`, compiled into the sig
surface). The BPF object is not an opaque blob: `ebpf-prebuilt/
manifest.toml` pins its blake3 digest and the blake3 digest of the
exact `ebpf/` source tree it was built from, plus the toolchain and
builder identity; `build/prebuilt.rs` verifies the digest before
embedding, the commit gate enforces the pins, and exactly one
script (`scripts/dev/regenerate-ebpf-prebuilt.sh`) may write it.
The other binary-looking repo files (corpus BTF blobs, brand
images) carry their own hash manifests and are never compiled into
the binary.

### 10. Raw crypto receive addresses

Sweep: the address-shape regexes for Bitcoin (`bc1…`, base58), Ethereum
(`0x` + 40 hex), Solana, and Monero across all 456 tracked files.

Measured: zero live receive addresses. Every regex hit is a
coincidental hexadecimal checksum - commit-SHA action pins, image
digests, lockfile checksums, test fixtures' blake3 anchors. The
withdrawal is complete and documented: the README support section
carries the Ko-fi and Proton Mail routes, the "no public crypto
donation address" line, and the never-send warning; the same policy
shape lives in `docs/LICENSING_FAQ.md`, `COMMERCIAL_LICENSE.md`,
and the CHANGELOG entry. This verifies the night-business-1
landing from the audit side: the dangerous addresses are not merely
moved, they are gone.

## The one network surface, read line by line

`src/update/mod.rs` is the only file in the shipped surface that
reaches the network, and it runs only when the operator types
`zejtron --check-update` (`src/main.rs:72` dispatches it and
returns; nothing else in the tree calls `check_update` - there is
no startup fetch, no version ping riding other verbs). The verdict,
point by point:

1. Refuses root before any network I/O (`root_refusal`, euid 0 to
   a labeled error) - the fetch never rides root privileges.
2. curl resolves through fixed probes (`/usr/bin/curl`, `/bin/curl`,
   `/usr/local/bin/curl`) before the PATH fallback - a hostile PATH
   cannot substitute a fake curl whose verdict the user reads.
3. The request is one GET of the GitHub releases-latest API for
   this repository, time-boxed at 15 seconds, silent, with the
   GitHub API Accept header and a fixed User-Agent. No upload, no
   payload, no telemetry fields of any kind.
4. The response is parsed for exactly one field (`tag_name`), and
   that field is refused outright when it carries control
   characters - a hostile proxy cannot weaponize the terminal
   through the tag; the fail-closed refusal is the response to
   untrusted input, never a sanitized re-print.
5. No download, no install, no self-modification: the verdict is a
   terminal print (up to date / update available / current is
   newer). The operator fetches and verifies releases themselves
   per `docs/VERIFY_RELEASE.md`; the tool never touches its own
   binary.

## Findings the audit refuses to hide

**F-1 - the stealth fixture uses the rootkit primitive.**
`test-fixtures/pidhide/ebpf/src/main.rs:261` calls
`bpf_probe_write_user`. That helper is the classic kernel-to-user
write primitive, and this finding is named here so nobody
"discovers" it later: the fixture is the deliberate, documented
attack instrument (a getdents fentry program that hides a pid from
the `/proc` listing) whose only consumer is zejtron's own stealth
detection, detonated inside the CI kernel-floor micro-VM so a green
CI log is the public proof the detection is real. It is a separate
crate with its own manifest and toolchain, is neither a dependency
nor a build input of the root package, is absent from the
`Cargo.toml` include list (so the registry tarball never carries
it), and never ships in a release artifact. The product's shipped
surface measures zero kernel-write helpers.

**F-2 - chacha20 in the proofs lockfile.** `proofs/Cargo.lock`
carries `chacha20`. The proofs crate is the dev-only verification
package (property tests and the Kani totality theorems,
`docs/PROOFS.md`); chacha20 there is proptest's algorithmic RNG
foundation, not cryptography in the product. The runtime lockfile
carries no such entry - the runtime graph is `clap`, `aya`, `libc`,
exact-pinned, with an empty dev graph at the root manifest.

**F-3 - the bootstrap writes one line to `~/.profile`.**
`scripts/dev/bootstrap-ebpf.sh` appends a PATH export so the
nightly bpf-linker lands on the maintainer's login PATH. It is
maintainer tooling: it prints what it does, warns about fish/zsh,
and never runs inside the product. It is also the only write to a
user home file anywhere in the tree, and it lives outside the
shipped surface and outside every release artifact.

## The complete state-change inventory

Everything the released binary can change on a host, exhaustively:

1. Bytes on stdout and stderr - the product itself.
2. The opt-in eBPF pin estate under `/sys/fs/bpf/zejtron` -
   planted and removed by the attach/detach lanes, nothing outside
   that directory.
3. The self-verification scratch - a random-named temp directory,
   ownership-checked, removed on every exit path.
4. The process's own exit code.

Nothing else. No report files, no cache, no config, no journal
writes - the read-only claim in SECURITY.md's hardening posture is
literal, and the fs-write sweep above is its proof.

## Cross-referenced live proof

Static sweeps answer what the code does; the repo's verification
infrastructure answers what the binary really does. This record
cites rather than re-runs those lanes:

- `docs/REAL_USAGE_AUDIT.md` - the release binary driven end to
  end: every verb, every JSON lane strict-parsed, the degradation
  lanes below the eBPF floor, a 400-run stability loop.
- The CI battery (20 workflows) - the supermassive e2e against the
  real binary, the kernel-floor micro-VM detonation of the F-1
  fixture, CodeQL, cargo audit + cargo deny, miri, fuzz, the
  proofs package, the JSON contract and exit-code gates, the
  reproducible release lane, the docs spelling gate.
- `docs/VERIFY_RELEASE.md` - the third-party path to verify a
  release artifact (SHA-512 / BLAKE3 / SHAKE256 + GPG detached
  signature against the pinned fingerprint).
- The completeness adjudication is not re-argued here: the
  complete-works-not-gimmick verdict lives in
  `docs/MCLAREN-DEPTH-AUDIT-2026-11-27.md`, and
  `docs/NIGHT-ZEN-LTS-Z-AUDIT-2026-12-01.md` re-verified the
  hardening sweeps on this same day.

## Honest limitations

- A static audit of one tree at one commit, with deep reads of
  every hit that mattered. It is not formal verification; the
  formal instruments are cited above, not re-derived here.
- Supply-chain verdicts are out of scope for this record by owner
  policy; the dependency ledger, the exact-pin law, the deny.toml
  bans, and the weekly lockfile audit own that surface.
- The prebuilt object's trust chain is exactly as strong as its
  pins (the manifest verification, the commit gate). A reader who
  needs to trust the object bytes themselves builds from the
  `ebpf/` source tree with the regenerate script and compares the
  digests.
- Maintainer scripts are read as infrastructure, not as the
  product; a compromised maintainer machine is a different threat
  class than malicious product code, and no static audit of the
  product can answer it - the reproducible release lane and the
  third-party verification path are the answer there.

## Verdict

At commit `de3332820bfbb6e6680887e4a2cd1f00d1f9237a`, zejtron
contains no malware, no spyware, no ransomware, no backdoor, no
telemetry beyond the one opt-in, root-refused, metadata-only update
check, no persistence, no kernel-write capability, no
self-elevation, and no hidden payloads. The three findings a
skeptical sweep would raise - the stealth fixture, the proofs-graph
RNG crate, the bootstrap PATH write - are all dev-side instruments,
none of them ships, and each is named above with its consumer and
boundary. The product does what its docs claim and nothing more.
The trust case is made from evidence any reader can re-run, not
from adjectives.

## Reproduction appendix

Every claim above re-verifies with these commands against the
audited tree:

```
git clone --depth=1 --single-branch --no-tags \
  https://github.com/oxyzenQ-systems/zejtron && cd zejtron
git rev-parse HEAD

# 1. Network egress in the shipped surface
#    (expect: the update check's call sites, the Ipv4Addr import, nothing else)
rg -n 'TcpStream|TcpListener|UdpSocket|to_socket_addrs|reqwest|ureq|wget' \
  src/ ebpf/ build/ build.rs

# 2. External process execution (expect: the evidence queries + build tooling)
rg -n 'Command::new' src/ ebpf/ build/ build.rs

# 3. Filesystem writes at runtime
#    (expect: the verify scratch and the pin estate; build/ hits are compile-time)
rg -n 'fs::write|File::create|OpenOptions|remove_file|remove_dir' src/

# 4. Kernel-write primitives in the product (expect: no matches)
rg -n 'bpf_probe_write_user|bpf_redirect|skb_store_bytes|bpf_kallsyms' \
  src/ ebpf/ build/ build.rs

# 5. Privilege primitives (expect: refusal guards and operator hints only)
rg -n 'setuid|seteuid|pkexec|ptrace' src/ ebpf/ build/ build.rs

# 6. Malware primitives in the product (expect: no matches)
rg -n 'encrypt|decrypt|stratum|randomx|xmrig|ransom' src/ ebpf/ build/ build.rs

# 7. Embedded payloads (expect: the BPF object, the pinned fingerprint)
rg -n 'include_bytes!|include_str!' src/ build/ build.rs ebpf/

# 8. The network surface's guard chain (root refusal, fixed curl probes,
#    the 15-second cap, the fail-closed tag)
sed -n '98,190p' src/update/mod.rs

# 9. Prebuilt object provenance (blake3 pins, toolchain, builder identity)
cat ebpf-prebuilt/manifest.toml

# 10. The runtime dependency graph (expect: clap, aya, libc, exact pins)
rg -n '^clap|^aya|^libc' Cargo.toml
```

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
