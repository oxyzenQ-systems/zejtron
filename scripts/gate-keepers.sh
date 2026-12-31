#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
# OS: Linux only — zejtron is a Linux introspection tool.
#
# Pre-commit gatekeeper script for zejtron (the sibling's wholesale
# gate, ported to zejtron's section set).
# Runs all non-code linters/checks before allowing a commit.
#
# Usage:
#   ./scripts/gate-keepers.sh           # Run all checks
#   ./scripts/gate-keepers.sh --fix-all # Run with auto-fix where possible
#
# Checks performed (exclude Rust core code - use `cargo clippy` via
# ./scripts/build.sh check-all for that):
#    0.  Pre-commit hook self-install (core.hooksPath=.githooks,
#        repo-local - the sibling's NIGHT-dinner-1 lineage) + the
#        commit-msg trailer gate's fixture matrix
#        (scripts/gates/check-commit-trailers.sh --self-test)
#    1.  Shell scripts (strict quad):
#         1a. bash -n   - syntax check (fast fail-fast pre-filter)
#         1b. shellcheck - static analysis (default rule set)
#         1c. shfmt -d  - canonical formatting (tabs, function braces
#             on own line, case branches expanded); --fix-all runs
#             `shfmt -w` to auto-canonicalize
#         1d. source resolution - every `source`/`.` target exists
#             (the literal path, not the directive)
#    2.  yamllint on .github YAML (repo .yamllint config)
#    3.  actionlint on .github/workflows/*.yml
#    4.  TOML syntax validation (python3 tomllib)
#    5.  codespell on all text files (repo .codespellrc)
#    6.  SPDX license header check (scripts/gates/check-headers.sh -
#        both house forms across rs/sh/toml/yml/md; untracked files
#        included so new files fail BEFORE commit)
#    7.  File permission guard (owner rule - git-tracked files 644,
#        tracked executables and directories 755, shebang parity;
#        scripts/gates/check-permissions.sh, --fix-all chmods)
#    8.  Emoji sweep (owner rule - no emoji-class codepoints in ANY
#        tracked text file; fail blocks, strict detector, exit 1 on
#        hits)
#    9.  Rust source LOC cap (scripts/gates/check-loc.sh - hard limit
#        600 lines, tree-wide by file type; night-improve-18 retired
#        the tracked-debt list whole - over the cap FAILS, the
#        no-mercy law, split a pure move with gates green in between)
#   10.  Rust toolchain version sync (scripts/gates/check-rust-version-sync.sh -
#        rust-toolchain.toml pin == Cargo.toml MSRV == workflow
#        RUST_VERSION pins)
#   11.  Language discipline (scripts/gates/check-language.sh:
#        non-Latin scripts outside NON_LATIN_FIXTURE-marked coverage
#        files plus an Indonesian vocabulary detector; the repo is
#        English-only, the sibling of the emoji sweep for everything
#        that sweep cannot see)
#   12.  Scripts LOC cap (scripts/gates/check-scripts-loc.sh, hard
#        limit 1000 lines for every .sh/.py under scripts/; the
#        scripts twin of section 9)
#   13.  Version-string anti-pattern guard
#        (scripts/gates/check-version-anti-patterns.sh: no test may
#        assert that Cargo.toml contains its own version string - the
#        tautology that once broke CI on every bump)
#   13b. Version family sync (scripts/gates/check-version-family-sync.sh,
#        night-cafe-mclaren-1: every versioned Cargo.toml in the
#        tracked-or-uncommitted tree, wherever it lives, and every
#        [[package]] entry a walked Cargo.lock holds for a detected
#        crate must carry the root manifest's version - the root
#        crate, every zejtron-* family crate, and the fixture/sibling
#        crates beside them; a drifted sibling fails at push time with
#        the heal recipe (./scripts/dev/version-to.sh), never inside a
#        release. The family is DETECTED from the root [package] name,
#        never listed)
#   14.  Release parity (scripts/gates/check-release-parity.sh: the
#        two arch-baseline platforms' -C codegen tokens in
#        .cargo/config.toml's pro-linux-amd64-* aliases must equal the
#        release matrix's rustflags, so a local alias build reproduces
#        the release optimization tier bit-for-bit; a one-file edit
#        can no longer silently break that contract)
#
#   15.  Family name case (scripts/gates/check-name-case.py: both
#        family names - the sibling zylaxion and this project's own
#        zejtron - are lowercase in every context, docs/BRANDING.md
#        section 7 - every tracked file and path scanned, nothing
#        excluded; a mixed-case form of either name fails the gate)
#
#   16.  Prebuilt pin parity (scripts/dev/regenerate-ebpf-prebuilt.sh
#        --check, the push-time CI seat of the commit gate's prebuilt
#        verdict: the ebpf/ tree pin, the staged object's blake3 and
#        size, the toolchain pin, and the version mirror must all
#        agree on the pushed tree. The build-time arm auto-heals a
#        stale lane for every local cargo build - right for the
#        developer, wrong as the only CI mirror, because a heal
#        inside the runner leaves the pushed lane stale and the run
#        green; this section turns that state red. Skips with a
#        warning when b3sum is absent (the wholesale contract); the
#        Gate-keepers CI lane installs the pinned tool, so the seat
#        never sleeps in CI)
#
#   17.  actions-pin freshness (scripts/gates/check-actions-pins.sh
#        --strict, the push-time CI seat of the commit hook's
#        advisory actions-pin report: a KNOWN-stale pin - tag or SHA,
#        a verdict upstream itself answered, with the runner's
#        GITHUB_TOKEN lifting the API quota - turns the push red.
#        Every skip reason stays a skip in every seat: offline,
#        quota low, branch pins, and SHA pins without a version-
#        comment token never block. Skips
#        with a warning when curl is absent locally (the wholesale
#        contract); CI always has it)
#
#   18.  Fuzz include law (scripts/gates/check-fuzz-includes.sh: a
#        source the fuzz harness path-includes stays crate-import-
#        free - the local seat of the fuzz CI lane's law)
#
#   19.  Documentation disclaimer (scripts/gates/inject-disclaimer.sh:
#        every living .md carries the stale-data disclaimer as its
#        bottom block - a block hand-pasted mid-file or under a
#        header is relocated, the sibling's legacy ZELYNIC marker is
#        migrated, CHANGELOG.md and docs/archive/ stay frozen;
#        --fix-all normalizes, the plain run verifies placement)
#
#   20.  Dependency bans (scripts/gates/check-dep-bans.sh: the banned
#        crates - chrono/iana-time-zone/time and the serde family -
#        must not exist in ANY tracked Cargo.lock; CI's cargo deny
#        never sees the detached ebpf workspace, this tool-free lock
#        read does, with the documented upstream aya-build probe
#        carve-out shape-guarded)
#
#   21.  Package size cap (scripts/gates/check-package-size.sh: the
#        registry tarball's real byte count against crates.io's
#        documented 10485760-byte upload cap - the 413 Payload Too
#        Large class, night-cafe-mclaren-5: the sibling publish died
#        at the registry with an ~11.25 MiB tarball after every other
#        lane said green. The gate refuses dirty trees and names the
#        five largest members; cargo-absent machines skip with the
#        wholesale warning, the CI seat installs the pinned
#        toolchain)
#
#   22.  Evidence hashes (scripts/gates/check-evidence-hashes.sh: the
#        asset-governance standard's enforcement seat - the IP-EVIDENCE
#        provenance record verifies under its three hash lanes
#        (BLAKE3, SHA-512, SHAKE256 at a 64-byte output), the
#        frozen master stays byte-identical to the active asset, and
#        the assets signature protocol holds (every digest in
#        assets/signature.b3sum verifies, the signature doc's block
#        equals the sidecar byte for byte - night-cybermaster-22).
#        b3sum- or python3-absent machines skip with the wholesale
#        warning; the CI seat installs the pinned tool, so the freeze
#        is enforced on every push)
#   23.  Lane family filter tests (scripts/tests/lane-expiry-family-
#        test.sh: the never-linger law's synthetic queue shapes judge
#        the lane-expiry family predicate, the fail-closed age clock,
#        and the expiry-comment JSON)
#   24.  Tracked names (scripts/gates/check-tracked-names.sh: the
#        second wall behind .gitignore - no git-TRACKED file may
#        carry a secret name or a junk name, whatever path it took
#        into the index; pure git + python3, the section never skips)
#   25.  CI runtime caps (scripts/gates/check-timeout-caps.py: every
#        workflow job declares a timeout-minutes cap inside the
#        [10, 15] floor-and-ceiling window outside the exempt set,
#        and no test lane rides a schedule - docs/RULES.md "CI Runtime
#        Caps"; dependency-free python3, the section never skips)
#   26.  Python lint + format (ruff, the zyntralium reference's
#        section: ruff check + ruff format --check over every .py
#        under scripts/; rule set and line-length live in .ruff.toml,
#        an EXPLICIT select - pinned findings only; --fix-all runs
#        ruff check --fix and ruff format. The shebang/executable
#        parity section 7 already owns repo-wide is not repeated)
#   27.  Markdown lint (markdownlint-cli2 on every .md outside the
#        frozen records - CHANGELOG.md and docs/archive/ - the repo
#        .markdownlint.json contract: MD013 line-length off so the
#        prose-heavy docs breathe; the docs-tidying twin of the
#        yamllint lane, the zyntralium reference's 5b seat.
#        --fix-all runs the fixer and re-checks)
#   28.  rustfmt on ebpf/ (the pure-Rust eBPF crate, the reference's
#        own seat: `cd ebpf && cargo fmt --all -- --check`, the
#        crate resolving its own dated nightly - the one formatting
#        seat the root crate's `cargo fmt --all` never reaches)
#   29.  Secret-name consistency (scripts/gates/check-secret-names.sh:
#        the four-name secret inventory is canonical across workflows,
#        docs and scripts, the crates.io alias spellings are contained,
#        every managed secret is live in a workflow and documented in
#        docs/MAINTENANCE.md's inventory table - a rogue spelling is a
#        silent no-op, the reference's own gate ported)
#   30.  Docs index completeness (scripts/gates/check-docs-index.sh:
#        every tracked .md under docs/ - the index itself excepted -
#        carries a docs/README.md link row; coverage is this gate's
#        half of the truth, dead links stay the stale-reference
#        sweep's - the reference's check-audits-index recipe)
#   31.  README price echo (scripts/gates/check-readme-prices.sh: the
#        one-home law - every tier price lives in
#        COMMERCIAL_LICENSE.md and nowhere else; a tier figure,
#        current or retired, re-echoed into README.md reds the push -
#        the reference's night-master-hardening-1 gate ported)
#   32.  Test-tree discipline (the owner rule the reference holds as
#        NIGHT-hunt-17, zejtron's tree): every .rs test file lives
#        under the single top-level test/ tree - no Cargo tests/
#        autodiscovery directory (autotests = false keeps the old path
#        inert), no *_tests.rs or *_test.rs module files under src/,
#        every [[test]] target declared in Cargo.toml points under
#        test/; pure find/sed, the section never skips)
#
# Pre-commit hook: the first wholesale run on a clone self-installs
# .githooks/pre-commit (git config core.hooksPath=.githooks - repo-
# local, never --global), so every future commit on that clone
# executes scripts/gates/check-commit-gate.sh (the commit-time arm of
# the actions-pin health contract) even when this wholesale script is
# forgotten. The hook enforces the same lane contract at commit time
# that CI enforces at push time.
#
# Missing tools are skipped with a warning so the gate stays usable
# on minimal development machines; CI runs this script WHOLESALE
# (the gate-keepers.yml job, full tool set installed and pinned):
# every section executes on every push - no gate can rot silently
# behind a missing CI mirror step again.
#
# Exit codes:
#   0 = all checks passed
#   1 = one or more checks failed

set -euo pipefail

# One mktemp -d scratch instead of fixed /tmp/zj-* names
# (night-total-lts-2): no symlink planting on multi-user hosts, no
# crosstalk between concurrent gate runs, and the EXIT trap leaves
# nothing behind. build.sh's tmpdir contract, ported home.
SCRATCH="$(mktemp -d "${TMPDIR:-/tmp}/zejtron-gate.XXXXXX")"
trap 'rm -rf "${SCRATCH}"' EXIT

# ── Colors ─────────────────────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
NC='\033[0m'

FIX_ALL=false
if [[ "${1:-}" == "--fix-all" ]]; then
	FIX_ALL=true
elif [[ $# -gt 0 ]]; then
	echo "usage: ./scripts/gate-keepers.sh [--fix-all]" >&2
	exit 2
fi

PASS=0
FAIL=0
declare -a FAILED_SECTIONS=()

header() {
	echo ""
	echo "── $1 ──"
}

pass() {
	echo -e "${GREEN}PASS${NC}: $1"
	PASS=$((PASS + 1))
}

fail() {
	echo -e "${RED}FAIL${NC}: $1"
	FAIL=$((FAIL + 1))
	FAILED_SECTIONS+=("$1")
}

warn_skip() {
	echo -e "${YELLOW}SKIP${NC}: $1 (tool not installed)"
}

# ── 0. Pre-commit hook self-install ─────────────────────────────────────────
header "Pre-commit hook self-install"
CURRENT_HOOKS_PATH="$(git config core.hooksPath || true)"
if [ "${CURRENT_HOOKS_PATH}" != ".githooks" ]; then
	git config core.hooksPath .githooks
	echo "installed: git config core.hooksPath=.githooks (repo-local)"
	pass "pre-commit hook wired (was: '${CURRENT_HOOKS_PATH:-unset}')"
else
	pass "pre-commit hook already wired (core.hooksPath=.githooks)"
fi

# The commit-msg trailer gate rides the same hooks path (one hooks
# path, two gates): its fixture matrix runs here so a matrix that
# goes red fails the wholesale gate before any commit rides it -
# the same seat the zenictra section 0 carries.
if bash scripts/gates/check-commit-trailers.sh --self-test; then
	pass "commit-msg trailer gate - the fixture matrix is green"
else
	fail "commit-msg trailer gate - the fixture matrix is red"
fi

# ── 1. Shell quad ───────────────────────────────────────────────────────────
header "1. Shell scripts (strict quad)"
SHELL_FILES=$(find scripts .githooks -type f \( -name '*.sh' -o -name 'zejtron-qc.sh' \) 2>/dev/null | sort)
if [ -z "${SHELL_FILES}" ]; then
	# The pre-commit shim is extensionless and the qc runner rides the
	# root; the find covers both by name, so this arm only fires on a
	# tree that has neither - keep the quad honest instead of guessing.
	SHELL_FILES=""
fi

QUAD_FAIL=0

# 1a. bash -n (always available)
if [ -n "${SHELL_FILES}" ]; then
	while IFS= read -r f; do
		if ! bash -n "$f" 2>"${SCRATCH}/zj-bashn.err"; then
			echo "  bash -n: $f"
			cat "${SCRATCH}/zj-bashn.err"
			QUAD_FAIL=1
		fi
	done <<<"${SHELL_FILES}"
fi
if ! bash -n .githooks/pre-commit 2>"${SCRATCH}/zj-bashn.err"; then
	echo "  bash -n: .githooks/pre-commit"
	cat "${SCRATCH}/zj-bashn.err"
	QUAD_FAIL=1
fi
if ! bash -n .githooks/commit-msg 2>"${SCRATCH}/zj-bashn.err"; then
	echo "  bash -n: .githooks/commit-msg"
	cat "${SCRATCH}/zj-bashn.err"
	QUAD_FAIL=1
fi
[ "${QUAD_FAIL}" -eq 0 ] && pass "1a. bash -n syntax"

# 1b. shellcheck
if command -v shellcheck >/dev/null 2>&1; then
	QUAD_FAIL=0
	while IFS= read -r f; do
		if ! shellcheck "$f" >"${SCRATCH}/zj-sc.out" 2>&1; then
			echo "  shellcheck: $f"
			head -20 "${SCRATCH}/zj-sc.out"
			QUAD_FAIL=1
		fi
	done <<<"${SHELL_FILES}"
	if ! shellcheck .githooks/pre-commit >"${SCRATCH}/zj-sc.out" 2>&1; then
		echo "  shellcheck: .githooks/pre-commit"
		head -20 "${SCRATCH}/zj-sc.out"
		QUAD_FAIL=1
	fi
	if ! shellcheck .githooks/commit-msg >"${SCRATCH}/zj-sc.out" 2>&1; then
		echo "  shellcheck: .githooks/commit-msg"
		head -20 "${SCRATCH}/zj-sc.out"
		QUAD_FAIL=1
	fi
	if [ "${QUAD_FAIL}" -eq 0 ]; then
		pass "1b. shellcheck static analysis"
	else
		fail "1b. shellcheck static analysis"
	fi
else
	warn_skip "1b. shellcheck static analysis"
fi

# 1c. shfmt
if command -v shfmt >/dev/null 2>&1; then
	# Intentional word splitting: SHELL_FILES is the newline-separated
	# find list and shfmt consumes it as N separate file arguments -
	# quoting it would hand shfmt one newline-blob filename instead.
	if [ "${FIX_ALL}" = true ]; then
		# shellcheck disable=SC2086
		shfmt -w ${SHELL_FILES} .githooks/pre-commit .githooks/commit-msg
	fi
	# shellcheck disable=SC2086
	if shfmt -d ${SHELL_FILES} .githooks/pre-commit .githooks/commit-msg >"${SCRATCH}/zj-shfmt.out" 2>&1; then
		pass "1c. shfmt canonical formatting"
	else
		echo "  shfmt diff (run ./scripts/gate-keepers.sh --fix-all to auto-fix):"
		head -20 "${SCRATCH}/zj-shfmt.out"
		fail "1c. shfmt canonical formatting"
	fi
else
	warn_skip "1c. shfmt canonical formatting"
fi

# 1d. source resolution (the sibling's NIGHT-blade-14 fail-closed
# translator): resolve every `source X` / `. X` line the way bash
# would. Two repo idioms are recognized - the cd/pwd idiom anchored
# at BASH_SOURCE[0], and a plain path relative to the sourcing
# script's own directory; any other shape fails loudly, and a new
# idiom must extend this translator (fail-closed, never fail-open).
QUAD_FAIL=0
SRC_RE='^[[:space:]]*(source|\.)[[:space:]]+"\$\(cd[[:space:]]+"\$\(dirname[[:space:]]+"\$\{BASH_SOURCE\[0\]\}"\)((/\.\.)+)?"[[:space:]]+&&[[:space:]]+pwd\)/([^"]+)"$'
SRC_PLAIN='^[[:space:]]*(source|\.)[[:space:]]+([^"$][^[:space:]]*)[[:space:]]*$'
for f in ${SHELL_FILES} .githooks/pre-commit .githooks/commit-msg; do
	fdir="$(dirname "$f")"
	while IFS= read -r line; do
		if [[ $line =~ $SRC_RE ]]; then
			climb="${BASH_REMATCH[2]}"
			target="${BASH_REMATCH[4]}"
			if [ ! -e "$fdir$climb/$target" ]; then
				echo "  source resolution: $f: target missing: $line"
				QUAD_FAIL=1
			fi
		elif [[ $line =~ $SRC_PLAIN ]]; then
			rel="${BASH_REMATCH[2]}"
			if [ ! -e "$fdir/$rel" ]; then
				echo "  source resolution: $f: target missing: $line"
				QUAD_FAIL=1
			fi
		else
			echo "  source resolution: $f: unsupported idiom (extend the 1d translator): $line"
			QUAD_FAIL=1
		fi
	done < <(grep -E '^[[:space:]]*(source|\.)[[:space:]]' "$f" 2>/dev/null || true)
done
if [ "${QUAD_FAIL}" -eq 0 ]; then
	pass "1d. source resolution"
else
	fail "1d. source resolution"
fi

# ── 2. yamllint ─────────────────────────────────────────────────────────────
header "2. yamllint (.github YAML)"
if command -v yamllint >/dev/null 2>&1; then
	if yamllint .github/ >"${SCRATCH}/zj-yaml.out" 2>&1; then
		pass "yamllint"
	else
		head -20 "${SCRATCH}/zj-yaml.out"
		fail "yamllint"
	fi
else
	warn_skip "yamllint"
fi

# ── 3. actionlint ───────────────────────────────────────────────────────────
header "3. actionlint (workflows)"
if command -v actionlint >/dev/null 2>&1; then
	if actionlint -color >"${SCRATCH}/zj-al.out" 2>&1; then
		pass "actionlint"
	else
		head -30 "${SCRATCH}/zj-al.out"
		fail "actionlint"
	fi
else
	warn_skip "actionlint"
fi

# ── 4. TOML syntax ──────────────────────────────────────────────────────────
header "4. TOML syntax (python3 tomllib)"
TOML_FAIL=0
while IFS= read -r f; do
	# The TOML path rides argv, never a quoted interpolation
	# (night-total-lts-2): a filename is data, not code - a crafted
	# name broke out of the single-quoted -c string and ran Python.
	if ! python3 -c 'import sys, tomllib; tomllib.load(open(sys.argv[1], "rb"))' "$f" 2>"${SCRATCH}/zj-toml.err"; then
		echo "  invalid TOML: $f"
		head -3 "${SCRATCH}/zj-toml.err"
		TOML_FAIL=1
	fi
done < <(git ls-files --cached --others --exclude-standard -- '*.toml' 2>/dev/null)
if [ "${TOML_FAIL}" -eq 0 ]; then
	pass "TOML syntax"
else
	fail "TOML syntax"
fi

# ── 5. codespell ────────────────────────────────────────────────────────────
header "5. codespell"
if command -v codespell >/dev/null 2>&1; then
	if codespell --config .codespellrc . >"${SCRATCH}/zj-cs.out" 2>&1; then
		pass "codespell"
	else
		head -20 "${SCRATCH}/zj-cs.out"
		fail "codespell"
	fi
else
	warn_skip "codespell"
fi

# ── 6. SPDX headers ─────────────────────────────────────────────────────────
header "6. SPDX license headers"
if bash scripts/gates/check-headers.sh; then
	pass "6. SPDX headers"
else
	fail "6. SPDX headers"
fi

# ── 7. Permissions ──────────────────────────────────────────────────────────
header "7. File permission guard"
if [ "${FIX_ALL}" = true ]; then
	bash scripts/gates/check-permissions.sh --fix || true
fi
if bash scripts/gates/check-permissions.sh; then
	pass "7. permissions (644/755/shebang parity)"
else
	fail "7. permissions (644/755/shebang parity)"
fi

# ── 8. Emoji sweep ──────────────────────────────────────────────────────────
header "8. Emoji Sweep (repo-wide)"
if command -v python3 >/dev/null 2>&1; then
	EMOJI_RC=0
	python3 - <<'PYEOF' || EMOJI_RC=1
import os
import sys

RANGES = (
    (0x1F000, 0x1FFFF),  # astral emoji (incl. regional indicator flags)
    (0x2600, 0x27BF),   # Miscellaneous Symbols .. Dingbats
    (0x2300, 0x23FF),   # Misc Technical (clocks, media controls, key caps)
    (0x2B00, 0x2BFF),   # Misc Symbols and Arrows (stars, thick arrows)
    (0xFE0F, 0xFE0F),   # Variation Selector-16 (emoji presentation)
    (0xFE0E, 0xFE0E),   # Variation Selector-15 (text presentation)
    (0x200D, 0x200D),   # Zero-Width Joiner (emoji composition)
)


def is_emoji(cp):
    return any(lo <= cp <= hi for lo, hi in RANGES)


SKIP_DIRS = {".git", "target", "assets", "node_modules", "__pycache__"}
# CHANGELOG.md self-references the era's version strings by design;
# the era archive file moved under docs/archive/ (SKIP_PREFIXES), so
# the bare-name entry for it is gone (night-zen-lts-2).
SKIP_FILES = {"CHANGELOG.md"}
SKIP_PREFIXES = ("docs/archive/",)

findings = 0
checked = 0
for root, dirnames, filenames in os.walk("."):
    dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
    for name in sorted(filenames):
        path = os.path.join(root, name)
        if name in SKIP_FILES or any(path.startswith(p) for p in SKIP_PREFIXES):
            continue
        try:
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
        except (UnicodeDecodeError, OSError):
            continue  # binary - the logo assets and lockfiles ride here
        checked += 1
        for lineno, line in enumerate(text.splitlines(), 1):
            hits = [ch for ch in line if is_emoji(ord(ch))]
            if hits:
                findings += 1
                print("  emoji %s:%d: %s" % (path, lineno, line.strip()[:70]))

print("emoji sweep: %d text file(s) checked, %d finding(s)" % (checked, findings))
sys.exit(1 if findings else 0)
PYEOF
	if [ "${EMOJI_RC}" -eq 0 ]; then
		pass "8. emoji sweep"
	else
		fail "8. emoji sweep"
	fi
else
	warn_skip "8. emoji sweep (python3 not installed)"
fi

# ── 9. Rust source LOC cap ──────────────────────────────────────────────────
header "9. Rust source LOC cap (600, tree-wide)"
if bash scripts/gates/check-loc.sh; then
	pass "9. .rs LOC cap"
else
	fail "9. .rs LOC cap"
fi

# ── 10. Rust toolchain version sync ─────────────────────────────────────────
header "10. Rust toolchain version sync"
if bash scripts/gates/check-rust-version-sync.sh; then
	pass "10. toolchain pin sync"
else
	fail "10. toolchain pin sync"
fi

# ── 11. Language discipline ─────────────────────────────────────────────────
header "11. Language discipline (English-only)"
if bash scripts/gates/check-language.sh; then
	pass "11. language discipline"
else
	fail "11. language discipline"
fi

# ── 12. Scripts LOC cap ─────────────────────────────────────────────────────
header "12. Scripts LOC cap (1000, scripts/ tree)"
if bash scripts/gates/check-scripts-loc.sh; then
	pass "12. scripts LOC cap"
else
	fail "12. scripts LOC cap"
fi

# ── 13. Version anti-patterns ───────────────────────────────────────────────
header "13. Version-string anti-pattern guard"
if bash scripts/gates/check-version-anti-patterns.sh; then
	pass "13. version anti-patterns"
else
	fail "13. version anti-patterns"
fi

# ── 13b. Version family sync (night-cafe-mclaren-1) ───────────────────────────────────────
header "13b. Version family sync (every versioned manifest + lock entry at the root version)"
# The release lane's parity tripwire holds the ROOT Cargo.toml to the
# tag; this gate holds the whole DETECTED crate estate to the root -
# every versioned manifest and every riding [[package]] entry in
# every walked lock, wherever it lives (zejtron's superset law: the
# fixture pair rides too). A drifted sibling fails at push time with
# the heal recipe, never inside a release.
if bash scripts/gates/check-version-family-sync.sh; then
	pass "13b. version family sync"
else
	fail "13b. version family sync (heal with ./scripts/dev/version-to.sh)"
fi

# ── 14. Release parity ──────────────────────────────────────────────────────
header "14. Release parity (alias == matrix rustflags)"
if bash scripts/gates/check-release-parity.sh; then
	pass "14. release parity"
else
	fail "14. release parity"
fi

# ── 15. Family name case ────────────────────────────────────────────────
header "15. Family name case (zylaxion + zejtron lowercase law)"
if python3 scripts/gates/check-name-case.py; then
	pass "15. name case"
else
	fail "15. name case"
fi

# ── 16. Prebuilt pin parity ────────────────────────────────────────────────
header "16. Prebuilt pin parity (ebpf-prebuilt vs the ebpf/ tree)"
# The push-time seat of the commit gate's prebuilt verdict. The
# build-time arm (build/ebpf.rs) auto-heals a stale lane for every
# local cargo build, which is right for the developer but wrong as
# the only CI mirror: a heal inside the runner leaves the pushed
# manifest stale and the run green. The one writer's read-only
# --check verdict is fail-closed here, so a stale tree pin, a
# tampered staged object, or a broken version mirror turns the push
# red instead of silently self-repairing on the runner. A
# present-but-wrong-version b3sum fails through the script's own
# version probe - a finding, not a skip.
if command -v b3sum >/dev/null 2>&1; then
	if bash scripts/dev/regenerate-ebpf-prebuilt.sh --check; then
		pass "16. prebuilt pin parity"
	else
		fail "16. prebuilt pin parity"
	fi
else
	warn_skip "16. prebuilt pin parity (b3sum not installed)"
fi

# ── 17. actions-pin freshness ──────────────────────────────────────
header "17. actions-pin freshness (the KNOWN-stale verdict, fail-closed)"
# The push-time strict seat of the commit hook's advisory actions-pin
# report (check-commit-gate.sh section 3). The hook never blocks a
# commit on a remote fact - pin freshness needs the network and
# GitHub's answer right now, and a gate that blocks on facts it
# cannot reach is a dishonest gate. CI is the opposite seat: the
# network is there and the GITHUB_TOKEN is native, so the strict
# verdict runs here and a KNOWN-stale pin - tag or SHA - turns the
# push red. Every skip reason stays a skip (offline, quota low,
# branch pins, SHA pins without a version-comment token), so an
# offline local run passes honestly and the commit hook keeps its
# advisory shape everywhere.
if command -v curl >/dev/null 2>&1; then
	if bash scripts/gates/check-actions-pins.sh --strict; then
		pass "17. actions-pin freshness"
	else
		fail "17. actions-pin freshness"
	fi
else
	warn_skip "17. actions-pin freshness (curl not installed)"
fi

# ── 18. Fuzz include law ────────────────────────────────────────────────────
header "18. fuzz include law (path-included sources stay crate-import-free)"
# The fuzz harness path-includes the parser sources and compiles them
# standalone (fuzz/Cargo.toml): one `crate::` path in an included
# file reds the cargo fuzz CI lane in seconds while every other gate
# stays green - the exact failure that followed night-hunter-4, when
# the diagnostic trace moved into btf.rs. This is the local seat of
# the law the fuzz CI enforces the hard way.
if bash scripts/gates/check-fuzz-includes.sh; then
	pass "18. fuzz include law"
else
	fail "18. fuzz include law"
fi

# ── 19. Documentation disclaimer ────────────────────────────────────
header "19. Documentation disclaimer (bottom-of-file placement)"
# Every living .md file carries the stale-data disclaimer as its
# bottom block (night-dragon-2S). Marker presence was never the
# verdict - a block hand-pasted mid-file or under a header stayed
# there forever (the exact defect the owner flagged: QA.md line 11,
# DEPENDENCY_AUDIT.md line 19, DOC_AUDIT.md line 18). The injector
# reads PLACEMENT: a misplaced block is stripped and re-appended as
# the file's final block, the sibling's legacy ZELYNIC marker
# migrates to the house marker, and CHANGELOG.md / docs/archive/
# stay frozen. --fix-all normalizes; the plain run verifies and
# points at the one-command fix.
if [ "${FIX_ALL}" = true ]; then
	if bash scripts/gates/inject-disclaimer.sh; then
		pass "19. documentation disclaimer (normalized)"
	else
		fail "19. documentation disclaimer (auto-fix failed)"
	fi
else
	if bash scripts/gates/inject-disclaimer.sh --check; then
		pass "19. documentation disclaimer"
	else
		fail "19. documentation disclaimer (run: bash scripts/gates/inject-disclaimer.sh)"
	fi
fi

# ── 20. Dependency bans ────────────────────────────────────────────────────
header "20. Dependency bans (every tracked Cargo.lock)"
if bash scripts/gates/check-dep-bans.sh; then
	pass "20. dependency bans"
else
	fail "20. dependency bans"
fi

# ── 21. Package size cap ────────────────────────────────────────────────────
header "21. Package size cap (the registry tarball vs the crates.io upload cap)"
# The push-time seat of the 413 Payload Too Large class
# (night-cafe-mclaren-5): the sibling publish reached crates.io with
# an ~11.25 MiB tarball and died there after every other lane said
# green. The gate builds the real cargo package artifact and measures
# it against the registry's documented cap, so a heavyweight that
# walks past the include allowlist fails here in seconds. The tool
# contract stays honest on both sides: a machine without cargo skips
# with a warning (the wholesale contract), while the CI seat installs
# the pinned toolchain so the seat never sleeps on a push.
if command -v cargo >/dev/null 2>&1; then
	if bash scripts/gates/check-package-size.sh; then
		pass "21. package size cap"
	else
		fail "21. package size cap"
	fi
else
	warn_skip "21. package size cap (cargo not installed)"
fi

# ── 22. Evidence hashes ─────────────────────────────────────────────────────
header "22. Evidence hashes (IP-EVIDENCE triple-hash + master immutability)"
# The asset-governance standard's enforcement seat
# (docs/MASTER-ASSET-GOVERNANCE.md): three independent hash lanes over
# the provenance record, plus the byte-identity of the frozen master
# with its active copy. One recipe writes the manifests
# (scripts/dev/generate-evidence-manifests.sh), so a hand-edited
# manifest or an edited master byte fails here before it can reach
# main. The skip contract matches the wholesale rule: b3sum or python3
# absent locally warns and skips, the CI seat installs the pinned tool
# so the lane never sleeps on a push.
if command -v b3sum >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; then
	if bash scripts/gates/check-evidence-hashes.sh; then
		pass "22. evidence hashes"
	else
		fail "22. evidence hashes"
	fi
else
	warn_skip "22. evidence hashes (b3sum or python3 not installed)"
fi

# ── 23. Lane family filter tests ────────────────────────────────────────────
header "23. Lane Family Filter Tests (lane-expiry-family-test.sh)"
# The never-linger law's proof battery (night-master-infra-1): the
# synthetic queue shapes judge the exact family predicate
# (scripts/ci/lane-expiry.sh carries), the exact fail-closed age
# clock, and the expiry-comment JSON construction - so the filter the
# daily janitor and the weekly queue-reset ride can never drift from
# its battery silently.
if bash scripts/tests/lane-expiry-family-test.sh 2>&1; then
	pass "23. the lane-expiry family predicate, age clock, and comment JSON hold"
else
	fail "lane family filter tests" "bash scripts/tests/lane-expiry-family-test.sh failed - the never-linger law's filter drifted from its proof battery"
fi

# ── 24. Tracked names (the .gitignore second wall) ─────────────────────────
header "Tracked names (check-tracked-names.sh)"
# night-cybermaster-14: the reference's second wall behind .gitignore -
# no git-TRACKED file may carry a secret name or a junk name. .gitignore
# stops a careless `git add`; this seat stops the path around it
# (`git add -f`, a rename, a tool writing into the tree) by failing the
# wholesale run on the tracked path itself, by name. Pure git + python3
# - no tool to install, so the section never skips.
if bash scripts/gates/check-tracked-names.sh; then
	pass "24. tracked names"
else
	fail "24. tracked names" "a secret or junk name is tracked (scripts/gates/check-tracked-names.sh) - git rm --cached it; the .gitignore wall then owns it"
fi

# ── 25. CI runtime caps (the night-fly-1 law) ───────────────────────────────
header "CI runtime caps (check-timeout-caps.py)"
# night-cybermaster-15: the zyntralium reference's gate, ported - three
# laws, one gate: every job declares a cap, the cap sits inside the
# floor-and-ceiling window outside the exempt set, and no test lane
# rides a schedule (docs/RULES.md "CI Runtime Caps" is the rule's
# home). Dependency-free python3 - the section never skips.
if python3 scripts/gates/check-timeout-caps.py; then
	pass "25. CI runtime caps"
else
	fail "25. CI runtime caps" "a job's cap or a schedule violates docs/RULES.md's CI Runtime Caps law (the file:job list is above)"
fi

# ── 26. Python lint + format (ruff) ─────────────────────────────────────────
header "Python lint + format (ruff)"
# night-cybermaster-16: the scripts/ tree gets the lint+format gate the
# shell tree has had since the beginning (the zyntralium reference's
# own section). Rule set and line-length live in .ruff.toml - an
# EXPLICIT select, never ruff's implicit defaults (those expand
# between releases; this repo's tool philosophy is pinned versions
# with stable findings). The EXE001 shebang/executable parity section 7
# already owns repo-wide is deliberately not repeated here.
PY_FILES=$(find scripts -name '*.py' -not -path '*/target/*' 2>/dev/null)
if [ -n "$PY_FILES" ]; then
	if command -v ruff >/dev/null 2>&1; then
		RUFF_OK=0
		# shellcheck disable=SC2086 # word splitting is intentional for file list
		if ! ruff check ${PY_FILES} 2>&1; then
			if $FIX_ALL; then
				# shellcheck disable=SC2086 # word splitting is intentional for file list
				if ruff check --fix ${PY_FILES} 2>&1; then
					echo "ruff check: auto-fixed (review git diff)"
				else
					fail "26. ruff check" "unfixable python lint errors remain (fix manually)"
					RUFF_OK=1
				fi
			else
				fail "26. ruff check" "python lint errors found (auto-fixable via --fix-all)"
				RUFF_OK=1
			fi
		fi
		# shellcheck disable=SC2086 # word splitting is intentional for file list
		if $FIX_ALL; then
			ruff format ${PY_FILES} 2>&1 ||
				fail "26. ruff format" "ruff format refused the tree"
		elif ! ruff format --check ${PY_FILES} 2>&1; then
			fail "26. ruff format" "python files not formatted (auto-fixable via --fix-all)"
			RUFF_OK=1
		fi
		if [ "$RUFF_OK" -eq 0 ]; then
			pass "26. Python lint + format (ruff)"
		fi
	else
		warn_skip "26. Python lint + format (ruff not installed)"
	fi
else
	pass "26. Python lint + format (ruff: no .py files found)"
fi

# ── 27. Markdown lint (markdownlint-cli2, repo .markdownlint.json) ──────────
header "Markdown lint (markdownlint-cli2)"
# night-cybermaster-17: docs tidying - every .md outside the frozen
# records must pass the repo's markdownlint config (.markdownlint.json,
# MD013 line-length disabled so the prose-heavy docs breathe). The same
# shape yamllint carries for YAML and ruff carries for Python: one
# linter, one config, one gate. CHANGELOG.md and docs/archive/** are
# frozen history (the keepachangelog format's repeated headings and
# mixed list styles are the format's own shape, not lint debt). Skips
# with a warning when markdownlint-cli2 is not on PATH (local machines
# without node); CI installs it pinned (gate-keepers.yml).
MD_LINT_ARGS=(
	'**/*.md' '!CHANGELOG.md' '!docs/archive/**'
	'!target/**' '!ebpf/target/**' '!node_modules/**'
)
if command -v markdownlint-cli2 >/dev/null 2>&1; then
	MD_OK=0
	if $FIX_ALL; then
		markdownlint-cli2 --fix "${MD_LINT_ARGS[@]}" 2>&1 || MD_OK=1
	fi
	# The plain run is also the re-check after a fix: an auto-fix may
	# not resolve everything.
	markdownlint-cli2 "${MD_LINT_ARGS[@]}" 2>&1 || MD_OK=1
	if [ "$MD_OK" -eq 0 ]; then
		pass "27. Markdown lint (markdownlint-cli2)"
	else
		fail "27. Markdown lint" "markdown issues found (run ./scripts/gate-keepers.sh --fix-all to auto-fix where possible)"
	fi
else
	warn_skip "27. Markdown lint (markdownlint-cli2 not installed - npm install -g markdownlint-cli2)"
fi

# ── 28. rustfmt on ebpf/ (CI parity) ────────────────────────────────────────
header "rustfmt (ebpf/ crate, CI parity)"
# night-cybermaster-18: the pure-Rust eBPF crate is its own crate on
# its own dated nightly - the root's `cargo fmt --all` never reaches
# it, and the tree had no seat for it anywhere: the reference's exact
# CI command found five files drifted. An ebpf/ reformat moves the
# prebuilt manifest's tree pin (the commit gate's prebuilt verdict
# enforces the regeneration).
# The toolchain must EXIST before the verdict is rendered (the
# reference's NIGHT-blade-18 lesson, re-learned on this seat's first CI
# run, night-cybermaster-20): the crate resolves its OWN dated nightly
# from ebpf/rust-toolchain.toml, and a host without it must hear a named
# skip - never a false "needs formatting". CI installs the pin
# (gate-keepers.yml), so the seat never sleeps there.
EBPF_PIN="$(awk -F'"' '/^channel/{print $2; exit}' ebpf/rust-toolchain.toml 2>/dev/null || true)"
if [ ! -d ebpf ]; then
	warn_skip "28. rustfmt (ebpf/): no ebpf/ directory"
elif ! command -v cargo >/dev/null 2>&1; then
	warn_skip "28. rustfmt (ebpf/): cargo not on PATH - the tree cannot be checked from here"
elif [ -z "$EBPF_PIN" ] || ! rustup toolchain list 2>/dev/null | grep -q "^${EBPF_PIN}-"; then
	warn_skip "28. rustfmt (ebpf/): the crate's dated nightly '${EBPF_PIN:-unreadable}' is not installed (./scripts/dev/bootstrap-ebpf.sh installs it)"
elif (cd ebpf && cargo fmt --all -- --check) >/dev/null 2>&1; then
	pass "28. rustfmt (ebpf/ crate, the exact CI command)"
elif $FIX_ALL && (cd ebpf && cargo fmt --all); then
	pass "28. rustfmt (ebpf/ crate, reformatted - regenerate the prebuilt manifest)"
else
	fail "28. rustfmt (ebpf/)" "the ebpf/ crate needs formatting (run: cd ebpf && cargo fmt --all, then ./scripts/dev/regenerate-ebpf-prebuilt.sh)"
fi

# ── 29. Secret-name consistency ────────────────────────────────────────────
header "Secret-Name Consistency (check-secret-names.sh)"
# night-cybermaster-19: the reference's gate, ported - the four-secret
# inventory is canonical repo-wide, the crates.io alias spellings are
# contained, every managed secret is live in a workflow, and
# docs/MAINTENANCE.md's inventory table documents each one. A renamed
# or rogue secret fails the push instead of shipping an unauthenticated
# publish or an unsigned release.
if bash scripts/gates/check-secret-names.sh 2>&1; then
	pass "29. secret-name consistency"
else
	fail "29. secret-name consistency" "secret-name drift (a secrets.<name> reference outside the canonical inventory, a stale alias, a dead secret, or the inventory table out of sync)"
fi

# ── 30. Docs index completeness ────────────────────────────────────────────
header "Docs Index Completeness (check-docs-index.sh)"
# night-cybermaster-21: the map must cover the directory it maps. A
# stale-reference sweep checks that docs/README.md's links RESOLVE;
# this seat checks that every tracked doc has a row at all - the
# instrument that sees the other half of the lie. Pure git + python3,
# the section never skips.
if bash scripts/gates/check-docs-index.sh 2>&1; then
	pass "30. docs index completeness"
else
	fail "30. docs index completeness" "tracked doc(s) without a docs/README.md row (add the rows - the institutional memory must stay mappable)"
fi

# ── 31. README price echo (the one-home law) ───────────────────────────────
header "README Price Echo (check-readme-prices.sh)"
# night-cybermaster-23: every tier price lives in COMMERCIAL_LICENSE.md
# and nowhere else; the README keeps the pointer, the license keeps the
# figures (a prose file with a drift disclaimer is where a price goes
# stale on the next move). A tier figure - current or retired -
# re-echoed into README.md reds the push. Pure grep, the section never
# skips.
if bash scripts/gates/check-readme-prices.sh 2>&1; then
	pass "31. README price echo"
else
	fail "31. README price echo" "a tier price is echoed into README.md - move the figure's story to the pointer, keep the number in COMMERCIAL_LICENSE.md"
fi

# ── 32. Test-tree discipline ───────────────────────────────────────────────
header "Test-Tree Discipline (all .rs tests under test/)"
# night-cybermaster-24: every .rs test file lives under the single
# top-level test/ tree - test code gets the same one-tree discipline
# as production code. zejtron's #[path] wirings under src/ are module
# layout (events/ops.rs, the shared blake3 reader), not test files, so
# the reference's #[path] rule is not ported; the three rules below
# are the contract.
DISC_OK=true
if [ -d tests ]; then
	fail "32. test-tree discipline: a tests/ directory exists - its contents belong under test/ (autotests = false keeps the old path inert)"
	DISC_OK=false
fi
STRAY_TEST_FILES=$(find src -type f \( -name '*_tests.rs' -o -name '*_test.rs' \) 2>/dev/null || true)
if [ -n "$STRAY_TEST_FILES" ]; then
	fail "32. test-tree discipline: test module files under src/ (they belong under test/)" "$STRAY_TEST_FILES"
	DISC_OK=false
fi
BAD_TEST_PATHS=$(sed -n '/^\[\[test\]\]/,/^\[/{s/^path[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p;}' Cargo.toml 2>/dev/null | grep -v '^test/' || true)
if [ -n "$BAD_TEST_PATHS" ]; then
	fail "32. test-tree discipline: [[test]] target path(s) outside test/" "$BAD_TEST_PATHS"
	DISC_OK=false
fi
if $DISC_OK; then
	pass "32. test-tree discipline (no tests/, no src/*_tests.rs, every [[test]] target under test/)"
fi

# ── Summary ─────────────────────────────────────────────────────────────────
echo ""
echo "======================================================="
echo "Gate-keepers summary: ${PASS} passed, ${FAIL} failed"
if [ "${FAIL}" -gt 0 ]; then
	echo "Failed sections:"
	for section in "${FAILED_SECTIONS[@]}"; do
		echo "  - ${section}"
	done
	echo "======================================================="
	exit 1
fi
echo "All gate-keepers passed. Safe to commit."
echo "======================================================="
exit 0
