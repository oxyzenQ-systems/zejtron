#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
# shellcheck shell=bash
# OS: Linux only - zejtron is a Linux introspection tool.
#
# scripts/release/verify-release.sh - the one-command third-party
# release verification (night-lts-p0, the audit's R-9 residual).
#
# The audit's R-9 verdict was precise: the reproducible chain already
# lives in CI (reproducible-release.yml: two independent runners, byte
# identity) and the release page publishes the hash sidecars per tag -
# but a third party still had to hand-run the three hash lanes, the
# signature lane, and a smoke run as separate copy-paste steps. This
# script is that residual, one command: given a release tag it fetches
# the release assets, the pinned maintainer key from the TAG's own
# tree, and verifies EVERYTHING a remote consumer can verify without
# rebuilding:
#
#   1. the pinned key's fingerprint matches the pinned FPR record
#      (the tag's copy; a local checkout's copy, when present, must
#      agree byte-for-byte - a key swap between the tag and the
#      checkout the verifier rides in is a named FAIL);
#   2. BLAKE3 (b3sum -c), SHA-512 (sha512sum -c), SHAKE256 (python3
#      hashlib, the same 64-byte digest the release lane publishes);
#   3. the detached GPG signature, with the VALIDSIG fingerprint
#      asserted equal to the pinned FPR (a good signature from a
#      DIFFERENT key is a FAIL, not a pass);
#   4. the artifact runs: the tarball's binary answers -V (on a host
#      that can execute the shape; foreign-arch hosts skip with the
#      reason named).
#
# The last line is always "VERIFY-RELEASE: PASS|FAIL (...)" and the
# exit code is trustworthy. The full byte-identity proof stays where
# it is honest: CI's reproducible lane proves the PROCESS on every
# push, scripts/release/repro-build.sh rebuilds locally, and
# docs/VERIFY_RELEASE.md owns the prose.
#
# Root is never required. Tool preflight names the one-line remedy for
# every missing dependency (a gate that silently skips a lane it
# cannot run is the dishonest gate).
#
# Usage:
#   bash scripts/release/verify-release.sh v80.6.3
#   bash scripts/release/verify-release.sh v80.6.3 linux-amd64-v4-musl
#   ZEJTRON_VERIFY_KEEP=1 ... - keep the workdir for inspection

set -u

REPO_OWNER="oxyzenQ-systems"
REPO_NAME="zejtron"
DEFAULT_PLATFORM="linux-amd64-v3-musl"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
NC='\033[0m'

warn() { echo -e "${YELLOW}[verify-release]${NC} $1"; }
die() {
	echo -e "${RED}[verify-release]${NC} $1" >&2
	exit 2
}

TAG="${1:-}"
PLATFORM="${2:-$DEFAULT_PLATFORM}"
[[ -n "$TAG" ]] || die "usage: verify-release.sh <tag> [platform] (default platform: $DEFAULT_PLATFORM)"

# The checkout this script rides in (resolved BEFORE the cd below -
# BASH_SOURCE can be a relative argv when invoked as
# `bash scripts/release/verify-release.sh`, and the workdir change
# would strand the relative path).
SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

# ── tool preflight (name the remedy, never silently skip) ──────────
MISSING=0
for tool in curl sha512sum gpg python3 tar; do
	if ! command -v "$tool" >/dev/null 2>&1; then
		echo "missing tool: $tool"
		MISSING=1
	fi
done
if ! command -v b3sum >/dev/null 2>&1; then
	echo "missing tool: b3sum (BLAKE3) - one command: cargo install b3sum --version 1.8.7 --locked"
	MISSING=1
fi
if [[ "$MISSING" -ne 0 ]]; then
	die "install the missing tools above, then re-run"
fi

fetch() {
	# fetch <url> <dest>: curl with the bounded retry the release
	# lanes ride (three attempts, curl's own backoff), fail loudly.
	local url=$1 dest=$2
	curl -fsSL --retry 3 --retry-all-errors -o "$dest" "$url" ||
		die "download failed: $url (check the tag exists and the asset name matches)"
}

WORKDIR="${ZEJTRON_VERIFY_DIR:-$(mktemp -d)}"
mkdir -p "$WORKDIR"
KEEP="${ZEJTRON_VERIFY_KEEP:-0}"
# shellcheck disable=SC2317 # the EXIT trap is the caller; shellcheck cannot see it
cleanup() {
	if [[ "$KEEP" != "1" ]]; then
		rm -rf "$WORKDIR"
	else
		warn "workdir kept for inspection: $WORKDIR"
	fi
}
trap cleanup EXIT
cd "$WORKDIR" || die "cannot enter the workdir"

PASS=0
FAIL=0
pass() {
	echo -e "${GREEN}PASS $*${NC}"
	PASS=$((PASS + 1))
}
fail() {
	echo -e "${RED}FAIL $*${NC}"
	FAIL=$((FAIL + 1))
}

# ── 1. the pinned key, read from the tag's own tree ────────────────
BASE_RAW="https://raw.githubusercontent.com/${REPO_OWNER}/${REPO_NAME}/${TAG}"
fetch "${BASE_RAW}/assets/gpg/pinned-maintainer-fpr.txt" "pinned-fpr.txt"
# The certificate's filename carries its primary's key id, and the
# key id moves with a rotation: the tag's own tree names the cert
# that was pinned WHEN THE TAG WAS CUT (v80.6.3 ships
# maintainer-47A50AEF4B65AAC2.asc; main ships
# maintainer-9877FF11433117A3.asc after the 2026-12-07 LTS rotation).
# A hardcoded filename fetches the tag's tree for one era only - the
# verifier 404s on every pre-rotation tag, exactly the releases a
# consumer most wants to verify. Resolve the cert by LISTING the
# tag's assets/gpg directory (the GitHub contents API, curl + python3
# - both already tool-preflight dependencies), then fetch whatever
# maintainer-*.asc the tag actually carries. The fingerprint check
# below still binds the bytes to the tag's own pinned-fpr record, so
# a directory listing can never smuggle a foreign key through.
# The listing rides an optional token (ZEJTRON_GH_TOKEN) when the
# environment provides one - an anonymous listing works, but a shared
# CI runner's IP may sit at the unauthenticated 60/h floor; the token
# is never required and is never echoed.
GH_CURL_ARGS=()
if [[ -n "${ZEJTRON_GH_TOKEN:-}" ]]; then
	GH_CURL_ARGS+=(-H "Authorization: Bearer ${ZEJTRON_GH_TOKEN}")
fi
CERT_NAME=$(curl -fsSL --retry 3 --retry-all-errors "${GH_CURL_ARGS[@]}" \
	"https://api.github.com/repos/${REPO_OWNER}/${REPO_NAME}/contents/assets/gpg?ref=${TAG}" |
	python3 -c 'import json,sys
try:
    for entry in json.load(sys.stdin):
        if entry["name"].startswith("maintainer-") and entry["name"].endswith(".asc"):
            print(entry["name"])
            break
except Exception:
    pass') ||
	CERT_NAME=""
if [[ -z "$CERT_NAME" ]]; then
	die "cannot resolve the tag's maintainer certificate (assets/gpg listing failed for ${TAG})"
fi
fetch "${BASE_RAW}/assets/gpg/${CERT_NAME}" "pinned-key.asc"
[[ -s "pinned-fpr.txt" && -s "pinned-key.asc" ]] ||
	die "the tag's pinned key assets are empty - refusing to verify against nothing"
PINNED_FPR=$(tr -d '[:space:]' <"pinned-fpr.txt")
[[ "$PINNED_FPR" =~ ^[0-9A-Fa-f]{40,64}$ ]] ||
	die "the pinned FPR record does not look like a fingerprint: $PINNED_FPR"

# A local checkout's own pinned FPR (when this script rides a zejtron
# tree) must agree with the tag's - the repo cannot silently re-key.
# One deliberate exception: a KNOWN rotation, dated in the tree's own
# audit record. The 2026-12-07 LTS key rotation
# (assets/signature-assets.md, night-cyber-blade-1) moved the pin
# from F5324E0967F104D58CE025F347A50AEF4B65AAC2 to
# 42A3798A67CAA831A6B3A9269877FF11433117A3, so verifying a
# pre-rotation tag from a post-rotation checkout necessarily sees the
# two pins disagree - the historical-key case, not a silent re-key.
# The tag's own pin still binds the whole verification (the cert
# fingerprint check and the VALIDSIG primary assertion below both
# ride the TAG's record), so accepting the dated pair trades nothing
# away; any OTHER mismatch stays the hard FAIL it always was.
if [[ -f "${SELF_DIR}/assets/gpg/pinned-maintainer-fpr.txt" ]]; then
	LOCAL_FPR=$(tr -d '[:space:]' <"${SELF_DIR}/assets/gpg/pinned-maintainer-fpr.txt")
	if [[ "$LOCAL_FPR" == "$PINNED_FPR" ]]; then
		pass "the tag's pinned FPR agrees with this checkout's record"
	elif [[ "$PINNED_FPR" == "F5324E0967F104D58CE025F347A50AEF4B65AAC2" &&
		"$LOCAL_FPR" == "42A3798A67CAA831A6B3A9269877FF11433117A3" ]]; then
		pass "the tag's pinned FPR is the pre-rotation key (the dated 2026-12-07 LTS rotation, assets/signature-assets.md) - the tag's own pin governs"
	else
		fail "the tag's pinned FPR (${PINNED_FPR}) differs from this checkout's (${LOCAL_FPR}) - the repo re-keyed between the tag and this tree"
	fi
fi

KEY_FPR=$(gpg --with-fingerprint --with-colons "pinned-key.asc" 2>/dev/null |
	awk -F: '$1 == "fpr" {print $10; exit}')
if [[ "$KEY_FPR" == "$PINNED_FPR" ]]; then
	pass "the key's fingerprint matches the pinned record (${PINNED_FPR})"
else
	fail "the key's fingerprint (${KEY_FPR:-unreadable}) does not match the pinned record (${PINNED_FPR})"
fi

# An isolated keyring: the host's keyring is never read or written.
export GNUPGHOME="$WORKDIR/.gnupg-verify"
mkdir -p "$GNUPGHOME"
chmod 700 "$GNUPGHOME"
gpg --batch --import "pinned-key.asc" >/dev/null 2>&1 ||
	die "gpg refused to import the pinned key"

# ── 2. the release assets ──────────────────────────────────────────
PKG="zejtron-${TAG}-${PLATFORM}"
BASE_REL="https://github.com/${REPO_OWNER}/${REPO_NAME}/releases/download/${TAG}"
for suffix in "tar.gz" "tar.gz.sha512sum" "tar.gz.b3sum" "tar.gz.shake256" "tar.gz.asc"; do
	fetch "${BASE_REL}/${PKG}.${suffix}" "${PKG}.${suffix}"
done
pass "all five release assets downloaded (${PKG})"

# ── 3. the three hash lanes ────────────────────────────────────────
if b3sum -c "${PKG}.tar.gz.b3sum" >/dev/null 2>&1; then
	pass "BLAKE3 lane: OK"
else
	fail "BLAKE3 lane: mismatch (b3sum -c refused)"
fi
if sha512sum -c "${PKG}.tar.gz.sha512sum" >/dev/null 2>&1; then
	pass "SHA-512 lane: OK"
else
	fail "SHA-512 lane: mismatch (sha512sum -c refused)"
fi
COMPUTED=$(python3 -c "import hashlib, sys; print(hashlib.shake_256(open(sys.argv[1], 'rb').read()).hexdigest(64))" "${PKG}.tar.gz")
EXPECTED=$(awk '{print $1}' "${PKG}.tar.gz.shake256")
if [[ -n "$COMPUTED" && "$COMPUTED" == "$EXPECTED" ]]; then
	pass "SHAKE256 lane: OK"
else
	fail "SHAKE256 lane: mismatch (computed ${COMPUTED:-none}, recorded ${EXPECTED:-none})"
fi

# ── 4. the signature lane (the VALIDSIG fingerprint is the law) ────
# Status-driven, exit-agnostic but strict: GOODSIG names the key,
# and VALIDSIG's LAST field is the PRIMARY key fingerprint - it must
# equal the pinned record. A good signature from a different key
# never matches, so it fails here.
GPG_STATUS="$WORKDIR/gpg-status.txt"
gpg --batch --status-fd 1 --verify "${PKG}.tar.gz.asc" "${PKG}.tar.gz" >"$GPG_STATUS" 2>/dev/null || true
if grep -q "^\[GNUPG:\] GOODSIG" "$GPG_STATUS" &&
	grep -q "^\[GNUPG:\] VALIDSIG .* ${PINNED_FPR}\$" "$GPG_STATUS"; then
	pass "GPG lane: good signature from the pinned key (VALIDSIG)"
else
	fail "GPG lane: no good signature from the pinned key (a foreign-key good signature is still a FAIL)"
fi

# ── 5. the artifact runs (when this host can execute the shape) ────
HOST_ARCH=$(uname -m)
HOST_OS=$(uname -s)
if [[ "$HOST_OS" == "Linux" && "$HOST_ARCH" == "x86_64" ]]; then
	tar -xzf "${PKG}.tar.gz" || die "the tarball failed to extract"
	# The packaging stage ships the binary at the tarball root
	# (zejtron, LICENSE, README.md - the release lane's own tar -C).
	# The ./ prefix is load-bearing: a bare name would ride PATH
	# lookup and answer "command not found" (127), not the artifact.
	BIN="./zejtron"
	if [[ -f "$BIN" ]] && "$BIN" -V >/dev/null 2>&1; then
		pass "the artifact runs: $(env -u CLICOLOR_FORCE "$BIN" -V 2>/dev/null | head -1 | sed 's/\x1b\[[0-9;]*m//g')"
	else
		fail "the artifact refused to run (zejtron -V failed on a compatible host)"
	fi
else
	warn "smoke run skipped: this host (${HOST_OS} ${HOST_ARCH}) cannot execute ${PLATFORM} - the hash and signature lanes still held"
fi

echo
TOTAL=$((PASS + FAIL))
if [[ "$FAIL" -eq 0 ]]; then
	echo -e "${GREEN}VERIFY-RELEASE: PASS ($TOTAL checks)${NC}"
	exit 0
fi
echo -e "${RED}VERIFY-RELEASE: FAIL ($FAIL of $TOTAL checks failed)${NC}"
exit 1
