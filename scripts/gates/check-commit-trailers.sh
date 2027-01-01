#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
# OS: Linux only — zejtron is a Linux introspection tool; no other OS
# is supported.
#
# zejtron commit-message trailer gate (night-cybermaster-1, the
# zenictra night-cybermaster-2 shape ported whole).
#
# The commit-msg arm of the estate's gates. A commit's trailers are
# the author's own — the Signed-off-by line (the DCO, the CLA gate's
# business) and whatever co-author identity the author chose. What
# never rides a commit is a TOOL VENDOR's attribution identity: an
# agent harness that appends its own "Co-Authored-By: <vendor>" line
# writes a third party into the chain of title, and the owner's word
# is that such a line never lands on this tree. The commit gate
# (check-commit-gate.sh) polishes the tree; this gate polishes the
# message.
#
# How it judges (fail-closed on what it can prove, blind to the rest):
#
#   1. The trailers are read by git's OWN parser
#      (`git interpret-trailers --parse`), never by a hand-written
#      regex over the body — a sentence in the prose that names the
#      vendor is prose; only a trailer line is a trailer.
#   2. Every trailer line (any key — Co-Authored-By, Assisted-by,
#      Generated-by, a key nobody configured yet) is matched against
#      the vendor identity table below: a display name, or an address
#      at a vendor domain.
#   3. One match is one refusal, the offending line named. No match
#      is acceptance; the gate never demands a trailer (the DCO lane
#      owns that law), never judges a human co-author, never reads the
#      subject or the body.
#
# The table is a DENYLIST by design: an allowlist of co-author
# identities cannot tell a human co-author from a vendor by syntax,
# and would refuse the owner's own earlier identities. A vendor
# identity lands here the day it is seen; the entries are anchored
# (a whole display name, a whole domain), so a look-alike word in a
# human identity does not trip the gate.
#
# The matrix is fixture-proven: --self-test runs the same verdict over
# the owner's shape, the planted vendor trailer in both key spellings,
# the vendor address under a foreign display name, the vendor named in
# prose, and a human co-author. The end-to-end control is git's own:
# a commit whose message carries the vendor trailer is refused by the
# hook, the owner's shape lands byte-for-byte.
#
# Usage:
#   bash scripts/gates/check-commit-trailers.sh <message-file>
#   bash scripts/gates/check-commit-trailers.sh --self-test
set -uo pipefail

# ── The vendor identity table ─────────────────────────────────────────────
# One extended regex per identity, matched case-insensitively against
# the whole trailer line. Anchors: the display name stands as a whole
# phrase; the domain stands as a whole host.
VENDOR_PATTERNS=(
	'(^|[^[:alnum:]_])z cli([^[:alnum:]_]|$)'
	'@([[:alnum:]_-]+\.)*z\.ai([[:space:]>,;]|$)'
)

fail_msg() {
	echo "FAIL: ${1}" >&2
	exit 1
}

# verdict <message-file> -> prints the offending trailer line(s), exit 1;
# silent, exit 0 when every trailer is the author's own.
verdict() {
	local file="$1"
	[ -f "$file" ] || fail_msg "commit-trailers: no message file at ${file}"
	local trailers
	# git's own trailer parser: only the message's trailer block is
	# read, and only lines that are trailers come out.
	if ! trailers="$(git interpret-trailers --parse <"$file" 2>/dev/null)"; then
		fail_msg "commit-trailers: git could not parse the trailers of ${file}"
	fi
	[ -n "$trailers" ] || return 0
	local pattern
	for pattern in "${VENDOR_PATTERNS[@]}"; do
		# shellcheck disable=SC2086  # the pattern is a single argument
		if printf '%s\n' "$trailers" | grep -E -i -- "$pattern" >/dev/null; then
			printf '%s\n' "$trailers" | grep -E -i -- "$pattern"
			return 1
		fi
	done
	return 0
}

gate() {
	local file="$1"
	local caught
	if caught="$(verdict "$file")"; then
		echo "OK: commit-trailers - the message's trailers are the author's own"
		return 0
	fi
	# verdict prints the offending lines before refusing; keep them.
	echo "FAIL: commit-trailers - a tool vendor's attribution trailer rides this message:" >&2
	printf '%s\n' "$caught" | sed 's/^/  /' >&2
	echo "      remove the line; the commit shape is the author's own (Signed-off-by and the author's co-author identity)" >&2
	return 1
}

self_test() {
	local tmp
	tmp="$(mktemp -d)"
	trap 'rm -rf "$tmp"' RETURN
	local pass=0 fail=0
	local subject="Internal research: fixture. a subject line"

	expect() { # expect <name> <want:accept|refuse> <message>
		local name="$1" want="$2" file="$tmp/msg.txt"
		printf '%b' "$3" >"$file"
		local out rc
		out="$(verdict "$file")"
		rc=$?
		local got="accept"
		[ "$rc" -eq 0 ] || got="refuse"
		if [ "$got" = "$want" ]; then
			pass=$((pass + 1))
			echo "  [PASS] ${name}"
		else
			fail=$((fail + 1))
			echo "  [FAIL] ${name}: wanted ${want}, read ${got}" >&2
			[ -z "$out" ] || printf '    %s\n' "$out" >&2
		fi
	}

	echo "==> commit-trailers: the fixture matrix"
	expect "the owner's shape is accepted (Signed-off-by and the owner's co-author trailer)" accept \
		"${subject}\n\nA body sentence.\n\nSigned-off-by: rezky_nightky (oxyzenQ) <130107241+oxyzenQ@users.noreply.github.com>\nCo-Authored-By: oQs-7.1-cosmic (796T-p custom neuralzen) <noreply@oxyzenQ-systems.private>\n"
	expect "the vendor display name in a Co-Authored-By trailer is refused" refuse \
		"${subject}\n\nA body sentence.\n\nSigned-off-by: rezky_nightky (oxyzenQ) <130107241+oxyzenQ@users.noreply.github.com>\nCo-Authored-By: Z CLI <noreply@z.ai>\n"
	expect "the lower-case key spelling is refused too (git's parser is case-blind)" refuse \
		"${subject}\n\nA body sentence.\n\nco-authored-by: Z CLI <noreply@z.ai>\n"
	expect "the vendor address under a foreign display name is refused" refuse \
		"${subject}\n\nA body sentence.\n\nCo-Authored-By: someone <noreply@z.ai>\n"
	expect "the vendor identity under another trailer key is refused" refuse \
		"${subject}\n\nA body sentence.\n\nAssisted-by: Z CLI\n"
	expect "a vendor subdomain address is refused" refuse \
		"${subject}\n\nA body sentence.\n\nCo-Authored-By: helper <bot@tools.z.ai>\n"
	expect "the vendor named in PROSE (no trailer line) is accepted" accept \
		"${subject}\n\nThe gate refuses the Z CLI trailer and any address at the z.ai domain.\n\nSigned-off-by: rezky_nightky (oxyzenQ) <130107241+oxyzenQ@users.noreply.github.com>\n"
	expect "a human co-author is accepted" accept \
		"${subject}\n\nA body sentence.\n\nSigned-off-by: rezky_nightky (oxyzenQ) <130107241+oxyzenQ@users.noreply.github.com>\nCo-Authored-By: A Contributor <a.contributor@example.org>\n"
	expect "a message with no trailers at all is accepted (the DCO lane owns that law)" accept \
		"${subject}\n\nA body sentence.\n"
	expect "a look-alike word in a human identity is accepted (the anchors hold)" accept \
		"${subject}\n\nA body sentence.\n\nCo-Authored-By: Zoltan Clip <zoltan@example.org>\n"

	echo "commit-trailers: ${pass} passed, ${fail} failed"
	[ "$fail" -eq 0 ]
}

case "${1:-}" in
--self-test)
	self_test
	;;
"" | -h | --help)
	echo "usage: bash scripts/gates/check-commit-trailers.sh <message-file> | --self-test"
	exit 2
	;;
*)
	gate "$1"
	;;
esac
