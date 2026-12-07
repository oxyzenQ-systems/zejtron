#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
# shellcheck shell=bash
# OS: Linux only - zejtron is a Linux introspection tool.
#
# labs-exp/zejtron-lane-certification.sh - the synthetic event
# certification battery (night-lts-p0, the audit's R-2 answer).
#
# The audit's verdict was precise: the attach/detach plumbing was
# proven live, but the lane's POSITIVE capture had no one-command
# proof surface - no dump showed a canary the battery itself writes,
# renames, and unlinks, or a socket it opens and closes, each caught
# by the lane with its tier and its drop accounting. This lab is
# that surface, one command: every probe family fires on synthetic
# canaries the battery generates inside live capture windows, and
# every family's [observed] tier, single-publish law, actor naming,
# and the typed drop census are asserted on the drain.
#
# The five families, each in its own window (a window drains the
# ring it brackets, so every proof rides its own canary):
#
#   1. write  (vfs_writev)      - touch names the wrote (writev) row,
#                                 tier [observed], actor named;
#   2. write  (why --raw)       - exactly one op=write (writev) record;
#   3. rename (vfs_rename)      - the why ledger's exactly-one renamed
#                                 row, mv named (touch refuses a
#                                 renamed-away path by its own law -
#                                 the vanished stat is the honesty,
#                                 why anchors on the inode);
#   4. unlink (vfs_unlink)      - the why ledger's exactly-one unlinked
#                                 row, rm named;
#   5. socket (inet_sock_set_state) - the JSON changes block carries
#                                 the listened and left-listen rows for
#                                 the canary port (the TCP listener's
#                                 own enter/leave vocabulary) with the
#                                 process named and ring_drops typed,
#                                 and the text lane renders the [event]
#                                 rows (the port surface's own
#                                 provenance tag).
#
# ~25 checks; the last line is always "CERT-BATTERY: PASS|FAIL (...)"
# so the verdict relays without parsing prose. A failed socket assert
# dumps its evidence (the captured events, the canary's stderr) so a
# CI failure answers WHY instead of repeating a mystery.
#
# Root is the law here (the same law zejtron-forensic-proof.sh
# carries): the event lane reads the root-pinned maps under
# /sys/fs/bpf/zejtron, and a non-root watch degrades to the snapshot
# fallback - a snapshot never proves a live capture, so a non-root
# run is a named refusal, never a fake proof. The kernel floor is
# 5.15; a host below it gets the attach refusal named, and this lab
# fails honestly (a refusal is a host fact, not a fake pass).
#
# Leave-as-found: probes already recording before this lab started
# stay attached; a probe this lab attached itself is detached after.
#
# Usage:
#   sudo scripts/labs-exp/zejtron-lane-certification.sh [path-to-binary]
#   ZEJTRON_BIN_PATH=/path/to/zejtron sudo -E scripts/labs-exp/zejtron-lane-certification.sh
#   ZEJTRON_ALLOW_STALE=1 (with sudo -E) - certify a binary built from
#   another commit on purpose

set -u

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd) || exit 1
REPO_ROOT=$(cd "$SCRIPT_DIR/../.." && pwd) || exit 1

# The brand palette (night-cafe-1): verdict tokens, rails, and
# refusal lines ride the same tiers the CLI renders. Defaults come
# first so a missing lib degrades to mono, never to a set -u crash;
# the source overrides them with the depth-correct escapes.
# shellcheck disable=SC2034 # the full tier set pre-seeds mono-safe; the source overrides
UX_BRAND="" UX_OK="" UX_ERR="" UX_WARN="" UX_GREY="" UX_WHITE="" UX_RESET=""
# shellcheck disable=SC1091 # the palette lib sits beside this lab in scripts/lib
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/lib/ux_palette.sh"

# The shared resolver (one authority for every script that exercises
# the binary): explicit arg, then ZEJTRON_BIN_PATH, then target
# discovery with the profile-over-basic preference.
# shellcheck disable=SC1091 # the dynamic resolver path; its existence is the source-resolution gate's fact
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/lib/zejtron-bin.sh"

zejtron_resolve_bin BIN "$REPO_ROOT" "${1:-}"
if [[ -z "$BIN" || ! -x "$BIN" ]]; then
	echo "${UX_ERR}cert: no zejtron binary found (tried the argument, ZEJTRON_BIN_PATH, and target/ discovery)${UX_RESET}" >&2
	echo "${UX_ERR}cert: build one first - cargo build --release (or scripts/build.sh check-all)${UX_RESET}" >&2
	exit 2
fi
echo "${UX_GREY}cert: binary $BIN${UX_RESET}"

if [[ "$(id -u)" -ne 0 ]]; then
	echo "${UX_ERR}cert: refused - the lane certification needs root (the event lane reads the root-pinned maps)${UX_RESET}" >&2
	echo "cert: re-run me as: (sudo scripts/labs-exp/zejtron-lane-certification.sh)${UX_RESET}" >&2
	exit 2
fi

for tool in jq python3; do
	if ! command -v "$tool" >/dev/null 2>&1; then
		echo "${UX_ERR}cert: refused - $tool is not on PATH (the battery drives its canaries with it)${UX_RESET}" >&2
		exit 2
	fi
done

# The build-fingerprint guard (the same law the forensic proof
# carries): the verdict is only honest when the binary under test was
# built from the tree this lab rides in.
head_commit=""
if command -v git >/dev/null 2>&1 && git -C "$REPO_ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
	head_commit=$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null | cut -c1-7)
fi
bin_commit=$("$BIN" -V 2>/dev/null | sed -n 's/^Build:.*(\([0-9a-f]\{7,40\}\)).*/\1/p' | cut -c1-7)
if [[ -n "$head_commit" && -n "$bin_commit" && "$bin_commit" != "$head_commit" ]]; then
	if [[ -n "${1:-}" || -n "${ZEJTRON_BIN_PATH:-}" || "${ZEJTRON_ALLOW_STALE:-0}" == 1 ]]; then
		echo "${UX_WARN}cert: WARNING the binary is built from $bin_commit, the tree is at $head_commit - the verdict covers the binary, not the tree${UX_RESET}"
	else
		echo "${UX_ERR}cert: the binary is built from $bin_commit, but the tree is at $head_commit${UX_RESET}" >&2
		echo "${UX_ERR}cert: a stale target binary makes the verdict lie - rebuild first, then re-run${UX_RESET}" >&2
		echo "${UX_ERR}cert:   cargo build --release   (or scripts/package/install-on-my-machine.sh)${UX_RESET}" >&2
		echo "${UX_ERR}cert: set ZEJTRON_ALLOW_STALE=1 to certify the old binary on purpose${UX_RESET}" >&2
		exit 2
	fi
fi

SCRATCH=$(mktemp -d) || exit 1
trap 'rm -rf "$SCRATCH"' EXIT

echo "${UX_BRAND}-- attach (the privileged one-shot) --${UX_RESET}"
attach_out=$("$BIN" doctor --attach 2>&1)
attach_rc=$?
echo "$attach_out"
if [[ "$attach_rc" -ne 0 ]]; then
	echo
	echo "${UX_ERR}CERT-BATTERY: FAIL (the attach refused on this host - the reason is named above)${UX_RESET}"
	exit 1
fi
was_attached=0
if [[ "$attach_out" == *"already attached"* ]]; then
	was_attached=1
	echo "${UX_GREY}cert: the probes were recording before this lab started - they stay attached (leave-as-found)"
fi

PASS=0
FAIL=0

pass() {
	echo "${UX_OK}PASS $*${UX_RESET}"
	PASS=$((PASS + 1))
}

fail() {
	echo "${UX_ERR}FAIL $*${UX_RESET}"
	FAIL=$((FAIL + 1))
}

# The window driver (the forensic proof's proven shape): the verb
# brackets a live capture window in the background, the canary act
# fires two seconds in, and the drain answers for the span. One
# window per canary - a window consumes the ring it drained.
run_window() {
	# run_window <out> <err> <timeout-s> <cmd...>
	local out=$1 err=$2 tmo=$3
	shift 3
	timeout "$tmo" "$@" >"$out" 2>"$err" &
}

# A write canary: one writev fired $2 seconds from now by a writer
# that STAYS ALIVE past the act (a live pid keeps the actor naming
# off the post-mortem path when the drain is early; the exit-ring
# post-mortem names it when the drain is late - both are honest).
# The writer's own exit is part of the certification: the exits lane
# records it, the row names the actor either way.
spawn_writer() {
	# spawn_writer <file>
	local file=$1
	python3 -c 'import os, sys, time
fd = os.open(sys.argv[1], os.O_WRONLY)
os.writev(fd, [b"certified by the lane\n"])
time.sleep(6)
' "$file" &
}

echo
echo "${UX_BRAND}-- 1. the write proof (vfs_writev, the touch ledger) --${UX_RESET}"
wr_file="$SCRATCH/cert-write-a.txt"
echo pre >"$wr_file"
run_window "$SCRATCH/wr.out" "$SCRATCH/wr.err" 30 "$BIN" touch "$wr_file" --since 10s
wr_touch=$!
sleep 2
spawn_writer "$wr_file"
wr_writer=$!
wait "$wr_touch"
wr_rc=$?
wait "$wr_writer" 2>/dev/null || true
wr_out=$(cat "$SCRATCH/wr.out")
if [[ "$wr_rc" -eq 0 ]]; then
	pass "exit=0 : the touch window survives the writev"
else
	fail "exit=$wr_rc (want 0) : the touch window survives the writev"
fi
wr_rows=$(grep -c "wrote (writev)" "$SCRATCH/wr.out" || true)
if [[ "$wr_rows" -eq 1 ]]; then
	pass "exactly one wrote (writev) row : the single-publish law"
else
	fail "wrote (writev) rows=$wr_rows (want 1) : the single-publish law"
fi
if [[ "$wr_out" == *"[observed]"* ]]; then
	pass "[observed] tier : the kernel saw the write"
else
	fail "[observed] tier missing : the kernel saw the write"
fi
if [[ "$wr_out" == *"python3"* ]]; then
	pass "actor named : the writer's comm rides the row"
else
	fail "actor name missing : the writer's comm rides the row"
fi

echo
echo "${UX_BRAND}-- 2. the write raw record (why --raw) --${UX_RESET}"
rw_file="$SCRATCH/cert-write-b.txt"
echo pre >"$rw_file"
run_window "$SCRATCH/rw.out" "$SCRATCH/rw.err" 30 "$BIN" why "$rw_file" --since 10s --raw
rw_why=$!
sleep 2
spawn_writer "$rw_file"
rw_writer=$!
wait "$rw_why"
rw_rc=$?
wait "$rw_writer" 2>/dev/null || true
if [[ "$rw_rc" -eq 0 ]]; then
	pass "exit=0 : the raw window survives the writev"
else
	fail "exit=$rw_rc (want 0) : the raw window survives the writev"
fi
rw_raws=$(grep -c "op=write (writev)" "$SCRATCH/rw.out" || true)
if [[ "$rw_raws" -eq 1 ]]; then
	pass "exactly one op=write (writev) : one catch, one drain"
else
	fail "op=write (writev) count=$rw_raws (want 1) : one catch, one drain"
fi

echo
echo "${UX_BRAND}-- 3. the rename proof (vfs_rename, the why ledger) --${UX_RESET}"
# why, not touch: the ledger keys to the inode, but touch renders the
# path's CURRENT stat rows too - a renamed-away path is a vanished
# stat at drain time and touch refuses (exit 1, its own honesty law).
# why anchors at the window's open and drains the inode's events, the
# shape the forensic proof pins.
rn_a="$SCRATCH/cert-rename-a.txt"
rn_b="$SCRATCH/cert-rename-b.txt"
echo move-me >"$rn_a"
run_window "$SCRATCH/rn.out" "$SCRATCH/rn.err" 30 "$BIN" why "$rn_a" --since 10s
rn_why=$!
sleep 2
mv -v "$rn_a" "$rn_b" >/dev/null
wait "$rn_why"
rn_rc=$?
rn_out=$(cat "$SCRATCH/rn.out")
if [[ "$rn_rc" -eq 0 ]]; then
	pass "exit=0 : the why window survives the rename"
else
	fail "exit=$rn_rc (want 0) : the why window survives the rename"
fi
rn_rows=$(grep -c " renamed " "$SCRATCH/rn.out" || true)
if [[ "$rn_rows" -eq 1 ]]; then
	pass "exactly one renamed row : the single-publish law"
else
	fail "renamed rows=$rn_rows (want 1) : the single-publish law"
fi
if [[ "$rn_out" == *"[observed]"* ]]; then
	pass "[observed] tier : the kernel saw the rename"
else
	fail "[observed] tier missing : the kernel saw the rename"
fi
if [[ "$rn_out" == *"mv (pid"* ]]; then
	pass "actor named : mv with its pid"
else
	fail "actor name missing : mv with its pid"
fi

echo
echo "${UX_BRAND}-- 4. the unlink proof (vfs_unlink, the why ledger) --${UX_RESET}"
un_file="$SCRATCH/cert-unlink.txt"
echo evidence >"$un_file"
run_window "$SCRATCH/un.out" "$SCRATCH/un.err" 30 "$BIN" why "$un_file" --since 10s
un_why=$!
sleep 2
rm -v "$un_file" >/dev/null
wait "$un_why"
un_rc=$?
un_out=$(cat "$SCRATCH/un.out")
if [[ "$un_rc" -eq 0 ]]; then
	pass "exit=0 : the why window survives the unlink"
else
	fail "exit=$un_rc (want 0) : the why window survives the unlink"
fi
un_rows=$(grep -c " unlinked " "$SCRATCH/un.out" || true)
if [[ "$un_rows" -eq 1 ]]; then
	pass "exactly one unlinked row : the single-publish law"
else
	fail "unlinked rows=$un_rows (want 1) : the single-publish law"
fi
if [[ "$un_out" == *"[observed]"* ]]; then
	pass "[observed] tier : the kernel saw the unlink"
else
	fail "[observed] tier missing : the kernel saw the unlink"
fi
if [[ "$un_out" == *"rm (pid"* ]]; then
	pass "actor named : rm with its pid"
else
	fail "actor name missing : rm with its pid"
fi

# The socket canary: bind port 0 (the kernel hands a free port - no
# collision ask), print it, listen, accept one connection or time
# out, close. The bind fires listened inside the window; the close
# fires closed; both are the lane's own inet_sock_set_state rows.
spawn_listener() {
	# spawn_listener <port-file> <err-file>: the stderr rides a file
	# (never /dev/null) - a failed canary is diagnosable, not silent.
	local port_file=$1 err_file=$2
	python3 -c 'import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1], flush=True)
s.listen(1)
s.settimeout(3)
try:
    c, _ = s.accept()
    c.close()
except OSError:
    pass
s.close()
' >"$port_file" 2>"$err_file" &
}

wait_for_port() {
	# wait_for_port <port-file>: poll until the listener printed its
	# port (up to 3s), then echo it; empty on a failed spawn.
	local port_file=$1
	for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
		if [[ -s "$port_file" ]]; then
			cat "$port_file"
			return 0
		fi
		sleep 0.2
	done
	cat "$port_file" 2>/dev/null || true
}

run_client() {
	# run_client <port>: one connect + close inside the window (the
	# established leg is connection noise for the lane; the act
	# makes the certification a real socket lifecycle, not a bind
	# that never served).
	local port=$1
	python3 -c 'import socket, sys
try:
    s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=2)
    s.close()
except OSError:
    pass
' "$port" 2>/dev/null || true
}

dump_socket_evidence() {
	# dump_socket_evidence <json-out> <listener-err> <canary>: the
	# honest failure mode - a failed socket assert dumps the captured
	# events, the canary's own stderr, and the canary port, so the
	# next CI run answers WHY instead of repeating the mystery.
	local json_out=$1 listen_err=$2 canary=$3
	echo "${UX_GREY}cert: socket evidence (canary=${canary:-none}):${UX_RESET}"
	echo "${UX_GREY}cert: listener stderr: $(tr '\n' ';' <"$listen_err" 2>/dev/null || echo "(empty)")${UX_RESET}"
	if [[ -s "$json_out" ]]; then
		echo "${UX_GREY}cert: captured events (jq -c, first 1800 bytes):${UX_RESET}"
		jq -c '.changes.events' "$json_out" 2>/dev/null | head -c 1800 || true
		echo
		echo "${UX_GREY}cert: changes summary:${UX_RESET}"
		jq -c '{mode, available: .changes.available, reason: .changes.reason, events_len: (.changes.events | length), ring_drops: .changes.ring_drops}' "$json_out" 2>/dev/null || true
	fi
}

echo
echo "${UX_BRAND}-- 5. the socket proof (inet_sock_set_state, the JSON lane) --${UX_RESET}"
run_window "$SCRATCH/pj.out" "$SCRATCH/pj.err" 30 "$BIN" port --tcp --events-only --since 10s --print-json
pj_port=$!
sleep 2
spawn_listener "$SCRATCH/pj.port" "$SCRATCH/pj.listen.err"
pj_listener=$!
pj_canary=$(wait_for_port "$SCRATCH/pj.port")
run_client "$pj_canary"
wait "$pj_listener" 2>/dev/null || true
pj_canary=$(cat "$SCRATCH/pj.port" 2>/dev/null || true)
wait "$pj_port"
pj_rc=$?
if [[ "$pj_rc" -eq 0 && -n "$pj_canary" ]]; then
	pass "exit=0 : the port window survives the socket lifecycle"
else
	fail "exit=$pj_rc canary=${pj_canary:-none} : the port window survives the socket lifecycle"
fi
if [[ -s "$SCRATCH/pj.out" ]] && jq -e . "$SCRATCH/pj.out" >/dev/null 2>&1 && [[ "$(wc -l <"$SCRATCH/pj.out")" -eq 1 ]]; then
	pass "one line, jq-valid : the port JSON contract"
else
	fail "port JSON is not one jq-valid line : the port JSON contract"
fi
if [[ -s "$SCRATCH/pj.out" ]] && jq -e '.mode == "live" and .changes.available == true' "$SCRATCH/pj.out" >/dev/null 2>&1; then
	pass "mode live, changes available : the window ran"
else
	fail "mode live + changes available missing : the window ran"
fi
if [[ -s "$SCRATCH/pj.out" && -n "$pj_canary" ]] && jq -e --arg port "$pj_canary" '[.changes.events[] | select(.kind == "listened" and .port == ($port | tonumber))] | length >= 1' "$SCRATCH/pj.out" >/dev/null 2>&1; then
	pass "listened row for the canary port : inet_sock_set_state saw the bind"
else
	fail "listened row for the canary port missing : inet_sock_set_state saw the bind"
	dump_socket_evidence "$SCRATCH/pj.out" "$SCRATCH/pj.listen.err" "$pj_canary"
fi
if [[ -s "$SCRATCH/pj.out" && -n "$pj_canary" ]] && jq -e --arg port "$pj_canary" '[.changes.events[] | select(.kind == "left-listen" and .port == ($port | tonumber))] | length >= 1' "$SCRATCH/pj.out" >/dev/null 2>&1; then
	pass "left-listen row for the canary port : the teardown is named (the TCP listener's exit)"
else
	fail "left-listen row for the canary port missing : the teardown is named (the TCP listener's exit)"
	dump_socket_evidence "$SCRATCH/pj.out" "$SCRATCH/pj.listen.err" "$pj_canary"
fi
if [[ -s "$SCRATCH/pj.out" ]] && jq -e '[.changes.events[] | select(.kind == "listened")][0].process != null' "$SCRATCH/pj.out" >/dev/null 2>&1; then
	pass "the listened row names its process : the actor is typed"
else
	fail "the listened row's process is untyped : the actor is typed"
fi
if [[ -s "$SCRATCH/pj.out" ]] && jq -e '.changes.ring_drops | type == "number"' "$SCRATCH/pj.out" >/dev/null 2>&1; then
	pass "ring_drops typed : the drop census answered (zero included)"
else
	fail "ring_drops missing or untyped : the drop census answered (zero included)"
fi
if [[ -s "$SCRATCH/pj.out" ]] && jq -e '.changes.unaccounted | type == "number"' "$SCRATCH/pj.out" >/dev/null 2>&1; then
	pass "changes.unaccounted typed : the census boundary rides the shape"
else
	fail "changes.unaccounted missing or untyped : the census boundary rides the shape"
fi

echo
echo "${UX_BRAND}-- 6. the socket proof (the text lane's [event] rows) --${UX_RESET}"
# The port surface's provenance tag is [event] (the phase-3 minimal
# ledger: [snapshot] for the state rows, [event] for the recorded
# transitions) - the file lanes' [observed] vocabulary is the Evidence
# Ledger's own, not this surface's. The row tag is the assertion.
run_window "$SCRATCH/pt.out" "$SCRATCH/pt.err" 30 "$BIN" port --tcp --events-only --since 10s
pt_port=$!
sleep 2
spawn_listener "$SCRATCH/pt.port" "$SCRATCH/pt.listen.err"
pt_listener=$!
pt_canary=$(wait_for_port "$SCRATCH/pt.port")
run_client "$pt_canary"
wait "$pt_listener" 2>/dev/null || true
pt_canary=$(cat "$SCRATCH/pt.port" 2>/dev/null || true)
wait "$pt_port"
pt_rc=$?
pt_out=$(cat "$SCRATCH/pt.out")
if [[ "$pt_rc" -eq 0 && -n "$pt_canary" ]]; then
	pass "exit=0 : the text window survives the socket lifecycle"
else
	fail "exit=$pt_rc canary=${pt_canary:-none} : the text window survives the socket lifecycle"
fi
if [[ "$pt_out" == *"[event]"* ]]; then
	pass "[event] tag on the socket rows : the lane names its evidence"
else
	fail "[event] tag missing on the socket rows : the lane names its evidence"
fi
if [[ -n "$pt_canary" && "$pt_out" == *"$pt_canary"* ]]; then
	pass "the canary port rides the rows : the window saw the lifecycle"
else
	fail "the canary port missing from the rows : the window saw the lifecycle"
	echo "${UX_GREY}cert: the captured text window (head):${UX_RESET}"
	head -c 1500 "$SCRATCH/pt.out" 2>/dev/null || true
fi

if [[ "$was_attached" -eq 0 ]]; then
	echo
	echo "${UX_BRAND}-- detach (leave-as-found: this lab attached, this lab detaches) --${UX_RESET}"
	"$BIN" doctor --detach || true
fi

echo
TOTAL=$((PASS + FAIL))
if [[ "$FAIL" -eq 0 ]]; then
	echo "${UX_OK}CERT-BATTERY: PASS ($TOTAL checks)${UX_RESET}"
	exit 0
fi
echo "${UX_ERR}CERT-BATTERY: FAIL ($FAIL of $TOTAL checks failed)${UX_RESET}"
exit 1
