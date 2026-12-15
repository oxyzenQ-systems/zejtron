#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
# OS: Linux only - the proof runs on a real kernel, root, in the
# project's own micro-VM.
#
# scripts/sandbox/suspend-proof.sh - the night-frontier-Z12
# real-suspend seat (D3, the Z6 sleep blackout's live arm). Runs
# INSIDE the kernel-floor micro-VM (the jammy GA 5.15.0 kernel,
# root), after the supermassive low leg and the Z11 detonation
# proof, and closes the named unavailability the docs carried since
# night-frontier-Z6: the blackout math was pinned pure
# (test/info/clock_tests.rs) and the awake-host negative ran per
# push (scripts/netrunner/critical-sim.sh, the sleep-gap leg), but
# the POSITIVE arm - a real host suspending mid-window - had no
# seat anywhere in the estate ("until such a seat exists", the
# docs' own words, docs/EBPF_LIFECYCLE.md section 6). The kernel-
# floor lane boots the q35 machine with ACPI S3 unmasked
# (-global ICH9-LPC.disable_s3=0), which is exactly the disposable
# guest the recipe asks for, so this script rides the same boot the
# other proofs ride.
#
# The legs:
#
#   leg a  the S3 substrate    the guest kernel must expose the
#                              suspend state (/sys/power/state
#                              carries mem) and the RTC wakealarm
#                              seat (/sys/class/rtc/rtc0/wakealarm)
#                              - a kernel that cannot suspend
#                              fails loudly by name, never a skip;
#   leg b  the blackout        the camera attaches, a why window
#                              opens on a subject, the guest
#                              SUSPENDS mid-window (RTC wakealarm
#                              +15s, echo mem > /sys/power/state),
#                              resumes, one write lands after the
#                              resume (the camera survived the
#                              sleep), and the drain must render
#                              the sleep-blackout Unaccounted
#                              entry with the span the WALL clock
#                              independently measured - the
#                              report == ground-truth assertion
#                              the recipe pins;
#   leg c  the estate sweep    the detach runs clean after the
#                              resume - the pin estate survived the
#                              suspend and the sledgehammer still
#                              sweeps it.
#
# The verdict contract: one SANDBOX-RESULT line per leg (the
# verdict step in the workflow greps them), the overall
# SANDBOX-VERDICT line only when every leg passed. A leg that
# cannot run FAILS the run loudly - a decorative skip that can
# never fire is not the honest shape, and this proof's value is
# that it cannot pass quietly.
#
# Usage (inside the micro-VM, as root):
#   bash /opt/zejtron/scripts/sandbox/suspend-proof.sh
#
# The subject of every measured assertion is the binary the lane
# packed at /opt/zejtron (the release shape the floor lane builds),
# the same seat detect-rootkit.sh resolves: the explicit override,
# the packed rootfs seat, then the host install seat.

set -u

SANDBOX=/opt/zejtron/.sandbox
if [ -n "${ZEJTRON_BIN:-}" ]; then
	BIN="${ZEJTRON_BIN}"
elif [ -x /opt/zejtron/zejtron ]; then
	BIN=/opt/zejtron/zejtron
else
	BIN=$(command -v zejtron 2>/dev/null || true)
fi

SUSPEND_SECS=15
WINDOW_SPAN=40s
SETTLE_SECS=6
# The assertion bounds, stated once so the log's verdict rows carry
# the arithmetic, not a vibe: the reported span must sit inside
# [REPORTED_MIN, REPORTED_MAX] around the requested suspend, and
# the wall span the guest measured around the suspend entry must
# agree with the reported span inside SPAN_TOLERANCE seconds (the
# wall read includes the suspend entry and resume exit the BOOTTIME
# accounting proper does not - a small positive bias, never more
# than the tolerance names).
REPORTED_MIN=10
REPORTED_MAX=30
SPAN_TOLERANCE=3

WORK=${SANDBOX}/suspend-proof

legs_passed=0
legs_failed=0

pass_leg() {
	legs_passed=$((legs_passed + 1))
	echo "SANDBOX-RESULT: z12 leg $1 - PASS"
}

fail_leg() {
	legs_failed=$((legs_failed + 1))
	echo "SANDBOX-RESULT: z12 leg $1 - FAIL ($2)"
}

# The suspend span a reason string carries, in seconds: the
# format_sleep_span grammar (src/info/clock.rs) renders "15s",
# "4m 05s", or "1h 02m 03s" - one token per unit, the units
# self-describing, so the parse is a per-token sweep.
span_seconds() {
	printf '%s\n' "$1" | awk '{
                h = 0; m = 0; s = 0
                for (i = 1; i <= NF; i++) {
                        if ($i ~ /h$/) { h = $i + 0 }
                        else if ($i ~ /m$/) { m = $i + 0 }
                        else if ($i ~ /s$/) { s = $i + 0 }
                }
                printf "%d", h * 3600 + m * 60 + s
        }'
}

write_suspend_state() {
	# The write the whole leg rides: opens the state file, writes
	# mem, and returns the kernel's own refusal (the redirection's
	# open failure and the write's errno ride the same rc).
	printf 'mem\n' >/sys/power/state
}

if [ -z "${BIN}" ] || [ ! -x "${BIN}" ]; then
	echo "suspend-proof: no zejtron binary found (set ZEJTRON_BIN, install to PATH, or pack /opt/zejtron/zejtron)" >&2
	echo "SANDBOX-RESULT: z12 leg a-substrate - FAIL (the binary itself is absent)"
	echo "SANDBOX-RESULT: z12 leg b-blackout - FAIL (skipped (no camera))"
	echo "SANDBOX-RESULT: z12 leg c-sweep - FAIL (skipped (no camera))"
	echo "SANDBOX-VERDICT: FAIL"
	exit 1
fi

mkdir -p "${WORK}"
cd "${WORK}" || exit 1

# The clean room: this run's artifacts only, never an earlier
# run's residue.
rm -f "${WORK}"/leg-*.json "${WORK}"/leg-*.err "${WORK}"/subject

# ── leg a: the S3 substrate, named before anything spends it ──────
echo "── z12 suspend proof: leg a (the S3 substrate) ──"
substrate_notes=""
if [ -r /sys/power/state ]; then
	if grep -qw mem /sys/power/state; then
		: # the state seat answers
	else
		substrate_notes="${substrate_notes} /sys/power/state carries no mem state: [$(tr -d '\n' </sys/power/state)]"
	fi
else
	substrate_notes="${substrate_notes} /sys/power/state is unreadable"
fi
if [ -w /sys/class/rtc/rtc0/wakealarm ]; then
	: # the wakealarm seat answers
else
	substrate_notes="${substrate_notes} /sys/class/rtc/rtc0/wakealarm is absent or unwritable"
fi
if [ -n "${substrate_notes}" ]; then
	fail_leg a-substrate "the guest kernel exposes no S3 seat on this boot:${substrate_notes}"
else
	pass_leg a-substrate
fi

# ── leg b: the blackout, reported against the wall span ───────────
echo "── z12 suspend proof: leg b (the sleep blackout, live) ──"
if [ -n "${substrate_notes}" ]; then
	fail_leg b-blackout "skipped (no S3 substrate - leg a named the seats it checked)"
else
	if ! "${BIN}" doctor --attach; then
		fail_leg b-blackout "the attach itself refused on this kernel (binary ${BIN})"
	else
		SUBJECT="${WORK}/subject"
		printf 'z12 subject\n' >"${SUBJECT}"
		# The window rides a timeout of its own: a wedged drain
		# fails the leg at 150s instead of hanging the payload (the
		# outer qemu timeout owns the last resort).
		timeout 150 "${BIN}" why "${SUBJECT}" --since "${WINDOW_SPAN}" --print-json >leg-b.json 2>leg-b.err &
		why_pid=$!
		sleep "${SETTLE_SECS}"
		# Clear any stale alarm first, then arm the relative one.
		echo 0 >/sys/class/rtc/rtc0/wakealarm 2>/dev/null || true
		if ! echo "+${SUSPEND_SECS}" >/sys/class/rtc/rtc0/wakealarm; then
			kill "${why_pid}" 2>/dev/null || true
			wait "${why_pid}" 2>/dev/null || true
			fail_leg b-blackout "the wakealarm refused the +${SUSPEND_SECS}s arm"
		else
			wall0=$(date +%s.%N)
			suspend_rc=0
			write_suspend_state || suspend_rc=$?
			wall1=$(date +%s.%N)
			# The one record the camera must still take after the
			# resume: the whole chain (programs, links, rings,
			# generation stamp) survived the sleep in RAM, and this
			# write is the proof that lands in the drain below.
			printf 'z12 post-resume write\n' >>"${SUBJECT}" 2>/dev/null || true
			wait "${why_pid}"
			why_rc=$?
			if [ "${suspend_rc}" -ne 0 ]; then
				fail_leg b-blackout "the suspend write itself failed (rc ${suspend_rc}) - the guest kernel refused the mem state"
			elif [ "${why_rc}" -ne 0 ]; then
				fail_leg b-blackout "the why window failed (rc ${why_rc}): $(tail -3 leg-b.err | tr '\n' ' ')"
			else
				# Assert 1: the blackout category rendered.
				if jq -e '[(.unaccounted // [])[] | .category] | index("sleep blackout") != null' leg-b.json >/dev/null 2>&1; then
					blackout_ok=1
				else
					blackout_ok=0
				fi
				# Assert 2: the locked wording carried the span.
				sleep_reason=$(jq -r 'first(.unaccounted[]? | select(.category == "sleep blackout") | .reason)' leg-b.json 2>/dev/null || true)
				span_tokens=$(printf '%s\n' "${sleep_reason}" | sed -n 's/.*the host spent \(.*\) asleep inside this capture.*/\1/p')
				if [ -n "${span_tokens}" ]; then
					reported=$(span_seconds "${span_tokens}")
				else
					reported=""
				fi
				# Assert 3: one write row landed after the resume.
				if jq -e '([.changes.events[]? | select(.kind == "wrote")] | length) >= 1' leg-b.json >/dev/null 2>&1; then
					wrote_ok=1
				else
					wrote_ok=0
				fi
				# The ground truth: the wall span the guest itself
				# measured around the suspend entry, an independent
				# clock (CLOCK_REALTIME rides the RTC through the
				# sleep) - not the BOOTTIME arithmetic the report
				# computed its span with.
				wall_span=$(awk -v a="${wall0}" -v b="${wall1}" 'BEGIN { printf "%.3f", b - a }')
				if [ -n "${reported}" ]; then
					delta=$(awk -v r="${reported}" -v w="${wall_span}" 'BEGIN { d = (r > w) ? r - w : w - r; printf "%.3f", d }')
					bounds_ok=$(awk -v r="${reported}" -v lo="${REPORTED_MIN}" -v hi="${REPORTED_MAX}" 'BEGIN { print (r >= lo && r <= hi) ? 1 : 0 }')
					delta_ok=$(awk -v d="${delta}" -v t="${SPAN_TOLERANCE}" 'BEGIN { print (d <= t) ? 1 : 0 }')
				else
					delta=""
					bounds_ok=0
					delta_ok=0
				fi
				echo "z12 leg b measurements: reported=${reported:-unparsed}s span=(${span_tokens:-none}) wall=${wall_span}s delta=${delta}s"
				if [ "${blackout_ok}" -eq 1 ] && [ -n "${reported}" ] &&
					[ "${wrote_ok}" -eq 1 ] && [ "${bounds_ok}" -eq 1 ] && [ "${delta_ok}" -eq 1 ]; then
					pass_leg b-blackout
				else
					fail_leg b-blackout "blackout=${blackout_ok} reported=${reported:-none}s wall=${wall_span}s bounds=${bounds_ok} delta=${delta_ok}(${delta}s) wrote_row=${wrote_ok} - see leg-b.json below"
				fi
			fi
		fi
		# The legs' own artifacts, printed on any failure - the CI
		# log is the post-mortem's one seat (the VM's filesystem dies
		# with it).
		if [ "${legs_failed}" -ne 0 ]; then
			echo "── z12 suspend proof artifacts (the failing legs' own bytes) ──"
			for artifact in leg-b.json leg-b.err; do
				[ -f "${artifact}" ] && {
					echo "--- ${artifact}"
					head -c 2000 "${artifact}"
					echo
				}
			done
		fi
	fi
fi

# ── leg c: the estate sweep, after the resume ──────────────────────
echo "── z12 suspend proof: leg c (the estate sweep, post-resume) ──"
if [ -n "${substrate_notes}" ]; then
	fail_leg c-sweep "skipped (no S3 substrate)"
else
	if "${BIN}" doctor --detach; then
		pass_leg c-sweep
	else
		fail_leg c-sweep "the detach refused after the resume (the pin estate survived, the sweep did not run clean)"
	fi
fi

if [ "${legs_failed}" -eq 0 ]; then
	echo "SANDBOX-VERDICT: PASS (legs passed: ${legs_passed})"
	exit 0
fi
echo "SANDBOX-VERDICT: FAIL (passed: ${legs_passed}, failed: ${legs_failed})"
exit 1
