#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
"""zejtron realtime resource contract test — the end-to-end resource gate.

Measures the shipped binary's realtime resource cost across the three
lifecycle phases the owner's contract names — cold start, warmup, high
operational — end to end, then verifies every row against its contract
and ends with one machine-greppable verdict line:

    RRC-VERDICT: PASS   (exit 0)
    RRC-VERDICT: FAIL   (exit 1, the failed rows named above it)

zejtron is a read-only evidence ledger: a one-shot CLI surface, not a
long-running monitor, so the phases ride the invocation lifecycle the
binary actually lives:

    cold start   the FIRST full invocation after the binary lands
                 (spawn -> exit of `port`, the eBPF-window surface):
                 wall clock and RSS peak while the pages, the object
                 load path, and the probe windows pay their one-time
                 cost
    warmup       a fixed rotation over the whole verb surface
                 (port, proc, holds, path, recent, why, net, sig):
                 the steady-state wall clock and RSS the second and
                 every later invocation pays
    high         a sustained window of back-to-back verb rotations
    operational  while a REAL load worker drives the kernel surfaces
                 zejtron reads (process churn, loopback sockets, file
                 create/write/unlink/rename): every invocation is
                 sampled, RSS peak, CPU per run, the leak slope
                 (RSS against run index), and the throughput floor

Rows outside the phases:

    doctor       `zejtron doctor --attach` — the privileged one-shot
                 eBPF attach lifecycle. The row is first on purpose:
                 a runner that cannot carry the observers measures
                 nothing real, and the run fails here by name instead
                 of silently measuring a dormant binary.
    post-state   no zejtron process remains and the load worker and
                 its scratch tree are gone.

Contract rows (the first-season values are provisional the way the
sibling's lane taught: the bounds are generous over every locally
observed shape, the full JSON report rides every CI run as the
artifact, and a re-derivation reads fleet evidence, never a guess):

    doctor_attach_rc        == 0     the observers are live
    cold_wall_ms            <  6000  the one-time cost bound
    cold_rss_peak_mb        <  16.0  the first full lifecycle's RSS
    cold_exit_rc            == 0     the cold invocation completes
    warm_wall_median_ms     <  4000  the steady-state bound
    op_rss_peak_mb          <  16.0  every invocation under the row
    op_leak_kb_per_run      <  30    RSS flat across the window
    op_cpu_ms_per_run_avg   <  500   per-run CPU cost bound
    op_exit_failures        == 0     every invocation exits its
                                     honest rc (sig's 0|1 verdict
                                     pairing aside - the json-
                                     contract surface's own law)
    op_runs_per_sec         >= 0.3   the throughput floor
    post_resident_processes == 0     nothing stays behind
    post_scratch_removed    == 1     the load worker's tree is gone

The first-season bounds are calibrated from the first live runner
evidence (ubuntu-24.04, the observers attached): the privileged
event-window lifecycle peaks ~10 MB RSS - the object, the maps, the
ring buffers - and the owner's 5 MB figure stays the reference for
the userspace-only shape (the rootless lane measured 1.7-2.9 MB per
invocation). The event-window verbs ride their MINIMUM clamped
window (--since 1s; the defaults are port 60s, holds/why 10s), so
the rotation pays the whole attach/collect/detach lifecycle per run
without spending the phase budget on collection sleep. The full
JSON report rides every CI run as the artifact - a re-derivation
reads fleet evidence, never a guess.

The measurement budget is bounded by law: cold + warmup + operational
must sum to at most 300 seconds (the five-minute contract the workflow
declares); the engine refuses any phase plan past it.

Usage (root required — the attach lifecycle loads the observers):

    sudo ./scripts/bench/resource-contract.sh
    sudo ./scripts/bench/resource-contract.sh --binary /opt/zejtron/zejtron
    sudo ./scripts/bench/resource-contract.sh --json /tmp/rrc/report.json

Rootless behavior: exits 2 with the honest reason (the attach row and
every eBPF-window row would be a lie without the observers).
"""

import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import time

CLK_TCK = os.sysconf("SC_CLK_TCK")
SCRATCH = "/tmp/zejtron-rrc"

# The five-minute law: the phases may never sum past 300 s.
PHASE_BUDGET_S = 300

# The verb rotation the warmup and operational phases drive: every
# surface family in one cycle. The event-window verbs ride their
# MINIMUM clamped window (--since 1s, the CLI's own [1s, 1h] law):
# the default windows (port 60s, holds/why 10s) would spend the
# phase budget on collection sleep, while the minimum window still
# pays the whole privileged lifecycle - object load, attach, one
# collect, detach, render - the real per-invocation cost. `sig` is
# the one non-ledger surface: its exit code carries the signature
# verdict (0 on a signed HEAD, 1 on an unsigned dev HEAD, the
# json-contract surface's own pairing law) - the engine's exit row
# mirrors that pairing, and the RSS rows still cover it: sig is the
# heaviest surface (the self-hash and the masked layers), so the
# memory contract owes its teeth to its presence.
VERB_ROTATION = [
    ["port", "--since", "1s"],
    ["proc"],
    ["holds", "/etc/resolv.conf", "--since", "1s"],
    ["path", "sh"],
    ["recent", "--limit", "5"],
    ["why", "/etc/passwd", "--since", "1s"],
    ["net"],
    ["sig"],
]

# The load worker: REAL kernel events for the probes to read — process
# exec/exit churn, loopback socket state changes, file open/write/
# unlink/rename, and dirty folios — the surfaces the evidence ledger
# is FOR. One python child, one scratch tree, killed and verified at
# the end (the post-state row owns its removal).
LOAD_WORKER_CODE = """
import os, shutil, signal, socket, subprocess, sys, time
scratch = sys.argv[1]
shutil.rmtree(scratch, ignore_errors=True)
os.makedirs(scratch, exist_ok=True)
sink = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sink.bind(("127.0.0.1", 0))
dst = ("127.0.0.1", sink.getsockname()[1])
snd = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
pkt = b"x" * 1400
i = 0
while True:
    # process churn: exec + exit
    subprocess.run(["/bin/true"], check=False)
    # socket state churn: connect/close a loopback stream
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.bind(("127.0.0.1", 0))
    probe.close()
    # traffic + syscall volume
    for _ in range(64):
        snd.sendto(pkt, dst)
    # file churn: create, write, rename, unlink (dirty folios ride the writes)
    p = os.path.join(scratch, f"f{i % 64}.dat")
    with open(p, "wb") as f:
        f.write(b"y" * 4096)
        f.flush()
    q = p + ".renamed"
    os.rename(p, q)
    with open(q, "ab") as f:
        f.write(b"z" * 4096)
    os.unlink(q)
    i += 1
    time.sleep(0.02)
"""


def fail(msg):
    print(f"resource-contract: cannot run — {msg}", file=sys.stderr, flush=True)
    sys.exit(2)


def sample_status(pid):
    """One /proc sample: (rss_kb, threads) or None."""
    try:
        with open(f"/proc/{pid}/status") as f:
            status = {}
            for line in f:
                k, _, v = line.partition(":")
                status[k.strip()] = v.strip()
        return int(status["VmRSS"].split()[0]), int(status["Threads"])
    except (OSError, KeyError, ValueError):
        return None


def sample_stat(pid):
    """(utime+stime jiffies) or None."""
    try:
        with open(f"/proc/{pid}/stat") as f:
            fields = f.read().split()
        return int(fields[13]) + int(fields[14])
    except (OSError, ValueError, IndexError):
        return None


def run_invocation(binary, args, interval, timeout_s=30.0):
    """One measured invocation: spawn, sample tightly, wait.

    Returns (wall_ms, rss_peak_kb, cpu_jiffies, rc, samples). The
    loop samples VmRSS and the utime+stime jiffies on the same
    cadence; a run that vanishes before the first sample lands
    (samples 0) contributes nothing but its wall clock. A run that
    outlives timeout_s is killed - a wedged verb can never stall
    the phase budget, and its honest (killed) rc fails the exit row.
    """
    t0 = time.monotonic()
    proc = subprocess.Popen(
        [binary] + args,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    pid = proc.pid
    rss_peak_kb = 0
    jiffies = 0
    samples = 0
    while proc.poll() is None:
        if time.monotonic() - t0 > timeout_s:
            proc.kill()
            break
        st = sample_status(pid)
        jt = sample_stat(pid)
        if st:
            rss_peak_kb = max(rss_peak_kb, st[0])
        if jt:
            jiffies = max(jiffies, jt)
        if st or jt:
            samples += 1
        time.sleep(interval)
    wall_ms = (time.monotonic() - t0) * 1000.0
    rc = proc.wait()
    return wall_ms, rss_peak_kb, jiffies, rc, samples


def median(xs):
    ys = sorted(xs)
    n = len(ys)
    if n == 0:
        return None
    return ys[n // 2] if n % 2 else (ys[n // 2 - 1] + ys[n // 2]) / 2.0


def fit_slope_kb_per_run(rss_peaks):
    """Linear fit of RSS (KB) against run index over the window."""
    ys = [r for r in rss_peaks if r is not None and r > 0]
    n = len(ys)
    if n < 10:
        return None
    xs = list(range(n))
    mean_x = sum(xs) / n
    mean_y = sum(ys) / n
    denom = sum((x - mean_x) ** 2 for x in xs)
    if denom == 0:
        return None
    slope = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys)) / denom
    return slope


class LoadWorker:
    """The kernel-event driver for the operational phase."""

    def __init__(self):
        self.proc = None

    def start(self):
        self.proc = subprocess.Popen(
            [sys.executable, "-c", LOAD_WORKER_CODE, SCRATCH],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        # Let the churn begin before the measurement window opens.
        time.sleep(1.0)

    def stop(self):
        if self.proc is None:
            return
        try:
            self.proc.send_signal(signal.SIGKILL)
            self.proc.wait(timeout=5)
        except (ProcessLookupError, subprocess.TimeoutExpired):
            pass
        self.proc = None


def resident_binary_processes(name):
    alive = []
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open(f"/proc/{pid}/comm") as f:
                if f.read().strip() == name:
                    alive.append(int(pid))
        except OSError:
            continue
    return alive


def run_contract(args):
    total = args.cold_cap + args.warmup_s + args.operational_s
    if total > PHASE_BUDGET_S:
        fail(
            f"phase budget {total}s exceeds the {PHASE_BUDGET_S}s "
            "five-minute contract — shrink the phases"
        )
    if os.geteuid() != 0:
        fail(
            "root required — the attach lifecycle loads the eBPF observers; "
            "every row below would be a lie without them"
        )
    if not os.path.isfile(args.binary) or not os.access(args.binary, os.X_OK):
        fail(f"binary not found or not executable: {args.binary}")

    name = os.path.basename(args.binary)

    # Sanity: the binary answers -V before anything is measured.
    ver = subprocess.run([args.binary, "-V"], capture_output=True, text=True)
    if ver.returncode != 0:
        fail(f"binary -V failed (rc {ver.returncode})")
    print(f"RRC-RESULT: binary {ver.stdout.strip().splitlines()[0]}")

    # The doctor gate: the observers must be live on THIS kernel. The
    # row is first on purpose — the sibling lane's own lesson: a
    # runner that cannot carry the monitor measures nothing enforced.
    att = subprocess.run(
        [args.binary, "doctor", "--attach"], capture_output=True, text=True
    )
    print(f"RRC-RESULT: doctor --attach rc={att.returncode} (the observer gate)")
    if att.returncode != 0:
        # The observer gate: a runner that cannot carry the observers
        # measures nothing real - fail here, by name, before the
        # phases burn their budget on a dormant binary.
        print(f"RRC-VERDICT: FAIL (doctor_attach_rc={att.returncode})")
        return 1

    report = {
        "meta": {
            "binary": args.binary,
            "phases_s": {
                "cold_cap": args.cold_cap,
                "warmup": args.warmup_s,
                "operational": args.operational_s,
                "total": total,
            },
        },
        "doctor": {"attach_rc": att.returncode},
        "cold": {},
        "warmup": {},
        "operational": {},
        "post_state": {},
        "contracts": [],
    }

    # ── cold start: the first full invocation (spawn -> exit) ────────
    # `port --since 1s` carries the eBPF window: the one-time object
    # load, the attach, the one-second collect, the render — the
    # whole lifecycle one invocation owns, at the minimum clamped
    # window. The cold cap is a kill switch, not a wish: a wedged
    # first run dies at the cap and fails the rows by name.
    cold_wall_ms, cold_rss_kb, _, cold_rc, cold_samples = run_invocation(
        args.binary, ["port", "--since", "1s"], args.interval, timeout_s=args.cold_cap
    )
    report["cold"] = {
        "verb": "port",
        "rc": cold_rc,
        "wall_ms": round(cold_wall_ms, 1),
        "rss_peak_mb": round(cold_rss_kb / 1024.0, 3) if cold_rss_kb else None,
        "samples": cold_samples,
    }
    print(
        f"RRC-RESULT: cold port rc={cold_rc} wall={cold_wall_ms:.1f}ms "
        f"rss_peak={cold_rss_kb / 1024.0:.2f}MB"
    )

    # ── warmup: one rotation over the whole verb surface ────────────
    warm_runs = []
    for verb in VERB_ROTATION:
        wall_ms, rss_kb, _, rc, _ = run_invocation(args.binary, verb, args.interval)
        warm_runs.append(
            {
                "verb": " ".join(verb),
                "rc": rc,
                "wall_ms": round(wall_ms, 1),
                "rss_peak_kb": rss_kb,
            }
        )
    warm_walls = [r["wall_ms"] for r in warm_runs]
    warm_rss = max((r["rss_peak_kb"] for r in warm_runs), default=0)
    warm_median = median(warm_walls)
    report["warmup"] = {
        "runs": warm_runs,
        "wall_median_ms": round(warm_median, 1) if warm_median else None,
        "rss_peak_mb": round(warm_rss / 1024.0, 3) if warm_rss else None,
    }
    print(
        f"RRC-RESULT: warmup runs={len(warm_runs)} "
        f"wall_median={warm_median}ms rss_peak={warm_rss / 1024.0:.2f}MB"
    )

    # ── high operational: back-to-back rotations under REAL load ────
    worker = LoadWorker()
    worker.start()
    op_runs = 0
    op_exit_failures = 0
    op_rss_peaks = []
    op_cpu_ms = []
    t_op0 = time.monotonic()
    while time.monotonic() - t_op0 < args.operational_s:
        verb = VERB_ROTATION[op_runs % len(VERB_ROTATION)]
        wall_ms, rss_kb, jiffies, rc, samples = run_invocation(
            args.binary, verb, args.interval
        )
        op_runs += 1
        # The exit law, mirroring the json-contract surface's own
        # pairing: every verb must exit 0 EXCEPT `sig`, whose exit
        # code carries the signature verdict (0 on a signed HEAD, 1
        # on an unsigned dev HEAD - the honest fail-closed pairing).
        # Anything else fails the row.
        if rc > 1 or (rc != 0 and verb[0] != "sig"):
            op_exit_failures += 1
        if rss_kb:
            op_rss_peaks.append(rss_kb)
        if jiffies:
            # The honest per-run CPU cost: the utime+stime the kernel
            # charged the invocation (wall under load includes waiting
            # on other processes, which is not the binary's cost).
            op_cpu_ms.append(jiffies / CLK_TCK * 1000.0)
    op_elapsed = time.monotonic() - t_op0
    worker.stop()
    # The worker dies by SIGKILL (it cannot clean up after itself),
    # so the engine owns the scratch teardown - and the post-state
    # row below verifies the removal honestly.
    shutil.rmtree(SCRATCH, ignore_errors=True)

    op_rss_peak_kb = max(op_rss_peaks, default=0)
    leak = fit_slope_kb_per_run(op_rss_peaks)
    cpu_ms = [c for c in op_cpu_ms if c is not None]
    cpu_avg = sum(cpu_ms) / len(cpu_ms) if cpu_ms else None
    rps = op_runs / op_elapsed if op_elapsed > 0 else None
    report["operational"] = {
        "runs": op_runs,
        "elapsed_s": round(op_elapsed, 1),
        "runs_per_sec": round(rps, 2) if rps else None,
        "exit_failures": op_exit_failures,
        "rss_peak_mb": round(op_rss_peak_kb / 1024.0, 3) if op_rss_peak_kb else None,
        "leak_kb_per_run": round(leak, 3) if leak is not None else None,
        "cpu_ms_per_run_avg": round(cpu_avg, 1) if cpu_avg else None,
    }
    o = report["operational"]
    print(
        f"RRC-RESULT: op runs={o['runs']} ({o['runs_per_sec']}/s) "
        f"rss_peak={o['rss_peak_mb']}MB leak={o['leak_kb_per_run']}KB/run "
        f"cpu_avg={o['cpu_ms_per_run_avg']}ms failures={o['exit_failures']}"
    )

    # ── the post-state: nothing stays behind ────────────────────────
    alive = resident_binary_processes(name)
    scratch_gone = not os.path.exists(SCRATCH)
    report["post_state"] = {
        "resident_processes": alive,
        "scratch_removed": scratch_gone,
    }
    print(
        f"RRC-RESULT: post-state resident_{name}={len(alive)} "
        f"scratch_removed={scratch_gone}"
    )

    # ── the contract verdicts ───────────────────────────────────────
    def row(name_, value, op, limit, unit, hard=True):
        if value is None:
            verdict = "FAIL" if hard else "WARN"
        elif op == "<":
            verdict = "PASS" if value < limit else ("FAIL" if hard else "WARN")
        elif op == ">=":
            verdict = "PASS" if value >= limit else ("FAIL" if hard else "WARN")
        else:
            verdict = "PASS" if value == limit else ("FAIL" if hard else "WARN")
        report["contracts"].append(
            {
                "name": name_,
                "value": value,
                "op": op,
                "limit": limit,
                "unit": unit,
                "verdict": verdict,
            }
        )
        print(
            f"RRC-RESULT: {name_}={value}{unit} "
            f"contract {op} {limit}{unit} -> {verdict}"
        )

    row("doctor_attach_rc", att.returncode, "==", 0, "")
    # First-season bounds calibrated from the first live runner
    # evidence (ubuntu-24.04, the observers attached): the window
    # verbs complete their 1s window in ~1-2 s wall and peak
    # ~10 MB RSS (the object, the maps, the ring buffers - the
    # privileged lifecycle's own cost); the bounds keep headroom
    # over that evidence and the JSON artifact rides every run so a
    # re-derivation reads fleet numbers, never a guess. The owner's
    # 5 MB figure stays the REFERENCE for the userspace-only shape
    # (the rootless lane measured 1.7-2.9 MB per invocation).
    row("cold_wall_ms", report["cold"]["wall_ms"], "<", 6000.0, "ms")
    row("cold_rss_peak_mb", report["cold"]["rss_peak_mb"], "<", 16.0, "MB")
    row("cold_exit_rc", cold_rc, "==", 0, "")
    row("warm_wall_median_ms", report["warmup"]["wall_median_ms"], "<", 4000.0, "ms")
    row("op_rss_peak_mb", report["operational"]["rss_peak_mb"], "<", 16.0, "MB")
    row(
        "op_leak_kb_per_run",
        report["operational"]["leak_kb_per_run"],
        "<",
        30.0,
        "KB/run",
    )
    row(
        "op_cpu_ms_per_run_avg",
        report["operational"]["cpu_ms_per_run_avg"],
        "<",
        500.0,
        "ms",
    )
    row("op_exit_failures", op_exit_failures, "==", 0, "")
    row("op_runs_per_sec", report["operational"]["runs_per_sec"], ">=", 0.3, "/s")
    row("post_resident_processes", len(alive), "==", 0, "")
    row("post_scratch_removed", 1 if scratch_gone else 0, "==", 1, "")

    failed = [c["name"] for c in report["contracts"] if c["verdict"] == "FAIL"]
    if failed:
        print(f"RRC-VERDICT: FAIL ({', '.join(failed)})")
        verdict = 1
    else:
        print("RRC-VERDICT: PASS")
        verdict = 0

    if args.json:
        os.makedirs(os.path.dirname(os.path.abspath(args.json)), exist_ok=True)
        with open(args.json, "w") as f:
            json.dump(report, f, indent=2)
        print(f"RRC-RESULT: report written to {args.json}")
    return verdict


def main():
    ap = argparse.ArgumentParser(
        description="zejtron realtime resource contract test "
        "(cold start / warmup / high operational, contract-verified)"
    )
    ap.add_argument("--binary", default="/opt/zejtron/zejtron")
    ap.add_argument("--json", default=None, help="write the full report as JSON to this path")
    ap.add_argument(
        "--cold-cap",
        type=float,
        default=10.0,
        help="cold-start cap in seconds (the first invocation must land)",
    )
    ap.add_argument("--warmup-s", type=float, default=25.0)
    ap.add_argument("--operational-s", type=float, default=150.0)
    ap.add_argument(
        "--interval",
        type=float,
        default=0.002,
        help="sampling interval in seconds (per-invocation poll)",
    )
    args = ap.parse_args()
    sys.exit(run_contract(args))


if __name__ == "__main__":
    main()
