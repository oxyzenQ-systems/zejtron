# SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
# SPDX-License-Identifier: AGPL-3.0-only OR Commercial
# shellcheck shell=bash
# OS: Linux only — zejtron is a Linux introspection tool.
#
# surface_json_contract.sh — the cross-verb JSON + exit-code contract.
#
# night-lts-p0 (the audit's R-3, and the net for the R-1 bug the
# audit caught): the per-verb automation contract, held in ONE seat
# instead of scattered per-surface lines. Two lanes:
#
#   1. the per-verb JSON envelope, run under FORCED COLOR - if any
#      painter ever routes into a JSON lane again, the escape bytes
#      land in the capture and the zero-escape law fails the leg
#      (the exact regression the audit's R-1 was: doctor's tracefs
#      field carried ANSI on a color terminal). Each verb also pins
#      exit 0, silent stderr, one pure JSON line, a typed object,
#      and the ledger envelope where the shape carries one;
#   2. the locked exit-code ladder - the guard refusals with the
#      exact codes the surfaces pinned, as one table (usage errors
#      2, runtime refusals 1) so an automation author can diff the
#      contract against this file alone.
#
# Root never required: every invocation here renders the snapshot or
# refusal lanes. Exercised flags: every verb's --print-json plus the
# guard cases below.

surface_json_contract() {
        local rc

        # ── 1. the per-verb JSON envelope under forced color ─────────────
        # One invocation per verb (CLICOLOR_FORCE=1 over a 256-color TERM
        # arms the stdout palette on a piped capture - the wrappers paint,
        # and any paint that leaks into the JSON dies on the ESC grep).
        # sig is the one non-ledger surface: its exit code carries the
        # signature verdict (an unsigned dev HEAD exits 1, the pinned
        # pairing), so the contract for sig is the JSON purity itself.
        local -a verbs=(path recent port proc holds touch why doctor doctor-ram net sig)
        local -a invocations=(
                "path sh --print-json"
                "recent . --print-json"
                "port --snapshot-only --print-json"
                "proc --me --print-json"
                "holds /etc/hosts --print-json"
                "touch /etc/hosts --print-json"
                "why /etc/passwd --print-json"
                "doctor --print-json"
                "doctor --symptom ram --print-json"
                "net --print-json"
                "sig --print-json"
        )
        local -a budgets=(20 5 5 10 5 5 5 5 10 5 10)
        local i verb invocation budget
        # The ledger envelope IS uniform across verbs now (night-lts-p1,
        # the audit's R-4 harmonization landed): every --print-json line's
        # first field is the typed ledger_version, and each family pins its
        # own value here - the ledger reports ride the ledger spec's
        # versions (the doctor's readiness envelope 2, the evidence
        # reports 4), the per-surface envelopes their own wire-contract
        # stamps (1). A value drift, a paint leak, or an unversioned new
        # verb fails the leg.
        local -a ledgered=(doctor:2 doctor-ram:2 holds:4 touch:4 why:4 path:1 recent:1 port:1 proc:1 net:1)
        local is_ledgered=false
        local ledgered_entry ledgered_verb ledger_version
        for i in "${!verbs[@]}"; do
                verb=${verbs[$i]}
                invocation=${invocations[$i]}
                budget=${budgets[$i]}
                is_ledgered=false
                ledger_version=""
                for ledgered_entry in "${ledgered[@]}"; do
                        ledgered_verb=${ledgered_entry%%:*}
                        if [[ "$verb" == "$ledgered_verb" ]]; then
                                is_ledgered=true
                                ledger_version=${ledgered_entry##*:}
                        fi
                done
                # shellcheck disable=SC2086 # the invocation IS the word list; quoting it would hand the binary one blob argv
                sm_run_env "$SM_SCRATCH/jc-$verb.out" "$SM_SCRATCH/jc-$verb.err" rc "$budget" \
                        CLICOLOR_FORCE=1 TERM=xterm-256color -- \
                        "$SM_DEFAULT_BIN" $invocation
                if [[ "$verb" == "sig" ]]; then
                        # The signature pairing (the cli-ux lab's law): an unsigned dev
                        # HEAD is a named refusal on stderr with exit 1, an authentic
                        # one a silent stdout with exit 0 - both are honest verdicts,
                        # the JSON must hold either way, and the streams follow the
                        # verdict, not the other way around.
                        if [[ "$rc" -eq 0 || "$rc" -eq 1 ]]; then
                                sm_pass "sig --print-json exits with its verdict (0|1, got $rc)"
                        else
                                sm_fail "sig --print-json exits with its verdict (0|1, got $rc)" \
                                        "exit status: want 0 or 1, got $rc"
                        fi
                        if [[ "$rc" -eq 0 ]]; then
                                sm_assert_silent_stderr "$SM_SCRATCH/jc-$verb.err" \
                                        "sig --print-json keeps stderr silent on the authentic verdict"
                        else
                                sm_assert_file_nonempty "$SM_SCRATCH/jc-$verb.err" \
                                        "sig --print-json names the unsigned refusal on stderr"
                        fi
                else
                        sm_assert_rc 0 "$rc" "$invocation exits 0 under forced color"
                        sm_assert_silent_stderr "$SM_SCRATCH/jc-$verb.err" \
                                "$invocation keeps stderr silent"
                fi
                sm_assert_pure_json "$SM_SCRATCH/jc-$verb.out" \
                        "$invocation stdout is pure JSON"
                if [[ "$(wc -l <"$SM_SCRATCH/jc-$verb.out")" -eq 1 ]]; then
                        sm_pass "$invocation stdout is one line"
                else
                        sm_fail "$invocation stdout is one line" \
                                "expected exactly 1 line, got $(wc -l <"$SM_SCRATCH/jc-$verb.out")"
                fi
                sm_assert_no_escapes "$SM_SCRATCH/jc-$verb.out" \
                        "$invocation carries zero escape bytes under forced color (the R-1 net)"
                sm_assert_json "$SM_SCRATCH/jc-$verb.out" '. | type == "object"' \
                        "$invocation stdout is a typed object"
                if [[ "$is_ledgered" == true ]]; then
                        sm_assert_json "$SM_SCRATCH/jc-$verb.out" '.ledger_version | type == "number"' \
                                "$invocation carries the typed ledger_version"
                        sm_assert_json "$SM_SCRATCH/jc-$verb.out" ".ledger_version == $ledger_version" \
                                "$invocation pins its ledger_version ($ledger_version)"
                fi
                sm_flag_used "${invocation%% *}"
                sm_flag_used "$invocation"
        done

        # ── 2. the locked exit-code ladder ───────────────────────────────
        # The audit's R-3: the guard refusals' codes live in ONE table an
        # automation author can diff. Usage errors (the argv never reached
        # the verb) exit 2; runtime refusals (the verb ran, the world said
        # no) exit 1 - the same codes the per-surface lanes pin, held here
        # as the cross-verb summary.
        sm_run "$SM_SCRATCH/x-path.out" "$SM_SCRATCH/x-path.err" rc 5 -- "$SM_DEFAULT_BIN" path
        sm_assert_rc 2 "$rc" "ladder: path without an argument exits 2 (usage)"
        sm_run "$SM_SCRATCH/x-port0.out" "$SM_SCRATCH/x-port0.err" rc 5 -- "$SM_DEFAULT_BIN" port 0
        sm_assert_rc 1 "$rc" "ladder: port 0 exits 1 (invalid port)"
        if grep -q "invalid port" "$SM_SCRATCH/x-port0.out" "$SM_SCRATCH/x-port0.err" 2>/dev/null; then
                sm_pass "ladder: port 0 names the invalid port"
        else
                sm_fail "ladder: port 0 names the invalid port" "neither stream mentioned 'invalid port'"
        fi
        sm_run "$SM_SCRATCH/x-conf.out" "$SM_SCRATCH/x-conf.err" rc 5 -- \
                "$SM_DEFAULT_BIN" port --listen --all
        sm_assert_rc 2 "$rc" "ladder: port --listen --all exits 2 (declared conflict)"
        sm_run "$SM_SCRATCH/x-dur.out" "$SM_SCRATCH/x-dur.err" rc 5 -- \
                "$SM_DEFAULT_BIN" recent "$SM_SCRATCH" --since nope
        sm_assert_rc 1 "$rc" "ladder: recent --since nope exits 1 (invalid duration)"
        if grep -q "invalid duration" "$SM_SCRATCH/x-dur.out" "$SM_SCRATCH/x-dur.err" 2>/dev/null; then
                sm_pass "ladder: recent --since nope names the invalid duration"
        else
                sm_fail "ladder: recent --since nope names the invalid duration" \
                        "neither stream mentioned 'invalid duration'"
        fi
        sm_run "$SM_SCRATCH/x-limit.out" "$SM_SCRATCH/x-limit.err" rc 5 -- \
                "$SM_DEFAULT_BIN" recent "$SM_SCRATCH" --limit 1000001
        sm_assert_rc 2 "$rc" "ladder: recent --limit 1000001 exits 2 (ranged parser)"
        sm_run "$SM_SCRATCH/x-depth.out" "$SM_SCRATCH/x-depth.err" rc 5 -- \
                "$SM_DEFAULT_BIN" proc --me --depth 0
        sm_assert_rc 2 "$rc" "ladder: proc --me --depth 0 exits 2 (usage)"
        sm_run "$SM_SCRATCH/x-sym.out" "$SM_SCRATCH/x-sym.err" rc 5 -- \
                "$SM_DEFAULT_BIN" doctor --symptom nonsense
        sm_assert_rc 1 "$rc" "ladder: doctor --symptom nonsense exits 1 (the vocabulary refusal)"
        sm_run "$SM_SCRATCH/x-holds.out" "$SM_SCRATCH/x-holds.err" rc 5 -- \
                "$SM_DEFAULT_BIN" holds "$SM_SCRATCH/no-such-file-3f9a"
        sm_assert_rc 1 "$rc" "ladder: holds <missing> exits 1 (path not found)"
        sm_run "$SM_SCRATCH/x-touch.out" "$SM_SCRATCH/x-touch.err" rc 5 -- \
                "$SM_DEFAULT_BIN" touch "$SM_SCRATCH/no-such-file-3f9a"
        sm_assert_rc 1 "$rc" "ladder: touch <missing> exits 1 (path not found)"
        sm_run "$SM_SCRATCH/x-why.out" "$SM_SCRATCH/x-why.err" rc 5 -- \
                "$SM_DEFAULT_BIN" why "$SM_SCRATCH/no-such-file-3f9a"
        sm_assert_rc 1 "$rc" "ladder: why <missing> exits 1 (path not found)"
}
