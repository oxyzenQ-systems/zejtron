#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
# OS: Linux only — zejtron is a Linux introspection tool.
#
# THE SHIP LANE ORCHESTRA (night-independent-4): the zero-secret
# replacement for the retired MAINTENANCE_PAT bypass push. The owner
# emptied the ruleset bypass list and deleted the stored PAT, so the
# old direct push to the default branch can never evaluate as an
# allowed actor again - and it must not, that was the whole point.
# This script ships the validated dependency lane through the same
# wall every human ships through: a lane pull request.
#
# The three GitHub facts the design rides:
#
# 1. A pull request the job token (GITHUB_TOKEN) opens lands its
#    pull_request events in the APPROVAL-REQUIRED state - a user
#    with write access would have to click "Approve workflows to
#    run" before any pull_request lane starts. That click is exactly
#    the manual step this lane exists to remove, so the ship
#    approves the pending run itself - and it MUST: the ruleset
#    counts a required check only when it comes from the pull
#    request's own check suite, so a dispatched green run alone
#    leaves the pull request blocked. The dispatched run stays as
#    the backstop that reports even when the approval is refused.
#
# 2. Auto-merge (armed below, REBASE - one of the two methods the
#    ruleset allows) is evaluated server-side: it fires the moment
#    the required check on the pull request concludes green, with no
#    human in the loop. The owner's Sunday verdict is then: green
#    merges, red closes (the post-ship witness), nothing waits.
#
# 3. GitHub's "Automatically delete head branches" setting never
#    fires for a merge the job token performs: the GITHUB_TOKEN is
#    an app installation token and the setting honors user and
#    merge-queue merges only - proven live when lane pull request #8
#    merged on 2026-12-10 and the branch survived its own green
#    merge - and lane pull request #18 (2026-12-19) proved the
#    second edge live: the required check outlived the ship's own
#    embedded watchdog window, the merge landed with the run
#    already gone, and the branch lingered. So the branch deletion
#    moved out of the ship's budget into the post-ship witness
#    (night-master-infra-1, the zylaxium alignment port: the
#    maintenance workflow's witness job riding
#    scripts/ci/lane-watchdog.sh, its own 20-minute budget and
#    1050-second wall) - it deletes the lane branch with its own
#    hand on the merge it observes, and the lane janitor
#    (scripts/ci/lane-janitor.sh, daily 03:00 UTC) owns a merge
#    that outlives the witness window: the branch never outlives
#    the day.
#
# The never-linger law: a failed pass may leave a lane pull request
# or a lane branch behind - the supersede step closes and deletes
# every stale one before this pass ships, so at most one lane pull
# request exists at any time and a red Sunday never stacks debris. A
# green Sunday stacks nothing either: the two fact-3 deletion
# seats (the witness, the janitor) keep a merged branch from ever
# lingering longer than a day. And (night-independent-8) an open
# lane pull request outlives nothing either: the expiry pass
# (scripts/ci/lane-expiry.sh, riding the same daily janitor run)
# closes every open lane pull request older than the expiry TTL
# (default 86400 seconds, one day) with an explanatory comment, so
# a lane whose required check never concludes - the approval nobody
# clicks, the arming that never fired, the witness that died - is
# closed and swept within a day, not a week.
#
# The script must run from the repository root of the checked-out
# default branch with the lane commit already made (it pushes the
# committed HEAD); the workflow owns the git plumbing on the tree,
# this file owns the shipping lifecycle.
#
# Usage:
#   scripts/ci/ship-dependency-lane.sh \
#     --head <lane branch> --base <default branch> \
#     --title <pull request title> --body-file <path>
#
# Environment:
#   GITHUB_TOKEN      the Actions job token (contents/pull-requests/
#                     actions write are granted by the calling job)
#   GITHUB_REPOSITORY the 'owner/name' repository
#
# Exit codes: 0 the lane is shipped and armed (the post-ship witness
# owns both endings from there); 1 a shipping step failed (CALL OWNER
# - inspect the run); 2 usage.

set -Eeuo pipefail

head_branch=""
base_branch=""
pr_title=""
body_file=""
while [[ $# -gt 0 ]]; do
	case "$1" in
	--head)
		head_branch="${2:?}"
		shift 2
		;;
	--base)
		base_branch="${2:?}"
		shift 2
		;;
	--title)
		pr_title="${2:?}"
		shift 2
		;;
	--body-file)
		body_file="${2:?}"
		shift 2
		;;
	*)
		echo "error: unknown argument: $1" >&2
		exit 2
		;;
	esac
done

if [[ -z "$head_branch" || -z "$base_branch" || -z "$pr_title" || -z "$body_file" ]]; then
	echo "error: --head, --base, --title and --body-file are all required" >&2
	exit 2
fi

: "${GITHUB_TOKEN:?GITHUB_TOKEN must be set}"
: "${GITHUB_REPOSITORY:?GITHUB_REPOSITORY must be set}"

API="https://api.github.com/repos/${GITHUB_REPOSITORY}"
# The lane prefix every supersede step treats as its own (the branch
# spelling belongs to this script; the workflow passes it through).
LANE_PREFIX="chore/deps-weekly-"
# The quality ruleset's one required status check - the fast lane's
# job name (ci.yml names the job so a reader can copy the name into a
# terminal). The post-ship witness (scripts/ci/lane-watchdog.sh)
# carries the same name as its own default and reads the check runs
# off the lane commit itself.

api() { # api <method> <path> [json-data]
	local method="$1" path="$2" data="${3:-}"
	local args=(
		-sS --fail-with-body --retry 5 --retry-delay 5
		-X "$method"
		-H "Authorization: Bearer ${GITHUB_TOKEN}"
		-H "Accept: application/vnd.github+json"
	)
	if [[ -n "$data" ]]; then
		args+=(-H "Content-Type: application/json" -d "$data")
	fi
	curl "${args[@]}" "${API}${path}"
}

json_value() { # json_value <python-expression> - reads JSON on stdin
	python3 -c "
import json, sys
try:
    data = json.load(sys.stdin)
    print($1)
except Exception:
    pass
" 2>/dev/null
}

echo "== The supersede pass (the never-linger law) =="
# Close every open lane pull request a previous pass left behind,
# then delete every stale lane branch on the remote. The current
# pass's branch has not been pushed yet, so it can never supersede
# itself.
api GET "/pulls?state=open&per_page=100" |
	python3 -c '
import json, sys
for pr in json.load(sys.stdin):
    if pr["head"]["ref"].startswith("chore/deps-weekly-"):
        print(pr["number"])
' |
	while read -r stale_pr; do
		echo "closing stale lane pull request #${stale_pr}"
		api PATCH "/pulls/${stale_pr}" '{"state":"closed"}' >/dev/null || true
	done

git ls-remote --heads origin |
	awk -v prefix="refs/heads/${LANE_PREFIX}" 'index($2, prefix) == 1 {print $2}' |
	while read -r stale_ref; do
		echo "deleting stale lane branch ${stale_ref#refs/heads/}"
		git push origin --delete "${stale_ref#refs/heads/}" >/dev/null 2>&1 || true
	done

echo "== Pushing the lane branch ${head_branch} =="
git push origin "HEAD:refs/heads/${head_branch}"

echo "== Opening the lane pull request =="
pr_json="$(python3 -c '
import json, sys
print(json.dumps({
    "title": sys.argv[1],
    "head": sys.argv[2],
    "base": sys.argv[3],
    "body": open(sys.argv[4]).read(),
    "maintainer_can_modify": True,
}))
' "$pr_title" "$head_branch" "$base_branch" "$body_file")"
created="$(api POST /pulls "$pr_json")"
pr_number="$(printf '%s' "$created" | json_value 'data["number"]')"
pr_node="$(printf '%s' "$created" | json_value 'data["node_id"]')"
head_sha="$(printf '%s' "$created" | json_value 'data["head"]["sha"]')"
if [[ -z "$pr_number" || -z "$pr_node" || -z "$head_sha" ]]; then
	echo "error: the pull request was created but the answer could not be read" >&2
	exit 1
fi
echo "lane pull request #${pr_number}: ${GITHUB_REPOSITORY} head ${head_sha:0:10}"

# The witness handles (night-master-infra-1, the zylaxium alignment):
# the ship hands the lane pull request number and its branch to the
# calling workflow through GITHUB_OUTPUT, and the maintenance
# workflow's post-ship witness job feeds them to
# scripts/ci/lane-watchdog.sh. Emitted the moment the pull request
# exists, so a ship that dies on any later step still leaves a
# witness watching both endings of the lane it opened.
if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
	{
		echo "pr_number=${pr_number}"
		echo "pr_branch=${head_branch}"
	} >>"${GITHUB_OUTPUT}"
fi

echo "== Approving the pending pull_request run =="
# The required check must come from the pull request's OWN check
# suite: a check run on the head SHA from any other event (a
# dispatch, a push) is ignored by the ruleset's evaluation - proven
# live: a dispatched green run left the lane pull request blocked
# with 'Required status check "build.sh check-all -q" is expected'.
# The pull_request events a job-token pull request creates land in
# the APPROVAL-REQUIRED state, so the ship approves them itself -
# the one action:write use that turns the pending run into the
# check the ruleset counts. Since the fast lane's head-ref checkout
# (ci.yml, night-independent-4) the approved run proves the branch
# head - the unsigned commit a rebase-merge repo actually ships -
# and goes green; the dispatched run below stays as the
# belt-and-braces backstop that reports even when the approval is
# refused.
api GET "/actions/runs?branch=${head_branch}&per_page=20" |
	python3 -c '
import json, sys
for run in json.load(sys.stdin).get("workflow_runs", []):
    if run["event"] == "pull_request" and run["status"] == "action_required":
        print(run["id"])
' |
	while read -r pending_run; do
		if api POST "/actions/runs/${pending_run}/approve" >/dev/null 2>&1; then
			echo "approved pending pull_request run ${pending_run}"
		else
			echo "approval of pull_request run ${pending_run} was refused - the dispatched run below is the backstop"
		fi
	done

echo "== Dispatching the fast lane on ${head_branch} =="
# workflow_dispatch always creates runs (the documented exception to
# the job-token recursion rule); the run is the same check-all gate on
# the exact lane tree, and its job name is the required check.
api POST "/actions/workflows/ci.yml/dispatches" "{\"ref\":\"${head_branch}\"}" >/dev/null
echo "fast lane dispatched on ${head_branch}"

echo "== Arming auto-merge (REBASE) =="
# Armed server-side: GitHub merges the pull request by itself the
# moment the required check on the head commit concludes green. If
# arming is refused (a race the post-ship witness's direct-merge
# fallback owns), the lane still ships - the error is loud, not fatal.
if ! curl -sS --fail-with-body --retry 5 --retry-delay 5 -X POST \
	-H "Authorization: Bearer ${GITHUB_TOKEN}" \
	-H "Content-Type: application/json" \
	-d "$(python3 -c '
import json, sys
print(json.dumps({
    "query": """mutation {
      enablePullRequestAutoMerge(input: {pullRequestId: "%s", mergeMethod: REBASE}) {
        pullRequest { number autoMergeRequest { enabledAt } }
      }
    }""" % sys.argv[1],
}))
' "$pr_node")" https://api.github.com/graphql; then
	echo "::warning::auto-merge arming was refused - the post-ship witness direct-merge fallback owns the merge"
fi

echo "== The lane is armed =="
# The ship ends here (night-master-infra-1, the zylaxium alignment):
# the post-ship witness (the maintenance workflow's witness job,
# scripts/ci/lane-watchdog.sh) owns both endings from here - a merge
# it observes deletes the branch by the witness's own hand, a red
# required check closes the pull request and deletes the branch, a
# green-but-unmerged lane merges directly after three green polls,
# and a lane neither merged nor armed inside the witness window
# fails visibly (the zero-parked-PR law). The ship job's own budget
# is no longer the observation window: the witness carries its own
# 20-minute job budget and a 1050-second wall, and the lane janitor
# owns whatever outlives both.
echo "lane pull request #${pr_number} armed with auto-merge (REBASE)"
echo "the post-ship witness watches both endings; the daily lane janitor owns the rest"
