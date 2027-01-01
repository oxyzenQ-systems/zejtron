#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
# OS: Linux only — zejtron is a Linux introspection tool; no other OS is supported.
#
# ZEJTRON TRACKED-NAMES GATE (night-cybermaster-14)
#
# The second wall behind .gitignore: no git-TRACKED file may carry a
# secret name or a junk name. .gitignore stops a careless `git add`;
# this seat stops the path around it — `git add -f`, a rename, a
# tool that writes into the tree — by failing the wholesale run on
# the tracked path itself, by name. The zyntralium reference's gate
# (its night-cybermaster-1) ported to zejtron's tracked lanes.
#
# What it refuses, on the path:
#   secrets: .env, .env.* (.env.example excepted), .secret,
#            *.secret, secrets/, *.pem, *.key, id_rsa*, id_ed25519*
#   junk:    target/, *.o (the tracked object under ebpf-prebuilt/
#            is the exception), *.profraw, *.gcda, *.gcno, core,
#            core.N, *.tmp, *.bak, *.orig, *.rej, *.swp, *.swo, *~,
#            .DS_Store, Thumbs.db, .idea/, .vscode/, and the cache
#            and build trees of every toolchain: __pycache__/, *.pyc,
#            *.pyo, .mypy_cache/, .pytest_cache/, .ruff_cache/,
#            .hypothesis/, .tox/, .nox/, .venv/, venv/, node_modules/,
#            .cache/, .direnv/, .eslintcache, *.tsbuildinfo,
#            CMakeCache.txt, CMakeFiles/, cmake-build-*/,
#            compile_commands.json, the AI workdirs (.claude/,
#            .cursor/, codex/, agent/), and the workspace artifact
#            directories (skills/, upload/, tool-results/, download/)
# The two lists mirror .gitignore by design; a pattern added there
# joins here in the same change.
#
# Usage: bash scripts/gates/check-tracked-names.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

python3 - <<'PYEOF'
import re
import subprocess
import sys

SECRET = [re.compile(p) for p in (
    r"(^|/)\.env(\.[^/]*)?$", r"(^|/)\.secret$", r"\.secret$",
    r"^secrets/", r"\.pem$", r"\.key$",
    r"(^|/)id_rsa[^/]*$", r"(^|/)id_ed25519[^/]*$",
)]
JUNK = [re.compile(p) for p in (
    r"(^|/)__pycache__/", r"\.py[co]$", r"(^|/)target/", r"\.o$",
    r"\.(profraw|gcda|gcno)$", r"(^|/)core(\.[0-9]+)?$",
    r"\.(tmp|bak|orig|rej|swp|swo)$", r"~$",
    r"(^|/)\.DS_Store$", r"(^|/)Thumbs\.db$",
    r"(^|/)\.idea/", r"(^|/)\.vscode/",
    r"(^|/)(\.mypy_cache|\.pytest_cache|\.ruff_cache|\.hypothesis"
    r"|\.tox|\.nox|\.venv|venv|node_modules|\.cache|\.direnv)/",
    r"\.(eslintcache|tsbuildinfo)$", r"(^|/)CMakeFiles/",
    r"(^|/)CMakeCache\.txt$", r"(^|/)cmake-build-[^/]*/",
    r"(^|/)compile_commands\.json$",
    r"(^|/)(\.claude|\.cursor|codex|agent)/",
    r"(^|/)(skills|upload|tool-results|download)/",
)]


def allowed(path):
    # The lanes the project tracks on purpose: the verified eBPF
    # object under its manifest, and the env template.
    return path.startswith("ebpf-prebuilt/") or path == ".env.example"


tracked = subprocess.run(
    ["git", "ls-files", "-z"], check=True, capture_output=True
).stdout.split(b"\0")
findings = []
for raw in tracked:
    if not raw:
        continue
    path = raw.decode("utf-8", "surrogateescape")
    if allowed(path):
        continue
    for kind, rules in (("secret", SECRET), ("junk", JUNK)):
        if any(rule.search(path) for rule in rules):
            findings.append("  %s name tracked: %s" % (kind, path))
            break
if findings:
    print("TRACKED-NAMES FAIL (%d finding(s)):" % len(findings))
    for finding in findings[:20]:
        print(finding)
    if len(findings) > 20:
        print("  ... and %d more" % (len(findings) - 20))
    print("  a secret or junk name never rides a commit; untrack it:")
    print("    git rm --cached <path>   (the .gitignore wall then owns it)")
    sys.exit(1)
print("OK: no secret or junk name is tracked")
PYEOF
