#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
# OS: Linux only — zejtron is a Linux introspection tool; no other OS is supported.
#
# ZEJTRON DOCS INDEX COMPLETENESS CHECK (night-cybermaster-21, the
# zyntralium reference's check-audits-index.sh recipe over zejtron's
# docs tree)
#
# docs/README.md calls itself the map of the docs tree. A
# stale-reference sweep checks that the map's links RESOLVE, never
# that the map COVERS the directory it maps - the two instruments see
# different halves of the same lie, and the coverage half had no eyes:
# an audit doc that ships without an index row breaks nothing. This
# gate is the recipe, machine-enforced at every push: every tracked
# .md under docs/ (the index itself excepted) must carry a canonical
# ](...md) link row in docs/README.md. A doc that ships without a row
# fails the push, so the institutional-memory map can never drift
# behind the records.
#
# Scope honesty (one contract, one place): this gate owns COVERAGE
# only. A dead index row - a link pointing at a path that no longer
# exists - is the stale-reference sweep's business, never this gate's.
#
# Usage: bash scripts/gates/check-docs-index.sh

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

python3 - <<'PYEOF'
import re
import subprocess
import sys
from pathlib import Path

INDEX = Path("docs/README.md")
if not INDEX.is_file():
    print("FAIL: docs/README.md is missing - the map itself")
    sys.exit(1)

text = INDEX.read_text(encoding="utf-8")
# The index's rows are relative to docs/; a ../ link climbs to the root.
covered = set()
for link in re.findall(r"\]\(([^)#\s]+\.md)", text):
    path = (Path("docs") / link).resolve()
    covered.add(str(path.relative_to(Path.cwd().resolve())))

tracked = subprocess.run(
    ["git", "ls-files", "-z", "--", "docs"],
    check=True, capture_output=True,
).stdout.split(b"\0")
missing = []
for raw in sorted(tracked):
    if not raw:
        continue
    path = raw.decode("utf-8", "surrogateescape")
    if not path.endswith(".md") or path == "docs/README.md":
        continue
    if path not in covered:
        missing.append(path)

if missing:
    print(f"INDEX FAIL ({len(missing)} tracked doc(s) without an index row):")
    for path in missing:
        print(f"  {path}")
    print("  every tracked doc carries a docs/README.md row - add the row; the institutional memory must stay mappable")
    sys.exit(1)
print(f"OK: every tracked doc under docs/ carries a docs/README.md row ({len(covered)} link target(s) in the map)")
PYEOF
