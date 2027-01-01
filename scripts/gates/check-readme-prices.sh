#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
# OS: Linux only — zejtron is a Linux introspection tool; no other OS is supported.
#
# ZEJTRON README PRICE-ECHO GATE (night-cybermaster-23, the zyntralium
# reference's night-master-hardening-1 gate ported)
#
# The one-home law, enforced: every tier price lives in
# COMMERCIAL_LICENSE.md and nowhere else. The README once echoed
# live figures (the tier matrix, the Professional entry price in two
# prose seats, the Enterprise Internal price in the arch note, and
# the retired Individual price) - a 47 KB prose file with a drift
# disclaimer is exactly where a price goes stale on the next move,
# so the figures were cut from the README (the pointer to the matrix
# stays) and this gate holds the cut: any tier figure re-echoed into
# README.md reds the push.
#
# The denylist is the tier-figure family, current AND retired (a
# retired figure re-echoed is the same drift class - the Individual
# tier's entry price, the Individual Business and Company figures the
# 2026-10-24 price move retired). An external comparison price (a
# competitor's $30) is not a zejtron tier figure and passes.
#
# Usage: bash scripts/gates/check-readme-prices.sh

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

# Plain text by design: the gate's verdict rides the exit code and the
# log line (piped CI logs), so no palette is sourced here.
TARGET="README.md"

# Whole-figure matches; the retired-price arm anchors its end so a
# $999-class figure can never match it.
# shellcheck disable=SC2016 # the $ anchors and literal figures must never expand
PATTERN='(\$99([^0-9.]|$)|\$2,199|\$9,199|\$35,999|\$1,899|\$9,999|\$49,999|\$99,999|\$169,999|\$34,000)'

VIOLATIONS=0
while IFS= read -r match; do
	[ -n "$match" ] || continue
	echo "FAIL: price echo in ${TARGET} (the tier matrix in COMMERCIAL_LICENSE.md is the one home for figures): ${match}"
	VIOLATIONS=$((VIOLATIONS + 1))
done < <(grep -nE "$PATTERN" "$TARGET" || true)

if [ "$VIOLATIONS" -eq 0 ]; then
	echo "OK: ${TARGET} carries no tier-price echo (COMMERCIAL_LICENSE.md is the one home for figures)"
	exit 0
fi
echo "FAIL: ${VIOLATIONS} tier-price echo(es) in ${TARGET} — move the figure's story to the pointer, keep the number in COMMERCIAL_LICENSE.md"
exit 1
