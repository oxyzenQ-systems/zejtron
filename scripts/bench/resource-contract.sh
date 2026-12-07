#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
# OS: Linux only — zejtron is a Linux introspection tool; no other OS
# is supported.
#
# resource-contract.sh — the realtime resource contract test: measure
# the shipped binary across cold start, warmup, and high operational
# load (plus the doctor observer gate and the zero-resident
# post-state), verify every row against its contract, and end with
# the RRC-VERDICT sentinel the CI lane greps. Needs root (the
# attach lifecycle loads the eBPF observers).

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 "${SCRIPT_DIR}/resource-contract.py" "$@"
