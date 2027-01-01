<!--
  SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
  SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
-->

# The master identity timeline

Every row carries its commit pin, so each fact is checkable against
the repository history instead of this page.

| Date | Commit | Event |
|---|---|---|
| 2026-11-29 | `a672fe7` | The raw artwork pick (`z.png`, 1,219,543 bytes) and the pre-round logo state (1,436,337 bytes) enter the repository history; the pre-round state is the generation the rounding recipe later refined. |
| 2026-11-29 | `f5fd6db` | The official master is finalized: the raw pick is converted by the deterministic round-corner recipe in `05-source-files/CONVERSION.md`, producing the 1,253,201-byte master now active at `assets/zejtron-original-logo-2026.png`; the raw pick retires from the active tree into this evidence system. |
| 2026-11-29 | `0bdfa64` | The pre-LTS honesty audit re-verifies the asset registry lanes (sidecar and document twin) and the byte-exact master state on the remote. |
| 2026-11-29 | this commit | The asset-governance standard is adopted for this project (`docs/MASTER-ASSET-GOVERNANCE.md`): the master is frozen for the project's lifetime, the evidence system is built from git-pinned bytes, and the triple-hash manifests go under gate enforcement. |
| 2026-12-31 | this commit | The owner's upgrade pick: a refined artwork (847,243 bytes) replaces `00-original-master/z.png` as the recipe input, and the same deterministic round-corner recipe produces the new 936,669-byte master, active at `assets/zejtron-original-logo-2026.png` and mirrored byte-identically in `02-selected-master/`. The superseded 1,253,201-byte master is archived under `01-design-iterations/zejtron-original-logo-2026-pre-upgrade-master.png`, the three hash lanes regenerate over the nine evidence files, the signature registry's logo line moves, and the logo's detached `.asc` is withdrawn pending the owner's local re-sign (the registry documents the protocol and the command). |

From this commit forward, the master identity is immutable by rule
and by gate: any edit to the selected master, its active copy, or any
evidence byte turns the gate red before it can reach `main`.

<!-- ZEJTRON-DISCLAIMER -->
<!--
  Documentation Disclaimer — read before relying on any data point.

  This document may contain stale data, hardcoded counts, or outdated
  file paths and symbol names. Maintainers update source code but may
  forget to sync every doc — perfect sync across every .md file is a
  known maintenance burden with diminishing returns.

  Source code (`src/**/*.rs`) is the single source of
  truth. Always cross-check against the actual source files before
  relying on any specific number (target count, LOC, rate bound),
  file path, function name, or config key.

  If you find a discrepancy, please open a PR — the doc is wrong, not
  the source.
-->
