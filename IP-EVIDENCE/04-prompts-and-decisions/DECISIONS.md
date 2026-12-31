<!--
  SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
  SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
-->

# The decision log

The identity's decision chain, in order, each pinned to its commit.
The prompts and conversations that produced these decisions live with
the owner's records; the commits below are the repository-side
expression of each decision.

1. **Select the candidate** (commit `a672fe7`): the owner's raw
   artwork pick enters the repository as the design candidate.
2. **Refine the candidate** (commit `f5fd6db`): the deterministic
   round-corner conversion runs on the pick; the converted image is
   approved as the official master and the pick retires from the
   active tree.
3. **Verify the estate around the identity** (commit `0bdfa64`): the
   pre-LTS honesty audit re-derives the asset registry's verification
   lanes and the master's byte-exact state, on the local tree and the
   remote.
4. **Freeze the identity** (this commit): the master is declared
   permanent under the asset-governance standard; the evidence system
   (this directory), the triple-hash manifests, and the enforcement
   gate are installed; the freeze becomes a rule the build enforces,
   not a sentence in a document.
5. **Upgrade the identity** (2026-12-31, this change): the owner
   picked a refined artwork and ordered the master replaced with the
   same overwrite, no rename - the pick enters as the recipe input in
   `00-original-master/`, the same deterministic round-corner recipe
   produces the new master, the superseded master is archived under
   `01-design-iterations/`, and the three hash lanes regenerate. The
   freeze stays the rule: this row is the documented, owner-approved
   identity change the governance standard's healing recipe names.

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
