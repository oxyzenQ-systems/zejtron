<!--
  SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
  SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
-->

# The master conversion recipe

The selected master is produced from the original pick
(`00-original-master/z.png`) by this one deterministic command - the
same recipe the repository's asset tooling notes carry
(`assets/tools.md`). The recipe records exactly the transformation
that produced the master at the owner's approval; given the original
bytes and the same ImageMagick build, it re-renders the same visual
result. Byte-identity across ImageMagick versions is deliberately
not claimed - encoder metadata can differ between builds - because
the evidence system does not need it: the master's integrity is
carried by the three hash lanes in `manifests/`, which pin the
approved bytes themselves, not a re-rendering of them.

```sh
magick z.png \
  \( -size 1254x1254 xc:none -fill white \
     -draw 'roundrectangle 0,0 1253,1253 68,68' \) \
  -alpha off -compose CopyOpacity -composite \
  output.png
```

- Input: the raw pick (847,243 bytes), recorded in
  `00-original-master/`.
- Parameters: a 1254x1254 canvas, a white rounded rectangle spanning
  the full canvas with a 68-pixel corner radius, composed as the
  alpha mask (`CopyOpacity`) - the corners become transparent, every
  interior pixel keeps its original color.
- Output: the selected master (936,669 bytes), recorded in
  `02-selected-master/` and active at `assets/zejtron-original-logo-2026.png`.

The 2026-12-31 upgrade: the owner picked a refined artwork and
ordered the master replaced (the same overwrite, no rename). The raw
pick above is the upgrade's input; the superseded 1,253,201-byte
master is archived unchanged under `01-design-iterations/` with its
timeline row, and the three hash lanes were regenerated over the
nine evidence files. The conversion ran on a machine without
ImageMagick through an equivalent implementation of this exact
recipe - same canvas, same radius, same `CopyOpacity` semantics -
proven faithful on the previous pair first: applied to the prior
raw pick it reproduced the prior master with every RGB pixel
identical and the mask geometry crossing at the same position,
differing only in the sub-pixel anti-alias profile of the 384-pixel
corner ring. Byte-identity across rasterizers carries the same
disclaimer the recipe already states for ImageMagick builds; the
master's integrity is pinned by the three hash lanes, not by a
re-rendering.

The master is a converted rendering of the original, produced under
the owner's approval - one master, one recipe, no reinterpretations.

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
