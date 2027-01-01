<!--
  SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
  SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
-->

# Asset Signature Registry

Every image under `assets/` - and the D5 GPG trust anchors under
`assets/gpg/` - carries a blake3 (b3sum) signature digest in this
registry. The digest pins the exact bytes of the brand surface - the
logo and the demo captures - so a duplicated,
edited, or re-encoded copy can never pass as the original asset in
the LTS lifetime of the project, and the same run pins the
maintainer key itself: a swapped or re-keyed
`maintainer-9877FF11433117A3.asc` fails by name before it can vouch
for anything. The contract is the same one
`ebpf-prebuilt/manifest.toml` applies to the staged eBPF object: the
bytes are the pin.

The image digests were computed with the pinned `b3sum` 1.8.7 (the
Gate-keepers CI lane installs the same); the two `assets/gpg/`
trust anchors joined the signed set on 2026-11-23 as the
night-netrunner-Z1 follow-up, same tool, same tracked-bytes rule.
Both anchor lines were REWRITTEN on 2026-12-07
(night-cyber-blade-1, the LTS key rotation): the maintainer moved
to the new certify-only primary
`42A3798A67CAA831A6B3A9269877FF11433117A3` whose release signing
rides the SIGN-CI subkey `FE651912005874A7`; the retired
`maintainer-47A50AEF4B65AAC2.asc` left the registry and the
sidecar in the same change - the rotation is a decision, named
where the bytes are pinned.
The three donation QR codes that joined the original signed set were
withdrawn on 2026-12-01 (the owner retired every public crypto
receive address); their digest lines left the registry and the
sidecar in the same change - the removal is a decision, named
where the bytes are pinned. The two demo captures were replaced on
2026-12-09 with the owner's refreshed screenshots (same names, same
surfaces, 1100x736 each); their digest lines and sizes moved in the
same change - the replacement is a decision, named where the bytes
are pinned. They were replaced again on 2026-12-19 with the owner's
refreshed captures (same names, same surfaces, 1100x839 each); their
digest lines and sizes moved in the same change - the replacement is
a decision, named where the bytes are pinned. The official logo was
replaced on 2026-12-31 with the owner's upgraded pick, converted by
the same deterministic round-corner recipe (same name, same
1254x1254 canvas, same 68-pixel radius - the conversion record in
`IP-EVIDENCE/05-source-files/CONVERSION.md` carries the change and
the evidence vault archives the superseded master); its digest line
and size moved in the same change - the replacement is a decision,
named where the bytes are pinned. The machine-readable sidecar is
[signature.b3sum](signature.b3sum),
kept in `b3sum -c` format so the check below is the whole protocol.

## The registry

| Asset | Role | Size (bytes) |
|---|---|---|
| `assets/gpg/maintainer-9877FF11433117A3.asc` | the pinned maintainer public key - the D5 verifier's import | 2,264 |
| `assets/gpg/pinned-maintainer-fpr.txt` | the pinned primary fingerprint - build and runtime read the same bytes | 40 |
| `assets/zejtron-demo-doctor.png` | the doctor surface demo capture | 170,947 |
| `assets/zejtron-demo-why.png` | the why surface demo capture | 125,442 |
| `assets/zejtron-original-logo-2026.png` | the official logo | 936,669 |

The canonical digests, in `b3sum -c` checksum format (paths relative to
the repository root, byte-for-byte the sidecar):

```text
f299880f9ddfdc01c72593ded89051b81b0f3c0e3328ff340dc0451a7e61893c  assets/gpg/maintainer-9877FF11433117A3.asc
82e5cf3a2f5d54cde3ac6023c164444c6a0841b0c37a5aef2429cea95a05b14f  assets/gpg/pinned-maintainer-fpr.txt
98ed6ba91b661e8b38e10b957aff37d6f25d9bbb61d31804264e33b7e4f309f4  assets/zejtron-demo-doctor.png
002147054525dfcde6844b20f8d59daa1b04a29bd440dc1f07d7e801177bd5a0  assets/zejtron-demo-why.png
847f10d3251033d3f508432f79cb661688043d1867f95c558d06a8c5cd3612d4  assets/zejtron-original-logo-2026.png
```

## Verify

From the repository root, with `b3sum` on PATH:

```sh
b3sum -c assets/signature.b3sum
```

Every line must answer OK. A missing file, a modified byte, or an
unregistered file under `assets/` breaks the verdict. The check has
an owner since night-cybermaster-22: gate-keepers section 22 runs it
on every push and holds the registry block below byte-identical to
the sidecar - the protocol was verified by hand once and owned by
nothing before that. The doc-side twin proves this registry and the
sidecar never disagree:

```sh
grep -E '^[0-9a-f]{64}  ' assets/signature-assets.md | b3sum -c
```

## Registration law

- An image added under `assets/` must be registered here in the same
  change that adds it - an unregistered image is exactly the
  duplicate/fake surface this registry exists to catch.
- The two `assets/gpg/` files are the deliberate exception to the
  image rule: not images, but trust anchors (`build/gpg.rs` imports
  the key into its isolated keyring and `src/info/commit_sig.rs`
  reads the pinned fingerprint through `include_str!`), so their
  bytes belong in the record exactly the same way.
- Replacing an asset rewrites its digest line deliberately in the same
  change; a silent byte drift fails the verify verdict. One caveat
  travels with the key: re-exporting the maintainer key with a new
  UID or a pushed-out expiry changes the armored bytes and moves the
  `.asc` digest - a legitimate change, but the commit message must
  say so, same as a re-encoded logo.
- Digests are computed with the pinned `b3sum` (the Gate-keepers CI
  lane installs 1.8.7); any standard blake3 implementation agrees -
  the digest is the raw hash, no key, no length prefix.
- The sidecar regenerates deterministically over the signed set
  (raster images, plus everything under `assets/gpg/` as trust
  anchors), sorted so a no-op regeneration is a no-diff:

```sh
find assets -type f \( \( -name '*.png' -o -name '*.webp' \
    -o -name '*.jpg' -o -name '*.jpeg' \) \
    -o -path 'assets/gpg/*' \) | sort | xargs b3sum \
    > assets/signature.b3sum
```

## The logo's detached signature (assets/zejtron-original-logo-2026.png.asc)

The master logo carries an evidence lane the sidecar set does not
and cannot own: a detached OpenPGP signature made by the owner's
local SIGN-LOCAL subkey
(`825D1B98FC8233A21FDF33266CB3A1E31A796990`, the 2-year-cycle
local signing subkey of the pinned master, expiring 2028-12-01 -
the same role `docs/VERIFY_RELEASE.md` documents for the tarball
lanes). The signature binds the exact tracked PNG bytes at commit
time, and its verification needs only the repo-pinned key:

```sh
gpg --import assets/gpg/maintainer-9877FF11433117A3.asc
gpg --verify assets/zejtron-original-logo-2026.png.asc \
             assets/zejtron-original-logo-2026.png
```

A `Good signature from "rezky_nightky (oxyzenQ)"` line with the
primary fingerprint
`42A3 798A 67CA A831 A6B3  A926 9877 FF11 4331 17A3` confirms
the logo's provenance end to end - the same trust anchor the
release tarballs and the commit signatures use, no keyserver trip
required. The `.asc` itself stays OUTSIDE the sidecar signed set
on purpose: a signature over the logo is evidence ABOUT the PNG,
not an image or a trust anchor, and the sidecars pin file bytes,
not OpenPGP armor. The signature was cut at the owner's console on
2026-12-15 (08:05Z, landed in commit `b2e693b` with the asset) with
`gpg --local-user '825D1B98FC8233A21FDF33266CB3A1E31A796990!'
--armor --detach-sign`; re-signing is the same command, and a
re-encoded logo needs a fresh signature in the same commit or the
old `.asc` fails verification exactly as it should.

The upgraded master of 2026-12-31 exercised exactly that law: the
old `.asc` was withdrawn in the same change that replaced the PNG
(a signature over the superseded bytes would fail against the new
ones, which is the check working). The fresh signature was cut at
the owner's local console with the same command the same day and
landed in commit `08a2736` - the lane is live again. It verifies
against the repo-pinned bytes alone: import
`assets/gpg/maintainer-9877FF11433117A3.asc` into a throwaway
keyring, run the two commands above, and the answer is a `Good
signature from "rezky_nightky (oxyzenQ)"` on the pinned primary
`42A3798A67CAA831A6B3A9269877FF11433117A3` through the SIGN-LOCAL
subkey `825D1B98FC8233A21FDF33266CB3A1E31A796990` - no keyserver
trip. [BRAND_ORIGIN.md](../BRAND_ORIGIN.md)'s pointer to the `.asc`
reads true.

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
