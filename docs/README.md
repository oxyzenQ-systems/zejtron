<!--
  SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
  SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
-->

# Documentation Index

The map of the docs tree. The top-level `*.md` files ship in the
crates.io tarball (the lean-half rule); the subdirectories stay
repo-only. Source code is the single source of truth - every doc here
carries the disclaimer and yields to it.

## User docs

| Document | What it owns |
|---|---|
| [../README.md](../README.md) | The project front page: what zejtron is, install, the command surface, compatibility, safety contract, the intended environments (servers, desktops) and the user profiles - including who the tool is wrong for. |
| [EVIDENCE-LEDGER.md](EVIDENCE-LEDGER.md) | The Evidence Ledger Specification (current: v5): the citable output format - the four provenance tiers, the block grammar, the UTC/deterministic/zero-escape laws, the flat typed JSON rows with the typed actor (`--print-json`), and the non-eBPF compliance path. v1, v2, v3, and the frozen v4 remain archived inside. |
| [USAGE.md](USAGE.md) | The usage playbook: the real-world investigation scenarios (find a RAM leak, catch a config-file writer, track a missing port, trace a deleted file still consuming disk), the exact commands, and how to read the Evidence Ledger. |
| [EBPF_LIFECYCLE.md](EBPF_LIFECYCLE.md) | The oQs-ZADC eBPF lane's Lazy Camera Doctrine: how the lane lives - the two modes (snapshot vs live), the kernel-side bounded rings, the attach/record/drain lifecycle, and why none of it is monitoring. |
| [CAMERA-COST.md](CAMERA-COST.md) | The probe cost contract: the program census, the instruction budget, the ring bytes, the wake cost - the numbers the camera may not exceed. |
| [LTS_DEPTH_AUDIT.md](LTS_DEPTH_AUDIT.md) | The LTS depth audit record: the kernel-span evidence, the witness estate, the audit verdicts per lane. |
| [BRANDING.md](BRANDING.md) | The brand: naming, the purple palette (#A855F7), the color system ladder, the civil-clock UTC markers, third-party usage rules. |
| [MASTER-ASSET-GOVERNANCE.md](MASTER-ASSET-GOVERNANCE.md) | The asset-governance standard (in force from 2026-11-29): the owner-approved master logo - the one and only original master identity, frozen for the project's lifetime - plus the IP-EVIDENCE triple-hash evidence system and the enforcement gate (check-evidence-hashes, gate-keepers section 22) that keeps the master immutable. |
| [VERIFY_RELEASE.md](VERIFY_RELEASE.md) | How to verify a release: checksums (SHA-512 / BLAKE3 / SHAKE256), GPG signatures, the exact commands. |
| [RULES.md](RULES.md) | The project law: the gates, the caps, the conventions a change must land under. |
| [ROADMAP.md](ROADMAP.md) / [ROADMAP-current.md](ROADMAP-current.md) | Where the project is going; the owner's call. |
| [DEPENDENCY_AUDIT.md](DEPENDENCY_AUDIT.md) | The supply-chain ledger: every direct dependency's justification, the removed set, the rules going forward. |
| [DOC_AUDIT.md](DOC_AUDIT.md) | The documentation depth audit: the master ruleset every doc is measured against - tell once (one home per fact, no duplicates), the depth bar, the registry, same-pass sync. |
| [INNOVATIONS.md](INNOVATIONS.md) | The innovation ledger: the named mechanisms that define the investigative core, each with the problem it kills, the file where the truth lives, and the proof that pins it. The map, not the ledger. |
| [LICENSING_FAQ.md](LICENSING_FAQ.md) | The licensing quick answers: who needs the commercial license, tiers, contact. |
| [FAQ.md](FAQ.md) | The user FAQ: root and privileges, kernel support, where the eBPF objects come from, the JSON lane, privacy, colors - and the deployment shapes (desktop, server, ultra scale). |
| [MAINTENANCE.md](MAINTENANCE.md) | The maintenance record: the incident classes the tree is armed against (the root-owned `__pycache__` class, the in-tree artifact staging class, the sweep-staled prebuilt lane class, the unknown commit id class, the married hardcoded server class) and the one-command recovery for each. |
| [oQs-BW1.md](oQs-BW1.md) | The maintenance bot's protocol (night-learning-into-darkness-1): oQs-BW1 (oxyzenQ-systems Bot Work 1) - the repos-for-ci tested address pool, the failover resolver, the Sunday catalog refresher, the never-empty guard, and the consumer lanes. |
| [PROOFS.md](PROOFS.md) | The proven datapath (night-datapath-1): what the proofs package verifies - the proptest tier, the eight Kani totality theorems with their measured budgets, the armed 30-minute split rule, why there is no night lane, and the signed loom census verdict. |
| [FREEZE.md](FREEZE.md) | The v80.0.0 LTS freeze declaration: what the CLI contract promises from the freeze onward, and what it refuses. |
| [REAL_USAGE_AUDIT.md](REAL_USAGE_AUDIT.md) | The pre-LTS real-usage audit: the release binary driven end to end (every verb, every JSON lane strict-parsed, the degradation lanes below the eBPF floor, the 400-run stability loop) with the verdict that cleared the LTS production floor. |
| [LTS_FORTRESS_AUDIT.md](LTS_FORTRESS_AUDIT.md) | The fortress audit record: the final pre-release audit before the v80.0.0 tag (night-last-total-lts), the sub-task verdicts and their peaks. |
| [Z11-GREEN-BASELINE-2026-11-25.md](Z11-GREEN-BASELINE-2026-11-25.md) | The green-baseline record (2026-11-25): the first all-green Z11 detonation on the host's own kernel - the refusal-to-fix timeline, the five legs, the run transcript. |
| [OWNER-VERIFY-RECORD-2026-11-25.md](OWNER-VERIFY-RECORD-2026-11-25.md) | The owner-verify record, closed (2026-11-25, night-witness-pids): the manual lane's full owner-verify run three times in one day on the host's own kernel, the third run closing every row the audit list asks for - the planted hide rendered, the hidden-pids entry typed and counted, the pins swept by the project's own detach. |
| [CLI-UX-AUDIT-night-dragon-fly-1.md](CLI-UX-AUDIT-night-dragon-fly-1.md) | The CLI/UX end-to-end audit battery record (night-dragon-fly-1): one captured pass over every lane the help surface advertises - all ten verbs, every flag, the parse-error and runtime-error lanes, the JSON lanes, the window clamp, the color capability ladder, the exit codes - the research-instrument framing whose battery script fails loudly when the CLI drifts, every expectation naming the file and line it was derived from. |
| [ARC-GEMS-AUDIT-2026-11-26.md](ARC-GEMS-AUDIT-2026-11-26.md) | The depth architecture audit record (night-arc-gems-1): every runtime claim re-verified against the built binary, the bottleneck question answered by measurement (scale audit: 4x-33x inside budget), the zero-lock read path, the write-op census, and the stay-at-peak verdict. |
| [MCLAREN-DEPTH-AUDIT-2026-11-27.md](MCLAREN-DEPTH-AUDIT-2026-11-27.md) | The depth master audit record (night-cafe-mclaren-2): the kernel-side engine read end to end (offsets-as-data, bounded walks, the honesty maps), the counted layering graph and its one pure-function cross edge, the parser depth, the proof and determinism instruments re-run live, and the complete-works-not-gimmick verdict. |
| [NIGHT-FOCUS-2-HONESTY-AUDIT-2026-11-29.md](NIGHT-FOCUS-2-HONESTY-AUDIT-2026-11-29.md) | The pre-LTS honesty audit record (night-focus-2): the claims that held under adversarial re-verification, the findings fixed in the same pass, and the real weaknesses stated with their mitigations. |
| [NIGHT-ZEN-LTS-Z-AUDIT-2026-12-01.md](NIGHT-ZEN-LTS-Z-AUDIT-2026-12-01.md) | The depth-hardening and all-infra audit record (night-zen-lts-Z): the five mandated sweeps (stability, hygiene, optimization, security, LTS stability) with their evidence, the three code fixes and the claim-wording alignment that landed from them, and the peak-with-a-reason verdicts. |
| [INTERNAL-SECURITY-AUDIT-2026-12-01.md](INTERNAL-SECURITY-AUDIT-2026-12-01.md) | The internal malice audit record (night-internal-audit-1): the ten malware/spyware/ransomware/backdoor/telemetry evidence sweeps over the tracked tree, the three dev-side findings classified (the stealth fixture, the proofs RNG crate, the bootstrap PATH write), the one network surface read line by line, the complete host state-change inventory, and the reproduction appendix. |
| [ORG-MOVE-AUDIT-2026-12-08.md](ORG-MOVE-AUDIT-2026-12-08.md) | The organization-transfer link audit record (night-cyber-blade-6): the tree-wide sweep that moved every project address from the personal namespace to `github.com/oxyzenQ-systems/zejtron` (twenty-four addresses, sixteen files, the release verifier's owner constant), the funding lane's move to the organization's Open Collective with the living docs naming one channel, the live URL checks behind each claim, and the works-not-gimmick battery run on the pinned toolchain. |
| [AUDIT-POLINRIDER-2026-12-10.md](AUDIT-POLINRIDER-2026-12-10.md) | The supply-chain audit record (PolinRider posture, 2026-12-10): the mechanical compromise sweep over both repository rulesets, the maintenance automation lane, and every tracked lockfile - the file-system anomaly scan, the git forensics and commit attribution, the dependency surface, the honest findings with the remediation commit that carries each fix, and the clean verdict. |
| [NIGHT-CYBERMASTER-AUDIT-2026-12-31.md](NIGHT-CYBERMASTER-AUDIT-2026-12-31.md) | The rebrand and estate-alignment record (night-cybermaster, 2026-12-31): the commit-toolchain probe (the vendor-trailer refusal and the sandbox injection check), the oQs Guard / oQs-BW1 / oQs-ZADC rebrand laws with their zero-residual sweeps, the 1.101.0 toolchain move and the new-clippy verdicts, the gitignore hardening, the UX surfaces compared against the reference on the host, and the findings reported rather than silently fixed. |
| [NIGHT-OQS-AUDIT-2026-12-31.md](NIGHT-OQS-AUDIT-2026-12-31.md) | The depth audit record for LTS (night-oQs, 2026-12-31): the five mandated sweeps - stability and crash, code hygiene, optimization, security hardening, LTS stability and scale - each verdict with its evidence, the panic and unsafe censuses, the restriction-lint triage, the kernel-byte parsers read line by line, and the fixes the sweeps produced. |

## Site-local (inside the trees they govern)

| Document | What it owns |
|---|---|
| [../PUBLISH-CHECKLIST.md](../PUBLISH-CHECKLIST.md) | The publish checklist: the tag-to-registry steps in order, under the freeze's `<VERSION>` convention. |
| [../AI_AGENTS_READ_THIS.md](../AI_AGENTS_READ_THIS.md) | The AI-agent notice: the license stop, and the `[measured]` capture-trap warning. |
| [../src/RULES.md](../src/RULES.md) | The src-tree law: structure and size rules, placed at the tree they govern. |
| [../assets/tools.md](../assets/tools.md) | The local tools notes behind the asset pipeline. |
| [../assets/signature-assets.md](../assets/signature-assets.md) | The asset signature registry: blake3 digests for every image under `assets/` and the GPG trust anchors under `assets/gpg/`. |
| [../corpus/README.md](../corpus/README.md) | The kernel dialect corpus: the parser regression lock - real kernel bytes, committed whole. |
| [../fuzz/seeds/README.md](../fuzz/seeds/README.md) | The fuzz lane's seed anchors: the committed corpus the runs seed from. |
| [../scripts/labs-exp/README.md](../scripts/labs-exp/README.md) | The lab experiment bench: owner-facing, self-contained verification tools. |
| [../scripts/labs-exp/VERIFY_NIGHT_CAFE_1.md](../scripts/labs-exp/VERIFY_NIGHT_CAFE_1.md) | The night-cafe-1 session handoff: the shell palette and the artifact walls, verified locally. |
| [../IP-EVIDENCE/README.md](../IP-EVIDENCE/README.md) | The provenance record's own index: the IP-EVIDENCE directory map - the master identity's creation history (the original bytes, the iterations, the selected master, the human decisions, the manifests), under the governance standard that owns it. |
| [../an-honor-to-curiosity.md](../an-honor-to-curiosity.md) | The owner's signed honor statement: the dated curiosity creed the README's closing line echoes. |
| [../scripts/supermassive/README.md](../scripts/supermassive/README.md) | The supermassive contract's home: every surface, flag, and error path against the real binary. |

## Governance (repository root)

| Document | What it owns |
|---|---|
| [../LICENSE](../LICENSE) | AGPL-3.0-only, the full text. |
| [../NOTICE](../NOTICE) | The one-page license, trademark, and forking summary. |
| [../COMMERCIAL_LICENSE.md](../COMMERCIAL_LICENSE.md) | The commercial license offer: tiers, payment, verification. |
| [../CLA.md](../CLA.md) | The Contributor License Agreement (perpetual relicense grant; copyright stays with the contributor). |
| [../SECURITY.md](../SECURITY.md) | The security policy: reporting routes, scope, the hardening posture, the forensics (DFIR) scope. |
| [../CONTRIBUTING.md](../CONTRIBUTING.md) | How to contribute: the gates, the coding standards, the pre-commit contract. |
| [../CODE_OF_CONDUCT.md](../CODE_OF_CONDUCT.md) | The code of conduct: the community behavior contract for participation. |
| [../QA.md](../QA.md) | The Q&A record: the claims a serious reader asks about, answered with sources. |
| [../TRADEMARK.md](../TRADEMARK.md) | Trademark usage terms for the zejtron name and branding. |
| [../BRAND_ORIGIN.md](../BRAND_ORIGIN.md) | The brand's signed origin record: creator, first documented adoption (the 2026-05-27 rebrand commit), the former nestkit lineage, and where the provenance evidence lives. |
| [../PUBLICATION_POLICY.md](../PUBLICATION_POLICY.md) | The publication policy: what the public repository grants and does not, the official channels (each owned by its own document), and the solicitations declined by design. |

## Workflow and history

| Document | What it owns |
|---|---|
| [workflow/about-ci.md](workflow/about-ci.md) | How the CI estate is shaped and why. |
| [../CHANGELOG.md](../CHANGELOG.md) | The changelog: `[Unreleased]` is the live surface; the History section is the frozen record (the audit reads it for precedent, never corrections). |
| [archive/CHANGELOG-V10.0.0-ERA.md](archive/CHANGELOG-V10.0.0-ERA.md) | Frozen history - the retired v10-era changelog (the v5-line entries through the v11.0.0 release), frozen verbatim; the header gate exempts it for exactly that reason. |
| [archive/v5.md](archive/v5.md) | Frozen history - the superseded v5.0.0 design specification; never rewritten. |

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
