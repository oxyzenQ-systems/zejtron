#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
# OS: Linux only — zejtron is a Linux introspection tool.
#
# The dependency refresh walk (night-consistent-2): one command that
# sweeps EVERY committed Cargo.toml in the tree - root, ebpf/, fuzz/,
# proofs/, the test fixtures, and any future workspace a test or
# audit lands in a subfolder - without this script or its caller
# being edited (the night-zen-1 law, now owning its own file so the
# workflow stays a one-liner).
#
# The walk excludes target trees, so cache-restored build output can
# never join the lane, and sorts the manifests for a deterministic
# sweep order (the determinism law: the same tree, the same order).
# Each manifest's parent directory becomes the cargo working
# directory, so the lockfile lands beside the manifest that owns it.
#
# night-independent-5, the serde-family freeze: the sweep may move
# every lockfile EXCEPT the serde family. The ban (deny.toml [bans]
# and scripts/gates/check-dep-bans.sh, gate-keepers section 20)
# already keeps serde out of the shipped graph everywhere; the three
# carve-out locks (ebpf/, test-fixtures/pidhide/ebpf/ via upstream
# aya-ebpf -> aya-build -> cargo_metadata, proofs/ via upstream
# proptest) still carry the family as host-side build passengers, and
# a plain `cargo update` bumps those passengers every time serde.io
# publishes - exactly the weekly-diff churn the owner banned. The
# freeze makes the committed lockfile the law: after each workspace's
# `cargo update`, every family member that a committed lockfile
# carries is re-pinned to its committed version, so the weekly lane
# can never move serde again. Moving a frozen crate is a deliberate,
# reviewable manifest/lockfile edit in its own pull request (the
# exact-pin law the root Cargo.toml already carries); if a future
# cargo-audit advisory lands on a frozen version, the AXP1-ZnQ
# verdict's Scenario B fires (CALL OWNER) and the owner decides.
# When upstream ever drops the passenger chain (aya-build losing
# cargo_metadata, proptest losing serde), the family simply leaves
# the lock, the freeze finds nothing to hold, and the note below
# says so - the ban gates then own the shape.
#
# Usage:
#   ./scripts/ci/refresh-cargo-deps.sh           run cargo update in
#                                                every detected
#                                                workspace, then
#                                                freeze the serde
#                                                family at its
#                                                committed versions
#   ./scripts/ci/refresh-cargo-deps.sh --check   list the detected
#                                                workspaces and exit
#                                                (no cargo verb)

set -Eeuo pipefail

CHECK_ONLY=0
if [[ "${1:-}" == "--check" ]]; then
	CHECK_ONLY=1
fi

repo_root="$(git rev-parse --show-toplevel)"
cd "$repo_root"

# The frozen family (deny.toml [bans], the whole split-crate family
# since serde 1.0.228): serde itself plus the three packages it
# splits into. The list mirrors scripts/gates/check-dep-bans.sh's
# SERDE_FAMILY exactly - if either list ever gains a member, both
# move in the same diff (the no-drift law).
FROZEN_FAMILY=(serde serde_core serde_derive serde_json)

# The committed version of one crate in one lockfile, empty when the
# crate or the lockfile is not committed. Reads HEAD, never the work
# tree: HEAD is the law the sweep must not move.
committed_version() { # $1 = lockfile path from repo root, $2 = crate
	git show "HEAD:$1" 2>/dev/null | awk -v crate="$2" '
		/^\[\[package\]\]$/ { name = ""; version = "" }
		/^name = / {
			if (name == "") { gsub(/"/, "", $3); name = $3 }
		}
		/^version = / {
			gsub(/"/, "", $3); version = $3
			if (name == crate && version != "") { print version; exit }
		}
	'
}

# The deterministic manifest walk: every committed Cargo.toml outside
# a target tree, sorted. A manifest the git index does not track still
# sweeps (a scratch workspace is a real workspace), but gitignored
# target output is structurally excluded by the path filter.
workspaces="$(find . -name Cargo.toml -not -path '*/target/*' | sort)"

if [[ -z "$workspaces" ]]; then
	echo "error: no Cargo.toml found under $repo_root" >&2
	exit 1
fi

count=0
while IFS= read -r manifest; do
	dir="$(dirname "$manifest")"
	count=$((count + 1))
	if [[ "$CHECK_ONLY" -eq 1 ]]; then
		echo "workspace $count: $dir"
		continue
	fi
	echo "Refreshing $dir"
	(cd "$dir" && cargo update)

	# The freeze pass (night-independent-5): re-pin every frozen
	# family member back to the version the committed lockfile
	# carries, so the sweep above cannot move serde. Only a crate
	# that BOTH the committed and the swept lockfile carry is held -
	# a crate that left the graph this sweep has nothing to hold
	# (the carve-out changed shape upstream; the ban gates own that
	# verdict), and a crate no committed lockfile carries was never
	# frozen to begin with. A pin that cannot resolve (a swept
	# neighbor now demands a newer serde) fails the lane loudly -
	# that state is Scenario B, the owner's decision, never the
	# bot's.
	lock="${dir#./}/Cargo.lock"
	for crate in "${FROZEN_FAMILY[@]}"; do
		pinned="$(committed_version "$lock" "$crate")"
		if [[ -z "$pinned" ]]; then
			continue
		fi
		if ! grep -q "^name = \"${crate}\"\$" "$lock"; then
			echo "  freeze note: ${crate} left ${lock} this sweep - the upstream passenger chain changed shape"
			continue
		fi
		echo "  freezing ${crate} at committed ${pinned}"
		(cd "$dir" && cargo update -p "$crate" --precise "$pinned")
	done
done <<<"$workspaces"

if [[ "$CHECK_ONLY" -eq 1 ]]; then
	echo "$count workspace(s) detected"
else
	echo "Refreshed $count workspace(s), serde family frozen at committed versions"
fi
