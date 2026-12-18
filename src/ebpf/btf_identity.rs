// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! The identity walk's own parse (night-frontier-Z8, D5; split from
//! btf.rs at the 600-LOC no-mercy cap, night-frontier-Z14 - a pure
//! move, gates green in between, the btf_decode.rs sibling
//! precedent): the four offsets every record's netns identity rides,
//! written to the map at its OFF_SLOT_ indices EXPLICITLY, never by
//! array position. The member is net_ns, NOT net - the corpus proves
//! the guess wrong on every committed dialect; a wrong name refuses
//! at attach, by name. Identity is CORE: a host whose BTF cannot
//! vouch for the chain refuses at attach.

use super::btf::{BtfFile, member_offset};

/// The identity offsets one parse returns, in IDENT_SLOT_* order.
pub type IdentityOffsets = [u64; 4];

/// The identity array's own slot indices (the parse's return order,
/// which write_offsets maps onto the OFF_SLOT_TASK_NSPROXY..OFF_SLOT_
/// NS_COMMON_INUM map indices explicitly). Named so a caller cannot
/// ride array positions by accident.
pub const IDENT_SLOT_TASK_NSPROXY: usize = 0;
pub const IDENT_SLOT_NSPROXY_NET: usize = 1;
pub const IDENT_SLOT_NET_NS: usize = 2;
pub const IDENT_SLOT_NS_COMMON_INUM: usize = 3;

/// The identity walk's pure parse: given the raw BTF file bytes,
/// return the four identity offsets in OFF_SLOT_TASK_NSPROXY order.
/// Separated so tests drive it with synthetic blobs.
pub fn parse_identity_offsets(data: &[u8]) -> Result<IdentityOffsets, String> {
    let ctx = BtfFile::new(data)?;
    let task = ctx
        .find_struct("task_struct")
        .ok_or_else(|| "struct task_struct not found in BTF".to_owned())?;
    let nsproxy = ctx
        .find_struct("nsproxy")
        .ok_or_else(|| "struct nsproxy not found in BTF".to_owned())?;
    let net = ctx
        .find_struct("net")
        .ok_or_else(|| "struct net not found in BTF".to_owned())?;
    let ns_common = ctx
        .find_struct("ns_common")
        .ok_or_else(|| "struct ns_common not found in BTF".to_owned())?;
    Ok([
        member_offset(&ctx, task, "task_struct", "nsproxy")?,
        member_offset(&ctx, nsproxy, "nsproxy", "net_ns")?,
        member_offset(&ctx, net, "net", "ns")?,
        member_offset(&ctx, ns_common, "ns_common", "inum")?,
    ])
}
