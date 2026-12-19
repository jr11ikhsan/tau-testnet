"""Prototype B02 active-rules view: canonical history + native truth.

Presence and effect are separate answers. Presence is derived by replaying
a hash-chained journal of accepted rule changes and checking the replayed
body hash against the clause registered at the canonical head; any gap,
duplicate sequence, broken hash, or replay/head mismatch refuses the whole
answer as INCOMPLETE instead of presenting a partial set as complete.
Effect is never inferred from presence: a part is ``proven_effective``
only when a differential witness on the native engine shows the verdict
changing when that part, and only that part, is removed for the same
probe inputs. Otherwise the effect stays ``effect_unknown``. No row ever
claims inactive/replaced from the same stream.
"""
from __future__ import annotations

import hashlib
import json

import tau_defs
from consensus import sender_policy

GENESIS_PREV = "0" * 64
ENTRY_FIELDS = ("seq", "height", "block_hash", "owner", "part", "action",
                "body_hash", "occurrence", "approvers", "prev_hash")


def body_hash(body):
    return hashlib.sha256((body or "").encode()).hexdigest()


def entry_hash(entry):
    payload = {k: entry[k] for k in ENTRY_FIELDS}
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True).encode()).hexdigest()


def make_entry(seq, height, block_hash, owner, part, action, body,
               occurrence, approvers, prev_hash):
    entry = {
        "seq": int(seq), "height": int(height), "block_hash": block_hash,
        "owner": owner, "part": int(part), "action": action,
        "body_hash": body_hash(body) if action == "set" else "",
        "occurrence": occurrence, "approvers": sorted(approvers or []),
        "prev_hash": prev_hash,
    }
    entry["entry_hash"] = entry_hash(entry)
    return entry


def verify_journal(entries):
    """None when the journal is a complete hash chain, else the refusal."""
    seen_seq = set()
    prev = GENESIS_PREV
    for i, entry in enumerate(entries):
        if any(k not in entry for k in ENTRY_FIELDS + ("entry_hash",)):
            return {"status": "UNAVAILABLE", "reason": "journal_entry_malformed",
                    "at": i}
        if entry["seq"] in seen_seq:
            return {"status": "INCOMPLETE", "reason": "duplicate_sequence",
                    "seq": entry["seq"]}
        seen_seq.add(entry["seq"])
        if entry["seq"] != i:
            return {"status": "INCOMPLETE", "reason": "journal_gap",
                    "expected_seq": i, "found_seq": entry["seq"]}
        if entry["prev_hash"] != prev:
            return {"status": "INCOMPLETE", "reason": "journal_chain_broken",
                    "seq": entry["seq"]}
        if entry_hash(entry) != entry["entry_hash"]:
            return {"status": "INCOMPLETE", "reason": "journal_entry_corrupt",
                    "seq": entry["seq"]}
        if entry["action"] not in ("set", "revoke"):
            return {"status": "UNAVAILABLE", "reason": "journal_action_unknown",
                    "seq": entry["seq"]}
        prev = entry["entry_hash"]
    return None


def derive_view(owner, entries, clause_for):
    """Presence rows for `owner` parts 1-4, or a labelled refusal.

    `clause_for(owner, stream_index)` reads the canonical head registry.
    Replay must land exactly on the head body hash for every part;
    provenance is the latest set occurrence (RESET A->B->A points at the
    second A), keyed by owner+part so identical rules on two accounts
    never share an occurrence.
    """
    refusal = verify_journal(entries)
    if refusal is not None:
        return {**refusal, "owner": owner, "rows": []}
    replayed = {}
    for entry in entries:
        if entry["owner"] != owner:
            continue
        if entry["action"] == "set":
            replayed[entry["part"]] = entry
        else:
            replayed.pop(entry["part"], None)
    rows = []
    for part in range(1, tau_defs.MAX_POLICY_PARTS + 1):
        head_body = clause_for(owner, tau_defs.policy_part_index(part))
        entry = replayed.get(part)
        if head_body is None and entry is None:
            continue
        if head_body is None or entry is None:
            return {"status": "INCOMPLETE", "reason": "replay_head_mismatch",
                    "owner": owner, "part": part, "rows": []}
        if body_hash(head_body) != entry["body_hash"]:
            return {"status": "INCOMPLETE", "reason": "replay_head_mismatch",
                    "owner": owner, "part": part, "rows": []}
        rows.append({
            "owner": owner, "part": part, "presence": "present_accepted",
            "body_hash": entry["body_hash"],
            "occurrence": entry["occurrence"],
            "height": entry["height"], "block_hash": entry["block_hash"],
            "approvers": entry["approvers"],
            "effect": "effect_unknown",
        })
    journal_tip = entries[-1]["entry_hash"] if entries else GENESIS_PREV
    return {"status": "COMPLETE", "owner": owner, "rows": rows,
            "journal_tip": journal_tip, "journal_len": len(entries)}


def differential_witness(parts, probes, *, pool="apply"):
    """Per-part effect from native verdicts with and without that part.

    `parts` is ascending (part, body); `probes` is a list of input maps.
    A part is proven_effective only if some probe is blocked with every
    part present and allowed with only that part removed (or the reverse,
    which a refusing-only gate should never produce and is reported as
    observed). Presence alone proves nothing here.
    """
    out = {}
    full = [sender_policy.policy_blocks(parts, p, pool=pool)[0]
            for p in probes]
    for part, _body in parts:
        reduced = [(p, b) for p, b in parts if p != part]
        without = [sender_policy.policy_blocks(reduced, p, pool=pool)[0]
                   for p in probes]
        changed = [i for i, (a, b) in enumerate(zip(full, without))
                   if a != b]
        out[part] = {
            "effect": "proven_effective" if changed else "effect_unknown",
            "witness_probes": changed,
            "full_blocked": full, "without_blocked": without,
        }
    return out


def canonical_bytes(view):
    return json.dumps(view, sort_keys=True).encode()


# --- vertical slice: apply-origin provenance from canonical blocks --------------
#
# Presence is replayed from the canonical block history itself, not from a
# side journal. An occurrence exists only for a rule_change_request tx that
# is actually inside a canonical block AND whose apply outcome is executed;
# a parked, failed, expired or cancelled request is recorded as an outcome
# row but never becomes presence. The hash-chained journal from the first
# lane survives only as an anchor: its tip must equal the anchor recomputed
# from the block-derived occurrences, or the whole answer refuses.

EXECUTED = 1  # consensus.approvals.STATUS_EXECUTED


def occurrences_from_blocks(blocks, outcomes):
    """Apply-origin occurrences for policy set/revoke txs in `blocks`.

    `blocks` are canonical block dicts in height order; `outcomes` maps
    request_id hex -> approval-book status after apply. Each occurrence
    carries block hash, tx hash (block.compute_tx_hash), account,
    sequence, tx position in the block, part, kind and outcome.
    """
    from block import compute_tx_hash
    from consensus.approvals import parse_rule_change_request

    occurrences = []
    for blk in blocks:
        header = blk.get("header") or {}
        height = int(header.get("block_number") or 0)
        for pos, tx in enumerate(blk.get("transactions") or []):
            req = parse_rule_change_request(tx) if isinstance(tx, dict) else None
            if req is None or req.kind not in (
                    tau_defs.RULE_CHANGE_KIND_SET_POLICY,
                    tau_defs.RULE_CHANGE_KIND_REVOKE_POLICY):
                continue
            rid = req.request_id.hex()
            occurrences.append({
                "height": height,
                "block_hash": blk.get("block_hash") or "",
                "tx_hash": compute_tx_hash(tx),
                "tx_position": pos,
                "account": req.sender_pubkey,
                "sequence": req.sequence_number,
                "part": req.part,
                "kind": req.kind,
                "action": "set" if req.kind == 1 else "revoke",
                "body_hash": body_hash(req.body) if req.kind == 1 else "",
                "request_id": rid,
                "outcome": outcomes.get(rid),
            })
    return occurrences


def anchor_of(occurrences):
    """Hash-chain anchor over executed occurrences only, in block order."""
    prev = GENESIS_PREV
    for occ in occurrences:
        if occ["outcome"] != EXECUTED:
            continue
        payload = {k: occ[k] for k in (
            "height", "block_hash", "tx_hash", "tx_position", "account",
            "sequence", "part", "action", "body_hash", "request_id")}
        prev = hashlib.sha256(json.dumps(
            {"prev": prev, **payload}, sort_keys=True).encode()).hexdigest()
    return prev


def derive_view_from_history(owner, blocks, outcomes, clause_for,
                             journal_anchor=None):
    """Presence for `owner` replayed from canonical blocks + outcomes.

    Refuses INCOMPLETE with no positive rows when an occurrence outcome is
    unknown, when replay disagrees with the canonical-head registry, or
    when a supplied journal anchor does not match the anchor recomputed
    from block history (missing/corrupt journal material).
    """
    occurrences = occurrences_from_blocks(blocks, outcomes)
    unknown = [o for o in occurrences if o["outcome"] is None]
    if unknown:
        return {"status": "INCOMPLETE", "reason": "outcome_unknown",
                "owner": owner, "rows": [],
                "unknown_request_ids": [o["request_id"] for o in unknown]}
    anchor = anchor_of(occurrences)
    if journal_anchor is not None and journal_anchor != anchor:
        return {"status": "INCOMPLETE", "reason": "journal_anchor_mismatch",
                "owner": owner, "rows": [], "anchor": anchor}
    replayed = {}
    for occ in occurrences:
        if occ["account"] != owner or occ["outcome"] != EXECUTED:
            continue
        if occ["action"] == "set":
            replayed[occ["part"]] = occ
        else:
            replayed.pop(occ["part"], None)
    rows = []
    for part in range(1, tau_defs.MAX_POLICY_PARTS + 1):
        head_body = clause_for(owner, tau_defs.policy_part_index(part))
        occ = replayed.get(part)
        if head_body is None and occ is None:
            continue
        if head_body is None or occ is None \
                or body_hash(head_body) != occ["body_hash"]:
            return {"status": "INCOMPLETE", "reason": "replay_head_mismatch",
                    "owner": owner, "part": part, "rows": []}
        rows.append({
            "owner": owner, "part": part, "presence": "present_accepted",
            "body_hash": occ["body_hash"],
            "occurrence": {
                "block_hash": occ["block_hash"], "tx_hash": occ["tx_hash"],
                "tx_position": occ["tx_position"],
                "account": occ["account"], "sequence": occ["sequence"],
                "height": occ["height"], "request_id": occ["request_id"],
                "outcome": "executed",
            },
            "effect": "effect_unknown",
        })
    head = blocks[-1] if blocks else {}
    return {"status": "COMPLETE", "owner": owner, "rows": rows,
            "anchor": anchor, "occurrences": len(occurrences),
            "executed": sum(1 for o in occurrences
                            if o["outcome"] == EXECUTED),
            "head_hash": head.get("block_hash") or "",
            "head_height": int((head.get("header") or {})
                               .get("block_number") or 0)}
