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
