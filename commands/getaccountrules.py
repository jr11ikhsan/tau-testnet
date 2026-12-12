"""Account rules read over the production command surface (Bounty 02).

`getaccountrules <address> [height]` answers, for one account, the
shared-rule clauses it holds at a canonical height (tip by default)
plus every canonical rule outcome for that account up to that height
-- accepted rows sourced from the committed journal revision written
at apply, and failed-at-apply rows (canonical in the block body, no
journal revision) whose reason is re-derived with main's own
screen_shared_rule_budget, or `not_recorded` when that screen does
not refuse it. No class is invented.

The derivation is the one measured in this fork's B02 record lane:
one deterministic pass over the canonical chain (walked from
canonical_head_hash through previous_hash) and the committed
journal, whose hash chain is verified with tau_journal.verify_entries
before any answer is built. A corrupt, emptied or missing journal
refuses the whole answer with a labelled error (fail-closed).
Answers are cached per (db path, canonical head hash); a moved head
rebuilds. Reads answer under the 57.4 ms design budget or return a
labelled deadline_exceeded with no partial data. An unknown account
is a valid answer (`account_known: false`, no clauses), not an
error; an unknown height is labelled, never a guessed view.
"""
import json
import logging
import sqlite3
import threading
import time

import api_response
import config

logger = logging.getLogger(__name__)

BUDGET_MS = 57.4
_cache = {}
_cache_lock = threading.Lock()


class _Refused(Exception):
    def __init__(self, label, detail):
        super().__init__(f"{label}: {detail}")
        self.label = label
        self.detail = detail


def _journal_rows(conn):
    try:
        rows = conn.execute(
            "SELECT seq, kind, phase, rule_text, inputs, target, "
            "accumulate, units, outcome, result_fp, identity, prev, link "
            "FROM tau_journal_v1 ORDER BY seq").fetchall()
    except sqlite3.OperationalError as exc:
        raise _Refused("journal_missing", str(exc))
    return [{"seq": int(r[0]), "kind": r[1], "phase": r[2],
             "rule_text": r[3], "inputs": json.loads(r[4] or "{}"),
             "target": r[5], "accumulate": bool(r[6]),
             "units": [tuple(u) for u in json.loads(r[7] or "[]")],
             "outcome": r[8], "result_fingerprint": r[9],
             "identity": json.loads(r[10]) if r[10] else None,
             "prev": r[11], "link": r[12]} for r in rows]


def _derive(db_path):
    """One pass: canonical chain + verified journal -> outcome rows."""
    from consensus.admission import (counts_toward_shared_budget,
                                     screen_shared_rule_budget,
                                     shared_rule_shape)
    from consensus.governance import (DEFAULT_SHARED_RULE_LIMITS,
                                      SharedRuleLimits)
    from tau_journal import DivergenceError, journal_from_rows, verify_entries

    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10)
    try:
        head_hash = conn.execute(
            "SELECT value FROM chain_state WHERE key='canonical_head_hash'"
        ).fetchone()[0]
        blocks = {h: json.loads(d) for h, d in conn.execute(
            "SELECT block_hash, block_data FROM blocks")}
        raw_limits = conn.execute(
            "SELECT value FROM chain_state WHERE key='shared_rule_limits'"
        ).fetchone()
        rows = _journal_rows(conn)
    finally:
        conn.close()
    limits = (SharedRuleLimits(**json.loads(raw_limits[0]))
              if raw_limits else DEFAULT_SHARED_RULE_LIMITS)

    chain, cur = [], head_hash
    while cur in blocks:
        chain.append(blocks[cur])
        if int(blocks[cur]["header"]["block_number"]) == 0:
            break
        cur = blocks[cur]["header"]["previous_hash"]
    chain.reverse()
    height = int(chain[-1]["header"]["block_number"])
    if height > 0 and not rows:
        raise _Refused(
            "journal_empty",
            f"canonical height {height} but the committed journal is empty")
    try:
        entries = journal_from_rows(rows).entries()
        verify_entries(entries)
    except DivergenceError as exc:
        raise _Refused("journal_corrupt", str(exc))
    revisions = [e for e in entries if e.kind == "revision" and e.rule_text]

    shape_cache = {}

    def shape_of(text):
        if text not in shape_cache:
            shape_cache[text] = shared_rule_shape(text)
        return shape_cache[text]

    outcomes = []
    count = nodes = 0
    rev_i = 0
    system_revisions = 0
    for block in chain:
        h = int(block["header"]["block_number"])
        txs = block.get("transactions") or []
        tx_ids = block.get("tx_ids") or []
        for idx, tx in enumerate(txs):
            text = (tx.get("operations") or {}).get("0")
            if not isinstance(text, str) or not text.strip():
                continue
            text = text.strip()
            row = {"height": h, "block_hash": block["block_hash"][:16],
                   "tx_index": idx,
                   "tx_id": tx_ids[idx] if idx < len(tx_ids) else None,
                   "sender": tx.get("sender_pubkey"), "rule_text": text}
            match = next((j for j in range(rev_i, len(revisions))
                          if revisions[j].rule_text == text), None)
            if match is not None:
                system_revisions += match - rev_i
                entry = revisions[match]
                rev_i = match + 1
                row.update(status="accepted", reason=None,
                           journal_seq=entry.seq, outcome=entry.outcome)
                if counts_toward_shared_budget(text):
                    shape = shape_of(text)
                    count += 1
                    nodes += shape.nodes if shape else 0
            else:
                reason = "not_recorded"
                shape = shape_of(text)
                if shape is not None and counts_toward_shared_budget(text):
                    rejection = screen_shared_rule_budget(
                        shape, limits, count, nodes)
                    if rejection is not None:
                        reason = rejection.reason
                row.update(status="failed", reason=reason,
                           journal_seq=None, outcome=None)
            outcomes.append(row)
    system_revisions += len(revisions) - rev_i
    return {"head_hash": head_hash, "height": height,
            "journal_rows": len(rows),
            "system_revisions": system_revisions,
            "outcomes": outcomes}


def _record(db_path):
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10)
    try:
        head_hash = conn.execute(
            "SELECT value FROM chain_state WHERE key='canonical_head_hash'"
        ).fetchone()[0]
    finally:
        conn.close()
    key = (db_path, head_hash)
    with _cache_lock:
        hit = _cache.get(key)
    if hit is not None:
        return hit, True
    built = _derive(db_path)
    with _cache_lock:
        _cache.clear()
        _cache[key] = built
    return built, False


def execute(raw_command: str, container):
    parts = raw_command.split()
    if len(parts) not in (2, 3):
        return api_response.error_response(
            "getaccountrules",
            "Usage: getaccountrules <address> [height]", "INVALID_PARAMS")
    address = parts[1]
    height = None
    if len(parts) == 3:
        try:
            height = int(parts[2])
        except ValueError:
            return api_response.error_response(
                "getaccountrules", "height must be an integer",
                "INVALID_PARAMS")
        if height < 0:
            return api_response.error_response(
                "getaccountrules", "height must be >= 0", "INVALID_PARAMS")
    t0 = time.perf_counter()
    try:
        record, cached = _record(config.STRING_DB_PATH)
    except _Refused as exc:
        return api_response.success_response("getaccountrules", {
            "status": exc.label, "detail": exc.detail})
    except Exception as exc:
        logger.exception("getaccountrules failed for %s", address)
        return api_response.error_response(
            "getaccountrules", f"Failed to build account rules: {exc}",
            "INTERNAL_ERROR")
    if height is None:
        height = record["height"]
    if height > record["height"]:
        return api_response.success_response("getaccountrules", {
            "status": "unknown_height",
            "record_height": record["height"],
            "record_head": record["head_hash"][:16]})
    mine = [r for r in record["outcomes"]
            if r["sender"] == address and r["height"] <= height]
    known = any(r["sender"] == address for r in record["outcomes"])
    clauses = [r for r in mine if r["status"] == "accepted"]
    elapsed_ms = (time.perf_counter() - t0) * 1000
    if elapsed_ms > BUDGET_MS:
        return api_response.success_response("getaccountrules", {
            "status": "deadline_exceeded", "height": height,
            "budget_ms": BUDGET_MS})
    return api_response.success_response("getaccountrules", {
        "status": "ok",
        "address": address,
        "account_known": known,
        "height": height,
        "record_height": record["height"],
        "record_head": record["head_hash"][:16],
        "journal_rows": record["journal_rows"],
        "system_revisions": record["system_revisions"],
        "cached": cached,
        "elapsed_ms": round(elapsed_ms, 3),
        "clauses": clauses,
        "outcomes": mine,
    })
