#!/usr/bin/env python3
"""Tau Bounty 01 -- composition parity driver (cases b, c, d).

Runs in-process against a COPY of the composition run's final
tree+database, initialized exactly the way server.py initializes
(db.init_db -> chain_state.initialize_persistent_state(authority)
-> tau_authority.owner().initialize from the committed journal),
then drives the production chain_state machinery:

  case replay   (b) rebuild_state_from_blockchain(0) over the
                    final state; derived state must be unchanged
                    and no settlement id may repeat.
  case reorg    (c) reorg_to(block 1) -- the rule and the clause
                    must be gone and balances back to post-S1 --
                    then reorg_to(final head); derived state must
                    equal the pre-reorg snapshot.
  case follower (d) a second copy: reorg_to(genesis) resets the
                    derived state through the production path,
                    then reorg_to(final head) re-applies every
                    committed block through the commit protocol
                    (the follower's block-apply path); the derived
                    state must equal the first node's.

Snapshots are sqlite reads of the derived state: accounts,
payout_rules_v1 (full rows), rule_clauses_v1, rule_offers_v1,
payout_events, and the chain_state spec/head rows. Facts are
appended to livenode-comp-parity-facts.jsonl. Run under the
frozen clock (LD_PRELOAD shim, FAKETIME 2026-12-16 12:30:00) with
PYTHONPATH=<nanobind dir>, cwd=<the copy's tree dir>.

Usage: livenode_comp_parity.py <tree_dir> <replay-reorg|follower>
"""
from __future__ import annotations

import json
import os
import sqlite3
import sys

RUN = os.path.dirname(os.path.abspath(__file__))
FACTS = os.path.join(RUN, "livenode-comp-parity-facts.jsonl")
FAR = 9_999_999_999

TREE = os.path.abspath(sys.argv[1])
MODE = sys.argv[2]
TAG = os.path.basename(TREE) + ":" + MODE

FACTS_FH = open(FACTS, "a")


def fact(rec: dict) -> None:
    rec = {"copy": TAG, **rec}
    FACTS_FH.write(json.dumps(rec, default=str) + "\n")
    FACTS_FH.flush()
    print(f"[{TAG}]", rec.get("kind", ""), rec.get("step", ""),
          rec.get("abort", ""), flush=True)


from py_ecc.bls import G2Basic  # noqa: E402


def _pk(seed: int) -> str:
    return G2Basic.SkToPk(seed).hex()


ALICE_PK, BOB_PK, CAROL_PK, MINER_PK = (
    _pk(11111), _pk(44444), _pk(55555), _pk(99999))
LABELS = {ALICE_PK: "alice", BOB_PK: "bob", CAROL_PK: "carol",
          MINER_PK: "miner"}


def snapshot(db_path: str) -> dict:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        out: dict = {}
        out["accounts"] = {
            LABELS.get(r["address"], r["address"]): [
                r["balance"], r["sequence_number"]]
            for r in conn.execute(
                "SELECT address, balance, sequence_number"
                " FROM accounts")}
        rules = []
        for r in conn.execute("SELECT * FROM payout_rules_v1"):
            d = dict(r)
            for k in ("recipients_json", "settlements_json"):
                if k in d and isinstance(d[k], str):
                    d[k.replace("_json", "")] = json.loads(d.pop(k))
            rules.append(d)
        out["payout_rules_v1"] = rules
        out["rule_clauses_v1"] = [dict(r) for r in conn.execute(
            "SELECT * FROM rule_clauses_v1")]
        out["rule_offers_v1"] = [dict(r) for r in conn.execute(
            "SELECT * FROM rule_offers_v1")]
        out["payout_events"] = [dict(r) for r in conn.execute(
            "SELECT * FROM payout_events ORDER BY entry_id")]
        cs = {r[0]: r[1] for r in conn.execute(
            "SELECT key, value FROM chain_state WHERE key IN"
            " ('full_tau_spec', 'application_rules', 'consensus_rules',"
            " 'canonical_head_hash', 'canonical_head_number')")}
        out["chain_state"] = cs
        out["blocks"] = [list(r) for r in conn.execute(
            "SELECT block_number, block_hash FROM blocks"
            " ORDER BY block_number")]
        return out
    finally:
        conn.close()


def derived(snap: dict) -> dict:
    """The comparison set: everything the blocks derive."""
    return {k: snap[k] for k in (
        "accounts", "payout_rules_v1", "rule_clauses_v1",
        "rule_offers_v1", "payout_events", "chain_state")}


def settlement_ids(snap: dict) -> list:
    ids = []
    for rule in snap["payout_rules_v1"]:
        ids.extend(rule.get("settlements") or [])
    return ids


def main() -> None:
    os.chdir(TREE)
    sys.path.insert(0, TREE)
    db_path = os.path.join(TREE, "data", "node.db")

    import db as db_module
    db_module.init_db()
    import chain_state
    chain_state.initialize_persistent_state(authority=True)
    import tau_authority
    baseline = tau_authority.program_baseline()
    tau_authority.owner().initialize(
        baseline=baseline,
        rebuild=tau_authority.rebuild_mode_from_env(
            os.environ.get("TAU_REBUILD_JOURNAL")))
    genesis_hash = db_module.get_genesis_hash()
    from consensus.tx_signing import set_network_binding
    set_network_binding(genesis_hash)
    head = db_module.get_canonical_head_block()
    final_hash = head["block_hash"]
    final_num = int(head["header"]["block_number"])
    blocks = snapshot(db_path)["blocks"]
    hash_at = {n: h for n, h in blocks}
    fact({"kind": "init", "genesis_hash": genesis_hash,
          "final_head_number": final_num, "final_head_hash": final_hash,
          "authority_ready": True})

    snap0 = snapshot(db_path)
    fact({"kind": "snapshot-final", "balances": snap0["accounts"],
          "rules": len(snap0["payout_rules_v1"]),
          "clauses": len(snap0["rule_clauses_v1"]),
          "settlements": settlement_ids(snap0),
          "spec_chars": len(snap0["chain_state"].get(
              "full_tau_spec") or ""),
          "app_rules_chars": len(snap0["chain_state"].get(
              "application_rules") or "")})

    if MODE == "replay-reorg":
        # (b) full production rebuild replay over the final state
        result = chain_state.rebuild_state_from_blockchain(0)
        snap1 = snapshot(db_path)
        ids = settlement_ids(snap1)
        fact({"kind": "case-b-replay",
              "rebuild_ok": getattr(result, "ok", None),
              "stopped_at_block": getattr(
                  result, "stopped_at_block", None),
              "reason": getattr(result, "reason", None),
              "derived_equal": derived(snap1) == derived(snap0),
              "settlement_ids": ids,
              "settlement_ids_unique": len(ids) == len(set(ids))})
        # (c) reorg back to block 1, then forward to the final head
        back = chain_state.reorg_to(hash_at[1])
        snap_back = snapshot(db_path)
        fact({"kind": "case-c-reorg-back", "reorg_result": back,
              "head_number": snap_back["chain_state"].get(
                  "canonical_head_number"),
              "balances": snap_back["accounts"],
              "rules": len(snap_back["payout_rules_v1"]),
              "clauses": len(snap_back["rule_clauses_v1"]),
              "offers": len(snap_back["rule_offers_v1"])})
        fwd = chain_state.reorg_to(final_hash)
        snap_fwd = snapshot(db_path)
        fact({"kind": "case-c-reorg-forward", "reorg_result": fwd,
              "derived_equal_to_final": derived(snap_fwd) == derived(snap0),
              "balances": snap_fwd["accounts"],
              "settlements": settlement_ids(snap_fwd)})
    elif MODE == "follower":
        # (d) reset derived state to genesis via the production
        # path, then re-apply every committed block (extension
        # through the commit protocol, the follower's path)
        back = chain_state.reorg_to(genesis_hash)
        snap_g = snapshot(db_path)
        fact({"kind": "case-d-reset-to-genesis", "reorg_result": back,
              "balances": snap_g["accounts"],
              "rules": len(snap_g["payout_rules_v1"]),
              "clauses": len(snap_g["rule_clauses_v1"])})
        fwd = chain_state.reorg_to(final_hash)
        snap_d = snapshot(db_path)
        fact({"kind": "case-d-reapply", "reorg_result": fwd,
              "derived_equal_to_final": derived(snap_d) == derived(snap0),
              "balances": snap_d["accounts"],
              "settlements": settlement_ids(snap_d)})
    fact({"kind": "done"})


if __name__ == "__main__":
    main()
