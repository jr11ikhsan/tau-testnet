#!/usr/bin/env python3
"""Probe epilogue for the live-node fix run (see livenode_fix_driver.py).

Runs on a COPY of the fix run's final tree+database:

  P1  CAROL accepts BOB's still-open offer (the percentage route
      clause) -- in the main run her accept was refused at
      admission because her balance was 0; the S4 no-split was the
      only reason. The L4 credit has since funded her.
  P2  CAROL installs the LOCKED arrival rule (end_period_index 5).
  P3  Restart probe: the locked rule must read back through the
      node's own queries with the identical rule id and its full
      terms (locked, end condition) intact.
  P4  Execution probe: CAROL submits a payout_execute against
      ALICE's composition rule (gate passed, pacing satisfied).
      If the clause unit were in the node's Tau spec this settles
      100 to ALICE; the fix run's evidence says the spec has no
      such unit, so the expected live result is a refusal with no
      settlement -- the submitted-execution form of the same gap
      that kept the arrival and the clock sweep from settling.

Facts are appended to livenode-fix-facts.jsonl.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
import time

RUN = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, RUN)

import livenode_fix_driver as D  # noqa: E402

# The vendored libfaketime under /tmp/ft-env was lost to a VM
# replacement between the main run and the first probe attempt;
# the first attempt's boots therefore ran on the real clock and
# every block was refused for timestamp monotonicity (facts P1-P4
# in livenode-fix-facts.jsonl record that void attempt). The
# re-run (steps P1R-P4R) uses the system MT build instead.
D.FAKETIME_SO = ("/usr/lib/x86_64-linux-gnu/faketime/"
                 "libfaketimeMT.so.1")

SRC = os.path.join(RUN, "livenode-fix-tree")
TREE = os.path.join(RUN, "livenode-probe-tree")
D.TREE = TREE  # Node/d b helpers resolve the module global


def main() -> None:
    if os.path.exists(TREE):
        shutil.rmtree(TREE)
    shutil.copytree(SRC, TREE)
    sys.path.insert(0, TREE)
    sys.path.insert(0, os.path.join(TREE, "tests"))
    import chain_state  # noqa: F401
    from commands.sendtx import _get_signing_message_bytes
    from consensus.payouts import TEMPLATE_PERCENTAGE_ROUTE_CLAUSE
    from consensus.tx_signing import set_network_binding
    from py_ecc.bls import G2Basic

    db_path = os.path.join(TREE, "data", "node.db")
    g = D.db_reads(db_path).get("genesis_hash")
    set_network_binding(g)
    D.fact({"step": "probe-setup", "kind": "config",
            "genesis_hash": g, "tree": "copy of livenode-fix-tree"})

    def sign(payload, sk):
        digest = hashlib.sha256(
            _get_signing_message_bytes(payload)).digest()
        payload["signature"] = G2Basic.Sign(sk, digest).hex()
        return payload

    def base_tx(node, sender_pk, sk, tx):
        seq = node.rpc(f"getsequence {sender_pk}")["data"][
            "sequence_number"]
        tx.setdefault("tx_id", f"probe-{sender_pk[:6]}-{seq}-"
                               f"{tx['tx_type']}")
        tx["sender_pubkey"] = sender_pk
        tx["sequence_number"] = seq
        tx["expiration_time"] = D.FAR
        tx.setdefault("expire_at_height", 1000)
        tx.setdefault("fee_limit", "1000")
        return sign(tx, sk)

    oid = None

    def get_oid(node):
        return node.rpc("getofferid '" + json.dumps({
            "sender_pubkey": D.BOB_PK, "recipient_pubkey": D.CAROL_PK,
            "rule_text": TEMPLATE_PERCENTAGE_ROUTE_CLAUSE,
            "expire_at_height": 1000,
        }, separators=(",", ":")) + "'")["data"]["offer_id"]

    D.fact({"step": "probe-void-note", "kind": "note",
            "text": "First probe attempt (facts P1-P4) is void: the "
                    "vendored libfaketime .so under /tmp/ft-env was "
                    "wiped by a VM replacement, so those boots ran "
                    "on the real clock and every createblock was "
                    "refused (block timestamp below parent). The "
                    "P1R-P4R re-run uses the system libfaketimeMT "
                    "and a fresh copy of the fix run's final DB."})
    STEPS = [
        ("P1R-accept-carol", "2026-12-16 12:11:00", "accept"),
        ("P2R-install-locked", "2026-12-16 12:12:00", "install"),
        ("P3R-restart-locked", "2026-12-16 12:13:00", None),
        ("P4R-execution-probe", "2026-12-16 12:14:00", "execute"),
    ]
    for idx, (name, spec, builder) in enumerate(STEPS):
        node = D.Node(spec, 19851 + idx * 10)
        t0 = time.time()
        ready = node.wait_ready()
        rec = {"step": name, "kind": "step", "faketime": spec,
               "boot_ready": ready,
               "boot_seconds": round(time.time() - t0, 1)}
        if not ready:
            rec["abort"] = "node did not become ready"
            rec["log_excerpt"] = node.log_tail(
                "corrupt payout rule state")
            node.stop()
            D.fact(rec)
            return
        rec["pre"] = D.rpc_reads(node, ("alice", "carol"))
        if builder == "accept":
            oid = get_oid(node)
            rec["offer_id"] = oid
            payload = base_tx(node, D.CAROL_PK, D.CAROL_SK, {
                "tx_type": "rule_offer_accept", "offer_id": oid,
                "rule_text": TEMPLATE_PERCENTAGE_ROUTE_CLAUSE})
        elif builder == "install":
            payload = base_tx(node, D.CAROL_PK, D.CAROL_SK, {
                "tx_type": "payout_rule_install",
                "max_per_execution": 10000, "max_per_period": 10000,
                "recipients": [D.ALICE_PK, D.CAROL_PK],
                "period_kind": 1, "anchor_ts": D.ANCHOR,
                "on_arrival": True, "locked": True,
                "end_period_index": 5})
        elif builder == "execute":
            payload = base_tx(node, D.CAROL_PK, D.CAROL_SK, {
                "tx_type": "payout_execute", "owner": D.ALICE_PK,
                "settlement_id": "probe-exec", "gross": 100})
        else:
            payload = None
        if payload is not None:
            rec["tx_payload"] = payload
            rec["sendtx"] = node.rpc(
                "sendtx '" + json.dumps(payload,
                                        separators=(",", ":")) + "'")
            rec["createblock"] = node.rpc("createblock")
            rec["post"] = D.rpc_reads(node, ("alice", "carol"))
        node.stop()
        rec["db"] = D.db_reads(db_path)
        D.fact(rec)
    D.fact({"step": "probe-end", "kind": "done"})


if __name__ == "__main__":
    main()
