#!/usr/bin/env python3
"""Tau Bounty 01 -- live-node COMPOSITION driver.

Re-runs the section-4 composition trace (clock-refund variant, the
F2/F3 record's section 7) through a live node process on the
COMPOSITION tree: `tree/` = the fix tree plus the spec-composition
prototype in consensus/engine.py (registration-time seeding,
deferred-route seeding, verdict scoping -- B01-COMPOSITION-RUN
section 1). Same rig as the fix driver: transactions submitted via
the node's sendtx command, mined with createblock, read back
through the node's own queries and its database. The point of this
run is the fix run's section-5 defect: registered clauses never
entered the node's Tau spec, so no live settlement could occur.
With composition, the S4 arrival must settle live (ALICE +1400
free, CAROL +200, held 400, settlement arrival:sale-credit-2000),
the draws and clock settlements must follow the harness record,
and the persisted full_tau_spec must contain the clause unit --
db_reads therefore also records the spec snapshot per step.

Rig design: the ORIGINAL livenode rig (driver v1) -- one data
directory, one node boot per step under a frozen libfaketime clock,
so every step after the first is also a restart of the same chain.
That is the design the restart defect blocked; with the persistence
fix the boots must now succeed, and the restart probes (S3b, S4b,
S9b) read the rule back through the node's own queries.

The served clause is the shipped COMPOSITION_CLAUSE_V2 as fixed
(31 comparisons, within the node's 32-comparison admission cap) --
the FULL clause, not the trimmed variant the first run had to
serve. The S9 step is where that matters: at the 16 Dec clock step
the drawn total is 400 (>= 250) and held is 0, so only the
`|| i31 = 0` disjunct of the skip guard consumes the period-3 due
point.

Epilogue: a LOCKED rule for a second owner (CAROL), installed,
fired by an arrival, and read back after a restart -- the restart
case for the section 6A covenant fields.

Nothing here asserts in the driver except setup invariants; every
step's raw reads are appended to livenode-comp-facts.jsonl.
"""
from __future__ import annotations

import json
import os
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import time

RUN = os.path.dirname(os.path.abspath(__file__))
AUDIT = os.path.dirname(RUN)
SRC_TREE = os.path.join(RUN, "tree")
TREE = os.path.join(RUN, "livenode-comp-tree")
VENV_PY = os.path.join(AUDIT, "venv314", "bin", "python")
NATIVE = os.path.join(AUDIT, "tau-lang", "build-Release", "bindings",
                      "python", "nanobind")
FACTS = os.path.join(RUN, "livenode-comp-facts.jsonl")
FAKETIME_SO = ("/home/hatch/workspace/audit-tau/ft-shim/"
               "libfaketimeMT.so.1")
BASE_PORT = 19661
FAR = 9_999_999_999

FACTS_FH = open(FACTS, "a")


def fact(rec: dict) -> None:
    FACTS_FH.write(json.dumps(rec, default=str) + "\n")
    FACTS_FH.flush()
    print(f"[{rec.get('step')}]", rec.get("kind", ""),
          rec.get("abort", ""), flush=True)


# --- keys: the harness's own seeds (never printed) -------------------
from py_ecc.bls import G2Basic  # noqa: E402


def _pk(seed: int) -> str:
    return G2Basic.SkToPk(seed).hex()


ALICE_SK, ALICE_PK = 11111, _pk(11111)
BOB_SK, BOB_PK = 44444, _pk(44444)
CAROL_SK, CAROL_PK = 55555, _pk(55555)
MINER_SK, MINER_PK = 99999, _pk(99999)
MINER_PRIV_HEX = MINER_SK.to_bytes(32, "big").hex()
ANCHOR = 1795564800  # 2026-11-25 00:00 UTC, weekly periods


class Node:
    """One boot of the production server.py on the shared database,
    under a frozen libfaketime clock."""

    def __init__(self, faketime: str, rpc_port: int):
        self.url_port = rpc_port
        self.log_path = os.path.join(TREE, "node.log")
        self.log_offset = (os.path.getsize(self.log_path)
                           if os.path.exists(self.log_path) else 0)
        env = dict(os.environ)
        env.update({
            "TAU_MINER_PRIVKEY": MINER_PRIV_HEX,
            "TAU_MINER_PUBKEY": MINER_PK,
            "TAU_MINING_ENABLED": "false",
            "TAU_PORT": str(rpc_port),
            "TAU_P2P_PORT": str(rpc_port + 100),
            "TAU_DB_PATH": os.path.join("data", "node.db"),
            "PYTHONPATH": NATIVE,
            "LD_PRELOAD": FAKETIME_SO,
            "FAKETIME": faketime,
            "FAKETIME_NO_CACHE": "1",
        })
        self.log = open(self.log_path, "ab")
        self.log.write(f"\n===== boot faketime={faketime} =====\n"
                       .encode())
        self.log.flush()
        self.proc = subprocess.Popen(
            [VENV_PY, "server.py"], cwd=TREE, env=env,
            stdout=self.log, stderr=subprocess.STDOUT,
            start_new_session=True)

    def rpc(self, cmd: str, timeout: float = 180.0):
        s = socket.create_connection(("127.0.0.1", self.url_port),
                                     timeout=timeout)
        try:
            s.sendall((cmd + "\r\n").encode())
            s.shutdown(socket.SHUT_WR)
            out = []
            while True:
                b = s.recv(65536)
                if not b:
                    break
                out.append(b)
            return json.loads(b"".join(out).decode(errors="replace")
                              .strip())
        finally:
            s.close()

    def wait_ready(self, timeout: float = 240.0) -> bool:
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.proc.poll() is not None:
                return False
            try:
                out = self.rpc(f"getbalance {ALICE_PK}", timeout=5)
                if out.get("status") == "ok":
                    return True
            except Exception:
                pass
            time.sleep(2)
        return False

    def log_tail(self, needle: str = "", span: int = 4000) -> str:
        try:
            with open(self.log_path, "rb") as fh:
                fh.seek(self.log_offset)
                data = fh.read().decode(errors="replace")
        except OSError:
            return ""
        if needle and needle in data:
            i = data.index(needle)
            return data[max(0, i - 800):i + span]
        return data[-span:]

    def stop(self) -> None:
        if self.proc.poll() is None:
            try:
                os.killpg(os.getpgid(self.proc.pid), signal.SIGTERM)
            except Exception:
                pass
            try:
                self.proc.wait(timeout=15)
            except Exception:
                try:
                    os.killpg(os.getpgid(self.proc.pid),
                              signal.SIGKILL)
                except Exception:
                    pass
                self.proc.wait(timeout=15)
        self.log.close()
        time.sleep(1)


def rpc_reads(node: Node, owners=("alice",)) -> dict:
    out: dict = {}

    def call(key, cmd):
        try:
            out[key] = node.rpc(cmd)
        except Exception as exc:  # recorded, never hidden
            out[key] = {"error": f"{type(exc).__name__}: {exc}"}

    call("timestamp", "gettimestamp")
    out["balances"] = {}
    for label, pk in (("alice", ALICE_PK), ("bob", BOB_PK),
                      ("carol", CAROL_PK), ("miner", MINER_PK)):
        try:
            out["balances"][label] = node.rpc(
                f"getbalance {pk}")["data"]["balance"]
        except Exception as exc:
            out["balances"][label] = f"ERR {exc}"
    if "alice" in owners:
        call("payouts_alice", f"getpayouts {ALICE_PK}")
        call("registry_alice", f"getruleoffers {ALICE_PK}")
    if "carol" in owners:
        call("payouts_carol", f"getpayouts {CAROL_PK}")
        call("registry_carol", f"getruleoffers {CAROL_PK}")
    return out


def db_reads(db_path: str) -> dict:
    out: dict = {}
    if not os.path.exists(db_path):
        return {"missing": db_path}
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        cols = [r[1] for r in conn.execute(
            "PRAGMA table_info(payout_rules_v1)")]
        out["payout_rules_v1_columns"] = cols
        rows = conn.execute("SELECT * FROM payout_rules_v1").fetchall()
        parsed = []
        for r in rows:
            d = dict(r)
            for k in ("recipients_json", "settlements_json"):
                if k in d and isinstance(d[k], str):
                    d[k.replace("_json", "")] = json.loads(d.pop(k))
            parsed.append(d)
        out["payout_rules_v1"] = parsed
        out["payout_events"] = [dict(r) for r in conn.execute(
            "SELECT entry_id, block_number, outcome FROM"
            " payout_events ORDER BY block_number, entry_id")]
        spec = {}
        try:
            rows = {r[0]: r[1] for r in conn.execute(
                "SELECT key, value FROM chain_state WHERE key IN"
                " ('full_tau_spec', 'application_rules',"
                " 'canonical_head_number')")}
            for key in ("full_tau_spec", "application_rules"):
                text = rows.get(key) or ""
                spec[key + "_chars"] = len(text)
                spec[key + "_lines"] = len(
                    [ln for ln in text.splitlines() if ln.strip()])
                spec[key + "_always"] = text.count("always (")
                spec[key + "_has_o37"] = "o37" in text
                spec[key + "_has_i30"] = "i30" in text
            spec["canonical_head_number"] = rows.get(
                "canonical_head_number")
        except Exception as exc:  # recorded, never hidden
            spec["error"] = f"{type(exc).__name__}: {exc}"
        out["spec"] = spec
        gen = conn.execute(
            "SELECT block_hash FROM blocks WHERE block_number = 0"
            " LIMIT 1").fetchone()
        if gen:
            out["genesis_hash"] = gen[0]
        out["blocks"] = conn.execute(
            "SELECT COUNT(*) FROM blocks").fetchone()[0]
    finally:
        conn.close()
    return out


def main() -> None:
    # Fresh copy of the FIXED working tree (no export freeze: the
    # point of this run is the fixed code).
    if os.path.exists(TREE):
        shutil.rmtree(TREE)
    shutil.copytree(
        SRC_TREE, TREE,
        ignore=shutil.ignore_patterns("__pycache__", "data", ".git",
                                      "*.pyc"))
    data = os.path.join(TREE, "data")
    os.makedirs(data, exist_ok=True)
    genesis = subprocess.run(
        [VENV_PY, os.path.join("scripts", "gen_genesis.py"),
         "--out", os.path.join(data, "genesis.json"),
         "--base-fee", "10", "--network-id", "tau-livenode-b01",
         "--validator-privkey", MINER_PRIV_HEX,
         "--account", f"{ALICE_PK}:10000",
         "--account", f"{BOB_PK}:10000",
         "--account", f"{CAROL_PK}:0"],
        cwd=TREE, capture_output=True, text=True,
        env={**os.environ, "PYTHONPATH": NATIVE})
    fact({"step": "genesis", "kind": "gen_genesis",
          "rc": genesis.returncode,
          "stderr_tail": genesis.stderr[-400:]})
    assert genesis.returncode == 0, genesis.stderr

    sys.path.insert(0, TREE)
    sys.path.insert(0, os.path.join(TREE, "tests"))
    import hashlib

    import chain_state  # noqa: F401  (initializes consensus/tau_manager
    # in the node's own import order; importing the test module first
    # trips a circular import in this process)
    import test_stage_b_composition as COMP
    from commands.sendtx import _get_signing_message_bytes
    from consensus.payouts import TEMPLATE_PERCENTAGE_ROUTE_CLAUSE
    from consensus.rule_offers import (
        clause_body_v1,
        clause_comparison_count,
        screen_clause_structure,
    )
    from consensus.tx_signing import set_network_binding

    CLAUSE = COMP.COMPOSITION_CLAUSE_V2
    body = clause_body_v1(CLAUSE)
    fact({"step": "setup", "kind": "config",
          "served_clause": "COMPOSITION_CLAUSE_V2 (composition "
                           "prototype tree)",
          "served_clause_comparisons": clause_comparison_count(body),
          "served_clause_screen": screen_clause_structure(body),
          "pubkeys_match_v1_facts": {
              "alice": ALICE_PK == "8e7bb4c3e306117b06a19e209adb62b24b"
              "17cdc278e184fed10dc475552758b5fbc96bdddce5b27a83d5eb2"
              "dc4bbe657",
              "miner": MINER_PK == "9210ccbe817572487f47b25f312674bfa"
              "982b1b55dca8b0f6fc710a84682c2269624ab3b450dd487850627"
              "e719020308"},
          "network_id": "tau-livenode-b01"})

    def sign(payload: dict, sk: int) -> dict:
        digest = hashlib.sha256(
            _get_signing_message_bytes(payload)).digest()
        payload["signature"] = G2Basic.Sign(sk, digest).hex()
        return payload

    def base_tx(node: Node, sender_pk: str, sk: int, tx: dict) -> dict:
        seq = node.rpc(f"getsequence {sender_pk}")["data"][
            "sequence_number"]
        tx.setdefault("tx_id", f"tx-{sender_pk[:6]}-{seq}-"
                               f"{tx['tx_type']}")
        tx["sender_pubkey"] = sender_pk
        tx["sequence_number"] = seq
        tx["expiration_time"] = FAR
        tx.setdefault("expire_at_height", 1000)
        tx.setdefault("fee_limit", "1000")
        return sign(tx, sk)

    def offer(node, frm_sk, frm_pk, to_pk, clause):
        expire = 1000
        oid = node.rpc("getofferid '" + json.dumps({
            "sender_pubkey": frm_pk, "recipient_pubkey": to_pk,
            "rule_text": clause, "expire_at_height": expire,
        }, separators=(",", ":")) + "'")["data"]["offer_id"]
        tx = base_tx(node, frm_pk, frm_sk, {
            "tx_type": "rule_offer", "recipient_pubkey": to_pk,
            "rule_text": clause, "expire_at_height": expire})
        return oid, tx

    def accept(node, actor_sk, actor_pk, oid, clause):
        return base_tx(node, actor_pk, actor_sk, {
            "tx_type": "rule_offer_accept", "offer_id": oid,
            "rule_text": clause})

    def install(node, sk, pk, extra):
        tx = {
            "tx_type": "payout_rule_install",
            "max_per_execution": 10000, "max_per_period": 10000,
            "recipients": [ALICE_PK, CAROL_PK], "period_kind": 1,
            "anchor_ts": ANCHOR,
        }
        tx.update(extra)
        return base_tx(node, pk, sk, tx)

    def credit(node, amount, to_pk, tx_id):
        return base_tx(node, BOB_PK, BOB_SK, {
            "tx_type": "user_tx", "tx_id": tx_id,
            "operations": {"1": [[BOB_PK, to_pk, str(amount)]]}})

    def draw(node, sid, gross):
        return base_tx(node, CAROL_PK, CAROL_SK, {
            "tx_type": "payout_execute", "owner": ALICE_PK,
            "settlement_id": sid, "gross": gross,
            "source": "held"})

    # step: (name, faketime, builder, note, owners)
    STEPS = [
        ("S1-offer", "2026-11-30 12:00:00", "offer",
         "BOB offers the fixed V2 clause to ALICE", ("alice",)),
        ("S2-accept", "2026-11-30 12:01:00", "accept",
         "ALICE accepts; clause enters the registry", ("alice",)),
        ("S3-install", "2026-11-30 12:02:00", "install",
         "ALICE installs the composition rule (due + on_arrival, "
         "end_period_index 3)", ("alice",)),
        ("S3b-restart-after-install", "2026-11-30 12:03:00", None,
         "restart probe: boot on the db that holds the install",
         ("alice",)),
        ("S4-credit", "2026-12-01 12:00:00", "credit",
         "BOB credits ALICE 2,000 (tx_id sale-credit-2000)",
         ("alice",)),
        ("S4b-restart-after-settlement", "2026-12-01 12:05:00", None,
         "restart probe: boot on the db that holds the arrival "
         "settlement (held 400)", ("alice",)),
        ("S5-draw-early", "2026-12-02 12:00:00", "draw-early",
         "draw 100 before the 3 Dec gate: clause refuses; block-end "
         "sweep consumes the period-1 skip", ("alice",)),
        ("S6-draw-1", "2026-12-04 12:00:00", "draw-1",
         "draw 100 after the gate: approved", ("alice",)),
        ("S7-draw-2", "2026-12-04 13:00:00", "draw-2",
         "draw 100 more: pacing cap 150 refuses", ("alice",)),
        ("S8-draw-3", "2026-12-09 12:00:00", "draw-3",
         "draw 150 in the new period: approved; block-end sweep "
         "refunds the 150 remainder", ("alice",)),
        ("S9-refund-draw", "2026-12-16 12:00:00", "draw-refund",
         "executor refund draw with held empty: refused; period-3 "
         "skip consumed via the i31 = 0 disjunct", ("alice",)),
        ("S9b-restart-final", "2026-12-16 12:05:00", None,
         "restart probe: boot on the final db", ("alice",)),
        ("L1-offer-carol", "2026-12-16 12:06:00", "offer-carol",
         "BOB offers the percentage route clause to CAROL",
         ("alice", "carol")),
        ("L2-accept-carol", "2026-12-16 12:07:00", "accept-carol",
         "CAROL accepts; her (CAROL, 24) clause is registered",
         ("alice", "carol")),
        ("L3-install-locked", "2026-12-16 12:08:00", "install-locked",
         "CAROL installs a LOCKED arrival rule (end_period_index 5)",
         ("alice", "carol")),
        ("L4-credit-carol", "2026-12-16 12:09:00", "credit-carol",
         "BOB credits CAROL 1,000; the locked route fires (20% to "
         "ALICE)", ("alice", "carol")),
        ("L5-restart-locked", "2026-12-16 12:10:00", None,
         "restart probe: the locked rule must restore byte-"
         "identically with its state", ("alice", "carol")),
    ]

    oid = None
    oid_carol = None
    binding_pinned = None
    db_path = os.path.join(data, "node.db")
    for idx, (name, spec, builder, note, owners) in enumerate(STEPS):
        node = Node(spec, BASE_PORT + idx * 10)
        t0 = time.time()
        ready = node.wait_ready()
        rec: dict = {"step": name, "kind": "step", "faketime": spec,
                     "note": note, "boot_ready": ready,
                     "boot_seconds": round(time.time() - t0, 1)}
        if not ready:
            rec["abort"] = "node did not become ready"
            rec["log_excerpt"] = node.log_tail(
                "corrupt payout rule state")
            node.stop()
            fact(rec)
            fact({"step": name, "kind": "fatal",
                  "why": "a boot failed; chain cannot continue"})
            return
        if binding_pinned is None:
            g = db_reads(db_path).get("genesis_hash")
            if g:
                set_network_binding(g)
                binding_pinned = g
                fact({"step": name, "kind": "network_binding_pinned",
                      "genesis_hash": g})
        rec["pre"] = rpc_reads(node, owners)
        if builder:
            if builder == "offer":
                oid, payload = offer(node, BOB_SK, BOB_PK, ALICE_PK,
                                     CLAUSE)
                rec["offer_id"] = oid
            elif builder == "accept":
                payload = accept(node, ALICE_SK, ALICE_PK, oid, CLAUSE)
            elif builder == "install":
                payload = install(node, ALICE_SK, ALICE_PK, {
                    "due": True, "on_arrival": True,
                    "end_period_index": 3})
            elif builder == "credit":
                payload = credit(node, 2000, ALICE_PK,
                                 "sale-credit-2000")
            elif builder == "draw-early":
                payload = draw(node, "draw-early", 100)
            elif builder == "draw-1":
                payload = draw(node, "draw-1", 100)
            elif builder == "draw-2":
                payload = draw(node, "draw-2", 100)
            elif builder == "draw-3":
                payload = draw(node, "draw-3", 150)
            elif builder == "draw-refund":
                payload = draw(node, "draw-refund", 150)
            elif builder == "offer-carol":
                oid_carol, payload = offer(
                    node, BOB_SK, BOB_PK, CAROL_PK,
                    TEMPLATE_PERCENTAGE_ROUTE_CLAUSE)
                rec["offer_id"] = oid_carol
            elif builder == "accept-carol":
                payload = accept(node, CAROL_SK, CAROL_PK, oid_carol,
                                 TEMPLATE_PERCENTAGE_ROUTE_CLAUSE)
            elif builder == "install-locked":
                payload = install(node, CAROL_SK, CAROL_PK, {
                    "on_arrival": True, "locked": True,
                    "end_period_index": 5})
                payload["recipients"] = [ALICE_PK, CAROL_PK]
                # re-sign: recipients changed after base_tx signed
                payload = sign(payload, CAROL_SK)
            elif builder == "credit-carol":
                payload = credit(node, 1000, CAROL_PK,
                                 "locked-credit-1000")
            rec["tx_payload"] = payload
            rec["sendtx"] = node.rpc(
                "sendtx '" + json.dumps(payload,
                                        separators=(",", ":")) + "'")
            rec["createblock"] = node.rpc("createblock")
            tx_hash = (rec["sendtx"].get("data") or {}).get("tx_hash")
            if tx_hash:
                try:
                    rec["tx_status"] = node.rpc(
                        f"gettxstatus {tx_hash}")
                except Exception as exc:
                    rec["tx_status"] = {"error": str(exc)}
            rec["post"] = rpc_reads(node, owners)
        node.stop()
        rec["db"] = db_reads(db_path)
        fact(rec)
    fact({"step": "end", "kind": "done"})


if __name__ == "__main__":
    main()
