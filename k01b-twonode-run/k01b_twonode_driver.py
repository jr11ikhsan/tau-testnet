#!/usr/bin/env python3
"""Tau Bounty 01 -- K-01b: two-node proposer/follower run of the
section-4 composition trace (the trace K-01a ran proposer-side).

Two real node processes (server.py, composition tree, tau-lang
6ea436e8) on ONE host, loopback libp2p, own genesis
(tau-livenode-k01b). The proposer holds the genesis validator key
with mining ON; the follower has mining OFF and bootstraps to the
proposer. The trace (S1-S9 + L1-L5, identical steps/timestamps to
livenode_comp_driver.py) is submitted as signed transactions to
the PROPOSER only; every step then waits for the follower to
confirm the same transaction and reach the same head, and both
databases are read back and compared. A cold-restart step (both
nodes stopped and rebooted, then a fresh transfer) follows.

This run exists because the follower side was blocked in every
prior live run: in venv314 the top-level `multihash` module
resolves to pymultihash 0.8.2 (no `encode`), so py-libp2p's
ID.from_pubkey raised AttributeError at NetworkService boot and
no node could serve. This driver runs ONLY under
venv314-twonode (py-multihash 3.0.0 + py-cid 0.5.0, no
pymultihash); venv314 and all prior trees are untouched.

Scope, stated plainly: two processes, one host, own genesis --
not the public testnet, and not two physical machines.

Facts go to k01b-twonode-facts.jsonl, one JSON object per record.
Nothing here asserts except setup invariants; every measurement
is recorded, including failures.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import time

RUN = os.path.dirname(os.path.abspath(__file__))
AUDIT = os.path.dirname(RUN)
SRC_TREE = os.path.join(AUDIT, "b01-f2f3-run", "tree")
PROP_TREE = os.path.join(RUN, "proposer-tree")
FOLL_TREE = os.path.join(RUN, "follower-tree")
VENV_PY = os.path.join(AUDIT, "venv314-twonode", "bin", "python")
NATIVE = os.path.join(AUDIT, "tau-lang", "build-Release", "bindings",
                      "python", "nanobind")
FAKETIME_SO = os.path.join(AUDIT, "ft-shim", "libfaketimeMT.so.1")
FACTS_PATH = os.path.join(RUN, "k01b-twonode-facts.jsonl")
NETWORK_ID = "tau-livenode-k01b"
PROP_RPC, FOLL_RPC = 19811, 19821
PROP_P2P, FOLL_P2P = 4101, 4102
FAR = 9_999_999_999

FACTS_FH = open(FACTS_PATH, "a")


def fact(rec: dict) -> None:
    rec.setdefault("ts_wall", round(time.time(), 3))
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
    """One boot of server.py in a role tree, under a frozen clock."""

    def __init__(self, role: str, tree: str, rpc_port: int,
                 p2p_port: int, faketime: str,
                 bootstrap_peers: str | None):
        self.role = role
        self.tree = tree
        self.url_port = rpc_port
        self.log_path = os.path.join(RUN, f"{role}.log")
        self.log_offset = (os.path.getsize(self.log_path)
                           if os.path.exists(self.log_path) else 0)
        env = dict(os.environ)
        env.update({
            "TAU_NETWORK_ID": NETWORK_ID,
            "TAU_MINER_PUBKEY": MINER_PK,
            "TAU_GOVERNANCE_OPEN_ADMISSION": "false",
            "TAU_PORT": str(rpc_port),
            "TAU_DB_PATH": os.path.join("data", "node.db"),
            "TAU_NETWORK_LISTEN": f"/ip4/127.0.0.1/tcp/{p2p_port}",
            "TAU_ANNOUNCE_ADDRS": f"/ip4/127.0.0.1/tcp/{p2p_port}",
            "PYTHONPATH": NATIVE,
            "LD_PRELOAD": FAKETIME_SO,
            "FAKETIME": faketime,
            "FAKETIME_NO_CACHE": "1",
        })
        if role == "proposer":
            env.update({
                "TAU_MINER_PRIVKEY": MINER_PRIV_HEX,
                "TAU_MINING_ENABLED": "true",
                "TAU_BOOTSTRAP_PEERS": "[]",
            })
        else:
            env.update({
                "TAU_MINING_ENABLED": "false",
                "TAU_BOOTSTRAP_PEERS": bootstrap_peers or "[]",
            })
        self.log = open(self.log_path, "ab")
        self.log.write(
            f"\n===== boot role={role} faketime={faketime} =====\n"
            .encode())
        self.log.flush()
        self.proc = subprocess.Popen(
            [VENV_PY, "server.py"], cwd=tree, env=env,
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

    def log_segment(self) -> str:
        try:
            with open(self.log_path, "rb") as fh:
                fh.seek(self.log_offset)
                return fh.read().decode(errors="replace")
        except OSError:
            return ""

    def peer_id(self) -> str | None:
        m = re.search(r"NetworkService listening peer_id=(\S+)",
                      self.log_segment())
        return m.group(1) if m else None

    def stop(self) -> None:
        if self.proc.poll() is None:
            try:
                os.killpg(os.getpgid(self.proc.pid), signal.SIGTERM)
            except Exception:
                pass
            try:
                self.proc.wait(timeout=20)
            except Exception:
                try:
                    os.killpg(os.getpgid(self.proc.pid),
                              signal.SIGKILL)
                except Exception:
                    pass
                self.proc.wait(timeout=20)
        self.log.close()
        time.sleep(1)


def head_of(node: Node):
    """(block_number, block_hash) of the node's head via RPC."""
    try:
        resp = node.rpc("getblocks 1", timeout=15)
    except Exception as exc:
        return ("ERR", f"{type(exc).__name__}: {exc}")
    blocks = (resp.get("data") or {}).get("blocks") or []
    if not blocks:
        return None
    b = blocks[-1]
    hdr = b.get("header") or {}
    num = hdr.get("block_number", b.get("block_number"))
    h = b.get("block_hash") or hdr.get("block_hash")
    return (num, h)


def wait_tx(node: Node, tx_hash: str, timeout: float):
    """Poll gettxstatus until confirmed (or dropped). Returns
    (data_dict_or_None, elapsed_seconds)."""
    t0 = time.time()
    last = None
    while time.time() - t0 < timeout:
        if node.proc.poll() is not None:
            return None, round(time.time() - t0, 1)
        try:
            resp = node.rpc(f"gettxstatus {tx_hash}", timeout=15)
            last = resp.get("data") or {}
            if last.get("status") == "confirmed":
                return last, round(time.time() - t0, 1)
            if last.get("status") in ("expired", "evicted",
                                      "rejected"):
                return last, round(time.time() - t0, 1)
        except Exception:
            pass
        time.sleep(3)
    return last, round(time.time() - t0, 1)


def wait_sync(follower: Node, proposer: Node, timeout: float):
    """Poll both heads until the follower's equals the proposer's."""
    t0 = time.time()
    ph = fh = None
    while time.time() - t0 < timeout:
        ph = head_of(proposer)
        fh = head_of(follower)
        if ph is not None and fh == ph and not (
                isinstance(ph, tuple) and ph and ph[0] == "ERR"):
            return True, round(time.time() - t0, 1), ph, fh
        time.sleep(3)
    return False, round(time.time() - t0, 1), ph, fh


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
        out["accounts"] = {r[0]: [r[1], r[2]] for r in conn.execute(
            "SELECT address, balance, sequence_number FROM accounts")}
        blocks = []
        for r in conn.execute(
                "SELECT block_number, block_hash, timestamp,"
                " block_data FROM blocks ORDER BY block_number"):
            state_hash = None
            try:
                bd = json.loads(r[3])
                state_hash = (bd.get("header") or {}).get("state_hash")
            except Exception:
                pass
            blocks.append({"number": r[0], "hash": r[1],
                           "timestamp": r[2], "state_hash": state_hash})
        out["blocks"] = blocks
        cs = {}
        try:
            rows = {r[0]: r[1] for r in conn.execute(
                "SELECT key, value FROM chain_state WHERE key IN"
                " ('full_tau_spec', 'application_rules',"
                " 'canonical_head_number', 'canonical_head_hash')")}
            cs["canonical_head_number"] = rows.get(
                "canonical_head_number")
            cs["canonical_head_hash"] = rows.get("canonical_head_hash")
            for key in ("full_tau_spec", "application_rules"):
                cs[key + "_chars"] = len(rows.get(key) or "")
        except Exception as exc:
            cs["error"] = f"{type(exc).__name__}: {exc}"
        out["chain_state"] = cs
        gen = conn.execute(
            "SELECT block_hash FROM blocks WHERE block_number = 0"
            " LIMIT 1").fetchone()
        if gen:
            out["genesis_hash"] = gen[0]
    finally:
        conn.close()
    return out


def parity(prop_db: dict, foll_db: dict) -> dict:
    def norm_rules(db):
        return sorted(
            (json.dumps(r, sort_keys=True, default=str)
             for r in db.get("payout_rules_v1", [])))
    return {
        "blocks_equal": prop_db.get("blocks") == foll_db.get("blocks"),
        "accounts_equal": prop_db.get("accounts")
        == foll_db.get("accounts"),
        "rules_equal": norm_rules(prop_db) == norm_rules(foll_db),
        "events_equal": prop_db.get("payout_events")
        == foll_db.get("payout_events"),
        "genesis_equal": prop_db.get("genesis_hash")
        == foll_db.get("genesis_hash"),
        "head": (prop_db.get("blocks") or [{}])[-1],
        "follower_head": (foll_db.get("blocks") or [{}])[-1],
    }


def main() -> None:
    # ---- setup: fresh copies of the composition tree ---------------
    for tree in (PROP_TREE, FOLL_TREE):
        if os.path.exists(tree):
            shutil.rmtree(tree)
        shutil.copytree(
            SRC_TREE, tree,
            ignore=shutil.ignore_patterns("__pycache__", "data",
                                          ".git", "*.pyc"))
        os.makedirs(os.path.join(tree, "data"), exist_ok=True)
    genesis_out = os.path.join(RUN, "genesis.json")
    genesis = subprocess.run(
        [VENV_PY, os.path.join("scripts", "gen_genesis.py"),
         "--out", genesis_out,
         "--base-fee", "10", "--network-id", NETWORK_ID,
         "--validator-privkey", MINER_PRIV_HEX,
         "--account", f"{ALICE_PK}:10000",
         "--account", f"{BOB_PK}:10000",
         "--account", f"{CAROL_PK}:0"],
        cwd=PROP_TREE, capture_output=True, text=True,
        env={**os.environ, "PYTHONPATH": NATIVE})
    fact({"step": "genesis", "kind": "gen_genesis",
          "rc": genesis.returncode,
          "stderr_tail": genesis.stderr[-400:]})
    assert genesis.returncode == 0, genesis.stderr
    for tree in (PROP_TREE, FOLL_TREE):
        shutil.copy(genesis_out, os.path.join(tree, "data",
                                              "genesis.json"))
    import hashlib as _hl
    fact({"step": "genesis", "kind": "genesis_file",
          "sha256": _hl.sha256(open(genesis_out, "rb").read())
          .hexdigest(),
          "network_id": NETWORK_ID})

    sys.path.insert(0, PROP_TREE)
    sys.path.insert(0, os.path.join(PROP_TREE, "tests"))
    import hashlib

    import chain_state  # noqa: F401  (import-order guard, as in the
    # composition driver: importing the test module first trips a
    # circular import in this process)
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
          "network_id": NETWORK_ID,
          "proposer_rpc": PROP_RPC, "follower_rpc": FOLL_RPC,
          "proposer_p2p": PROP_P2P, "follower_p2p": FOLL_P2P})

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

    def credit(node, amount, to_pk, tx_id, frm_sk=BOB_SK,
               frm_pk=BOB_PK):
        return base_tx(node, frm_pk, frm_sk, {
            "tx_type": "user_tx", "tx_id": tx_id,
            "operations": {"1": [[frm_pk, to_pk, str(amount)]]}})

    def draw(node, sid, gross):
        return base_tx(node, CAROL_PK, CAROL_SK, {
            "tx_type": "payout_execute", "owner": ALICE_PK,
            "settlement_id": sid, "gross": gross,
            "source": "held"})

    # step: (name, faketime, builder, note, owners) -- identical to
    # livenode_comp_driver.py, plus the cold-restart step CR.
    STEPS = [
        ("S1-offer", "2026-11-30 12:00:00", "offer",
         "BOB offers the fixed V2 clause to ALICE", ("alice",)),
        ("S2-accept", "2026-11-30 12:01:00", "accept",
         "ALICE accepts; clause enters the registry", ("alice",)),
        ("S3-install", "2026-11-30 12:02:00", "install",
         "ALICE installs the composition rule (due + on_arrival, "
         "end_period_index 3)", ("alice",)),
        ("S3b-restart-after-install", "2026-11-30 12:03:00", None,
         "restart probe: both nodes boot on the dbs that hold the "
         "install", ("alice",)),
        ("S4-credit", "2026-12-01 12:00:00", "credit",
         "BOB credits ALICE 2,000 (tx_id sale-credit-2000)",
         ("alice",)),
        ("S4b-restart-after-settlement", "2026-12-01 12:05:00", None,
         "restart probe: boot on the dbs that hold the arrival "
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
         "restart probe: boot on the final dbs", ("alice",)),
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
         "restart probe: the locked rule must restore identically "
         "on both nodes", ("alice", "carol")),
        ("CR-cold-restart-transfer", "2026-12-16 12:15:00",
         "cold-transfer",
         "cold restart of BOTH nodes after L5, then a fresh BOB -> "
         "CAROL transfer of 555 must propagate to the follower",
         ("alice", "carol")),
    ]

    prop_db_path = os.path.join(PROP_TREE, "data", "node.db")
    foll_db_path = os.path.join(FOLL_TREE, "data", "node.db")
    state = {"oid": None, "oid_carol": None, "binding": None,
             "peer_id": None}
    fatal = False

    for idx, (name, spec, builder, note, owners) in enumerate(STEPS):
        rec: dict = {"step": name, "kind": "step", "faketime": spec,
                     "note": note}
        t0 = time.time()
        prop = Node("proposer", PROP_TREE, PROP_RPC, PROP_P2P, spec,
                    None)
        prop_ready = prop.wait_ready()
        rec["proposer_boot_ready"] = prop_ready
        rec["proposer_boot_seconds"] = round(time.time() - t0, 1)
        seg = prop.log_segment()
        rec["proposer_network_listening"] = (
            "NetworkService listening" in seg)
        rec["proposer_multihash_error"] = (
            "multihash" in seg and "AttributeError" in seg)
        pid = prop.peer_id()
        if pid:
            if state["peer_id"] is not None and pid != state["peer_id"]:
                fact({"step": name, "kind": "peer_id_changed",
                      "old": state["peer_id"], "new": pid})
            state["peer_id"] = pid
        rec["proposer_peer_id"] = state["peer_id"]
        if not prop_ready:
            rec["abort"] = "proposer did not become ready"
            rec["proposer_log_tail"] = seg[-3000:]
            prop.stop()
            fact(rec)
            fatal = True
            break
        if state["binding"] is None:
            for attempt in range(10):
                try:
                    g = db_reads(prop_db_path).get("genesis_hash")
                except Exception:
                    g = None
                if g:
                    set_network_binding(g)
                    state["binding"] = g
                    fact({"step": name,
                          "kind": "network_binding_pinned",
                          "genesis_hash": g})
                    break
                time.sleep(2)
            if state["binding"] is None:
                rec["abort"] = "could not read genesis hash"
                prop.stop()
                fact(rec)
                fatal = True
                break
        bootstrap = json.dumps([{
            "peer_id": state["peer_id"],
            "addrs": [f"/ip4/127.0.0.1/tcp/{PROP_P2P}"]}])
        t1 = time.time()
        foll = Node("follower", FOLL_TREE, FOLL_RPC, FOLL_P2P, spec,
                    bootstrap)
        foll_ready = foll.wait_ready()
        rec["follower_boot_ready"] = foll_ready
        rec["follower_boot_seconds"] = round(time.time() - t1, 1)
        fseg = foll.log_segment()
        rec["follower_network_listening"] = (
            "NetworkService listening" in fseg)
        rec["follower_multihash_error"] = (
            "multihash" in fseg and "AttributeError" in fseg)
        rec["follower_peer_id"] = foll.peer_id()
        if not foll_ready:
            rec["abort"] = "follower did not become ready"
            rec["follower_log_tail"] = fseg[-3000:]
            foll.stop()
            prop.stop()
            fact(rec)
            fatal = True
            break
        ok, elapsed, ph, fh = wait_sync(foll, prop, 300)
        rec["presync_ok"] = ok
        rec["presync_seconds"] = elapsed
        rec["presync_proposer_head"] = ph
        rec["presync_follower_head"] = fh
        if not ok:
            rec["abort"] = "follower did not sync to proposer head"
            foll.stop()
            prop.stop()
            fact(rec)
            fatal = True
            break
        rec["pre_proposer"] = rpc_reads(prop, owners)
        rec["pre_follower"] = rpc_reads(foll, owners)
        if builder:
            if builder == "offer":
                state["oid"], payload = offer(
                    prop, BOB_SK, BOB_PK, ALICE_PK, CLAUSE)
                rec["offer_id"] = state["oid"]
            elif builder == "accept":
                payload = accept(prop, ALICE_SK, ALICE_PK,
                                 state["oid"], CLAUSE)
            elif builder == "install":
                payload = install(prop, ALICE_SK, ALICE_PK, {
                    "due": True, "on_arrival": True,
                    "end_period_index": 3})
            elif builder == "credit":
                payload = credit(prop, 2000, ALICE_PK,
                                 "sale-credit-2000")
            elif builder == "draw-early":
                payload = draw(prop, "draw-early", 100)
            elif builder == "draw-1":
                payload = draw(prop, "draw-1", 100)
            elif builder == "draw-2":
                payload = draw(prop, "draw-2", 100)
            elif builder == "draw-3":
                payload = draw(prop, "draw-3", 150)
            elif builder == "draw-refund":
                payload = draw(prop, "draw-refund", 150)
            elif builder == "offer-carol":
                state["oid_carol"], payload = offer(
                    prop, BOB_SK, BOB_PK, CAROL_PK,
                    TEMPLATE_PERCENTAGE_ROUTE_CLAUSE)
                rec["offer_id"] = state["oid_carol"]
            elif builder == "accept-carol":
                payload = accept(prop, CAROL_SK, CAROL_PK,
                                 state["oid_carol"],
                                 TEMPLATE_PERCENTAGE_ROUTE_CLAUSE)
            elif builder == "install-locked":
                payload = install(prop, CAROL_SK, CAROL_PK, {
                    "on_arrival": True, "locked": True,
                    "end_period_index": 5})
                payload["recipients"] = [ALICE_PK, CAROL_PK]
                payload = sign(payload, CAROL_SK)
            elif builder == "credit-carol":
                payload = credit(prop, 1000, CAROL_PK,
                                 "locked-credit-1000")
            elif builder == "cold-transfer":
                payload = credit(prop, 555, CAROL_PK,
                                 "k01b-cold-restart-555")
            rec["tx_payload"] = payload
            rec["sendtx"] = prop.rpc(
                "sendtx '" + json.dumps(payload,
                                        separators=(",", ":")) + "'")
            tx_hash = (rec["sendtx"].get("data") or {}).get("tx_hash")
            rec["tx_hash"] = tx_hash
            mined_via = None
            pdata = None
            if tx_hash:
                pdata, pwait = wait_tx(prop, tx_hash, 150)
                if pdata and pdata.get("status") == "confirmed":
                    mined_via = "miner"
                else:
                    rec["createblock_fallback"] = prop.rpc(
                        "createblock")
                    pdata, pwait2 = wait_tx(prop, tx_hash, 90)
                    pwait += pwait2
                    if pdata and pdata.get("status") == "confirmed":
                        mined_via = "createblock"
                rec["proposer_tx_status"] = pdata
                rec["proposer_tx_wait_seconds"] = pwait
                rec["mined_via"] = mined_via
                fdata, fwait = wait_tx(foll, tx_hash, 300)
                rec["follower_tx_status"] = fdata
                rec["follower_tx_wait_seconds"] = fwait
                ok2, el2, ph2, fh2 = wait_sync(foll, prop, 120)
                rec["postsync_ok"] = ok2
                rec["postsync_seconds"] = el2
                rec["postsync_proposer_head"] = ph2
                rec["postsync_follower_head"] = fh2
            rec["post_proposer"] = rpc_reads(prop, owners)
            rec["post_follower"] = rpc_reads(foll, owners)
        foll.stop()
        prop.stop()
        pdb = db_reads(prop_db_path)
        fdb = db_reads(foll_db_path)
        rec["db_proposer"] = pdb
        rec["db_follower"] = fdb
        rec["parity"] = parity(pdb, fdb)
        fact(rec)
        if builder and not rec.get("postsync_ok", True):
            fact({"step": name, "kind": "fatal",
                  "why": "follower did not reach proposer head "
                         "after the step's block"})
            fatal = True
            break

    # ---- back up final data dirs, then recompute state hashes -----
    for role, tree in (("proposer", PROP_TREE),
                       ("follower", FOLL_TREE)):
        dst = os.path.join(RUN, f"{role}-data-final")
        if os.path.exists(dst):
            shutil.rmtree(dst)
        shutil.copytree(os.path.join(tree, "data"), dst)
    last_spec = STEPS[-1][1]
    for role, tree in (("proposer", PROP_TREE),
                       ("follower", FOLL_TREE)):
        env = {**os.environ,
               "PYTHONPATH": NATIVE + os.pathsep + tree,
               "TAU_DB_PATH": os.path.join("data", "node.db"),
               "LD_PRELOAD": FAKETIME_SO,
               "FAKETIME": last_spec, "FAKETIME_NO_CACHE": "1"}
        out = subprocess.run(
            [VENV_PY, os.path.join(RUN, "k01b_statehash.py")],
            cwd=tree, capture_output=True, text=True, env=env,
            timeout=600)
        rec = {"step": "statehash", "kind": "statehash_recompute",
               "role": role, "rc": out.returncode,
               "stdout_tail": out.stdout[-1500:],
               "stderr_tail": out.stderr[-1500:]}
        try:
            rec["result"] = json.loads(
                out.stdout.strip().splitlines()[-1])
        except Exception:
            pass
        fact(rec)
    fact({"step": "end", "kind": "done", "fatal": fatal})


if __name__ == "__main__":
    main()
