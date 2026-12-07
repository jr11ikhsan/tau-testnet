#!/usr/bin/env python3
"""Live-node OWED closers U-05 and U-07 (Bounty 01, 2026-12-06).

A real tau node (tauchain alpha, tau-lang 6ea436e8) runs a fresh
copy of the COMPOSITION tree (with the section 5 spec-composition
fix) and is driven over its line RPC under the faketime shim, one
boot per step, in the pattern of livenode_comp_driver.py. Facts
go to livenode-owed-facts.jsonl, one JSON object per step.

U-07 -- same-block payout sequences. Pair 1: CAROL's arrival-
route install and BOB's 1,000 credit to CAROL are submitted and
mined in ONE block. The apply-layer property stated in F5: the
install is pending until block end, so the credit's arrival
trigger reads the pre-block book (no rule) and the credit lands
whole; the next block's credit routes. Pair 2: two BOB credits
to CAROL in one block (sequences n and n+1 built from one
getsequence read) -- both arrival settlements fire in that
block once the route is live.

U-05 -- the covenant's live consent-transaction form. ALICE
accepts the percentage-route clause (seeded live by the section
5 prototype) and installs a LOCKED arrival rule whose
destination is CAROL. Then, over live sendtx:
  (a) a remove with NO destination_signature: refused, and the
      rule stays in the getpayouts readback;
  (b) a re-point install to [EVE, ALICE] carrying CAROL's
      destination_signature (action=replace, new_rule_id = the
      replacement's computed id): admitted, next credit pays EVE;
  (c) a remove of the new rule carrying EVE's consent: admitted;
      the final credit lands whole.
"""
import hashlib
import json
import os
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import time
from datetime import datetime, timezone

RUN_DIR = os.path.dirname(os.path.abspath(__file__))
AUDIT = os.path.dirname(RUN_DIR)
SRC_TREE = os.path.join(RUN_DIR, "tree")
TREE = os.path.join(RUN_DIR, "livenode-owed-tree")
VENV_PY = os.path.join(AUDIT, "venv314", "bin", "python")
NATIVE = os.path.join(AUDIT, "tau-lang", "build-Release", "bindings",
                      "python", "nanobind")
FAKETIME_SO = os.path.join(AUDIT, "ft-shim", "libfaketimeMT.so.1")
BASE_PORT = 19761
FAR = 9_999_999_999

sys.path.insert(0, SRC_TREE)
sys.path.insert(0, os.path.join(SRC_TREE, "tests"))

from py_ecc.bls import G2Basic  # noqa: E402

from commands.sendtx import _get_signing_message_bytes  # noqa: E402
from consensus.payouts import (  # noqa: E402
    TEMPLATE_PERCENTAGE_ROUTE_CLAUSE,
    parse_payout_install,
)
from consensus.tx_signing import (  # noqa: E402
    destination_consent_message,
    set_network_binding,
)
from test_payout_triggers import _key  # noqa: E402

SK_ALICE, ALICE_PK = _key(11111)
SK_BOB, BOB_PK = _key(22222)
SK_CAROL, CAROL_PK = _key(33333)
SK_EVE, EVE_PK = _key(88888)
MINER_SK, MINER_PK = 99999, _key(99999)[1]
MINER_PRIV_HEX = MINER_SK.to_bytes(32, "big").hex()
ANCHOR = int(datetime(2026, 11, 25, tzinfo=timezone.utc).timestamp())

FACTS = open(os.path.join(RUN_DIR, "livenode-owed-facts.jsonl"), "a")


def fact(rec):
    rec.setdefault("ts_wall", round(time.time(), 3))
    FACTS.write(json.dumps(rec, default=str) + "\n")
    FACTS.flush()
    print(json.dumps(rec, default=str)[:300], flush=True)


class Node:
    """One boot of server.py under a frozen libfaketime clock
    (pattern: livenode_comp_driver.Node)."""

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

    def log_tail(self, span: int = 4000) -> str:
        try:
            with open(self.log_path, "rb") as fh:
                fh.seek(self.log_offset)
                data = fh.read().decode(errors="replace")
        except OSError:
            return ""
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


def rpc_reads(node):
    out = {}

    def call(key, cmd):
        try:
            out[key] = node.rpc(cmd)
        except Exception as exc:  # recorded, never hidden
            out[key] = {"error": f"{type(exc).__name__}: {exc}"}

    call("timestamp", "gettimestamp")
    out["balances"] = {}
    for label, pk in (("alice", ALICE_PK), ("bob", BOB_PK),
                      ("carol", CAROL_PK), ("eve", EVE_PK),
                      ("miner", MINER_PK)):
        try:
            out["balances"][label] = node.rpc(
                f"getbalance {pk}")["data"]["balance"]
        except Exception as exc:
            out["balances"][label] = f"ERR {exc}"
    for label, pk in (("alice", ALICE_PK), ("carol", CAROL_PK)):
        call(f"payouts_{label}", f"getpayouts {pk}")
        call(f"registry_{label}", f"getruleoffers {pk}")
    return out


def db_reads(db_path):
    out = {}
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


def sign(payload, sk):
    digest = hashlib.sha256(_get_signing_message_bytes(payload)).digest()
    payload["signature"] = G2Basic.Sign(sk, digest).hex()
    return payload


def base_tx(node, sender_pk, sk, tx):
    seq = node.rpc(f"getsequence {sender_pk}")["data"]["sequence_number"]
    tx.setdefault("tx_id", f"tx-{sender_pk[:6]}-{seq}-{tx['tx_type']}")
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


def install(node, sk, pk, recipients, extra):
    tx = {"tx_type": "payout_rule_install",
          "max_per_execution": 10000, "max_per_period": 10000,
          "recipients": list(recipients), "period_kind": 1,
          "anchor_ts": ANCHOR}
    tx.update(extra)
    return base_tx(node, pk, sk, tx)


def credit(node, amount, to_pk, tx_id):
    return base_tx(node, BOB_PK, SK_BOB, {
        "tx_type": "user_tx", "tx_id": tx_id,
        "operations": {"1": [[BOB_PK, to_pk, str(amount)]]}})


def remove(node, sk, pk, rule_id, signature=None):
    tx = {"tx_type": "payout_rule_remove", "rule_id": rule_id}
    if signature is not None:
        tx["destination_signature"] = signature
    return base_tx(node, pk, sk, tx)


def consent_sig(sk, action, owner, rule_id, new_rule_id=None):
    # new_rule_id stays None for a remove: the canonical consent
    # message omits the key entirely when it is None (an empty
    # string would produce different bytes and fail verification
    # -- measured in this driver's first live attempt).
    msg = destination_consent_message(action=action, owner=owner,
                                      rule_id=rule_id,
                                      new_rule_id=new_rule_id)
    return G2Basic.Sign(sk, hashlib.sha256(msg).digest()).hex()


def main():
    if os.path.exists(TREE):
        shutil.rmtree(TREE)
    shutil.copytree(SRC_TREE, TREE,
                    ignore=shutil.ignore_patterns("__pycache__", "data",
                                                  ".git", "*.pyc"))
    data = os.path.join(TREE, "data")
    os.makedirs(data, exist_ok=True)
    genesis = subprocess.run(
        [VENV_PY, os.path.join("scripts", "gen_genesis.py"),
         "--out", os.path.join(data, "genesis.json"),
         "--base-fee", "10", "--network-id", "tau-livenode-owed",
         "--validator-privkey", MINER_PRIV_HEX,
         "--account", f"{ALICE_PK}:10000",
         "--account", f"{BOB_PK}:10000",
         "--account", f"{CAROL_PK}:1000",
         "--account", f"{EVE_PK}:0"],
        cwd=TREE, capture_output=True, text=True,
        env={**os.environ, "PYTHONPATH": NATIVE})
    fact({"step": "genesis", "kind": "gen_genesis",
          "rc": genesis.returncode,
          "stderr_tail": genesis.stderr[-400:]})
    assert genesis.returncode == 0, genesis.stderr

    db_path = os.path.join(data, "node.db")
    clause = TEMPLATE_PERCENTAGE_ROUTE_CLAUSE
    state = {"binding": None, "oid_carol": None, "oid_alice": None,
             "alice_rule": None, "alice_rule2": None}

    def run_step(idx, name, spec, builder, note):
        node = Node(spec, BASE_PORT + idx * 10)
        t0 = time.time()
        ready = node.wait_ready()
        rec = {"step": name, "kind": "step", "faketime": spec,
               "note": note, "boot_ready": ready,
               "boot_seconds": round(time.time() - t0, 1)}
        if not ready:
            rec["abort"] = "node did not become ready"
            rec["log_excerpt"] = node.log_tail()
            node.stop()
            fact(rec)
            fact({"step": name, "kind": "fatal",
                  "why": "a boot failed; chain cannot continue"})
            raise SystemExit(1)
        if state["binding"] is None:
            g = db_reads(db_path).get("genesis_hash")
            if g:
                set_network_binding(g)
                state["binding"] = g
                fact({"step": name, "kind": "network_binding_pinned",
                      "genesis_hash": g})
        rec["pre"] = rpc_reads(node)
        if builder is not None:
            payloads = builder(node)
            rec["tx_payloads"] = payloads
            rec["sendtx"] = []
            for p in payloads:
                rec["sendtx"].append(node.rpc(
                    "sendtx '" + json.dumps(
                        p, separators=(",", ":")) + "'"))
            rec["createblock"] = node.rpc("createblock")
            rec["tx_status"] = []
            for s in rec["sendtx"]:
                h = (s.get("data") or {}).get("tx_hash")
                if h:
                    try:
                        rec["tx_status"].append(
                            node.rpc(f"gettxstatus {h}"))
                    except Exception as exc:
                        rec["tx_status"].append({"error": str(exc)})
            rec["post"] = rpc_reads(node)
        node.stop()
        rec["db"] = db_reads(db_path)
        fact(rec)
        return rec

    def rule_of(rec, owner):
        for row in rec["db"].get("payout_rules_v1", []):
            if row.get("owner_pubkey") == owner:
                return row["rule_id"]
        return None

    # ---------------- U-07 ----------------
    def b_offer_carol(node):
        oid, tx = offer(node, SK_BOB, BOB_PK, CAROL_PK, clause)
        state["oid_carol"] = oid
        return [tx]

    run_step(0, "U07-1-offer", "2026-12-20 10:00:00", b_offer_carol,
             "BOB offers the percentage route clause to CAROL")
    run_step(1, "U07-2-accept", "2026-12-20 11:00:00",
             lambda n: [accept(n, SK_CAROL, CAROL_PK,
                               state["oid_carol"], clause)],
             "CAROL accepts; clause registered for (CAROL, 24)")

    def b_pair1(node):
        inst = install(node, SK_CAROL, CAROL_PK, [ALICE_PK, CAROL_PK],
                       {"on_arrival": True})
        cred = credit(node, 1000, CAROL_PK, "u07-credit-1")
        return [inst, cred]

    rec = run_step(2, "U07-3-same-block", "2026-12-20 12:00:00",
                   b_pair1,
                   "install + credit mined in ONE block: the credit "
                   "must land whole (install pending until block end)")
    fact({"step": "U07-3-verdict", "kind": "verdict",
          "carol_rule_id": rule_of(rec, CAROL_PK),
          "post_balances": rec["post"]["balances"]})
    run_step(3, "U07-4-next-block-credit", "2026-12-20 13:00:00",
             lambda n: [credit(n, 1000, CAROL_PK, "u07-credit-2")],
             "second credit: the route is live now and must fire")

    def b_pair2(node):
        c1 = credit(node, 1000, CAROL_PK, "u07-credit-3")
        seq = c1["sequence_number"]
        c2 = {"tx_type": "user_tx", "tx_id": "u07-credit-4",
              "operations": {"1": [[BOB_PK, CAROL_PK, "1000"]]}}
        c2["sender_pubkey"] = BOB_PK
        c2["sequence_number"] = seq + 1
        c2["expiration_time"] = FAR
        c2["expire_at_height"] = 1000
        c2["fee_limit"] = "1000"
        sign(c2, SK_BOB)
        return [c1, c2]

    run_step(4, "U07-5-two-credits-one-block", "2026-12-20 14:00:00",
             b_pair2,
             "two credits in ONE block with the route live: both "
             "arrival settlements must fire in that block")

    # ---------------- U-05 ----------------
    def b_offer_alice(node):
        oid, tx = offer(node, SK_BOB, BOB_PK, ALICE_PK, clause)
        state["oid_alice"] = oid
        return [tx]

    run_step(5, "U05-1-offer", "2026-12-21 10:00:00", b_offer_alice,
             "BOB offers the percentage route clause to ALICE")
    run_step(6, "U05-2-accept", "2026-12-21 11:00:00",
             lambda n: [accept(n, SK_ALICE, ALICE_PK,
                               state["oid_alice"], clause)],
             "ALICE accepts; clause seeded live by the section 5 "
             "prototype")

    rec = run_step(7, "U05-3-install-locked", "2026-12-21 12:00:00",
                   lambda n: [install(
                       n, SK_ALICE, ALICE_PK, [CAROL_PK, ALICE_PK],
                       {"on_arrival": True, "locked": True,
                        "end_period_index": 5})],
                   "ALICE installs a LOCKED arrival rule, "
                   "destination CAROL")
    state["alice_rule"] = rule_of(rec, ALICE_PK)
    fact({"step": "U05-3-verdict", "kind": "verdict",
          "alice_rule_id": state["alice_rule"]})

    run_step(8, "U05-4-credit-routes-to-carol", "2026-12-21 13:00:00",
             lambda n: [credit(n, 1000, ALICE_PK, "u05-credit-1")],
             "BOB credits ALICE 1,000; the locked route fires "
             "(20% to CAROL)")

    rec = run_step(9, "U05-5-remove-no-consent", "2026-12-21 14:00:00",
                   lambda n: [remove(n, SK_ALICE, ALICE_PK,
                                     state["alice_rule"])],
                   "remove WITHOUT destination_signature: must be "
                   "refused, rule stays")
    fact({"step": "U05-5-verdict", "kind": "verdict",
          "alice_rule_id_after": rule_of(rec, ALICE_PK)})

    def b_replace(node):
        p = install(node, SK_ALICE, ALICE_PK, [EVE_PK, ALICE_PK],
                    {"on_arrival": True, "locked": True,
                     "end_period_index": 5})
        new_id = parse_payout_install(p).rule_id
        p["destination_signature"] = consent_sig(
            SK_CAROL, "replace", ALICE_PK, state["alice_rule"], new_id)
        sign(p, SK_ALICE)  # re-sign after adding the field
        fact({"step": "U05-6-built", "kind": "build",
              "new_rule_id": new_id})
        return [p]

    rec = run_step(10, "U05-6-replace-with-consent",
                   "2026-12-21 15:00:00", b_replace,
                   "re-point install to [EVE, ALICE] carrying "
                   "CAROL's destination_signature (action=replace)")
    state["alice_rule2"] = rule_of(rec, ALICE_PK)
    fact({"step": "U05-6-verdict", "kind": "verdict",
          "alice_rule_id_after": state["alice_rule2"]})

    run_step(11, "U05-7-credit-routes-to-eve", "2026-12-21 16:00:00",
             lambda n: [credit(n, 1000, ALICE_PK, "u05-credit-2")],
             "BOB credits ALICE 1,000; the re-pointed route must "
             "pay EVE, not CAROL")

    rec = run_step(12, "U05-8-remove-with-consent",
                   "2026-12-21 17:00:00",
                   lambda n: [remove(
                       n, SK_ALICE, ALICE_PK, state["alice_rule2"],
                       signature=consent_sig(
                           SK_EVE, "remove", ALICE_PK,
                           state["alice_rule2"]))],
                   "remove of the new rule carrying EVE's consent: "
                   "must be admitted")
    fact({"step": "U05-8-verdict", "kind": "verdict",
          "alice_rule_id_after": rule_of(rec, ALICE_PK)})

    run_step(13, "U05-9-credit-lands-whole", "2026-12-21 18:00:00",
             lambda n: [credit(n, 1000, ALICE_PK, "u05-credit-3")],
             "final credit with no rule resident: lands whole")
    fact({"step": "end", "kind": "done"})


if __name__ == "__main__":
    main()
