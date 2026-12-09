"""Tau B02 rerun on upstream main 569b09d — two new measurements.

Own texts/keys/network (o61..o72), reusing this team's own catch-up
harness by import and re-keying it. No rival body.

Pre-registered expectations (written before running, from reading
main 569b09d: consensus/admission.py shared-rule budget
occurrences=10 shared by admission and apply; commands/createblock.py
drops apply-invalid txs from the block it builds and records them
dropped only on the builder; commands/gettxstatus.py resolution
order mempool -> canonical -> dropped -> unknown;
commands/gettaustate.py serves only the committed rules_state text):

- T1 carried-in-another-builder's-block: ten good rules G1..G10
  (o61=1 .. o70=10, carol, fee 10 each) fill the shared-rule
  occurrence budget on A. Rule F (o71=11, dana) is submitted to B
  while B has seen only 9 of them (admission accepts: F would be
  the 10th), then B ingests the 10th and mines: apply must reject
  F (11th occurrence), B's block must not carry F, no fee, dana
  sequence unmoved, view fold o61..o70 = 1..10 with o71 absent,
  gettxstatus on B = rejected/shared_rule_budget. A variant of
  B's block that DOES carry F in its body (same parent, timestamp,
  proposer and state_hash; merkle/block hash/proof recomputed with
  the validator key) is ingested by fresh D after A's ten blocks:
  measured whether D accepts it, and if so that F is canonical in
  the block body yet absent from the committed view/journal, with
  balances/sequence unmoved and gettxstatus on D measured as-is.
  Fresh C catch-up of B's chain and A after ingesting B's block:
  same view; gettxstatus for F measured on each (only the builder
  that dropped F is expected to know the reason).
- T2 view answer for a failed rule, second failure class:
  unsatisfiable U (o72=7 and o72=9, erin) on fresh E. Admission
  verdict, view (U absent, fold empty), balances, sequence and
  gettxstatus (by locally computed tx hash) measured. The view
  answer for a failed unit on this main is
  absence from gettaustate/journal — there is no per-unit status
  service — stated from the measurements, not assumed.

Skip gate: native tau module must be importable (mock job SKIPs).
"""

import copy
import hashlib
import json
import os
import shutil
import time

import pytest

import test_l2_b02_catchup_native as H
from bls_keys import pubkey_hex, sign_payload

_KEYS = {
    "minerA": 0xB02A0,
    "carol": 0xCA7A1,
    "alice": 0xA11A2,
    "bob": 0xB0BA3,
    "dana": 0xDA9A4,
    "erin": 0xE12A5,
}
PUB = {}
KEYS = {}


@pytest.fixture(scope="module", autouse=True)
def _rekey_harness():
    global PUB, KEYS
    saved = (H.NETWORK_ID, H.KEYS, H.PUB, H.SK_MINER_A)
    H.NETWORK_ID = "tau-b02-main569"
    H.KEYS = dict(_KEYS)
    H.PUB = {name: pubkey_hex(sk) for name, sk in H.KEYS.items()}
    H.SK_MINER_A = H.KEYS["minerA"]
    PUB = H.PUB
    KEYS = H.KEYS
    yield
    H.NETWORK_ID, H.KEYS, H.PUB, H.SK_MINER_A = saved


def _rule(stream, value):
    return (f"always ( o{stream}[t]:bv[24] = "
            f"{{ #x{value:06x} }}:bv[24] ).")


GOOD = [_rule(60 + i, i) for i in range(1, 11)]  # o61=1 .. o70=10
F = _rule(71, 11)
U = ("always ( (o72[t]:bv[24] = { #x000007 }:bv[24]) && "
     "(o72[t]:bv[24] = { #x000009 }:bv[24]) ).")
TEXTS = {t: f"G{i + 1}" for i, t in enumerate(GOOD)}
TEXTS[F] = "F"
TEXTS[U] = "U"
FEE = 10
GEN = 100000

pytestmark = pytest.mark.skipif(
    not H._native_available(), reason="native tau module not built")


def _log(msg):
    print(f"B02-MAIN569 {msg}", flush=True)


def _view(node):
    state = node.rules_state()
    revisions = [TEXTS[r[2]] for r in node.journal()
                 if r[1].lower() == "revision" and r[2] in TEXTS]
    fold = {}
    for i in range(1, 13):
        stream = 60 + i
        fold[stream] = None
    for label in revisions:
        if label.startswith("G"):
            n = int(label[1:])
            fold[60 + n] = n
        elif label == "F":
            fold[71] = 11
    return {
        "height": node.height(),
        "head": node.head()["block_hash"][:16],
        "sha": hashlib.sha256(state.encode()).hexdigest()[:16],
        "fold": fold,
        "revisions": revisions,
        "journal_rows": len(node.journal()),
        "f_in_state_text": F in state,
        "u_in_state_text": U in state,
    }


def _boot(base, name, genesis_from=None):
    tree = os.path.join(base, f"node{name}")
    H._export_tree(H.REPO, tree)
    if genesis_from is None:
        H._make_genesis(tree)
    else:
        os.makedirs(os.path.join(tree, "data"), exist_ok=True)
        shutil.copy2(os.path.join(genesis_from.tree, "data", "genesis.json"),
                     os.path.join(tree, "data", "genesis.json"))
    node = H.LiveNode(name, tree, "minerA", H._bindings_dir())
    t0 = time.time()
    node.start()
    assert node.wait_ready(timeout=420), f"node {name} never READY\n{node.log_tail()}"
    _log(f"BOOT {name} ready in {round(time.time()-t0,1)}s height={node.height()}")
    return node


def _send_rule_payload(node, who, text):
    payload = {
        "tx_type": "user_tx",
        "sender_pubkey": PUB[who],
        "sequence_number": node.sequence(who),
        "expiration_time": int(time.time()) + 3600,
        "expire_at_height": node.height() + 1000,
        "fee_limit": "5000",
        "operations": {"0": text},
    }
    sign_payload(payload, KEYS[who])
    res = node.rpc("sendtx '" + json.dumps(payload, separators=(",", ":")) + "'")
    return res, payload


def _mine_rule(node, who, text):
    res, _ = _send_rule_payload(node, who, text)
    assert res.get("status") == "ok", f"rule sendtx rejected: {res}"
    before = node.height()
    mined, status = H._mine_if_pending(node)
    assert mined is not None and node.height() == before + 1, (
        f"rule mine failed: {status}")
    return H._tx_hash(res)


@pytest.fixture(scope="module")
def base(tmp_path_factory):
    return str(tmp_path_factory.mktemp("b02-main569"))


def test_01_apply_rejected_rule_carried_in_other_builder_block(base):
    expected_bal = {"carol": GEN - 10 * FEE, "alice": GEN, "bob": GEN,
                    "dana": GEN, "erin": GEN, "minerA": 10 * FEE}
    _log(f"T1 pre-registered balances={expected_bal} fold o61..o70=1..10 o71 absent")
    a = _boot(base, "A")
    b = c = d = None
    try:
        for text in GOOD:
            _mine_rule(a, "carol", text)
        assert a.height() == 10 and a.balances() == expected_bal
        va = _view(a)
        _log(f"T1 A full-budget view={va} balances={a.balances()}")
        assert va["revisions"] == [f"G{i}" for i in range(1, 11)]
        assert va["fold"][71] is None and not va["f_in_state_text"]
        a_blocks = H._canonical_chain(a)

        # B sees 9, F admitted as would-be 10th, then 10th arrives.
        b = _boot(base, "B", genesis_from=a)
        res = b.probe("ingest", blocks=a_blocks[:9], peer="main569-a9")
        _log(f"T1 B ingest9={res} view={_view(b)}")
        assert b.height() == 9
        res_f, payload_f = _send_rule_payload(b, "dana", F)
        tx_f = H._tx_hash(res_f)
        _log(f"T1 B F admission verdict={res_f} tx_f={str(tx_f)[:16]}")
        assert res_f.get("status") == "ok", f"F not admitted at count 9: {res_f}"
        res = b.probe("ingest", blocks=a_blocks[9:], peer="main569-a10")
        _log(f"T1 B ingest10th={res} height={b.height()} mempool={b.mempool()}")
        assert b.height() == 10

        # B mines: apply rejects F as 11th occurrence.
        mined, status = H._mine_if_pending(b)
        vb = _view(b)
        status_b = b.txstatus(tx_f) if tx_f else None
        _log(f"T1 B mine mined={bool(mined)} status={status} height={b.height()} "
             f"view={vb} balances={b.balances()} dana_seq={b.sequence('dana')} "
             f"gettxstatus_B={status_b} canon_has_F={tx_f in H._canonical_tx_ids(b)}")
        assert vb["revisions"] == [f"G{i}" for i in range(1, 11)]
        assert vb["fold"][71] is None and not vb["f_in_state_text"]
        assert b.balances() == expected_bal
        assert b.sequence("dana") == 0
        assert tx_f not in H._canonical_tx_ids(b)
        assert b.height() == 11 and vb["journal_rows"] == 36
        assert status_b["status"] == "rejected"
        assert status_b["reason"] == "shared_rule_budget"
        b_blocks = H._canonical_chain(b)
        b_tip = b_blocks[-1] if b.height() == 11 else None

        # Variant block carrying F in its body, ingested by fresh D.
        if b_tip is not None:
            import block as block_mod
            from py_ecc.bls import G2Basic
            crafted = copy.deepcopy(b_tip)
            crafted["transactions"] = [payload_f]
            crafted["tx_ids"] = [block_mod.compute_tx_hash(payload_f)]
            _log(f"T1 crafted tx_id={crafted['tx_ids'][0][:16]} "
                 f"sendtx_hash={str(tx_f)[:16]} "
                 f"ids_equal={crafted['tx_ids'][0] == tx_f}")
            crafted["header"]["merkle_root"] = block_mod.compute_merkle_root(
                crafted["tx_ids"])
            header = block_mod.BlockHeader(**crafted["header"])
            crafted["block_hash"] = block_mod.sha256_hex(header.canonical_bytes())
            crafted["consensus_proof"] = G2Basic.Sign(
                KEYS["minerA"],
                hashlib.sha256(header.canonical_bytes()).digest()).hex()
            _log(f"T1 crafted block h={crafted['header']['block_number']} "
                 f"hash={crafted['block_hash'][:16]} parent="
                 f"{crafted['header']['previous_hash'][:16]} "
                 f"state_hash={crafted['header']['state_hash'][:16]} "
                 f"ts={crafted['header']['timestamp']}")
            d = _boot(base, "D", genesis_from=a)
            res = d.probe("ingest", blocks=a_blocks + [crafted],
                          peer="main569-crafted", timeout=600)
            vd = _view(d)
            status_d = d.txstatus(crafted["tx_ids"][0])
            _log(f"T1 D ingest crafted={res} height={d.height()} view={vd} "
                 f"balances={d.balances()} dana_seq={d.sequence('dana')} "
                 f"gettxstatus_D={status_d} "
                 f"canon_has_F={crafted['tx_ids'][0] in H._canonical_tx_ids(d)}")
            assert vd["revisions"] == [f"G{i}" for i in range(1, 11)]
            assert vd["fold"][71] is None and not vd["f_in_state_text"]
            assert d.balances() == expected_bal
            assert d.sequence("dana") == 0
            assert d.height() == 11 and vd["journal_rows"] == 36
            assert vd["sha"] == vb["sha"]
            assert crafted["tx_ids"][0] in H._canonical_tx_ids(d)
            assert status_d["status"] == "confirmed"
            assert status_d["block_number"] == 11

        # Fresh C catch-up of B's chain; A ingests B's tip block.
        c = _boot(base, "C", genesis_from=a)
        res = c.probe("ingest", blocks=b_blocks, peer="main569-bchain",
                      timeout=600)
        vc = _view(c)
        _log(f"T1 C catch-up B chain ingest={res} view={vc} "
             f"balances={c.balances()} gettxstatus_C={c.txstatus(tx_f)}")
        assert vc["sha"] == vb["sha"] and vc["revisions"] == vb["revisions"]
        assert c.balances() == expected_bal and vc["journal_rows"] == 36
        assert c.txstatus(tx_f)["status"] == "unknown"
        if b_tip is not None:
            res = a.probe("ingest", blocks=[b_tip], peer="main569-btip")
            va2 = _view(a)
            _log(f"T1 A ingest B tip={res} height={a.height()} view={va2} "
                 f"gettxstatus_A={a.txstatus(tx_f)}")
            assert va2["sha"] == vb["sha"] and va2["journal_rows"] == 36
            assert a.txstatus(tx_f)["status"] == "unknown"
    finally:
        for node in (d, c, b, a):
            if node is not None:
                node.stop()


def test_02_view_answer_for_engine_rejected_rule(base):
    e = _boot(base, "E")
    try:
        res_u, payload_u = _send_rule_payload(e, "erin", U)
        tx_u = H._tx_hash(res_u)
        if tx_u is None:
            import block as block_mod
            tx_u = block_mod.compute_tx_hash(payload_u)
        _log(f"T2 E U admission verdict={res_u} tx_u={str(tx_u)[:16]}")
        mined, status = (None, "not-sent")
        if res_u.get("status") == "ok":
            mined, status = H._mine_if_pending(e)
        # Measured on 569b09d: admission itself rejects U.
        assert res_u.get("status") == "error"
        assert res_u["error"]["code"] == "TX_REJECTED"
        assert "REJECTED_NOT_ROUTED" in res_u["error"]["message"]
        ve = _view(e)
        status_e = e.txstatus(tx_u)
        _log(f"T2 E mine mined={bool(mined)} status={status} height={e.height()} "
             f"view={ve} balances={e.balances()} erin_seq={e.sequence('erin')} "
             f"gettxstatus_E={status_e} "
             f"canon_has_U={tx_u in H._canonical_tx_ids(e)}")
        assert ve["revisions"] == [] and not ve["u_in_state_text"]
        assert ve["fold"][72] is None
        assert e.balance("erin") == GEN and e.sequence("erin") == 0
        assert e.balance("minerA") == 0
        assert e.height() == 0 and ve["journal_rows"] == 6
        assert status_e["status"] == "unknown"
        assert tx_u not in H._canonical_tx_ids(e)
    finally:
        e.stop()
