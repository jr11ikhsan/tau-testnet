"""Tau B02 production command/RPC surface, measured end to end.

Main 569b09d already serves gettxstatus/gettaustate/getaccountstate
over its socket RPC, but no account-rules read: the B02 record,
historical clauses and failed-at-apply reason measured in this fork
(2026-12-11/12) had no production command. This lane wires that
derivation into commands/getaccountrules.py, registers it in
app/container.py's handler table and server.py's expensive-RPC tier,
and measures it through a live node's real socket -- not by calling
the handler in-process (the one in-process cell is the deadline
label, stated as such).

Scenario reuses this team's own record harness with fresh keys and
streams o161..o171: ten rules fill the shared budget on A; F is
admitted on B at count 9, the tenth arrives, B drops F at apply; a
variant tip carrying F in its body is ingested by fresh D, so F is
canonical yet failed. On D, over RPC: healthy account (carol, four
accepted clauses plus the failed F row -- the partial cell), unknown
account, historical heights forwards and backwards, unknown height,
malformed calls, gettxstatus on the failed tx (main: confirmed, no
reason) next to getaccountrules naming shared_rule_budget, warm
timing under the 57.4 ms budget, restart of D with identical
answers, and a second fresh node E ingesting D's chain and answering
identically over its own RPC.

Open, stated: fork prototype command, no upstream PR before
maintainer approval; libp2p live sync unmeasured (ingest probe is
the node's own post-sync entry point); o5 registry history not in
this read; cold first build per head is measured and stated, the
budget binds warm answers.

Skip gate: native tau module must be importable (mock job SKIPs).
"""

import copy
import hashlib
import json
import os
import shutil
import sqlite3
import statistics
import time

import pytest

import test_l2_b02_catchup_native as H
from bls_keys import pubkey_hex, sign_payload

_KEYS = {
    "minerA": 0xB02F0,
    "carol": 0xCA8E1,
    "alice": 0xA12E2,
    "bob": 0xB0CF3,
    "dana": 0xDAAE4,
    "erin": 0xE13E5,
}
PUB = {}
KEYS = {}
BUDGET_MS = 57.4


@pytest.fixture(scope="module", autouse=True)
def _rekey_harness():
    global PUB, KEYS
    saved = (H.NETWORK_ID, H.KEYS, H.PUB, H.SK_MINER_A)
    H.NETWORK_ID = "tau-b02-rpc"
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


SENDERS = ["carol", "alice", "bob", "carol", "alice",
           "bob", "carol", "alice", "bob", "dana"]
GOOD = [_rule(161 + i, 2 * i + 1) for i in range(10)]  # o161=1..o170=19
F = _rule(171, 21)
FEE = 10
GEN = 100000

pytestmark = pytest.mark.skipif(
    not H._native_available(), reason="native tau module not built")


def _log(msg):
    print(f"B02-RPC {msg}", flush=True)


def _p95(values):
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1,
                       int(round(0.95 * (len(ordered) - 1))))]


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
    node.start()
    assert node.wait_ready(timeout=420), f"node {name} never READY\n{node.log_tail()}"
    _log(f"BOOT {name} height={node.height()}")
    return node


def _send(node, who, text):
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
    res, _ = _send(node, who, text)
    assert res.get("status") == "ok", f"sendtx rejected: {res}"
    before = node.height()
    mined, status = H._mine_if_pending(node)
    assert mined is not None and node.height() == before + 1, status
    return H._tx_hash(res)


def _rules(node, who, height=None):
    cmd = f"getaccountrules {PUB[who]}"
    if height is not None:
        cmd += f" {height}"
    # Effect labels are async cached per (block_hash, unit_id); a
    # cold read answers pending inside the budget, poll for full.
    for attempt in range(120):
        res = node.rpc(cmd)
        assert res.get("status") == "ok", res
        data = res["data"]
        pending = data.get("effect_labeling", {}).get("pending", 0)
        if data.get("status") != "deadline_exceeded" and not pending:
            return data
        _log(f"RULES async wait attempt={attempt} cmd={cmd} "
             f"status={data.get('status')} pending={pending}")
        time.sleep(0.5)
    raise AssertionError(f"getaccountrules stayed pending/deadline: {cmd}")


@pytest.fixture(scope="module")
def base(tmp_path_factory):
    return str(tmp_path_factory.mktemp("b02-rpc"))


def test_01_getaccountrules_over_production_rpc(base):
    a = _boot(base, "A")
    b = d = e = None
    try:
        for who, text in zip(SENDERS, GOOD):
            _mine_rule(a, who, text)
        assert a.height() == 10
        a_blocks = H._canonical_chain(a)

        # Healthy account on A, before any failure exists.
        carol_a = _rules(a, "carol")
        _log(f"A carol clauses={len(carol_a['clauses'])} "
             f"outcomes={len(carol_a['outcomes'])} "
             f"cached={carol_a['cached']} elapsed_ms={carol_a['elapsed_ms']} "
             f"journal_rows={carol_a['journal_rows']}")
        assert carol_a["status"] == "ok" and carol_a["account_known"]
        assert [c["rule_text"] for c in carol_a["clauses"]] == \
            [GOOD[0], GOOD[3], GOOD[6]]
        assert all(c["status"] == "accepted" for c in carol_a["outcomes"])

        b = _boot(base, "B", genesis_from=a)
        b.probe("ingest", blocks=a_blocks[:9], peer="rpc-a9")
        res_f, payload_f = _send(b, "carol", F)
        assert res_f.get("status") == "ok", res_f
        b.probe("ingest", blocks=a_blocks[9:], peer="rpc-a10")
        H._mine_if_pending(b)
        assert b.height() == 11
        b_tip = H._canonical_chain(b)[-1]

        import block as block_mod
        from py_ecc.bls import G2Basic
        crafted = copy.deepcopy(b_tip)
        crafted["transactions"] = [payload_f]
        crafted["tx_ids"] = [block_mod.compute_tx_hash(payload_f)]
        crafted["header"]["merkle_root"] = block_mod.compute_merkle_root(
            crafted["tx_ids"])
        header = block_mod.BlockHeader(**crafted["header"])
        crafted["block_hash"] = block_mod.sha256_hex(header.canonical_bytes())
        crafted["consensus_proof"] = G2Basic.Sign(
            KEYS["minerA"],
            hashlib.sha256(header.canonical_bytes()).digest()).hex()
        f_tx = crafted["tx_ids"][0]

        d = _boot(base, "D", genesis_from=a)
        d.probe("ingest", blocks=a_blocks + [crafted], peer="rpc-crafted",
                timeout=600)
        assert d.height() == 11

        # Partial cell: carol holds 3 accepted clauses and 1 failed row.
        carol = _rules(d, "carol")
        failed = [o for o in carol["outcomes"] if o["status"] == "failed"]
        _log(f"D carol clauses={len(carol['clauses'])} "
             f"outcomes={len(carol['outcomes'])} failed={failed} "
             f"cold_elapsed_ms={carol['elapsed_ms']} cached={carol['cached']}")
        assert len(carol["clauses"]) == 3 and len(carol["outcomes"]) == 4
        assert len(failed) == 1 and failed[0]["height"] == 11
        assert failed[0]["reason"] == "shared_rule_budget"
        assert failed[0]["tx_id"] == f_tx

        # Main's own gettxstatus on the same tx: confirmed, no reason.
        status_d = d.txstatus(f_tx)
        _log(f"D gettxstatus_F={status_d}")
        assert status_d["status"] == "confirmed" and "reason" not in status_d

        # Unknown account: valid labelled answer, not an error.
        dana = _rules(d, "dana")
        assert dana["account_known"] and len(dana["clauses"]) == 1
        unknown = _rules(d, "erin")
        assert unknown["status"] == "ok" and not unknown["account_known"]
        assert unknown["clauses"] == [] and unknown["outcomes"] == []

        # Historical heights, forwards and backwards.
        expect = {0: 0, 1: 1, 4: 2, 7: 3, 10: 3, 11: 3}
        for h in list(expect) + list(reversed(list(expect))):
            ans = _rules(d, "carol", h)
            assert ans["status"] == "ok" and ans["height"] == h
            assert len(ans["clauses"]) == expect[h], (h, ans)
        hist_outcomes = _rules(d, "carol", 10)["outcomes"]
        assert all(o["status"] == "accepted" for o in hist_outcomes)

        # Unknown height + malformed calls are labelled, never guessed.
        over = _rules(d, "carol", 12)
        assert over["status"] == "unknown_height" and over["record_height"] == 11
        for bad in ("getaccountrules", f"getaccountrules {PUB['carol']} x",
                    f"getaccountrules {PUB['carol']} -1",
                    f"getaccountrules {PUB['carol']} 1 extra"):
            res = d.rpc(bad)
            assert res.get("status") != "ok" or \
                (res.get("error") or {}).get("code") == "INVALID_PARAMS", (bad, res)
        _log("LABELS unknown_account/unknown_height/malformed ok")

        # Warm timing over the socket, odd count, reversed accounts.
        times = []
        for i in range(51):
            who = ["carol", "alice", "bob", "erin"][i % 4]
            t0 = time.perf_counter()
            ans = _rules(d, who)
            times.append((time.perf_counter() - t0) * 1000)
            assert ans["cached"] is True
        med, p95 = statistics.median(times), _p95(times)
        _log(f"WARM n=51 median_ms={med:.3f} p95_ms={p95:.3f} "
             f"max_ms={max(times):.3f} budget_ms={BUDGET_MS}")
        assert p95 < BUDGET_MS

        # Restart D: identical answer from the same DB.
        before = _rules(d, "carol")
        d.stop()
        d.start()
        assert d.wait_ready(timeout=420), d.log_tail()
        after = _rules(d, "carol")
        for key in ("clauses", "outcomes", "record_head", "journal_rows"):
            assert after[key] == before[key], key
        _log(f"RESTART identical clauses={len(after['clauses'])} "
             f"cold_elapsed_ms={after['elapsed_ms']}")

        # Second node E ingests D's chain, answers identically.
        e = _boot(base, "E", genesis_from=a)
        e.probe("ingest", blocks=H._canonical_chain(d), peer="rpc-d",
                timeout=600)
        assert e.height() == 11
        carol_e = _rules(e, "carol")
        for key in ("clauses", "outcomes", "record_head"):
            assert carol_e[key] == before[key], key
        _log(f"TWO-NODE E identical cold_elapsed_ms={carol_e['elapsed_ms']}")

        # Hostile, in-process cells (stated): deadline label and a
        # corrupted-journal DB copy refuse fail-closed.
        import config as config_mod
        from commands import getaccountrules as gar
        d_db = os.path.join(d.tree, "data", "node.db")
        saved_path, saved_budget = config_mod.STRING_DB_PATH, gar.BUDGET_MS
        try:
            config_mod.STRING_DB_PATH = d_db
            gar.BUDGET_MS = -1.0
            res = json.loads(gar.execute(f"getaccountrules {PUB['carol']}", None))
            assert res["data"]["status"] == "deadline_exceeded", res
            assert "clauses" not in res["data"]
            gar.BUDGET_MS = saved_budget
            corrupt = os.path.join(base, "corrupt.db")
            src = sqlite3.connect(f"file:{d_db}?mode=ro", uri=True)
            dst = sqlite3.connect(corrupt)
            src.backup(dst)
            dst.close()
            src.close()
            conn = sqlite3.connect(corrupt)
            conn.execute("UPDATE tau_journal_v1 SET rule_text='tampered' "
                         "WHERE seq=(SELECT MAX(seq) FROM tau_journal_v1 "
                         "WHERE rule_text IS NOT NULL)")
            conn.commit()
            conn.close()
            config_mod.STRING_DB_PATH = corrupt
            gar._cache.clear()
            gar._effect_unit_cache.clear()
            res = json.loads(gar.execute(f"getaccountrules {PUB['carol']}", None))
            _log(f"HOSTILE deadline=deadline_exceeded corrupt={res['data']}")
            assert res["data"]["status"] in (
                "journal_corrupt", "journal_empty", "journal_missing"), res
        finally:
            config_mod.STRING_DB_PATH = saved_path
            gar.BUDGET_MS = saved_budget
            gar._cache.clear()
            gar._effect_unit_cache.clear()
    finally:
        for node in (a, b, d, e):
            if node is not None:
                node.stop()
