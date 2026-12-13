"""Tau B02 provenance-steal guard + concurrent saturation, measured.

Addendum in issue #42 (pjrpjr, 2026-12-13) showed a greedy
text-FIFO alignment break: the same rule text rejected at H2 and
accepted at H3 lets H2 steal H3's journal revision, so the read
reports the rejected occurrence accepted and the accepted one
failed. This fork's getaccountrules had the same greedy match
(confirmed by reading _derive; the synthetic fixture below fails
on the old code in both orders). The journal records no height
or tx for a revision and there is no receipt table, so when
identical text occurs more often in the canonical chain than it
has journal revisions and the excess sits in a duplicate
(sender, sequence_number) group, which occurrence the revision
belongs to is not recorded anywhere the read can see. The honest
answer is an explicit attribution_ambiguous row for the group --
never a confident steal in either order. The apply-time
anchored record that would resolve it exactly is a separate
lane; this test measures the interim guard.

Cells: synthetic DB (stated -- properly hashed/signed blocks and
a hash-chained journal built with main's own Journal, read
through the production execute path) for rejected-then-accepted
and accepted-then-duplicate orders, a no-excess control (repeat
loss shape: two occurrences, two revisions, both accepted), and
odd scale (1/11/101 duplicate groups). Live node for concurrent
saturation: parallel getaccountrules clients beside fast reads
must answer complete or labelled, never empty-ok, and fast reads
must not starve.

Open, stated: fork prototype command, no upstream PR before
maintainer approval; ambiguous rows carry no effect label and no
journal_seq; the synthetic chain is not a live apply (a crafted
fee-rejected block does not adopt on a live node -- its header
state_hash cannot match the rejected outcome -- which is itself
why the apply-time record matters); libp2p live unmeasured.

Skip gate: native tau module must be importable (mock job SKIPs).
"""

import hashlib
import json
import os
import shutil
import sqlite3
import threading
import time

import pytest

import test_l2_b02_catchup_native as H
from bls_keys import pubkey_hex, sign_payload

_KEYS = {
    "minerA": 0xB02C1,
    "carol": 0xCA9C2,
    "alice": 0xA13C3,
    "bob": 0xB0DC4,
    "dana": 0xDABC5,
    "erin": 0xE14C6,
}
PUB = {}
KEYS = {}
TEXT = "always ( o12[t]:bv[24] = i1[t]:bv[24] )."

pytestmark = pytest.mark.skipif(
    not H._native_available(), reason="native tau module not built")


@pytest.fixture(scope="module", autouse=True)
def _rekey_harness():
    global PUB, KEYS
    saved = (H.NETWORK_ID, H.KEYS, H.PUB, H.SK_MINER_A)
    H.NETWORK_ID = "tau-b02-pjr"
    H.KEYS = dict(_KEYS)
    H.PUB = {name: pubkey_hex(sk) for name, sk in H.KEYS.items()}
    H.SK_MINER_A = H.KEYS["minerA"]
    PUB = H.PUB
    KEYS = H.KEYS
    yield
    H.NETWORK_ID, H.KEYS, H.PUB, H.SK_MINER_A = saved


def _log(msg):
    print(f"B02-PJR {msg}", flush=True)


def _tx(seq, fee="5000", text=TEXT):
    payload = {
        "tx_type": "user_tx",
        "sender_pubkey": PUB["carol"],
        "sequence_number": seq,
        "expiration_time": 9999999999,
        "expire_at_height": 5000,
        "fee_limit": fee,
        "operations": {"0": text},
    }
    sign_payload(payload, KEYS["carol"])
    return payload


def _block(number, prev, txs):
    import block as block_mod
    from py_ecc.bls import G2Basic
    tx_ids = [block_mod.compute_tx_hash(tx) for tx in txs]
    header = block_mod.BlockHeader(
        block_number=number, previous_hash=prev,
        timestamp=1700000000 + number,
        merkle_root=block_mod.compute_merkle_root(tx_ids),
        proposer_pubkey=PUB["minerA"],
        state_hash=hashlib.sha256(f"state-{number}".encode()).hexdigest())
    blk = {"header": header.to_dict(), "transactions": txs,
           "tx_ids": tx_ids,
           "block_hash": block_mod.sha256_hex(header.canonical_bytes()),
           "consensus_proof": G2Basic.Sign(
               KEYS["minerA"],
               hashlib.sha256(header.canonical_bytes()).digest()).hex()}
    return blk


def _synthetic_db(path, occ_seqs, n_revisions, outcomes=None):
    """Chain: genesis + one block per occurrence (seqs given);
    journal: n_revisions revisions of TEXT. Returns head hash."""
    import tau_journal
    genesis = _block(0, "00" * 32, [])
    blocks = [genesis]
    prev = genesis["block_hash"]
    for i, seq in enumerate(occ_seqs, start=1):
        blk = _block(i, prev, [_tx(seq)])
        blocks.append(blk)
        prev = blk["block_hash"]
    journal = tau_journal.Journal(authoritative=True)
    for i in range(n_revisions):
        journal.record(tau_journal.REVISION, phase=tau_journal.PHASE_APPLY,
                       rule_text=TEXT,
                       outcome=(outcomes[i] if outcomes
                                else "ACCEPTED_CHANGED"))
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE chain_state (key TEXT PRIMARY KEY, value TEXT)")
    conn.execute("CREATE TABLE blocks (block_hash TEXT PRIMARY KEY, "
                 "block_number INTEGER, previous_hash TEXT, "
                 "timestamp INTEGER, block_data TEXT)")
    conn.execute(
        "CREATE TABLE tau_journal_v1 (seq INTEGER PRIMARY KEY, kind TEXT, "
        "phase TEXT, rule_text TEXT, inputs TEXT DEFAULT '{}', "
        "target INTEGER, accumulate INTEGER DEFAULT 1, units TEXT, "
        "outcome TEXT, result_fp TEXT, identity TEXT, prev TEXT, "
        "link TEXT, tip TEXT)")
    conn.execute("INSERT INTO chain_state VALUES ('canonical_head_hash', ?)",
                 (prev,))
    for blk in blocks:
        conn.execute("INSERT INTO blocks VALUES (?, ?, ?, ?, ?)",
                     (blk["block_hash"], blk["header"]["block_number"],
                      blk["header"]["previous_hash"],
                      blk["header"]["timestamp"], json.dumps(blk)))
    for e in journal.entries():
        conn.execute(
            "INSERT INTO tau_journal_v1 (seq, kind, phase, rule_text, "
            "inputs, target, accumulate, units, outcome, result_fp, "
            "identity, prev, link) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (e.seq, e.kind, e.phase, e.rule_text, json.dumps(e.inputs),
             e.target, int(e.accumulate), json.dumps(list(e.units)),
             e.outcome, e.result_fingerprint,
             json.dumps(e.identity) if e.identity else None,
             e.prev, e.link))
    conn.commit()
    conn.close()
    return prev


def _read_synthetic(path):
    import config as config_mod
    from commands import getaccountrules as gar
    saved = config_mod.STRING_DB_PATH
    config_mod.STRING_DB_PATH = path
    gar._cache.clear()
    try:
        for _ in range(120):
            res = json.loads(gar.execute(
                f"getaccountrules {PUB['carol']}", None))
            assert res["status"] == "ok", res
            data = res["data"]
            if data.get("status") != "deadline_exceeded" and not \
                    data.get("effect_labeling", {}).get("pending", 0):
                return data
            time.sleep(0.5)
        raise AssertionError("synthetic read stayed pending")
    finally:
        config_mod.STRING_DB_PATH = saved
        gar._cache.clear()
        gar._wait_effects(timeout=300)


def test_01_provenance_steal_guard_synthetic(base):
    # Order 1: common seq0, fee-rejected seq1, accepted seq1.
    # 3 occurrences, 2 revisions.
    p1 = os.path.join(base, "order1.db")
    _synthetic_db(p1, [0, 1, 1], 2)
    ans = _read_synthetic(p1)
    rows = ans["outcomes"]
    for r in rows:
        _log(f"ORDER1 h{r['height']} status={r['status']} "
             f"id={r['clause_id']} journal_seq={r['journal_seq']}")
    assert rows[0]["status"] == "accepted" and rows[0]["journal_seq"]
    for r in rows[1:]:
        assert r["status"] == "attribution_ambiguous", r
        assert r["journal_seq"] is None and r["effect"] is None
        assert r["provenance"]["outcome"] == "attribution_ambiguous"
    assert len(ans["clauses"]) == 1
    _log("ORDER1 no steal (synthetic)")

    # Order 2 is the same chain shape (accepted seq1 then
    # duplicate seq1): the read cannot tell the orders apart --
    # that is the point -- and must not steal either.
    p2 = os.path.join(base, "order2.db")
    _synthetic_db(p2, [0, 1, 1], 2)
    rows2 = _read_synthetic(p2)["outcomes"]
    assert [r["status"] for r in rows2] == \
        ["accepted", "attribution_ambiguous", "attribution_ambiguous"]
    _log("ORDER2 no steal either (synthetic, same shape)")

    # Control, no excess: two occurrences, two revisions
    # (repeat-loss shape) -- both accepted, distinct journal_seq.
    p3 = os.path.join(base, "control.db")
    _synthetic_db(p3, [0, 1], 2)
    rows3 = _read_synthetic(p3)["outcomes"]
    assert [r["status"] for r in rows3] == ["accepted", "accepted"]
    assert rows3[0]["journal_seq"] != rows3[1]["journal_seq"]
    _log(f"CONTROL both accepted seqs="
         f"{[r['journal_seq'] for r in rows3]}")

    # Refused revision: journal revision exists but its outcome
    # is REJECTED_RULE -- never "accepted", no effect verdict.
    p4 = os.path.join(base, "refused.db")
    _synthetic_db(p4, [0, 1], 2,
                  outcomes=["ACCEPTED_CHANGED", "REJECTED_RULE"])
    ans4 = _read_synthetic(p4)
    rows4 = ans4["outcomes"]
    for r in rows4:
        _log(f"REFUSED h{r['height']} status={r['status']} "
             f"outcome={r['outcome']} reason={r['reason']}")
    assert rows4[0]["status"] == "accepted"
    assert rows4[1]["status"] == "failed", rows4[1]
    assert rows4[1]["reason"] == "REJECTED_RULE"
    assert rows4[1]["effect"] is None
    assert len(ans4["clauses"]) == 1
    _log("REFUSED revision not applied, no classify verdict")

    # Odd scale: g duplicate groups (seq 1..g each twice after a
    # common seq0), revisions = g+1. Ambiguous rows = 2g exactly.
    for g in (1, 11, 101):
        seqs = [0] + [s for s in range(1, g + 1) for _ in range(2)]
        path = os.path.join(base, f"scale{g}.db")
        _synthetic_db(path, seqs, g + 1)
        t0 = time.perf_counter()
        data = _read_synthetic(path)
        ms = (time.perf_counter() - t0) * 1000
        statuses = [r["status"] for r in data["outcomes"]]
        assert statuses.count("attribution_ambiguous") == 2 * g, g
        assert statuses.count("accepted") == 1, g
        _log(f"SCALE groups={g} ambiguous={2 * g} read_ms={ms:.1f} "
             f"(synthetic)")


def _boot(base, name):
    tree = os.path.join(base, f"node{name}")
    H._export_tree(H.REPO, tree)
    H._make_genesis(tree)
    node = H.LiveNode(name, tree, "minerA", H._bindings_dir())
    node.start()
    assert node.wait_ready(timeout=420), \
        f"node {name} never READY\n{node.log_tail()}"
    return node


def test_02_concurrent_saturation_live(base):
    node = _boot(base, "SAT")
    try:
        for stream in range(12, 18):
            payload = {
                "tx_type": "user_tx",
                "sender_pubkey": PUB["carol"],
                "sequence_number": node.sequence("carol"),
                "expiration_time": int(time.time()) + 3600,
                "expire_at_height": node.height() + 1000,
                "fee_limit": "5000",
                "operations": {"0": f"always ( o{stream}[t]:bv[24] = "
                                    f"i1[t]:bv[24] )."},
            }
            sign_payload(payload, KEYS["carol"])
            res = node.rpc("sendtx '" + json.dumps(
                payload, separators=(",", ":")) + "'")
            assert res.get("status") == "ok", res
            before = node.height()
            mined, status = H._mine_if_pending(node)
            assert mined is not None and node.height() == before + 1, status
        assert node.height() == 6
        results = {}

        def heavy(i):
            t0 = time.perf_counter()
            try:
                res = node.rpc(f"getaccountrules {PUB['carol']} {i}")
                results[f"heavy{i}"] = (
                    round((time.perf_counter() - t0) * 1000, 1),
                    res.get("status"),
                    (res.get("data") or {}).get("status")
                    or (res.get("error") or {}).get("code"))
            except Exception as exc:
                results[f"heavy{i}"] = (
                    round((time.perf_counter() - t0) * 1000, 1),
                    "transport", type(exc).__name__)

        def fast(i):
            t0 = time.perf_counter()
            try:
                res = node.rpc(f"getbalance {PUB['alice']}")
                results[f"fast{i}"] = (
                    round((time.perf_counter() - t0) * 1000, 1),
                    res.get("status"), None)
            except Exception as exc:
                results[f"fast{i}"] = (
                    round((time.perf_counter() - t0) * 1000, 1),
                    "transport", type(exc).__name__)

        threads = ([threading.Thread(target=heavy, args=(i,))
                    for i in range(6)]
                   + [threading.Thread(target=fast, args=(i,))
                      for i in range(6)])
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=300)
        _log(f"SATURATION {results}")
        fast_ok = [v for k, v in results.items()
                   if k.startswith("fast") and v[1] == "ok"]
        assert len(fast_ok) == 6, results
        for k, v in results.items():
            if k.startswith("heavy"):
                assert v[1] in ("ok", "error"), (k, v)
                if v[1] == "ok":
                    assert v[2] in ("ok", "deadline_exceeded"), (k, v)
        _log(f"SATURATION fast_ok=6/6 max_fast_ms="
             f"{max(v[0] for v in fast_ok)}")
    finally:
        node.stop()


@pytest.fixture(scope="module")
def base(tmp_path_factory):
    return str(tmp_path_factory.mktemp("b02-pjr"))
