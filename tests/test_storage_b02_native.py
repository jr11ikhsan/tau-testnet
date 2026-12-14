"""Tau B02 storage, rebuild and concurrency, measured.

A rival addendum (issue #42, 2026-12-15) published sidecar storage
numbers (delta ~1,360 B/block vs a checkpoint every block at
~509,460 B/block), left rebuild capture as an unsettled choice
between checkpoint-per-block, a separate capture tracker, or
re-recording on demand, and specified read limits without
measuring RPC concurrency. This fork's getaccountrules takes the
other branch of that trade: it derives the record read-only from
the canonical chain plus the hash-chained journal the node already
stores, so there is no sidecar to grow and no capture choice to
settle -- rebuild is re-derivation. This test measures what that
costs and what it saves, and fixes two seams found while
measuring:

- Concurrent cold reads each derived the whole record (16 reads,
  16 derivations). A single-flight build lock makes them share
  one derivation; waiters answer from the one built record.
- A cold derivation re-verified every rule block's BLS consensus
  proof (the measured dominant cost, ~3.6 ms/block), so the
  first read after the head moved on a long chain blew the
  57.4 ms budget and answered deadline_exceeded. Proof
  verification is now memoised per (block hash, proof digest):
  the header hash and body are still recomputed and parent
  linkage re-checked on every derivation, and a swapped proof
  is a different memo key and is verified again (measured both
  orders below).

Cells: synthetic DB (stated -- properly hashed/signed blocks and
a hash-chained journal built with main's own Journal, read
through the production path) for zero-write storage, scale,
stampede, head-moved derivation, proof-swap tamper and rebuild
identity; a live node for 64-client socket concurrency beside
fast reads, table/row-count invariance under load, and restart
rebuild identity.

Open, stated: fork prototype command, no upstream PR before
maintainer approval; the record cache and proof memo are
in-memory only, so a process restart pays one full cold
derivation (measured); derivation still reads every block body
and journal row per head move, so very long chains will
eventually exceed the budget on the first read after a head
move and answer labelled deadline_exceeded while warming the
cache; libp2p live unmeasured.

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
import test_pjr_b02_native as P
from bls_keys import pubkey_hex, sign_payload

_KEYS = {
    "minerA": 0xB02D1,
    "carol": 0xCA9D2,
    "alice": 0xA13D3,
    "bob": 0xB0DD4,
    "dana": 0xDABD5,
    "erin": 0xE14D6,
}
PUB = {}
KEYS = {}

pytestmark = pytest.mark.skipif(
    not H._native_available(), reason="native tau module not built")


@pytest.fixture(scope="module", autouse=True)
def _rekey_harness():
    global PUB, KEYS
    saved = (H.NETWORK_ID, H.KEYS, H.PUB, H.SK_MINER_A)
    H.NETWORK_ID = "tau-b02-storage"
    H.KEYS = dict(_KEYS)
    H.PUB = {name: pubkey_hex(sk) for name, sk in H.KEYS.items()}
    H.SK_MINER_A = H.KEYS["minerA"]
    PUB = H.PUB
    KEYS = H.KEYS
    P.PUB = H.PUB
    P.KEYS = H.KEYS
    yield
    H.NETWORK_ID, H.KEYS, H.PUB, H.SK_MINER_A = saved


@pytest.fixture(scope="module")
def base(tmp_path_factory):
    return str(tmp_path_factory.mktemp("b02-storage"))


def _log(msg):
    print(f"B02-STORAGE {msg}", flush=True)


def _gar():
    from commands import getaccountrules as gar
    return gar


def _schema(path):
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        return conn.execute(
            "SELECT name, sql FROM sqlite_master ORDER BY name"
        ).fetchall()
    finally:
        conn.close()


def test_01_storage_rebuild_stampede_synthetic(base):
    gar = _gar()

    # Scale + zero-write storage. The synthetic fixture is the
    # node's own chain+journal storage; the read must add 0 bytes
    # and 0 tables to it, however often it runs.
    records = {}
    for n in (10, 100, 201):
        path = os.path.join(base, f"s{n}.db")
        P._synthetic_db(path, list(range(n)), n)
        gar._cache.clear()
        gar._verified_proofs.clear()
        t0 = time.perf_counter()
        rec, cached = gar._record(path)
        cold_ms = (time.perf_counter() - t0) * 1000
        assert not cached and len(rec["outcomes"]) == n
        t0 = time.perf_counter()
        rec2, cached2 = gar._record(path)
        warm_ms = (time.perf_counter() - t0) * 1000
        assert cached2 and rec2 is rec
        records[n] = (path, rec)
        _log(f"SCALE blocks={n} db_bytes={os.path.getsize(path)} "
             f"cold_ms={cold_ms:.1f} warm_ms={warm_ms:.3f} "
             f"record_json_bytes={len(json.dumps(rec).encode())} "
             f"(synthetic)")

    path, rec = records[100]
    digest_before = hashlib.sha256(open(path, "rb").read()).hexdigest()
    schema_before = _schema(path)
    for i in range(50):
        if i % 10 == 0:
            gar._cache.clear()
        gar._record(path)
    digest_after = hashlib.sha256(open(path, "rb").read()).hexdigest()
    assert digest_after == digest_before
    assert _schema(path) == schema_before
    _log(f"ZERO-WRITE 50 reads (5 cold) file_hash_same=True "
         f"schema_same=True tables={[t[0] for t in schema_before]}")

    # Rebuild is re-derivation: drop every cache and the answer is
    # byte-identical, at one cold derivation's cost. No capture
    # mode exists to choose.
    gar._cache.clear()
    gar._verified_proofs.clear()
    t0 = time.perf_counter()
    rebuilt, _ = gar._record(path)
    rebuild_ms = (time.perf_counter() - t0) * 1000
    assert json.dumps(rebuilt, sort_keys=True) == \
        json.dumps(rec, sort_keys=True)
    _log(f"REBUILD identical=True rebuild_ms={rebuild_ms:.1f} "
         f"(synthetic, caches dropped)")

    # Head moved by one block (same deterministic prefix): the
    # proof memo makes re-derivation fit the read budget instead
    # of re-verifying every historical proof.
    path101 = os.path.join(base, "s101.db")
    P._synthetic_db(path101, list(range(101)), 101)
    gar._cache.clear()
    t0 = time.perf_counter()
    rec101, _ = gar._record(path101)
    moved_ms = (time.perf_counter() - t0) * 1000
    assert rec101["height"] == 101
    assert len(rec101["outcomes"]) == 101
    assert moved_ms < gar.BUDGET_MS, moved_ms
    _log(f"HEAD-MOVED blocks=101 derive_ms={moved_ms:.1f} "
         f"budget_ms={gar.BUDGET_MS} proofs_memoised="
         f"{len(gar._verified_proofs)} (synthetic)")

    # Hostile: swap a stored consensus proof after it was
    # memoised. The proof digest is part of the memo key, so the
    # swapped proof is verified again and refused -- and the same
    # with an empty memo (reversed order).
    tamper = os.path.join(base, "tamper.db")
    shutil.copy(path101, tamper)
    conn = sqlite3.connect(tamper)
    block_hash, block_data = conn.execute(
        "SELECT block_hash, block_data FROM blocks "
        "WHERE block_number=50").fetchone()
    blk = json.loads(block_data)
    blk["consensus_proof"] = "00" * 48
    conn.execute("UPDATE blocks SET block_data=? WHERE block_hash=?",
                 (json.dumps(blk), block_hash))
    conn.commit()
    conn.close()
    for memo_warm in (True, False):
        if not memo_warm:
            gar._verified_proofs.clear()
        gar._cache.clear()
        with pytest.raises(gar._Refused) as exc:
            gar._record(tamper)
        assert exc.value.label == "authoritative_mismatch"
        _log(f"TAMPER proof-swap memo_warm={memo_warm} "
             f"refused={exc.value.label}")

    # Stampede: 16 concurrent cold reads share one derivation.
    gar._cache.clear()
    gar._verified_proofs.clear()
    orig_derive = gar._derive
    calls = [0]

    def counting_derive(p):
        calls[0] += 1
        time.sleep(0.2)
        return orig_derive(p)

    gar._derive = counting_derive
    try:
        results = []
        threads = [threading.Thread(
            target=lambda: results.append(gar._record(path)))
            for _ in range(16)]
        t0 = time.perf_counter()
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=120)
        wall_ms = (time.perf_counter() - t0) * 1000
    finally:
        gar._derive = orig_derive
    assert len(results) == 16
    assert calls[0] == 1, calls
    assert all(r[0] is results[0][0] for r in results)
    _log(f"STAMPEDE clients=16 derivations={calls[0]} "
         f"wall_ms={wall_ms:.0f} (synthetic)")


def _boot(base, name):
    tree = os.path.join(base, f"node{name}")
    H._export_tree(H.REPO, tree)
    H._make_genesis(tree)
    node = H.LiveNode(name, tree, "minerA", H._bindings_dir())
    node.start()
    assert node.wait_ready(timeout=420), \
        f"node {name} never READY\n{node.log_tail()}"
    return node


def _table_counts(node):
    with node.db() as conn:
        tables = [r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' "
            "ORDER BY name")]
        return {t: conn.execute(
            f'SELECT COUNT(*) FROM "{t}"').fetchone()[0]
            for t in tables}


def _read_rules(node):
    for _ in range(120):
        res = node.rpc(f"getaccountrules {PUB['carol']}")
        assert res.get("status") == "ok", res
        data = res["data"]
        if data.get("status") == "ok" and not \
                data.get("effect_labeling", {}).get("pending", 0):
            return data
        time.sleep(0.5)
    raise AssertionError("getaccountrules stayed pending/deadline")


def test_02_concurrency_and_restart_live(base):
    node = _boot(base, "STOR")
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
            assert mined is not None and node.height() == before + 1, \
                status
        assert node.height() == 6

        warm = _read_rules(node)
        assert len(warm["clauses"]) == 6
        counts_before = _table_counts(node)
        db_path = os.path.join(node.tree, "data", "node.db")
        size_before = os.path.getsize(db_path)

        results = {}

        def heavy(i):
            t0 = time.perf_counter()
            try:
                res = node.rpc(f"getaccountrules {PUB['carol']}")
                data = res.get("data") or {}
                results[f"heavy{i}"] = (
                    round((time.perf_counter() - t0) * 1000, 1),
                    res.get("status"),
                    data.get("status")
                    or (res.get("error") or {}).get("code"),
                    len(data.get("clauses") or []))
            except Exception as exc:
                results[f"heavy{i}"] = (
                    round((time.perf_counter() - t0) * 1000, 1),
                    "transport", type(exc).__name__, 0)

        def fast(i):
            t0 = time.perf_counter()
            try:
                res = node.rpc(f"getbalance {PUB['alice']}")
                results[f"fast{i}"] = (
                    round((time.perf_counter() - t0) * 1000, 1),
                    res.get("status"), None, 0)
            except Exception as exc:
                results[f"fast{i}"] = (
                    round((time.perf_counter() - t0) * 1000, 1),
                    "transport", type(exc).__name__, 0)

        threads = ([threading.Thread(target=heavy, args=(i,))
                    for i in range(64)]
                   + [threading.Thread(target=fast, args=(i,))
                      for i in range(16)])
        t0 = time.perf_counter()
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=300)
        wall_ms = (time.perf_counter() - t0) * 1000
        assert len(results) == 80, results

        heavy_vals = [v for k, v in results.items()
                      if k.startswith("heavy")]
        complete = [v for v in heavy_vals
                    if v[1] == "ok" and v[2] == "ok" and v[3] == 6]
        labelled = [v for v in heavy_vals if v not in complete]
        for v in labelled:
            # Never empty-ok, never partial: a refusal is a named
            # error code, a deadline is labelled with no clauses.
            assert v[1] == "error" or v[2] == "deadline_exceeded", v
            assert v[3] == 0, v
        fast_ok = [v for k, v in results.items()
                   if k.startswith("fast") and v[1] == "ok"]
        assert len(fast_ok) == 16, results
        lat = sorted(v[0] for v in complete)
        _log(f"CONCURRENCY heavy=64 complete={len(complete)} "
             f"labelled_refused={len(labelled)} "
             f"codes={sorted({v[2] for v in labelled})} "
             f"complete_ms_median={lat[len(lat)//2] if lat else None} "
             f"complete_ms_max={lat[-1] if lat else None} "
             f"fast_ok=16/16 wall_ms={wall_ms:.0f} (live)")

        counts_after = _table_counts(node)
        assert counts_after == counts_before, \
            (counts_before, counts_after)
        _log(f"ZERO-WRITE live tables={len(counts_before)} "
             f"row_counts_same=True db_bytes_before={size_before} "
             f"db_bytes_after={os.path.getsize(db_path)}")

        # Restart on the same datadir: rebuild is re-derivation,
        # answer identical including the coverage root.
        node.stop()
        node.start()
        assert node.wait_ready(timeout=420), node.log_tail()
        again = _read_rules(node)
        assert again["presence"]["coverage_root"] == \
            warm["presence"]["coverage_root"]
        assert [c["clause_id"] for c in again["clauses"]] == \
            [c["clause_id"] for c in warm["clauses"]]
        _log("RESTART rebuild identical clauses+coverage_root "
             "(live, same datadir)")
    finally:
        node.stop()
