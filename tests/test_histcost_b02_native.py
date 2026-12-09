"""Tau B02 empty cells: historical-height view answers + view read cost.

Own texts/keys/network (o81/o82), reusing this team's own catch-up
harness by import and re-keying it. No rival body. Measured against
upstream main 569b09d behaviour (commands/gettaustate.py takes no
argument; commands/getblocks.py pages blocks by height;
server.py expensive-RPC semaphore = 2, no answer deadline in the
gettaustate handler).

Pre-registered expectations (written before running):
- Chain: R1 o81=7 (carol, h1), R2 o81=3 (dana, h2, displaces R1),
  R3 o82=13 (erin, h3), then 45 transfers bob/dana -> alice 100,
  one per block, tip h48. Fees 10/block: alice 104500, bob 97470
  (23 sends), dana 97570 (22 sends + 1 rule), carol 99990,
  erin 99990, minerA 480.
- Historical: on the tip node, `gettaustate 1`, `gettaustate 0`,
  `gettaustate 49` and `gettaustate <h1 block hash>` are all
  refused INVALID_PARAMS (usage) -- main serves the view only at
  the committed tip. `getblocks 1 1` returns the h1 block body
  (rule tx included) but carries no rules_state/view field.
  The journal table has no height/block column, so a revision row
  cannot be mapped to a height from the journal alone.
  A fresh node ingesting only block 1 serves exactly the h1 view
  sha recorded when h1 was tip; ingesting to h3 serves the h3 sha;
  ingesting the rest serves the tip sha. I.e. today a historical
  answer is obtained by replay/catch-up to that height, not by a
  query against the tip node. Ingest wall times per segment are
  the measured cost of that route.
- Read cost: warm gettaustate at h3 and at h48 (median/p95/max,
  payload bytes, sha identical on every read); first gettaustate
  on the fresh node after catch-up (cold); bare getblocks (full
  chain) vs getblocks 1 1 (one page) at h48; 8 concurrent
  gettaustate answers (statuses counted: ok / BUSY / other).
  Timing assertions are generous bounds only; the numbers logged
  are the measurement.

Skip gate: native tau module must be importable (mock job SKIPs).
"""

import hashlib
import json
import os
import shutil
import statistics
import threading
import time

import pytest

import test_l2_b02_catchup_native as H
from bls_keys import pubkey_hex, sign_payload

_KEYS = {
    "minerA": 0xB02B0,
    "carol": 0xCA7B1,
    "alice": 0xA11B2,
    "bob": 0xB0BB3,
    "dana": 0xDA9B4,
    "erin": 0xE12B5,
}
PUB = {}
KEYS = {}


@pytest.fixture(scope="module", autouse=True)
def _rekey_harness():
    global PUB, KEYS
    saved = (H.NETWORK_ID, H.KEYS, H.PUB, H.SK_MINER_A)
    H.NETWORK_ID = "tau-b02-histcost"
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


R1 = _rule(81, 7)
R2 = _rule(81, 3)
R3 = _rule(82, 13)
TEXTS = {R1: "R1", R2: "R2", R3: "R3"}
FEE = 10
GEN = 100000
TRANSFERS = 45
TIP = 3 + TRANSFERS  # 48

pytestmark = pytest.mark.skipif(
    not H._native_available(), reason="native tau module not built")


def _log(msg):
    print(f"B02-HISTCOST {msg}", flush=True)


def _snap(node):
    state = node.rules_state()
    revisions = [TEXTS[r[2]] for r in node.journal()
                 if r[1].lower() == "revision" and r[2] in TEXTS]
    return {
        "height": node.height(),
        "head": node.head()["block_hash"][:16],
        "sha": hashlib.sha256(state.encode()).hexdigest()[:16],
        "chars": len(state),
        "revisions": revisions,
        "journal_rows": len(node.journal()),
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
    assert node.wait_ready(timeout=420), (
        f"node {name} never READY\n{node.log_tail()}")
    _log(f"BOOT {name} ready in {round(time.time() - t0, 1)}s "
         f"height={node.height()}")
    return node


def _send(node, who, ops):
    payload = {
        "tx_type": "user_tx",
        "sender_pubkey": PUB[who],
        "sequence_number": node.sequence(who),
        "expiration_time": int(time.time()) + 3600,
        "expire_at_height": node.height() + 1000,
        "fee_limit": "5000",
        "operations": ops,
    }
    sign_payload(payload, KEYS[who])
    return node.rpc(
        "sendtx '" + json.dumps(payload, separators=(",", ":")) + "'")


def _mine_one(node, who, ops):
    res = _send(node, who, ops)
    assert res.get("status") == "ok", f"sendtx rejected: {res}"
    before = node.height()
    mined, status = H._mine_if_pending(node)
    assert mined is not None and node.height() == before + 1, (
        f"mine failed: {status}")
    return res


def _timed_rpc(node, cmd, n):
    """n sequential reads, fresh TCP connection each (harness rpc)."""
    times, sizes, statuses, shas = [], [], {}, set()
    for _ in range(n):
        t0 = time.perf_counter()
        res = node.rpc(cmd)
        times.append((time.perf_counter() - t0) * 1000.0)
        sizes.append(len(json.dumps(res)))
        statuses[res.get("status")] = statuses.get(res.get("status"), 0) + 1
        state = (res.get("data") or {}).get("rules_state")
        if state is not None:
            shas.add(hashlib.sha256(state.encode()).hexdigest()[:16])
    times_sorted = sorted(times)
    stats = {
        "cmd": cmd, "n": n,
        "min_ms": round(times_sorted[0], 2),
        "median_ms": round(statistics.median(times), 2),
        "p95_ms": round(times_sorted[min(n - 1, int(0.95 * n))], 2),
        "max_ms": round(times_sorted[-1], 2),
        "bytes": sizes[0], "statuses": statuses,
        "distinct_sha": sorted(shas),
    }
    _log(f"READ {stats}")
    return stats


@pytest.fixture(scope="module")
def base(tmp_path_factory):
    return str(tmp_path_factory.mktemp("b02-histcost"))


def test_01_historical_answer_and_read_cost(base):
    expected_bal = {"alice": GEN + TRANSFERS * 100, "bob": GEN - 23 * 110,
                    "dana": GEN - 22 * 110 - FEE, "carol": GEN - FEE,
                    "erin": GEN - FEE, "minerA": TIP * FEE}
    _log(f"pre-registered tip={TIP} balances={expected_bal}")
    a = _boot(base, "A")
    f = None
    try:
        _mine_one(a, "carol", {"0": R1})
        snap1 = _snap(a)
        _mine_one(a, "dana", {"0": R2})
        snap2 = _snap(a)
        _mine_one(a, "erin", {"0": R3})
        snap3 = _snap(a)
        _log(f"SNAP h1={snap1} h2={snap2} h3={snap3}")
        assert snap1["revisions"] == ["R1"]
        assert snap2["revisions"] == ["R1", "R2"]
        assert snap3["revisions"] == ["R1", "R2", "R3"]
        assert len({snap1["sha"], snap2["sha"], snap3["sha"]}) == 3
        read_h3 = _timed_rpc(a, "gettaustate", 10)
        assert read_h3["distinct_sha"] == [snap3["sha"]]

        sender = "bob"
        for _ in range(TRANSFERS):
            _mine_one(a, sender,
                      {"1": [[PUB[sender], PUB["alice"], "100"]]})
            sender = "dana" if sender == "bob" else "bob"
        assert a.height() == TIP
        assert a.balances() == expected_bal, a.balances()
        snap_tip = _snap(a)
        blocks = H._canonical_chain(a)
        assert len(blocks) == TIP
        h1_hash = blocks[0]["block_hash"]
        db_bytes = os.path.getsize(os.path.join(a.tree, "data", "node.db"))
        _log(f"SNAP tip={snap_tip} balances={a.balances()} "
             f"db_bytes={db_bytes} h1_hash={h1_hash[:16]}")
        assert snap_tip["revisions"] == ["R1", "R2", "R3"]

        # --- historical queries against the tip node ---
        for cmd in ("gettaustate 1", "gettaustate 0",
                    f"gettaustate {TIP + 1}", f"gettaustate {h1_hash}"):
            res = a.rpc(cmd)
            _log(f"HIST query {cmd!r} -> {res}")
            assert res.get("status") == "error", res
            assert (res.get("error") or {}).get("code") == "INVALID_PARAMS"

        page1 = a.rpc("getblocks 1 1")
        _log(f"HIST getblocks 1 1 status={page1.get('status')} "
             f"total={(page1.get('data') or {}).get('total')} "
             f"next_start={(page1.get('data') or {}).get('next_start')}")
        assert page1["status"] == "ok"
        page_blocks = page1["data"]["blocks"]
        assert len(page_blocks) == 1
        assert page_blocks[0]["header"]["block_number"] == 1
        assert page_blocks[0]["block_hash"] == h1_hash
        assert "rules_state" not in json.dumps(page1)
        page_past = a.rpc(f"getblocks 1 {TIP + 1}")
        _log(f"HIST getblocks 1 {TIP + 1} -> "
             f"blocks={len((page_past.get('data') or {}).get('blocks') or [])} "
             f"next_start={(page_past.get('data') or {}).get('next_start')}")
        assert page_past["status"] == "ok"
        assert (page_past["data"]["blocks"] or []) == []

        with a.db() as c:
            cols = [r[1] for r in c.execute(
                "PRAGMA table_info(tau_journal_v1)").fetchall()]
        _log(f"HIST journal_columns={cols}")
        assert not any("height" in c or "block" in c for c in cols), cols

        # --- historical answer via fresh-node replay to that height ---
        f = _boot(base, "F", genesis_from=a)
        t0 = time.perf_counter()
        res = f.probe("ingest", blocks=blocks[:1], peer="histcost-h1",
                      timeout=600)
        t_h1 = round(time.perf_counter() - t0, 3)
        snap_f1 = _snap(f)
        _log(f"REPLAY to h1 ingest={res} wall_s={t_h1} snap={snap_f1}")
        assert f.height() == 1 and snap_f1["sha"] == snap1["sha"]
        assert snap_f1["revisions"] == ["R1"]

        t0 = time.perf_counter()
        res = f.probe("ingest", blocks=blocks[1:3], peer="histcost-h3",
                      timeout=600)
        t_h3 = round(time.perf_counter() - t0, 3)
        snap_f3 = _snap(f)
        _log(f"REPLAY to h3 ingest={res} wall_s={t_h3} snap={snap_f3}")
        assert f.height() == 3 and snap_f3["sha"] == snap3["sha"]

        t0 = time.perf_counter()
        res = f.probe("ingest", blocks=blocks[3:], peer="histcost-tip",
                      timeout=600)
        t_tip = round(time.perf_counter() - t0, 3)
        _log(f"REPLAY to tip ingest={res} wall_s={t_tip} height={f.height()}")
        assert f.height() == TIP
        assert f.balances() == expected_bal

        # --- read cost at the tip ---
        cold = _timed_rpc(f, "gettaustate", 1)  # first read on fresh node
        assert cold["distinct_sha"] == [snap_tip["sha"]]
        warm = _timed_rpc(a, "gettaustate", 30)
        assert warm["distinct_sha"] == [snap_tip["sha"]]
        assert warm["statuses"] == {"ok": 30}
        assert warm["median_ms"] < 1000 and warm["max_ms"] < 10000
        full = _timed_rpc(a, "getblocks", 5)
        assert full["statuses"] == {"ok": 5}
        page = _timed_rpc(a, "getblocks 1 1", 10)
        assert page["statuses"] == {"ok": 10}
        _log(f"COST summary read_h3_median_ms={read_h3['median_ms']} "
             f"cold_ms={cold['median_ms']} warm_median_ms={warm['median_ms']} "
             f"warm_p95_ms={warm['p95_ms']} warm_max_ms={warm['max_ms']} "
             f"state_chars={snap_tip['chars']} "
             f"snapshot_per_height_bytes_at_tip_chars={TIP * snap_tip['chars']} "
             f"full_getblocks_bytes={full['bytes']} "
             f"full_median_ms={full['median_ms']} "
             f"page_bytes={page['bytes']} page_median_ms={page['median_ms']} "
             f"replay_wall_s h1={t_h1} h3={t_h3} tip_segment={t_tip}")

        # --- concurrent expensive reads: deadline / BUSY behaviour ---
        results = []

        def _reader():
            t0 = time.perf_counter()
            try:
                res = a.rpc("gettaustate", timeout=30)
                code = (res.get("error") or {}).get("code")
                results.append((res.get("status"), code,
                                round((time.perf_counter() - t0) * 1000, 2)))
            except Exception as exc:  # measured, not hidden
                results.append(("exception", type(exc).__name__,
                                round((time.perf_counter() - t0) * 1000, 2)))

        threads = [threading.Thread(target=_reader) for _ in range(8)]
        t0 = time.perf_counter()
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=60)
        wall = round((time.perf_counter() - t0) * 1000, 2)
        counts = {}
        for status, code, _ms in results:
            key = status if status == "ok" else f"{status}/{code}"
            counts[key] = counts.get(key, 0) + 1
        _log(f"CONCURRENT n=8 wall_ms={wall} counts={counts} "
             f"per_read={sorted(results, key=lambda r: r[2])}")
        assert len(results) == 8
        assert counts.get("ok", 0) >= 1
        assert wall < 30000
    finally:
        for node in (f, a):
            if node is not None:
                node.stop()
