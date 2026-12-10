"""Tau B02 read-cost tiers + fault-record answers, measured on main.

Own texts/keys/network (o91..o101), reusing this team's own catch-up
harness by import and re-keying it. No rival body. This closes the
read-cost cell this lane declared empty in its own earlier posts:
the warm figure at one small state was already measured (median
0.39 ms at h48); what was missing is how the answer cost scales
with the number of installed rules and with chain length, what
budget those numbers honestly support, and what a read answers
after the journal record it derives from is damaged.

Pre-registered design (written before running):
- Install ten rules o91..o100, one per block, rotating senders.
  After 1, 3, 6 and 10 rules: 20 warm gettaustate reads each
  (median/p95/max ms, payload bytes, one sha per tier).
- Boundary: an 11th rule o101 is refused (shared rule budget);
  height, balances and the view sha do not move.
- Chain tiers: transfers to h60 and h110; 20 warm reads at each,
  bare getblocks vs one page at h110. Read cost is asserted only
  against generous bounds; the logged numbers are the measurement.
- Concurrency: 16 and 32 simultaneous gettaustate readers; every
  answer counted ok / BUSY / other, wall time logged.
- Budget: derived in-test from the worst tier p95 as
  max(50 ms, 20 x worst p95), labelled a design budget, and every
  measured warm read is checked against it. No rival number used.
- Fault records, each on a stopped copy of the tip tree, then a
  restart: (F1) one journal revision row's rule_text rewritten to a
  different value; (F2) journal table emptied; (F3) journal table
  dropped. For each, the measured outcome is classified exactly
  one of: node refuses to become ready (fail-closed), ready with
  the identical view sha, ready with a different view sha, or
  ready but the read errors. Height and balances are recorded
  whenever the node answers. Nothing is asserted about which
  class occurs -- that is the measurement -- but the class, the
  sha relation and the balances are all logged, and a ready node
  must still answer gettimestamp.

Skip gate: native tau module must be importable (mock job SKIPs).
"""

import hashlib
import json
import os
import shutil
import sqlite3
import statistics
import threading
import time

import pytest

import test_l2_b02_catchup_native as H
from bls_keys import pubkey_hex, sign_payload

_KEYS = {
    "minerA": 0xB02C0,
    "carol": 0xCA7C1,
    "alice": 0xA11C2,
    "bob": 0xB0BC3,
    "dana": 0xDA9C4,
    "erin": 0xE12C5,
}
PUB = {}
KEYS = {}
SENDERS = ["carol", "dana", "erin", "bob", "alice"]


@pytest.fixture(scope="module", autouse=True)
def _rekey_harness():
    global PUB, KEYS
    saved = (H.NETWORK_ID, H.KEYS, H.PUB, H.SK_MINER_A)
    H.NETWORK_ID = "tau-b02-readcost"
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


RULES = [_rule(91 + i, 11 + i) for i in range(10)]  # o91..o100
R11 = _rule(101, 99)
FEE = 10
GEN = 100000

pytestmark = pytest.mark.skipif(
    not H._native_available(), reason="native tau module not built")


def _log(msg):
    print(f"B02-READCOST {msg}", flush=True)


def _sha(state):
    return hashlib.sha256(state.encode()).hexdigest()[:16]


def _boot(base, name):
    tree = os.path.join(base, f"node{name}")
    H._export_tree(H.REPO, tree)
    H._make_genesis(tree)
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


def _timed_reads(node, cmd, n, label):
    times, sizes, statuses, shas = [], [], {}, set()
    for _ in range(n):
        t0 = time.perf_counter()
        res = node.rpc(cmd)
        times.append((time.perf_counter() - t0) * 1000.0)
        sizes.append(len(json.dumps(res)))
        statuses[res.get("status")] = statuses.get(res.get("status"), 0) + 1
        state = (res.get("data") or {}).get("rules_state")
        if state is not None:
            shas.add(_sha(state))
    ordered = sorted(times)
    stats = {
        "label": label, "cmd": cmd, "n": n,
        "median_ms": round(statistics.median(times), 2),
        "p95_ms": round(ordered[min(n - 1, int(0.95 * n))], 2),
        "max_ms": round(ordered[-1], 2),
        "bytes": sizes[0], "statuses": statuses,
        "distinct_sha": sorted(shas),
    }
    _log(f"TIER {stats}")
    return stats


def _concurrent(node, n):
    results = []

    def _reader():
        t0 = time.perf_counter()
        try:
            res = node.rpc("gettaustate", timeout=60)
            code = (res.get("error") or {}).get("code")
            results.append((res.get("status"), code,
                            round((time.perf_counter() - t0) * 1000, 2)))
        except Exception as exc:  # measured, not hidden
            results.append(("exception", type(exc).__name__,
                            round((time.perf_counter() - t0) * 1000, 2)))

    threads = [threading.Thread(target=_reader) for _ in range(n)]
    t0 = time.perf_counter()
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=90)
    wall = round((time.perf_counter() - t0) * 1000, 2)
    counts = {}
    for status, code, _ms in results:
        key = status if status == "ok" else f"{status}/{code}"
        counts[key] = counts.get(key, 0) + 1
    slowest = max((r[2] for r in results), default=None)
    _log(f"CONCURRENT n={n} wall_ms={wall} slowest_ms={slowest} "
         f"counts={counts}")
    assert len(results) == n
    assert counts.get("ok", 0) >= 1
    return {"n": n, "wall_ms": wall, "slowest_ms": slowest,
            "counts": counts}


@pytest.fixture(scope="module")
def base(tmp_path_factory):
    return str(tmp_path_factory.mktemp("b02-readcost"))


def test_01_read_cost_tiers_and_fault_records(base):
    a = _boot(base, "A")
    tiers = []
    try:
        # --- rule-count tiers: 1 / 3 / 6 / 10 installed rules ---
        for i, text in enumerate(RULES):
            _mine_one(a, SENDERS[i % len(SENDERS)], {"0": text})
            if i + 1 in (1, 3, 6, 10):
                stats = _timed_reads(a, "gettaustate", 20,
                                     f"rules={i + 1} h={a.height()}")
                assert stats["statuses"] == {"ok": 20}
                assert len(stats["distinct_sha"]) == 1
                tiers.append(stats)
        assert a.height() == 10
        tip_sha = tiers[-1]["distinct_sha"][0]
        bal10 = a.balances()
        _log(f"RULES tip h=10 sha={tip_sha} balances={bal10} "
             f"journal_rows={len(a.journal())}")

        # --- boundary: 11th rule refused, nothing moves ---
        res = _send(a, "carol", {"0": R11})
        _log(f"BOUNDARY 11th rule sendtx -> {res}")
        mined, status = H._mine_if_pending(a)
        _log(f"BOUNDARY mine attempt mined={mined is not None} "
             f"status={status} height={a.height()}")
        if a.height() == 11:
            # If it was admitted and mined, the view must still be
            # measured, not assumed; record and fail loudly below.
            _log(f"BOUNDARY 11th rule LANDED sha={_sha(a.rules_state())}")
        assert a.height() == 10, "11th rule must not land past the cap"
        assert _sha(a.rules_state()) == tip_sha
        assert a.balances() == bal10

        # --- chain-length tiers: h60, h110 ---
        sender = "bob"
        for target in (60, 110):
            while a.height() < target:
                _mine_one(a, sender,
                          {"1": [[PUB[sender], PUB["alice"], "100"]]})
                sender = "dana" if sender == "bob" else "bob"
            stats = _timed_reads(a, "gettaustate", 20,
                                 f"rules=10 h={target}")
            assert stats["statuses"] == {"ok": 20}
            assert stats["distinct_sha"] == [tip_sha], (
                "view sha must not drift with chain length")
            tiers.append(stats)
        full = _timed_reads(a, "getblocks", 5, "getblocks-bare h=110")
        page = _timed_reads(a, "getblocks 1 1", 10, "getblocks-page h=110")
        assert full["statuses"] == {"ok": 5}
        assert page["statuses"] == {"ok": 10}

        conc16 = _concurrent(a, 16)
        conc32 = _concurrent(a, 32)

        # --- budget derived from the measured tiers ---
        worst_p95 = max(t["p95_ms"] for t in tiers)
        worst_max = max(t["max_ms"] for t in tiers)
        budget_ms = round(max(50.0, 20.0 * worst_p95), 1)
        _log(f"BUDGET worst_tier_p95_ms={worst_p95} "
             f"worst_tier_max_ms={worst_max} "
             f"derived_budget_ms={budget_ms} "
             f"(max(50, 20x worst p95); design budget, labelled)")
        assert worst_max < budget_ms
        _log(f"SUMMARY tiers={[(t['label'], t['median_ms'], t['p95_ms'], t['max_ms'], t['bytes']) for t in tiers]} "
             f"full_bytes={full['bytes']} full_median_ms={full['median_ms']} "
             f"page_bytes={page['bytes']} page_median_ms={page['median_ms']} "
             f"conc16={conc16} conc32={conc32}")

        tip_height = a.height()
        tip_balances = a.balances()
        journal_rows = len(a.journal())
        _log(f"TIP height={tip_height} sha={tip_sha} "
             f"balances={tip_balances} journal_rows={journal_rows}")
    finally:
        a.stop()

    # --- fault records: damaged journal on a stopped copy ---
    faults = [
        ("F1-rewritten-rule-text",
         "UPDATE tau_journal_v1 SET rule_text = ? "
         "WHERE rule_text LIKE '%o91%'",
         (_rule(91, 77),)),
        ("F2-journal-emptied", "DELETE FROM tau_journal_v1", ()),
        ("F3-journal-dropped", "DROP TABLE tau_journal_v1", ()),
    ]
    for label, sql, params in faults:
        tree = os.path.join(base, f"node{label}")
        shutil.copytree(a.tree, tree)
        for junk in ("node.log", "e2e-control"):
            path = os.path.join(tree, junk)
            if os.path.isdir(path):
                shutil.rmtree(path)
            elif os.path.exists(path):
                os.remove(path)
        db_path = os.path.join(tree, "data", "node.db")
        conn = sqlite3.connect(db_path)
        try:
            cur = conn.execute(sql, params)
            conn.commit()
            changed = cur.rowcount
        finally:
            conn.close()
        node = H.LiveNode(label, tree, "minerA", H._bindings_dir())
        node.start()
        try:
            ready = node.wait_ready(timeout=180)
            if not ready:
                _log(f"FAULT {label} rows_changed={changed} "
                     f"class=fail-closed-not-ready "
                     f"alive={node.alive()} log_tail="
                     f"{node.log_tail(15)!r}")
                continue
            res = node.rpc("gettaustate")
            state = (res.get("data") or {}).get("rules_state")
            sha = _sha(state) if state is not None else None
            if res.get("status") != "ok":
                cls = "ready-read-errors"
            elif sha == tip_sha:
                cls = "ready-identical-sha"
            else:
                cls = "ready-different-sha"
            _log(f"FAULT {label} rows_changed={changed} class={cls} "
                 f"height={node.height()} sha={sha} tip_sha={tip_sha} "
                 f"balances={node.balances()} "
                 f"tip_balances={tip_balances}")
            assert node.rpc("gettimestamp").get("status") == "ok"
        finally:
            node.stop()
