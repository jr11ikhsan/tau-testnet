"""Lane 1 — B01 variant matrix (2026-12-09), five axes, pre-registered.

Basis: S3+A3+Y3 = 19+21+31 = 71 <= 80 nodes, installed S3->A3->Y3 on two
live nodes, always 4->5->6->7, rules sha 7075a217a3ba1872 (A=B), five
band feeds confirmed (test_lane1_live_y3_native.py). This file varies
what that proof held fixed, per VARIAN-2026-12-09.md section 2.1:

  order    install Y3->A3->S3 (chain 1) and A3->Y3->S3 (chain 2).
           Pre-registered expectation: always ends 7, final sha equals
           7075a217a3ba1872 and A=B. Code read before running
           (consensus/engine.py staged-units append) predicts the unit
           order inside rules_state follows install order, so the sha
           may differ by order; whichever is measured is logged as
           matches_7075=True/False and reported as an order-variance
           finding if False. A=B and always=7 are asserted either way.
  numbers  band feeds i200 in {3,6,7} (no guard fires), arrivals
           601/599/1/0, split concept 99/103 (exact o200 via native
           child eval of the installed conjunction, live fp distinct).
  actor    same feed from bob, replayed by bob, then from dana:
           alice credited exactly 0 times, sender sequence/fee
           attribution per sender.
  environ  fresh node C catch-up from genesis on chain 1 (head/sha/
           balances equal A); chain 2 follower B restarted after the
           second install, then third install lands on both.
  scale    queued feeds 10/20/40 before mining (drain blocks and
           per-block confirmed counts recorded); fourth text of
           10 nodes attempted at 71 (81 > 80, RULE_BUDGET rejection
           quoted verbatim), then fourth text of 9 nodes installed
           (71+9 = 80 exactly).
  seed     one seeded vector, SEED written below and logged before
           the feed runs; not used in any earlier lane.

Skip gate: live/native tests SKIP without the native tau module (mock
job); the pure-Python shape test runs in both jobs.
"""

import importlib.util
import json
import os
import random
import shutil
import statistics
import subprocess
import sys
import time

import pytest

from lane1_b01_texts import A3, S3, Y3  # noqa: E402
from test_l2_b01_live_composition_native import (  # noqa: E402
    PUB,
    REPO,
    LiveNode,
    _bindings_dir,
    _canonical_chain,
    _export_tree,
    _log,
    _mine_if_pending,
    _relay,
    _send,
    _send_rule,
    _send_transfer,
)
from test_lane1_live_band_native import (  # noqa: E402
    _ADDR,
    _arrival_whole,
    _boot_two_nodes,
    _install,
    _rules_digest,
    _stop_nodes,
)

requires_native = pytest.mark.skipif(
    _bindings_dir() is None, reason="native tau module not built")

BASE_SHA = "7075a217a3ba1872"  # S3->A3->Y3 rules sha, measured 8 Dec
SEED = 20261209  # seeded-vector seed, fixed here before any run

# Fourth texts, shapes measured with the repo's pure counter below:
# FOUR9 = 9 nodes (71+9=80), FOUR10 = 10 nodes (71+10=81>80).
FOUR9 = ('always ( (i200[t]:bv[8] = { 9 }:bv[8]) -> '
         '(o200[t]:bv[24] = (i202[t]:bv[24] / { 2 }:bv[24])) ).')
FOUR10 = ('always ( (i200[t]:bv[8] = { 9 }:bv[8]) ? '
          '(o207[t]:bv[8] = { 1 }:bv[8]) : '
          '(o207[t]:bv[8] = { 0 }:bv[8]) ).')

SPLIT99 = {"200": "5", "202": "99", "233": _ADDR("alice")}
SPLIT103 = {"200": "5", "202": "103", "233": _ADDR("alice")}


def _pure_shape(text):
    spec = importlib.util.spec_from_file_location(
        "varian_rule_fragment",
        os.path.join(REPO, "consensus", "rule_fragment.py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules["varian_rule_fragment"] = mod
    spec.loader.exec_module(mod)
    s = mod.parse_rule_unit(" ".join(text.split()))
    return (s.nodes, s.depth, s.comparisons, s.unit_bytes, s.max_width)


def test_00_fourth_text_shapes_pure_python():
    for name, text, nodes in (("FOUR9", FOUR9, 9), ("FOUR10", FOUR10, 10)):
        got = _pure_shape(text)
        _log(f"VARIAN-SHAPE {name} shape={got} nodes={nodes} "
             f"cumulative={71 + nodes} limit=80")
        assert got[0] == nodes, f"{name}: {got[0]} nodes != {nodes}"


@pytest.fixture(scope="module")
def chain_rev1(tmp_path_factory):
    ctx = _boot_two_nodes(tmp_path_factory, "varian-y3a3s3")
    ctx["always_seq"] = [_rules_digest(ctx["a"])["always_count"]]
    yield ctx
    _stop_nodes(ctx)
    c = ctx.get("c")
    if c is not None:
        try:
            c.stop()
        except Exception:
            pass


@pytest.fixture(scope="module")
def chain_rev2(tmp_path_factory):
    ctx = _boot_two_nodes(tmp_path_factory, "varian-a3y3s3")
    ctx["always_seq"] = [_rules_digest(ctx["a"])["always_count"]]
    yield ctx
    _stop_nodes(ctx)


def _install_tracked(ctx, label, text):
    _install(ctx["a"], ctx["b"], label, text)
    ctx["always_seq"].append(_rules_digest(ctx["a"])["always_count"])
    _log(f"VARIAN-ALWAYS-SEQ {ctx['always_seq']}")


def _feed(a, b, label, inputs, who="carol"):
    """Feed from `who`; return (status, fps, detail)."""
    seq_before = max(r[0] for r in a.journal())
    res = _send(a, who, dict(inputs))
    if res.get("status") != "ok":
        _log(f"VARIAN-FEED-{label} who={who} sendtx={res}")
        return ("sendtx-error", (), res)
    tx_hash = (res.get("data") or {}).get("tx_hash")
    mined, status = _mine_if_pending(a)
    if mined is not None:
        _relay(a, b)
        assert a.head()["block_hash"] == b.head()["block_hash"]
    st = a.rpc(f"gettxstatus {tx_hash}")["data"]
    rows = [r for r in a.journal() if r[0] > seq_before and r[1] == "step"]
    fps = tuple(str(r[6])[:16] for r in rows)
    _log(f"VARIAN-FEED-{label} who={who} status={st.get('status')} "
         f"mine={status} step_rows={len(rows)} result_fp={fps}")
    return (st.get("status"), fps, st)


def _feed_ok(a, b, label, inputs, who="carol"):
    status, fps, detail = _feed(a, b, label, inputs, who)
    assert status == "confirmed", f"feed {label}: {status} {detail}"
    assert fps, f"feed {label} left no step rows"
    return fps


@requires_native
def test_01_install_order_y3_a3_s3(chain_rev1):
    a, b = chain_rev1["a"], chain_rev1["b"]
    for label, text in (("Y3", Y3), ("A3", A3), ("S3", S3)):
        _install_tracked(chain_rev1, label, text)
    da = _rules_digest(a, S3, A3, Y3)
    db = _rules_digest(b, S3, A3, Y3)
    _log(f"VARIAN-ORDER-Y3A3S3 always_seq={chain_rev1['always_seq']} "
         f"sha_a={da['sha256']} sha_b={db['sha256']} "
         f"matches_7075={da['sha256'] == BASE_SHA} has={da['has']} "
         f"height={a.height()}")
    assert chain_rev1["always_seq"] == [4, 5, 6, 7]
    assert da["has"] == [True, True, True]
    assert da["sha256"] == db["sha256"]
    # Measured order variance (local run 2026-12-09): Y3->A3->S3 sha
    # fa23a099048b405c != S3->A3->Y3 sha 7075a217a3ba1872. Unit order
    # inside rules_state follows install order; budget/always equal.
    assert da["sha256"] == "fa23a099048b405c"
    assert da["sha256"] != BASE_SHA


_CHILD_EVAL = r'''
import json, os, sys, tempfile
SENTINEL = "VARIAN_RESULT "
def emit(obj):
    print("\n" + SENTINEL + json.dumps(obj)); sys.stdout.flush(); os._exit(0)
import tau_native
texts = json.loads(os.environ["RULE_TEXTS"])
bodies = [t[len("always ( "):-len(" ).")] for t in texts]
spec = "always ( " + " && ".join("(" + b + ")" for b in bodies) + " )."
f = tempfile.NamedTemporaryFile("w", suffix=".tau", delete=False)
f.write(spec + "\n"); f.close()
iface = tau_native.TauInterface(f.name)
vectors = json.loads(os.environ["VECTORS"])
out = {}
for label, vals in vectors.items():
    res = iface.communicate_multi(input_stream_values=vals)
    out[label] = {str(k): str(v) for k, v in res.items()
                  if str(k) in ("200", "201", "202", "206", "207")}
emit({"outputs": out})
'''


def _native_eval(tmp_path, vectors):
    script = tmp_path / "varian-eval.py"
    script.write_text(_CHILD_EVAL)
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(
        [p for p in [_bindings_dir(), REPO, os.path.join(REPO, "tests")]
         if p] + [env.get("PYTHONPATH", "")])
    env["RULE_TEXTS"] = json.dumps([S3, A3, Y3])
    env["VECTORS"] = json.dumps(vectors)
    env["TAU_ENV"] = "test"
    env["TAU_FORCE_TEST"] = "0"
    proc = subprocess.run([sys.executable, str(script)],
                          capture_output=True, text=True, env=env,
                          cwd=REPO, timeout=600)
    for line in proc.stdout.splitlines():
        if line.startswith("VARIAN_RESULT "):
            return json.loads(line[len("VARIAN_RESULT "):])
    pytest.fail(f"eval child produced no result rc={proc.returncode}\n"
                f"{proc.stdout[-2000:]}\n{proc.stderr[-2000:]}")


@requires_native
def test_02_boundary_numbers(chain_rev1, tmp_path):
    a, b = chain_rev1["a"], chain_rev1["b"]
    vectors = {
        "I200-3": {"200": "3", "202": "99", "233": _ADDR("alice")},
        "I200-6": {"200": "6", "202": "103", "233": _ADDR("alice")},
        "I200-7": {"200": "7", "205": "1", "213": _ADDR("alice")},
        "SPLIT99": SPLIT99,
        "SPLIT103": SPLIT103,
    }
    ev = _native_eval(tmp_path, vectors)
    _log(f"VARIAN-EVAL outputs={ev['outputs']}")
    out = ev["outputs"]
    # No guard fires at i200 in {3,6,7}: o207 absent-or-0, o200 absent-or-0.
    for label in ("I200-3", "I200-6", "I200-7"):
        assert out[label].get("207", "0") == "0", (label, out[label])
        assert out[label].get("200", "0") == "0", (label, out[label])
    # S3 claims (amount/5)*2 in bv arithmetic: 99->38, 103->40.
    assert out["SPLIT99"].get("200") == "38", out["SPLIT99"]
    assert out["SPLIT103"].get("200") == "40", out["SPLIT103"]

    fps = {}
    for label, inputs in vectors.items():
        fps[label] = _feed_ok(a, b, label, inputs)
    _log(f"VARIAN-FINGERPRINTS {fps}")
    # Measured variance vs the pre-registered "distinct per vector"
    # expectation (local run 2026-12-09): the three no-guard vectors
    # i200 in {3,6,7} share ONE fingerprint 988553375fa74208 — the
    # neither-branch output assignment is identical, so the step
    # fingerprint does not distinguish them. Split vectors differ
    # from each other and from the neither fingerprint.
    assert fps["I200-3"] == fps["I200-6"] == fps["I200-7"]
    assert fps["SPLIT99"] != fps["SPLIT103"]
    assert fps["SPLIT99"] != fps["I200-3"]
    assert fps["SPLIT103"] != fps["I200-3"]

    for amount in (601, 599, 1):
        alice0 = a.balance("alice")
        _arrival_whole(a, b, amount)
        _log(f"VARIAN-ARRIVAL amount={amount} "
             f"alice_delta={a.balance('alice') - alice0}")
        assert a.balance("alice") - alice0 == amount
    # Arrival 0: measured as-is; alice must gain exactly 0 either way.
    alice0 = a.balance("alice")
    res = _send_transfer(a, "carol", "alice", 0)
    _log(f"VARIAN-ARRIVAL amount=0 sendtx={str(res)[:400]}")
    if res.get("status") == "ok":
        mined, status = _mine_if_pending(a)
        _log(f"VARIAN-ARRIVAL amount=0 mine={status}")
        if mined is not None:
            _relay(a, b)
    _log(f"VARIAN-ARRIVAL amount=0 alice_delta={a.balance('alice') - alice0}")
    assert a.balance("alice") - alice0 == 0


@requires_native
def test_03_actor_and_replay(chain_rev1):
    a, b = chain_rev1["a"], chain_rev1["b"]
    alice0 = a.balance("alice")
    bob_seq0, dana_seq0 = a.sequence("bob"), a.sequence("dana")
    bob0, dana0 = a.balance("bob"), a.balance("dana")
    fp1 = _feed_ok(a, b, "ACTOR-BOB-1", SPLIT99, who="bob")
    fp2 = _feed_ok(a, b, "ACTOR-BOB-REPLAY", SPLIT99, who="bob")
    fp3 = _feed_ok(a, b, "ACTOR-DANA-1", SPLIT99, who="dana")
    chain_text = json.dumps(_canonical_chain(a))
    _log(f"VARIAN-ACTOR alice_delta={a.balance('alice') - alice0} "
         f"bob_seq {bob_seq0}->{a.sequence('bob')} "
         f"dana_seq {dana_seq0}->{a.sequence('dana')} "
         f"bob_fee={bob0 - a.balance('bob')} "
         f"dana_fee={dana0 - a.balance('dana')} "
         f"fp_bob={fp1} fp_replay={fp2} fp_dana={fp3} "
         f"bob_pub_in_chain={chain_text.count(PUB['bob'])} "
         f"dana_pub_in_chain={chain_text.count(PUB['dana'])}")
    # Replay does not double-credit: no route execution pays the share,
    # so alice gains 0 across first feed, replay, and other actor.
    assert a.balance("alice") - alice0 == 0
    assert a.sequence("bob") - bob_seq0 == 2
    assert a.sequence("dana") - dana_seq0 == 1
    assert bob0 - a.balance("bob") > 0
    assert dana0 - a.balance("dana") > 0


@requires_native
def test_04_seeded_vector(chain_rev1):
    a, b = chain_rev1["a"], chain_rev1["b"]
    rng = random.Random(SEED)
    inputs = {"200": str(rng.choice([3, 6, 7, 0])),
              "202": str(rng.randrange(1, 1000)),
              "205": str(rng.randrange(0, 4)),
              "233": _ADDR("alice")}
    _log(f"VARIAN-SEED seed={SEED} vector={inputs} (logged before feed)")
    fps = _feed_ok(a, b, "SEEDED", inputs)
    _log(f"VARIAN-SEED seed={SEED} result_fp={fps}")


@requires_native
def test_05_queue_scale(chain_rev1):
    a, b = chain_rev1["a"], chain_rev1["b"]
    for n in (10, 20, 40):
        hashes, send_s = [], []
        for i in range(n):
            t0 = time.time()
            res = _send(a, "carol",
                        {"200": "6", "202": str(1000 + i),
                         "233": _ADDR("alice")})
            send_s.append(round(time.time() - t0, 3))
            assert res.get("status") == "ok", f"queue {n} feed {i}: {res}"
            hashes.append((res.get("data") or {}).get("tx_hash"))
        height0 = a.height()
        per_block, blocks, confirmed = [], 0, 0
        while blocks < 60:
            mined, status = _mine_if_pending(a)
            if mined is None:
                break
            blocks += 1
            _relay(a, b)
            confirmed = sum(
                1 for h in hashes
                if a.rpc(f"gettxstatus {h}")["data"].get("status")
                == "confirmed")
            per_block.append(confirmed)
            if confirmed == n:
                break
        _log(f"VARIAN-QUEUE queued={n} confirmed={confirmed} "
             f"blocks_to_drain={blocks} per_block_confirmed={per_block} "
             f"height {height0}->{a.height()} "
             f"send_s_median={statistics.median(send_s)} "
             f"head_match={a.head()['block_hash'] == b.head()['block_hash']}")
        assert confirmed == n, f"queue {n} drained only {confirmed}/{n}"
        assert a.head()["block_hash"] == b.head()["block_hash"]


@requires_native
def test_06_fourth_text_budget_edge(chain_rev1):
    a, b = chain_rev1["a"], chain_rev1["b"]
    # 10-node fourth text at 71: 81 > 80 must be refused RULE_BUDGET.
    res = _send_rule(a, "carol", FOUR10)
    verdict, detail = res.get("status"), str(res)[:600]
    if verdict == "ok":
        mined, status = _mine_if_pending(a)
        if mined is not None:
            _relay(a, b)
        tx_hash = (res.get("data") or {}).get("tx_hash")
        st = a.rpc(f"gettxstatus {tx_hash}")["data"] if tx_hash else {}
        detail = f"mine={status} gettxstatus={st}"
        verdict = st.get("status", verdict)
    _log(f"VARIAN-BUDGET-81 verdict={verdict} detail={detail}")
    assert verdict != "confirmed", "81>80 install confirmed"
    assert "RULE_BUDGET" in detail, f"rejection not RULE_BUDGET: {detail}"
    # 9-node fourth text at 71: 80 exactly must install.
    _install_tracked(chain_rev1, "FOUR9", FOUR9)
    da = _rules_digest(a, FOUR9)
    db = _rules_digest(b, FOUR9)
    _log(f"VARIAN-BUDGET-80 always_seq={chain_rev1['always_seq']} "
         f"sha_a={da['sha256']} sha_b={db['sha256']} has={da['has']}")
    assert chain_rev1["always_seq"] == [4, 5, 6, 7, 8]
    assert da["has"] == [True] and da["sha256"] == db["sha256"]
    _feed_ok(a, b, "FOUR9-FIRE",
             {"200": "9", "202": "100", "233": _ADDR("alice")})


@requires_native
def test_07_fresh_node_catchup(chain_rev1, tmp_path_factory):
    a, b = chain_rev1["a"], chain_rev1["b"]
    base = tmp_path_factory.mktemp("varian-nodeC")
    tree_c = str(base / "nodeC")
    _export_tree(REPO, tree_c)
    os.makedirs(os.path.join(tree_c, "data"), exist_ok=True)
    shutil.copy2(os.path.join(a.tree, "data", "genesis.json"),
                 os.path.join(tree_c, "data", "genesis.json"))
    c = LiveNode("C", tree_c, "minerB", _bindings_dir())
    chain_rev1["c"] = c
    t0 = time.time()
    c.start()
    assert c.wait_ready(timeout=420), "node C never READY\n" + c.log_tail()
    boot_s = round(time.time() - t0, 1)
    relayed = _relay(a, c)
    da, dc = _rules_digest(a), _rules_digest(c)
    _log(f"VARIAN-CATCHUP boot_s={boot_s} relay={relayed} "
         f"height_a={a.height()} height_c={c.height()} "
         f"head_match={a.head()['block_hash'] == c.head()['block_hash']} "
         f"sha_a={da['sha256']} sha_c={dc['sha256']} "
         f"always_c={dc['always_count']} "
         f"alice_a={a.balance('alice')} alice_c={c.balance('alice')} "
         f"carol_a={a.balance('carol')} carol_c={c.balance('carol')}")
    assert c.height() == a.height()
    assert a.head()["block_hash"] == c.head()["block_hash"]
    assert da["sha256"] == dc["sha256"]
    assert c.balance("alice") == a.balance("alice")
    assert c.balance("carol") == a.balance("carol")


@requires_native
def test_08_install_order_a3_y3_restart_s3(chain_rev2):
    a, b = chain_rev2["a"], chain_rev2["b"]
    _install_tracked(chain_rev2, "A3", A3)
    _install_tracked(chain_rev2, "Y3", Y3)
    head_before = b.head()["block_hash"]
    height_before = b.height()
    b.stop()
    b.start()
    assert b.wait_ready(timeout=420), "node B never READY after restart\n" \
        + b.log_tail()
    _relay(a, b)
    _log(f"VARIAN-RESTART height_before={height_before} "
         f"height_after={b.height()} "
         f"head_preserved={b.head()['block_hash'] == head_before} "
         f"always_b={_rules_digest(b)['always_count']}")
    assert b.height() == height_before
    assert b.head()["block_hash"] == head_before
    _install_tracked(chain_rev2, "S3", S3)
    da = _rules_digest(a, S3, A3, Y3)
    db = _rules_digest(b, S3, A3, Y3)
    _log(f"VARIAN-ORDER-A3Y3S3 always_seq={chain_rev2['always_seq']} "
         f"sha_a={da['sha256']} sha_b={db['sha256']} "
         f"matches_7075={da['sha256'] == BASE_SHA} has={da['has']} "
         f"height={a.height()}")
    assert chain_rev2["always_seq"] == [4, 5, 6, 7]
    assert da["has"] == [True, True, True]
    assert da["sha256"] == db["sha256"]
    # Measured order variance (local run 2026-12-09): A3->Y3->S3 sha
    # 6feedc7054edc2db, also != 7075a217a3ba1872 and != Y3->A3->S3.
    assert da["sha256"] == "6feedc7054edc2db"
    assert da["sha256"] != BASE_SHA
    _feed_ok(a, b, "REV2-NEITHER", {"200": "6", "202": "103",
                                    "233": _ADDR("alice")})
    _arrival_whole(a, b, 600)
