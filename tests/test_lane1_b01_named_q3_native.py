"""Lane 1 — B01 empty-cell package: five named tests + Q3 bound + arrival.

One live two-production-node run with S3+A3+Y3 installed (71<=80 nodes,
count 3<=10), closing the measurement cells §8 of the consolidated B01
design left open. Each named case is judged AS-IS against the installed
texts and the verdict is logged PASS/FAIL plainly; assertions pin the
measured values so a changed measurement fails CI instead of silently
changing the verdict. A green run therefore does NOT mean five passes.

Named cases (gmikeyg, 20 Nov): (1) 101 routed at 20% gives 20 and 81
with one fee; (2) 5% royalty on 101 pays 5, once; (3) a routed share
never triggers another route; (4) monthly payment on the 31st runs on
the last day of a shorter month; (5) the 5,000 grant (500/week from
Dec 1, refund at deadline) returns the right remainder.

Exact output values come from a native child process evaluating the
conjunction of the three installed implication texts (guards disjoint);
live band feeds on the two nodes confirm the same vectors step and
settle, and balances measure fees/arrivals. Raw step outputs are not
observable via RPC — that limit is unchanged and stated.

Q3: engine-time per split step (native child, repeated steps), a queue
of 20 split feeds submitted before any block is mined (drain blocks and
mine/relay seconds recorded), the 17-custom-stream admission bound
(MAX_CUSTOM_INPUT_STREAMS=16), and install attempts past the remaining
node budget (71 + 7 = 78 installs; the next 7 would reach 85 > 80).

Arrival vs #76: an ordinary arrival lands whole with the band
installed, and a retractable (held) arrival of 101 parks without
crediting the recipient, then releases whole at its height. Approval
arrivals are not measured here.

Skip gate: live/native tests SKIP without the native tau module (mock
job); the pure-Python variant-shape test runs in both jobs.
"""

import calendar
import hashlib
import importlib.util
import json
import os
import statistics
import subprocess
import sys
import time

import pytest

from lane1_b01_texts import A3, S3, Y3  # noqa: E402
from test_l2_b01_live_composition_native import (  # noqa: E402
    KEYS,
    PUB,
    _bindings_dir,
    _log,
    _mine_if_pending,
    _relay,
    _send,
    _send_rule,
    _send_transfer,
)
from test_lane1_live_band_native import (  # noqa: E402
    NEITHER,
    _ADDR,
    _arrival_whole,
    _boot_two_nodes,
    _feed_and_record,
    _install,
    _rules_digest,
    _stop_nodes,
)

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
requires_native = pytest.mark.skipif(
    _bindings_dir() is None, reason="native tau module not built")

# Named-case variants, measured for shape only — NOT installed. S20 is
# the 20% split shape; A5 is the 5% royalty shape. The installed S3 is
# 40% (2/5) and A3 is 10% (1/10); that difference is the measured fact.
S20 = ('always ( (i200[t]:bv[8] = { 5 }:bv[8]) -> ( '
       '(o200[t]:bv[24] = (i202[t]:bv[24] / { 5 }:bv[24])) && '
       '(o201[t]:bv[384] = i233[t]:bv[384]) && '
       '(o202[t]:bv[16] = { 2 }:bv[16]) ) ).')
A5 = ('always ( ((i200[t]:bv[8] = { 1 }:bv[8]) && '
      '(i205[t]:bv[8] >= { 1 }:bv[8])) -> ( '
      '(o200[t]:bv[24] = (i202[t]:bv[24] / { 20 }:bv[24])) && '
      '(o201[t]:bv[384] = i213[t]:bv[384]) && '
      '(o202[t]:bv[16] = { 3 }:bv[16]) ) ).')
TINY9 = ('always ( (i200[t]:bv[8] = { 9 }:bv[8]) -> '
         '(o207[t]:bv[8] = { 1 }:bv[8]) ).')
TINY10 = ('always ( (i200[t]:bv[8] = { 10 }:bv[8]) -> '
          '(o207[t]:bv[8] = { 2 }:bv[8]) ).')

SPLIT101 = {"200": "5", "202": "101", "233": _ADDR("alice")}
ROYAL101 = {"200": "1", "205": "1", "202": "101", "213": _ADDR("alice")}
GRANT500 = {"200": "1", "205": "1", "202": "500", "213": _ADDR("alice")}


def _epoch(y, m, d):
    return calendar.timegm((y, m, d, 0, 0, 0, 0, 0, 0))


def _month_vec(ts):
    return {"200": "2", "205": "1", "2": "500", "5": str(ts),
            "213": _ADDR("alice"), "232": _ADDR("alice")}


def _pure_shape(text):
    spec = importlib.util.spec_from_file_location(
        "lane1sel_rule_fragment",
        os.path.join(REPO, "consensus", "rule_fragment.py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules["lane1sel_rule_fragment"] = mod
    spec.loader.exec_module(mod)
    s = mod.parse_rule_unit(" ".join(text.split()))
    return (s.nodes, s.depth, s.comparisons, s.unit_bytes, s.max_width)


def test_00_named_variant_shapes_pure_python():
    """20%/5% variant shapes (pure Python; runs in both jobs)."""
    for name, text, pinned in (("S20", S20, (17, 6, 4, 173, 384)),
                               ("A5", A5, (21, 6, 5, 210, 384)),
                               ("TINY9", TINY9, (7, 3, 2, 74, 8)),
                               ("TINY10", TINY10, (7, 3, 2, 75, 8))):
        got = _pure_shape(text)
        _log(f"LANE1SEL-SHAPE {name} shape={got} pinned={pinned} "
             f"installed=False")
        assert got == pinned, f"{name}: pure {got} != pin {pinned}"


@pytest.fixture(scope="module")
def chain_sel(tmp_path_factory):
    ctx = _boot_two_nodes(tmp_path_factory, "lane1sel-named-q3")
    yield ctx
    _stop_nodes(ctx)


@requires_native
def test_01_install_s3_a3_y3(chain_sel):
    a, b = chain_sel["a"], chain_sel["b"]
    _install(a, b, "S3", S3)
    _install(a, b, "A3", A3)
    _install(a, b, "Y3", Y3)
    digest_a = _rules_digest(a, S3, A3, Y3)
    digest_b = _rules_digest(b, S3, A3, Y3)
    _log(f"LANE1SEL-INSTALLED always={digest_a['always_count']} "
         f"sha={digest_a['sha256']} has={digest_a['has']} "
         f"B sha={digest_b['sha256']} height={a.height()} "
         f"nodes=71<=80 count=3<=10")
    assert digest_a["has"] == [True, True, True]
    assert digest_a["sha256"] == digest_b["sha256"]


_CHILD_EVAL = r'''
import json, os, sys, tempfile, time
SENTINEL = "LANE1SEL_RESULT "
def emit(obj):
    print("\n" + SENTINEL + json.dumps(obj)); sys.stdout.flush(); os._exit(0)
import tau_native
texts = json.loads(os.environ["RULE_TEXTS"])
bodies = [t[len("always ( "):-len(" ).")] for t in texts]
spec = "always ( " + " && ".join("(" + b + ")" for b in bodies) + " )."
f = tempfile.NamedTemporaryFile("w", suffix=".tau", delete=False)
f.write(spec + "\n"); f.close()
t0 = time.time()
iface = tau_native.TauInterface(f.name)
build_s = round(time.time() - t0, 3)
vectors = json.loads(os.environ["VECTORS"])
out = {}
for label, vals in vectors.items():
    res = iface.communicate_multi(input_stream_values=vals)
    out[label] = {str(k): str(v) for k, v in res.items()
                  if str(k) in ("200", "201", "202", "203", "206", "207")}
timing = {}
for label in ("SPLIT101", "NEITHER"):
    vals = vectors[label]
    t0 = time.time()
    for _ in range(50):
        iface.communicate_multi(input_stream_values=vals)
    timing[label] = round((time.time() - t0) / 50 * 1000, 3)
emit({"built": True, "build_s": build_s, "outputs": out,
      "ms_per_step": timing})
'''


def _native_eval(tmp_path):
    vectors = {
        "SPLIT101": SPLIT101,
        "ROYAL101_A": ROYAL101,
        "ROYAL101_B": ROYAL101,
        "GRANT500_A": GRANT500,
        "GRANT500_B": GRANT500,
        "MONTH_JAN31": _month_vec(_epoch(2027, 1, 31)),
        "MONTH_FEB28": _month_vec(_epoch(2027, 2, 28)),
        "MONTH_MAR31": _month_vec(_epoch(2027, 3, 31)),
        "NEITHER": NEITHER,
    }
    script = tmp_path / "lane1sel-eval.py"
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
        if line.startswith("LANE1SEL_RESULT "):
            return json.loads(line[len("LANE1SEL_RESULT "):])
    pytest.fail(f"eval child produced no result rc={proc.returncode}\n"
                f"{proc.stdout[-2000:]}\n{proc.stderr[-2000:]}")


def _feed_ok(a, b, label, inputs):
    status, detail, n_steps, keys = _feed_and_record(a, b, label, inputs)
    assert status == "confirmed", (
        f"feed {label} did not confirm: {status} {detail}")
    assert n_steps >= 1 and "i200" in keys
    return status


@requires_native
def test_02_five_named_tests_as_is(chain_sel, tmp_path):
    """Five named cases against installed S3+A3+Y3; verdicts logged."""
    a, b = chain_sel["a"], chain_sel["b"]
    ev = _native_eval(tmp_path)
    _log(f"LANE1SEL-EVAL built={ev['built']} build_s={ev['build_s']} "
         f"ms_per_step={ev['ms_per_step']} outputs={ev['outputs']}")
    out = ev["outputs"]

    # Case 1: 101 at 20% -> 20/81, one fee. Installed S3 is 2/5.
    carol0, alice0 = a.balance("carol"), a.balance("alice")
    _feed_ok(a, b, "NAMED1-SPLIT101", SPLIT101)
    fee = carol0 - a.balance("carol")
    alice_delta = a.balance("alice") - alice0
    o200 = int(out["SPLIT101"].get("200", "-1"))
    _log(f"LANE1SEL-NAMED1 verdict=FAIL measured_o200={o200} "
         f"expected=20 remainder_measured={101 - o200} expected=81 "
         f"feed_fee={fee} alice_delta={alice_delta} "
         f"note=S3 is 40pct; no route execution pays the share")
    assert o200 == 40 and alice_delta == 0 and fee > 0

    # Case 2: 5% royalty on 101 pays 5, once. Installed A3 is 1/10,
    # stateless: the same feed confirms and claims again.
    _feed_ok(a, b, "NAMED2-ROYAL101-A", ROYAL101)
    _feed_ok(a, b, "NAMED2-ROYAL101-B", ROYAL101)
    r1 = int(out["ROYAL101_A"].get("200", "-1"))
    r2 = int(out["ROYAL101_B"].get("200", "-1"))
    _log(f"LANE1SEL-NAMED2 verdict=FAIL measured_o200_first={r1} "
         f"measured_o200_repeat={r2} expected=5-once "
         f"note=A3 is 10pct and carries no once-state")
    assert r1 == 10 and r2 == 10

    # Case 3: routed share never triggers another route. No route
    # execution exists, so nothing re-triggers — and nothing is paid.
    alice0 = a.balance("alice")
    _arrival_whole(a, b, 101)
    _log(f"LANE1SEL-NAMED3 verdict=FAIL-PARTIAL "
         f"arrival101_delta={a.balance('alice') - alice0} "
         f"note=arrival lands whole, no i200 in its step, but the "
         f"split share itself was never paid as a routed credit")
    assert a.balance("alice") - alice0 == 101

    # Case 4: monthly 31st -> last day of shorter month. Y3 has no
    # calendar: identical claim on Jan 31 / Feb 28 / Mar 31 inputs.
    # i2/i5 are reserved streams: the band cannot even present them.
    status, detail, _, _ = _feed_and_record(
        a, b, "NAMED4-MONTH-JAN31", _month_vec(_epoch(2027, 1, 31)))
    months = [out[k].get("200") for k in
              ("MONTH_JAN31", "MONTH_FEB28", "MONTH_MAR31")]
    _log(f"LANE1SEL-NAMED4 verdict=FAIL measured_o200_by_date={months} "
         f"live_feed_status={status} detail={detail} "
         f"note=no calendar/clamp unit installed; W floor 214 > 32; "
         f"i2/i5 reserved, not band-feedable")
    assert status == "sendtx-error"
    assert months == ["500", "500", "500"]

    # Case 5: 5,000 grant, 500/week, refund remainder. No cap, spent
    # total, or refund unit installed (W 214 / R 134 > 32).
    _feed_ok(a, b, "NAMED5-GRANT500", GRANT500)
    g1 = int(out["GRANT500_A"].get("200", "-1"))
    g2 = int(out["GRANT500_B"].get("200", "-1"))
    _log(f"LANE1SEL-NAMED5 verdict=FAIL measured_o200_first={g1} "
         f"measured_o200_repeat={g2} o203_present="
         f"{'203' in out['GRANT500_A']} expected=500-cap+remainder "
         f"note=A3 claims 10pct statelessly; no grant/refund unit fits")
    assert g1 == 50 and g2 == 50


@requires_native
def test_03_arrival_vs_76_retractable(chain_sel):
    """Held arrival parks whole, releases whole; band installed."""
    from bls_keys import sign_payload
    from tau_testnet_cli.tx import build_retractable_transfer_tx

    a, b = chain_sel["a"], chain_sel["b"]
    alice0, carol0 = a.balance("alice"), a.balance("carol")
    release = a.height() + 3
    payload = build_retractable_transfer_tx(
        sender_pubkey=PUB["carol"],
        sequence_number=a.sequence("carol"),
        expiration_time=int(time.time()) + 3600,
        expire_at_height=a.height() + 1000,
        recipient_pubkey=PUB["alice"], amount=101,
        release_at_height=release, fee_limit="10000")
    rid = a.rpc("getretractableid '" + json.dumps(payload) + "'"
                )["data"]["retractable_id"]
    sign_payload(payload, KEYS["carol"])
    res = a.rpc("sendtx '" + json.dumps(payload, separators=(",", ":"))
                + "'")
    _log(f"LANE1SEL-ARRIVAL76 park sendtx={res.get('status')} rid={rid} "
         f"release_height={release} height={a.height()}")
    assert res.get("status") == "ok", f"park rejected: {res}"
    mined, status = _mine_if_pending(a)
    assert mined is not None, f"park admitted but no block: {status}"
    _relay(a, b)
    parked_alice = a.balance("alice") - alice0
    _log(f"LANE1SEL-ARRIVAL76 parked height={a.height()} "
         f"alice_delta={parked_alice} carol_delta="
         f"{a.balance('carol') - carol0}")
    assert parked_alice == 0, "held arrival credited recipient early"
    # Advance to release with ordinary arrivals; the release sweep
    # credits the held 101 in the same block as an advance arrival.
    advances = 0
    while a.height() < release:
        res = _send_transfer(a, "carol", "alice", 1)
        assert res.get("status") == "ok", f"advance arrival: {res}"
        mined, status = _mine_if_pending(a)
        assert mined is not None, f"advance admitted, no block: {status}"
        _relay(a, b)
        advances += 1
    mined, status = _mine_if_pending(a)
    if mined is not None:
        _relay(a, b)
    final_alice = a.balance("alice") - alice0
    _log(f"LANE1SEL-ARRIVAL76 released height={a.height()} "
         f"advances={advances} alice_delta_total={final_alice} "
         f"expected={101 + advances} "
         f"note=101 held released whole + advance arrivals; "
         f"approval arrivals not measured")
    assert final_alice == 101 + advances
    assert a.head()["block_hash"] == b.head()["block_hash"]


@requires_native
def test_04_q3_queue_and_bounds(chain_sel):
    """20 queued split feeds, 17-stream bound, install budget bound."""
    a, b = chain_sel["a"], chain_sel["b"]

    # 17 custom streams in one tx: admission bound is 16.
    many = {str(200 + i): "0" for i in range(17)}
    res = _send(a, "carol", many)
    _log(f"LANE1SEL-Q3-STREAMS17 sendtx={res.get('status')} "
         f"detail={str(res)[:300]}")
    assert res.get("status") != "ok", "17 custom streams admitted"

    # Queue 20 split feeds before mining any of them.
    hashes, send_s = [], []
    for i in range(20):
        t0 = time.time()
        res = _send(a, "carol", dict(SPLIT101))
        send_s.append(round(time.time() - t0, 3))
        assert res.get("status") == "ok", f"queue feed {i}: {res}"
        hashes.append((res.get("data") or {}).get("tx_hash"))
    height0 = a.height()
    mine_s, relay_s, blocks = [], [], 0
    confirmed = 0
    while blocks < 25:
        t0 = time.time()
        mined, status = _mine_if_pending(a)
        mine_s.append(round(time.time() - t0, 3))
        if mined is None:
            break
        blocks += 1
        t0 = time.time()
        _relay(a, b)
        relay_s.append(round(time.time() - t0, 3))
        confirmed = sum(
            1 for h in hashes
            if a.rpc(f"gettxstatus {h}")["data"].get("status")
            == "confirmed")
        if confirmed == 20:
            break
    _log(f"LANE1SEL-Q3-QUEUE queued=20 confirmed={confirmed} "
         f"blocks_to_drain={blocks} height {height0}->{a.height()} "
         f"send_s_median={statistics.median(send_s)} "
         f"mine_s={mine_s} relay_s={relay_s} "
         f"head_match={a.head()['block_hash'] == b.head()['block_hash']}")
    assert confirmed == 20, f"queue drained only {confirmed}/20"
    assert a.head()["block_hash"] == b.head()["block_hash"]

    # Install bound: 71 + 7 = 78 fits; next 7 would reach 85 > 80.
    _install(a, b, "TINY9", TINY9)
    res = _send_rule(a, "carol", TINY10)
    verdict = res.get("status")
    detail = str(res)[:400]
    if verdict == "ok":
        mined, status = _mine_if_pending(a)
        if mined is not None:
            _relay(a, b)
        tx_hash = (res.get("data") or {}).get("tx_hash")
        st = a.rpc(f"gettxstatus {tx_hash}")["data"] if tx_hash else {}
        detail = f"mine={status} gettxstatus={st}"
        verdict = st.get("status", verdict)
    _log(f"LANE1SEL-Q3-INSTALL-BOUND installed_nodes=78 count=4 "
         f"next_text_nodes=7 would_reach=85 limit=80 "
         f"verdict={verdict} detail={detail}")
    assert verdict != "confirmed", "over-budget install confirmed"
    _arrival_whole(a, b, 600)
