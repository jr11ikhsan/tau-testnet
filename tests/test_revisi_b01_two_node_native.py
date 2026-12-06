"""Revisi B01 — the §8 composition on TWO independent engine sessions,
plus restart/replay and a harness reorg (draft §11, Stage-3 plan).

LEVEL OF THIS PROOF — read first, it is the whole point of this file.
The node path of draft §5 (payment worker pool, `_apply` /
`_apply_block`, holdings + clock sweep driver) is NOT implemented:
design-first, implementation follows approval. So nothing here steps
the node path, and nothing here claims it does. What is proven here:

* TWO ENGINE SESSIONS: two independent child processes (one
  `TauInterface` per text per session — stream typing is
  process-global, so texts never share a process) step the same §8
  composition scenarios; the action packets (o200–o207) are compared
  byte-for-byte. A third run is the RESTART: a fresh child process
  replays the same steps from the start and must produce the same
  packets.
* THE LEDGER: the engine packets are fed through the §5 apply model
  (`test_revisi_b01_streammap.Model`) — the same model that pins the
  composition numbers — to check the composed book: split 600/400,
  royalty 60/540, draws 120+120, refund 160, release 60, rent 100x4 +
  refund 300, conservation, and the o5 count (2 draws + 1 release = 3
  evaluations, 0 for refunds). Rule-made credits arrive whole: only
  the signed leg is ever royalty-stepped.
* THE QUEUE (Stage-3 extended): 200 identical Text W clock steps in
  one engine session all write the same packet, and the §9 budget
  arithmetic drains 200 due wakes of one text in 13 blocks
  (16 x 12 + 8).
* THE FREEZE (Stage-3 extended): the Text W draw packet is identical
  with and without a freeze — the text does not know o5. The freeze
  lives at apply level: the model with a block-all o5 refuses the draw
  and still lets the deadline refund through, with 0 o5 evaluations.
* THE REORG (harness level): the composition's carrier — the plain
  transfer Carol -> Alice 1,000, the arrival Text A would step on —
  is put in blocks through two instances of the repo's own reorg
  harness (`RetractableReorgTestCase`); the arrival block is reorged
  away and re-applied on a fresh node. Compared: balances, sequences,
  retractable-book root and consensus meta hash. The allowance holding
  itself is NOT node state yet (§5 unimplemented), so the harness
  compares the state that exists; the holding disappearing with its
  block is shown at apply-model level (a holding only exists if its
  arrival block is canonical), not as node state.

What is NOT proven here (remaining gaps, stated plainly): the node
path itself (Stage 1); the real clock-sweep execution of the 200-wake
queue (no sweep driver yet); release of a retractable, an approval
payout and a faucet grant to a route owner without evaluation, and the
route chain A -> B -> C evaluated only at route A — all need the §5
node path; the pre-activation install guard — likewise node-level.

Fresh tests, fresh scenarios — no rival test body is copied here. The
child-process shape and the scenario numbers follow our own
`test_revisi_b01_rules_native.py`; the reorg shape follows the repo's
own `test_retractable_reorg.py`.
"""

import json
import os
import subprocess
import sys

import pytest

from bls_keys import SK_ALICE, SK_CAROL, pubkey_hex
from chain_state import GENESIS_BALANCE
from revisi_b01_texts import TEXT_A, TEXT_R, TEXT_S, TEXT_W, TEXT_Y
from test_reorg_deep_chain import _signed_tx, _tx
from test_reserved_output_native import _child_env, requires_native
from test_retractable_reorg import RetractableReorgTestCase
from test_revisi_b01_rules_native import (
    ALICE,
    BOB,
    CAROL,
    DANA,
    REPO_ROOT,
    SENTINEL,
    T2_DEC,
    T9_DEC,
    T20_DEC,
    T25_NOV,
    T28_DEC,
    _num,
    _packet,
    _r_inputs,
    _rec,
    _step,
    _w_inputs,
)
from test_revisi_b01_streammap import (
    ALICE as M_ALICE,
    BOB as M_BOB,
    CAROL as M_CAROL,
    DANA as M_DANA,
    _composition_model,
    _hold,
    _pay,
    blocks_to_drain,
)

T16_DEC = 1797379200
T23_DEC = 1797984000
T23_DEC_PLUS_WEEK = 1798588800


def _action(packet):
    """An engine packet {200..207} -> a §5 apply-model action dict."""
    return {"amount": packet[200], "address": packet[201],
            "slot": packet[202], "reg0": packet[203], "reg1": packet[204],
            "wake": packet[205], "close": packet[206],
            "refuse": packet[207]}


def _addr(hexkey):
    return int(hexkey, 16)


# The apply model (`test_revisi_b01_streammap`) names accounts "carol" /
# "alice" / "dana" / "bob"; the engine packets carry the same actors as
# 384-bit addresses. Translate once, at the model boundary.
_NAME_BY_ADDR = {_addr(ALICE): M_ALICE, _addr(CAROL): M_CAROL,
                 _addr(DANA): M_DANA, _addr(BOB): M_BOB}


def _model_action(packet):
    """An engine packet -> a §5 apply-model action (address translated
    from the 384-bit pubkey int to the model's account name)."""
    act = _action(packet)
    act["address"] = _NAME_BY_ADDR[act["address"]]
    return act


# --- The §8 composition scenarios, per text ---------------------------------

def _s_scenarios():
    return [
        {"name": "send-1000", "inputs": _rec(
            {200: 5, 201: CAROL, 202: 1000, 231: CAROL, 233: ALICE,
             2: 5000, 5: T25_NOV})},
    ]


def _a_scenarios():
    return [
        {"name": "arrival-600", "inputs": _rec(
            {200: 1, 201: CAROL, 202: 600, 205: 1, 213: DANA,
             231: ALICE, 2: 600, 5: T25_NOV})},
    ]


def _w_scenarios():
    return [
        {"name": "created", "inputs": _w_inputs(
            T25_NOV, ALICE, 0, 400, 0, 0, cause=4)},
        {"name": "request-before-lock", "inputs": _w_inputs(
            T25_NOV, ALICE, 120, 400, 0, 0)},
        {"name": "request-2dec", "inputs": _w_inputs(
            T2_DEC, ALICE, 120, 400, 0, 0)},
        {"name": "request-same-week-again", "inputs": _w_inputs(
            T2_DEC, ALICE, 120, 400, 120, 1)},
        {"name": "request-next-week", "inputs": _w_inputs(
            T9_DEC, ALICE, 120, 400, 120, 1)},
        {"name": "request-by-other", "inputs": _w_inputs(
            T2_DEC, BOB, 120, 400, 0, 0)},
        {"name": "request-after-deadline", "inputs": _w_inputs(
            T20_DEC, ALICE, 120, 400, 120, 2)},
        {"name": "request-over-balance", "inputs": _w_inputs(
            T2_DEC, ALICE, 500, 400, 0, 0)},
        {"name": "clock-before-deadline", "inputs": _w_inputs(
            T2_DEC, ALICE, 0, 280, 120, 1, cause=3)},
        {"name": "clock-at-deadline", "inputs": _w_inputs(
            T20_DEC, ALICE, 0, 160, 120, 2, cause=3)},
        {"name": "clock-at-deadline-full", "inputs": _w_inputs(
            T20_DEC, ALICE, 0, 400, 120, 2, cause=3)},
        {"name": "send-cause-refuses", "inputs": _w_inputs(
            T2_DEC, ALICE, 120, 400, 0, 0, cause=5)},
    ]


def _r_scenarios():
    return [
        {"name": "created", "inputs": _r_inputs(
            T25_NOV, 700, 0, cause=4)},
        {"name": "clock-due-2dec", "inputs": _r_inputs(
            T2_DEC, 700, T2_DEC)},
        {"name": "clock-due-9dec", "inputs": _r_inputs(
            T9_DEC, 600, T9_DEC)},
        {"name": "clock-due-16dec", "inputs": _r_inputs(
            T16_DEC, 500, T16_DEC)},
        {"name": "clock-due-23dec", "inputs": _r_inputs(
            T23_DEC, 400, T23_DEC)},
        {"name": "clock-at-deadline", "inputs": _r_inputs(
            T28_DEC, 300, T23_DEC_PLUS_WEEK)},
        {"name": "request-refuses", "inputs": _r_inputs(
            T2_DEC, 700, T2_DEC, cause=2)},
    ]


def _y_scenarios():
    return [
        {"name": "created", "inputs": _rec(
            {200: 4, 201: CAROL, 202: 0, 205: 1, 213: DANA,
             231: ALICE, 2: 60, 5: T25_NOV})},
        {"name": "request-by-party", "inputs": _rec(
            {200: 2, 201: CAROL, 202: 60, 205: 1, 213: DANA,
             231: ALICE, 232: DANA, 2: 60, 5: T2_DEC})},
        {"name": "request-by-other", "inputs": _rec(
            {200: 2, 201: CAROL, 202: 60, 205: 1, 213: DANA,
             231: ALICE, 232: ALICE, 2: 60, 5: T2_DEC})},
        {"name": "clock-refuses", "inputs": _rec(
            {200: 3, 201: CAROL, 202: 0, 205: 1, 213: DANA,
             231: ALICE, 2: 60, 5: T2_DEC})},
    ]


def _run_session(tmp_path, tag):
    """One full composition session: one child process per text."""
    return {
        "S": _step(tmp_path, f"twonode_S_{tag}", TEXT_S, _s_scenarios()),
        "A": _step(tmp_path, f"twonode_A_{tag}", TEXT_A, _a_scenarios()),
        "W": _step(tmp_path, f"twonode_W_{tag}", TEXT_W, _w_scenarios()),
        "R": _step(tmp_path, f"twonode_R_{tag}", TEXT_R, _r_scenarios()),
        "Y": _step(tmp_path, f"twonode_Y_{tag}", TEXT_Y, _y_scenarios()),
    }


def _expected_packets():
    return {
        "S": {"send-1000": _packet(400, _addr(ALICE), 2)},
        "A": {"arrival-600": _packet(60, _addr(DANA), 3)},
        "W": {
            "created": _packet(0, _addr(CAROL), 0, wake=T20_DEC),
            "request-before-lock": _packet(
                0, _addr(CAROL), 0, wake=T20_DEC, refuse=1),
            "request-2dec": _packet(
                120, _addr(ALICE), 0, reg0=120, reg1=1, wake=T20_DEC),
            "request-same-week-again": _packet(
                0, _addr(CAROL), 0, reg0=120, reg1=1, wake=T20_DEC,
                refuse=1),
            "request-next-week": _packet(
                120, _addr(ALICE), 0, reg0=120, reg1=2, wake=T20_DEC),
            "request-by-other": _packet(
                0, _addr(CAROL), 0, wake=T20_DEC, refuse=1),
            "request-after-deadline": _packet(
                0, _addr(CAROL), 0, reg0=120, reg1=2, wake=T20_DEC,
                refuse=1),
            "request-over-balance": _packet(
                0, _addr(CAROL), 0, wake=T20_DEC, refuse=1),
            "clock-before-deadline": _packet(
                0, _addr(CAROL), 0, reg0=120, reg1=1, wake=T20_DEC),
            "clock-at-deadline": _packet(
                160, _addr(CAROL), 0, reg0=120, reg1=2, close=1),
            "clock-at-deadline-full": _packet(
                400, _addr(CAROL), 0, reg0=120, reg1=2, close=1),
            "send-cause-refuses": _packet(
                0, _addr(CAROL), 0, wake=T20_DEC, refuse=1),
        },
        "R": {
            "created": _packet(
                0, _addr(BOB), 0, reg1=T2_DEC, wake=T2_DEC),
            "clock-due-2dec": _packet(
                100, _addr(ALICE), 0, reg1=T9_DEC, wake=T9_DEC),
            "clock-due-9dec": _packet(
                100, _addr(ALICE), 0, reg1=T16_DEC, wake=T16_DEC),
            "clock-due-16dec": _packet(
                100, _addr(ALICE), 0, reg1=T23_DEC, wake=T23_DEC),
            "clock-due-23dec": _packet(
                100, _addr(ALICE), 0, reg1=T23_DEC_PLUS_WEEK,
                wake=T23_DEC_PLUS_WEEK),
            "clock-at-deadline": _packet(
                300, _addr(BOB), 0, reg1=T23_DEC_PLUS_WEEK, close=1),
            "request-refuses": _packet(
                0, _addr(BOB), 0, reg1=T2_DEC, wake=T2_DEC, refuse=1),
        },
        "Y": {
            "created": _packet(0, _addr(ALICE), 0),
            "request-by-party": _packet(60, _addr(DANA), 0, close=1),
            "request-by-other": _packet(0, _addr(ALICE), 0, refuse=1),
            "clock-refuses": _packet(0, _addr(ALICE), 0, refuse=1),
        },
    }


# --- The required test: two-node composition ----------------------------------

@requires_native
def test_revisi_b01_two_node_composition_native(tmp_path):
    """§11 gate test, at engine + harness level (NOT the node path).

    Two independent engine sessions step the §8 composition; a third
    session replays it from the start (restart). Every packet must be
    byte-identical across all three sessions and equal to the expected
    §8 packet. The packets are then applied through the §5 apply model
    to check the composed ledger, conservation and the o5 count.
    """
    expected = _expected_packets()
    first = _run_session(tmp_path, "a")
    second = _run_session(tmp_path, "b")
    replay = _run_session(tmp_path, "replay")

    # Two sessions agree, byte-for-byte, on every text and scenario;
    # the restart replay agrees too; all equal the §8 expectation.
    assert first == second, "session A != session B"
    assert first == replay, "restart replay != first session"
    assert first == expected, "engine packets != §8 expectation"

    # --- Ledger through the §5 apply model ----------------------------------
    m = _composition_model()
    assert m.free[M_CAROL] == 1000 and m.free[M_BOB] == 700

    # 1. Carol sends 1,000 naming slot 1 (Text S): hold 400 under slot 2
    #    for Alice; remainder 600 to Alice by the send default.
    s_hold = _model_action(first["S"]["send-1000"])
    s_hold["created_wake"] = first["W"]["created"][205]
    s_hold["deadline"] = T20_DEC
    assert m.apply_step(("slot", M_CAROL), s_hold, "send",
                        M_CAROL, M_CAROL) == "Ok"
    m.free[M_CAROL] -= 600
    m.free[M_ALICE] += 600
    assert m.free[M_CAROL] == 0 and m.free[M_ALICE] == 600

    # Arrival at Alice (Text A): hold 60 under slot 3 for Dana; 540 free.
    a_hold = _model_action(first["A"]["arrival-600"])
    a_hold["created_wake"] = first["Y"]["created"][205]
    assert m.apply_step(("slot", M_ALICE), a_hold, "arrival",
                        M_ALICE, M_CAROL) == "Ok"
    assert m.free[M_ALICE] == 540
    assert len(m.holdings) == 2
    allow_hid = next(k for k, h in m.holdings.items() if h["slot"] == 2)
    royal_hid = next(k for k, h in m.holdings.items() if h["slot"] == 3)
    assert m.holdings[allow_hid]["amount"] == 400
    assert m.holdings[allow_hid]["beneficiary"] == M_ALICE
    assert m.holdings[royal_hid]["amount"] == 60
    assert m.holdings[royal_hid]["beneficiary"] == M_DANA

    # 2-5. Refused draws change nothing (apply returns Refused); the two
    #    good draws pay 120 each, whole, to Alice — no second royalty.
    for name in ("request-before-lock", "request-same-week-again",
                 "request-by-other", "request-after-deadline",
                 "request-over-balance", "send-cause-refuses"):
        assert m.apply_step(("holding", allow_hid),
                            _model_action(first["W"][name]), "request",
                            M_CAROL, M_CAROL) == "Refused"
    assert m.holdings[allow_hid]["amount"] == 400
    assert m.free[M_ALICE] == 540
    assert m.apply_step(("holding", allow_hid),
                        _model_action(first["W"]["request-2dec"]), "request",
                        M_CAROL, M_CAROL) == "Ok"
    assert m.free[M_ALICE] == 660
    assert m.apply_step(("holding", allow_hid),
                        _model_action(first["W"]["request-next-week"]), "request",
                        M_CAROL, M_CAROL) == "Ok"
    assert m.free[M_ALICE] == 780
    assert m.holdings[allow_hid]["amount"] == 160
    assert m.o5_evaluations == 2, "one o5 ask per non-return draw"

    # 6. Deadline clock: close, refund 160 to Carol (origin), 0 o5 asks.
    before = m.o5_evaluations
    assert m.apply_step(("holding", allow_hid),
                        _model_action(first["W"]["clock-at-deadline"]), "clock",
                        M_CAROL, M_CAROL) == "Ok"
    assert allow_hid not in m.holdings
    assert m.free[M_CAROL] == 160
    assert m.o5_evaluations == before

    # 7. Dana releases the royalty holding: 60 to Dana, closes.
    assert m.apply_step(("holding", royal_hid),
                        _model_action(first["Y"]["request-by-party"]), "request",
                        M_ALICE, M_CAROL) == "Ok"
    assert m.free[M_DANA] == 60
    assert m.free[M_ALICE] == 780  # draws arrived whole: no royalty
    assert m.holdings == {}
    assert m.o5_evaluations == 3, "draws 2 + release 1, refund 0"

    # Conservation of the composition run (Bob's 700 untouched here).
    assert (m.free[M_CAROL] + m.free[M_ALICE] + m.free[M_DANA]
            + m.free[M_BOB] == 1700)

    # --- Rent, separate run, same sessions ----------------------------------
    r = _composition_model()
    fund = _hold(M_ALICE, 700, 4, wake=T2_DEC)
    assert r.apply_step(("slot", M_BOB), fund, "send", M_BOB, M_BOB) == "Ok"
    rent_hid = next(k for k, h in r.holdings.items() if h["slot"] == 4)
    for name in ("clock-due-2dec", "clock-due-9dec", "clock-due-16dec",
                 "clock-due-23dec"):
        assert r.apply_step(("holding", rent_hid),
                            _model_action(first["R"][name]), "clock",
                            M_BOB, M_BOB) == "Ok"
    assert r.free[M_ALICE] == 400  # each 100 arrives whole (rule-made)
    assert r.o5_evaluations == 4
    before = r.o5_evaluations
    assert r.apply_step(("holding", rent_hid),
                        _model_action(first["R"]["clock-at-deadline"]), "clock",
                        M_BOB, M_BOB) == "Ok"
    assert rent_hid not in r.holdings
    assert r.free[M_BOB] == 300
    assert r.o5_evaluations == before  # refund: 0 evaluations
    assert r.free[M_ALICE] + r.free[M_BOB] == 700


# --- File-based child runner (for the 200-step queue) ----------------------
# The shared `_step` passes scenarios through the SCENARIOS env var.
# 200 full §2 records as JSON exceed Linux MAX_ARG_STRLEN (128 KiB per
# env string): the child fails to spawn with
# `OSError: [Errno 7] Argument list too long` (CI run 47118391660 — a
# harness bug, not a design finding; the engine never started). This
# variant is the same child body, except scenarios travel via a file.

_CHILD_BODY_FILE = r'''
import json, os, sys, tempfile

SENTINEL = "REVISI_B01_RESULT "

def emit(obj):
    print("\n" + SENTINEL + json.dumps(obj))
    sys.stdout.flush()
    os._exit(0)

import tau_native

spec = tempfile.NamedTemporaryFile("w", suffix=".tau", delete=False)
spec.write(os.environ["RULE_TEXT"] + "\n")
spec.close()
try:
    iface = tau_native.TauInterface(spec.name)
except Exception as exc:
    emit({"error": "interface: " + repr(exc)})

with open(os.environ["SCENARIOS_FILE"]) as fh:
    scenarios = json.load(fh)
out = {"path": "bare", "steps": []}
try:
    for sc in scenarios:
        res = iface.communicate_multi(input_stream_values=sc["inputs"])
        out["steps"].append({
            "name": sc["name"],
            "outputs": {str(k): str(v) for k, v in (res or {}).items()},
        })
except Exception as exc:
    emit({"error": "step: " + repr(exc), "partial": out})
emit(out)
'''


def _step_file(tmp_path, name, rule_text, scenarios):
    """Like `_step`, but scenarios travel via a file (see above)."""
    script = tmp_path / (name + ".py")
    script.write_text(_CHILD_BODY_FILE)
    data = tmp_path / (name + ".json")
    data.write_text(json.dumps(scenarios))
    env = _child_env()
    env["RULE_TEXT"] = rule_text
    env["SCENARIOS_FILE"] = str(data)
    env["TAU_ENV"] = "test"
    env["TAU_FORCE_TEST"] = "0"
    proc = subprocess.run(
        [sys.executable, str(script)],
        capture_output=True, text=True, env=env, cwd=REPO_ROOT, timeout=600,
    )
    for line in proc.stdout.splitlines():
        if line.startswith(SENTINEL):
            out = json.loads(line[len(SENTINEL):])
            assert "error" not in out, out
            got = {}
            for step in out["steps"]:
                packet = {}
                for idx in range(200, 208):
                    raw = step["outputs"].get(
                        idx, step["outputs"].get(str(idx)))
                    assert raw is not None, (
                        step["name"], f"o{idx} missing", step["outputs"])
                    packet[idx] = _num(raw)
                got[step["name"]] = packet
            return got
    pytest.fail(
        f"child {name} produced no result (rc={proc.returncode})\n"
        f"--- stdout ---\n{proc.stdout[-3000:]}\n"
        f"--- stderr ---\n{proc.stderr[-3000:]}"
    )


# --- Stage-3 extended: the 200-wake queue ------------------------------------

@requires_native
def test_revisi_b01_two_node_queue_200_wakes_native(tmp_path):
    """200 due Text W holdings, stepped in one engine session.

    Every clock step writes the same refund packet (160, close) — the
    step is deterministic at queue scale. The drain arithmetic (13
    blocks: 16 wakes x 12 + 8) is pinned by the mock test below; the
    sweep driver that would execute it in the node does not exist yet.
    Scenarios travel via a file (`_step_file`): the env-var runner
    cannot spawn a child with 200 full records (Errno 7, run
    47118391660).
    """
    scenarios = [
        {"name": f"w-clock-{n:03d}", "inputs": _w_inputs(
            T20_DEC, ALICE, 0, 160, 120, 2, cause=3)}
        for n in range(200)
    ]
    got = _step_file(tmp_path, "twonode_W_queue200", TEXT_W, scenarios)
    assert len(got) == 200
    expected = _packet(160, _addr(CAROL), 0, reg0=120, reg1=2, close=1)
    assert set(map(tuple, (tuple(sorted(p.items())) for p in got.values()))) == {
        tuple(sorted(expected.items()))}, "not all 200 clock packets equal"


def test_queue_200_drains_in_13_blocks():
    """§9 budget arithmetic at queue scale (mock): 200 due wakes of one
    text clear in 13 blocks — 16 wakes per block for 12 blocks, then 8.
    With 200 distinct texts the text cap binds instead: 20 blocks."""
    assert blocks_to_drain([(w, w, "tW") for w in range(200)]) == 13
    assert blocks_to_drain([(w, w, f"t{w}") for w in range(200)]) == 20
    schedule = [16] * 12 + [8]
    assert sum(schedule) == 200 and len(schedule) == 13


# --- Stage-3 extended: freeze after grant -------------------------------------

@requires_native
def test_revisi_b01_two_node_freeze_after_grant_native(tmp_path):
    """A freeze after the grant, at engine + apply level.

    The Text W draw packet is identical in both sessions — the text
    does not know o5, so a freeze cannot change what it writes. The
    freeze is emergent at apply: with a block-all o5 the model refuses
    the draw (holding untouched, 0 o5 evaluations counted for the
    refused leg) and the deadline refund still closes the holding and
    returns the whole 400 to Carol, never asked of o5.
    """
    scenarios = [
        {"name": "request-2dec", "inputs": _w_inputs(
            T2_DEC, ALICE, 120, 400, 0, 0)},
        {"name": "clock-at-deadline-full", "inputs": _w_inputs(
            T20_DEC, ALICE, 0, 400, 120, 2, cause=3)},
    ]
    first = _step(tmp_path, "twonode_W_freeze_a", TEXT_W, scenarios)
    second = _step(tmp_path, "twonode_W_freeze_b", TEXT_W, scenarios)
    assert first == second
    assert first["request-2dec"] == _packet(
        120, _addr(ALICE), 0, reg0=120, reg1=1, wake=T20_DEC)
    assert first["clock-at-deadline-full"] == _packet(
        400, _addr(CAROL), 0, reg0=120, reg1=2, close=1)

    m = _composition_model()
    m.o5_block_all.add(M_CAROL)
    assert m.apply_step(("slot", M_CAROL),
                        _hold(M_ALICE, 400, 2, wake=T20_DEC,
                              deadline=T20_DEC),
                        "send", M_CAROL, M_CAROL) == "Ok"
    hid = next(k for k, h in m.holdings.items() if h["slot"] == 2)
    assert m.free[M_CAROL] == 600  # 1,000 - 400 held
    assert m.apply_step(("holding", hid),
                        _model_action(first["request-2dec"]), "request",
                        M_CAROL, M_CAROL) == "Refused"
    assert m.holdings[hid]["amount"] == 400
    assert m.o5_evaluations == 0
    assert m.apply_step(("holding", hid),
                        _model_action(first["clock-at-deadline-full"]), "clock",
                        M_CAROL, M_CAROL) == "Ok"
    assert hid not in m.holdings
    assert m.free[M_CAROL] == 1000
    assert m.o5_evaluations == 0


# --- Stage-3 extended: route chain, rule-made credits arrive whole -----------

def test_revisi_b01_route_chain_rule_made_credits_arrive_whole():
    """Only the signed leg is ever royalty-stepped (mock, apply model).

    Carol -> Alice 1,000 is the one signed leg: Text S holds 400, Text A
    holds 60 of the 600 remainder. Everything after that is a rule-made
    credit — allowance draws 120 x 2, rent 100 x 4, royalty release 60 —
    and each arrives whole at its recipient, with no second Text A step
    and no second slot-3 holding. Final ledger conserves 1,700; o5 asks
    are 7 (2 draws + 4 rent pays + 1 release), refunds add 0.
    """
    m = _composition_model()
    assert m.apply_step(("slot", M_CAROL),
                        _hold(M_ALICE, 400, 2, wake=T20_DEC,
                              deadline=T20_DEC),
                        "send", M_CAROL, M_CAROL) == "Ok"
    m.free[M_CAROL] -= 600
    m.free[M_ALICE] += 600
    assert m.apply_step(("slot", M_ALICE),
                        _hold(M_DANA, 60, 3, wake=0), "arrival",
                        M_ALICE, M_CAROL) == "Ok"
    assert m.free[M_ALICE] == 540
    allow_hid = next(k for k, h in m.holdings.items() if h["slot"] == 2)
    assert sum(1 for h in m.holdings.values()
               if h["slot"] == 3) == 1

    # Allowance draws: 120 whole each; still exactly one royalty holding.
    assert m.apply_step(("holding", allow_hid),
                        _pay(M_ALICE, 120, reg0=120, reg1=1), "request",
                        M_CAROL, M_CAROL) == "Ok"
    assert m.apply_step(("holding", allow_hid),
                        _pay(M_ALICE, 120, reg0=120, reg1=2), "request",
                        M_CAROL, M_CAROL) == "Ok"
    assert m.free[M_ALICE] == 780
    assert sum(1 for h in m.holdings.values()
               if h["slot"] == 3) == 1

    # Rent: Bob funds 700; four 100 pays arrive whole at Alice.
    assert m.apply_step(("slot", M_BOB),
                        _hold(M_ALICE, 700, 4, wake=T2_DEC), "send",
                        M_BOB, M_BOB) == "Ok"
    rent_hid = next(k for k, h in m.holdings.items() if h["slot"] == 4)
    for _ in range(4):
        assert m.apply_step(("holding", rent_hid),
                            _pay(M_ALICE, 100), "clock",
                            M_BOB, M_BOB) == "Ok"
    assert m.free[M_ALICE] == 1180
    assert sum(1 for h in m.holdings.values()
               if h["slot"] == 3) == 1

    # Royalty release: 60 whole to Dana; the slot-3 holding closes.
    royal_hid = next(k for k, h in m.holdings.items() if h["slot"] == 3)
    assert m.apply_step(("holding", royal_hid),
                        {"amount": 60, "address": M_DANA, "slot": 0,
                         "reg0": 0, "reg1": 0, "wake": 0,
                         "close": 1, "refuse": 0},
                        "request", M_ALICE, M_CAROL) == "Ok"
    assert m.free[M_DANA] == 60
    assert m.o5_evaluations == 7

    # Refunds: allowance 160 to Carol, rent 300 to Bob — 0 further asks.
    assert m.apply_step(("holding", allow_hid),
                        {"amount": 160, "address": M_CAROL, "slot": 0,
                         "reg0": 120, "reg1": 2, "wake": 0,
                         "close": 1, "refuse": 0},
                        "clock", M_CAROL, M_CAROL) == "Ok"
    assert m.apply_step(("holding", rent_hid),
                        {"amount": 300, "address": M_BOB, "slot": 0,
                         "reg0": 0, "reg1": 0, "wake": 0,
                         "close": 1, "refuse": 0},
                        "clock", M_BOB, M_BOB) == "Ok"
    assert m.holdings == {}
    assert m.o5_evaluations == 7
    assert (m.free[M_CAROL] + m.free[M_ALICE] + m.free[M_DANA]
            + m.free[M_BOB] == 1700)
    assert m.free == {M_CAROL: 160, M_ALICE: 1180, M_DANA: 60, M_BOB: 300}


# --- Reorg at harness level ----------------------------------------------------

CAROL_HEX = pubkey_hex(SK_CAROL)
ALICE_HEX = pubkey_hex(SK_ALICE)


class TestCompositionArrivalBlockReorg(RetractableReorgTestCase):
    """The composition's carrier through a reorg (repo harness, mock).

    The plain transfer Carol -> Alice 1,000 is the arrival Text A would
    step on. It rides in fork A's arrival block; fork B (longer, no
    arrival) wins. What is compared is the state that exists today —
    balances, sequences, retractable-book root, consensus meta hash —
    on the reorged node, after a restart, and on a fresh node that only
    ever followed the winner. Re-applying the arrival block on a fresh
    node reproduces the exact pre-reorg state. The allowance holding
    itself is not node state yet (§5 unimplemented): at apply-model
    level it exists only while its arrival block is canonical.
    """

    def build(self):
        funding = _tx(ALICE_HEX, 0, [[ALICE_HEX, CAROL_HEX, "1000"]])
        arrival = _signed_tx(SK_CAROL, 0,
                             [[CAROL_HEX, ALICE_HEX, "1000"]])
        common = self.blocks(self.genesis_hash, [(1, [funding])])
        fork_a = self.blocks(common[-1], [(2, [arrival]), (3, [])])
        fork_b = self.blocks(common[-1],
                             [(2, []), (3, []), (4, [])])
        return common, fork_a, fork_b, arrival

    def test_arrival_block_reorg_returns_sender_whole(self):
        common, fork_a, fork_b, _ = self.build()
        self.adopt(common + fork_a)
        before = self.state()
        assert before["balances"][ALICE_HEX] == GENESIS_BALANCE
        assert CAROL_HEX not in before["balances"]  # Carol spent all 1,000
        assert before["sequences"] == {ALICE_HEX: 1, CAROL_HEX: 1}
        assert before["escrow"] == 0

        self.reorg_to(fork_b)

        after = self.state()
        assert after["balances"][CAROL_HEX] == 1000
        assert after["balances"][ALICE_HEX] == GENESIS_BALANCE - 1000
        assert after["sequences"] == {ALICE_HEX: 1}
        assert after["escrow"] == 0
        assert after["open"] == {}
        assert after["root"] == before["root"]  # empty book, both sides

    def test_restart_equals_a_node_that_followed_the_winner(self):
        common, fork_a, fork_b, _ = self.build()
        self.adopt(common + fork_a)
        self.reorg_to(fork_b)
        after = self.state()

        self.restart()
        assert self.state() == after

        self.fresh_node()
        self.adopt(common + fork_b)
        assert self.state() == after

    def test_reapplying_arrival_block_reproduces_pre_reorg_state(self):
        common, fork_a, fork_b, _ = self.build()
        self.adopt(common + fork_a)
        before = self.state()
        self.reorg_to(fork_b)
        assert self.state() != before

        self.fresh_node()
        self.adopt(common + fork_a)
        assert self.state() == before
