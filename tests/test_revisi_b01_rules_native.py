"""Revisi B01 — the five rule texts stepped on the REAL Tau engine
(pin 6ea436e8, via the docker image's native module).

Each text runs in its own child process with a bare TauInterface whose
whole spec is the text itself (one `always` unit): the engine types
streams process-wide, so texts never share a process. The child steps the
§8 composition scenarios with `communicate_multi` and returns the exact
action packet (o200–o207) per scenario; the parent asserts every field.

This proves the TEXTS on the real engine: that they build, that they
read the record at the declared widths, and that they write the action
the composition needs. It does NOT prove the node path (§5 apply,
sweep, two-node runs) — that path is not implemented (design-first) and
is a Stage-1 test (draft §11, open gap 1).

A second test attempts the `valid` / `realizable` install-check lists
(draft §8) through the tau CLI when the image carries the executable.
It is probe-gated: if the CLI is absent or does not answer a trivially
true and a trivially false probe differently, the test SKIPS with a named
reason instead of failing — the lists then remain open gap 2, executed
inside the install check at registration.

Fresh texts, fresh scenarios — no rival test body is copied here. The
child-process shape follows the repo's own native suites
(`test_reserved_output_native._child_env`), not any rival.
"""

import glob
import json
import os
import shutil
import subprocess
import sys

import pytest

from bls_keys import SK_ALICE, SK_BOB, SK_CAROL, SK_MALLORY, pubkey_hex
from revisi_b01_texts import TEXT_A, TEXT_R, TEXT_S, TEXT_W, TEXT_Y
from test_reserved_output_native import _child_env, requires_native
from test_revisi_b01_streammap import build_record

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SENTINEL = "REVISI_B01_RESULT "

# Actors of the §8 composition. Dana (artist) uses SK_MALLORY's key —
# a test key, not a person; the draft names the role, the test the key.
CAROL = pubkey_hex(SK_CAROL)
ALICE = pubkey_hex(SK_ALICE)
BOB = pubkey_hex(SK_BOB)
DANA = pubkey_hex(SK_MALLORY)

T25_NOV = 1795564800
T1_DEC = 1796083200
T2_DEC = 1796169600
T9_DEC = 1796774400
T20_DEC = 1797724800
T28_DEC = 1798416000
WEEK = 604800


def _num(value):
    """An engine output string -> int, whatever its spelling."""
    if isinstance(value, int):
        return value
    s = str(value).strip()
    if s.startswith("#x"):
        return int(s[2:], 16)
    if s.startswith("0x"):
        return int(s, 16)
    if len(s) == 96 and all(c in "0123456789abcdefABCDEF" for c in s):
        return int(s, 16)
    return int(s, 10)


_CHILD_BODY = r'''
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

scenarios = json.loads(os.environ["SCENARIOS"])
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


def _run_child(tmp_path, name, rule_text, scenarios):
    script = tmp_path / (name + ".py")
    script.write_text(_CHILD_BODY)
    env = _child_env()
    env["RULE_TEXT"] = rule_text
    env["SCENARIOS"] = json.dumps(scenarios)
    env["TAU_ENV"] = "test"
    env["TAU_FORCE_TEST"] = "0"
    proc = subprocess.run(
        [sys.executable, str(script)],
        capture_output=True, text=True, env=env, cwd=REPO_ROOT, timeout=600,
    )
    for line in proc.stdout.splitlines():
        if line.startswith(SENTINEL):
            return json.loads(line[len(SENTINEL):])
    pytest.fail(
        f"child {name} produced no result (rc={proc.returncode})\n"
        f"--- stdout ---\n{proc.stdout[-3000:]}\n"
        f"--- stderr ---\n{proc.stderr[-3000:]}"
    )


def _step(tmp_path, name, rule_text, scenarios):
    """Run scenarios; return {name: {o200..o207 as ints}}."""
    out = _run_child(tmp_path, name, rule_text, scenarios)
    assert "error" not in out, out
    got = {}
    for step in out["steps"]:
        packet = {}
        for idx in range(200, 208):
            raw = step["outputs"].get(idx, step["outputs"].get(str(idx)))
            assert raw is not None, (step["name"], f"o{idx} missing",
                                     step["outputs"])
            packet[idx] = _num(raw)
        got[step["name"]] = packet
    return got


def _packet(amount=0, address=0, slot=0, reg0=0, reg1=0, wake=0,
            close=0, refuse=0):
    return {200: amount, 201: address, 202: slot, 203: reg0, 204: reg1,
            205: wake, 206: close, 207: refuse}


def _addr(hexkey):
    return int(hexkey, 16)


def _rec(values):
    """build_record with values stringified the way the engine takes
    them (decimal for bv[8..64], 96-hex for bv[384]). `values` maps
    stream index (int) -> value."""
    rec = build_record()
    for idx, val in values.items():
        rec[idx] = val if isinstance(val, str) else str(val)
    return rec


# --- Text S -------------------------------------------------------------------

@requires_native
def test_send_split_text(tmp_path):
    scenarios = [
        {"name": "send-1000", "inputs": _rec(
            {200: 5, 201: CAROL, 202: 1000, 231: CAROL, 233: ALICE,
               2: 5000, 5: T25_NOV})},
        {"name": "send-999", "inputs": _rec(
            {200: 5, 201: CAROL, 202: 999, 231: CAROL, 233: ALICE,
               2: 5000, 5: T25_NOV})},
        {"name": "send-4-holds-nothing", "inputs": _rec(
            {200: 5, 201: CAROL, 202: 4, 231: CAROL, 233: ALICE,
               2: 5000, 5: T25_NOV})},
        {"name": "arrival-cause-is-noop", "inputs": _rec(
            {200: 1, 201: CAROL, 202: 1000, 231: CAROL, 233: ALICE,
               2: 5000, 5: T25_NOV})},
    ]
    got = _step(tmp_path, "revisi_b01_S", TEXT_S, scenarios)
    assert got["send-1000"] == _packet(400, _addr(ALICE), 2)
    assert got["send-999"] == _packet(398, _addr(ALICE), 2)
    assert got["send-4-holds-nothing"] == _packet(0, _addr(ALICE), 2)
    assert got["arrival-cause-is-noop"] == _packet(0, _addr(CAROL), 0)


# --- Text A -------------------------------------------------------------------

@requires_native
def test_arrival_royalty_text(tmp_path):
    scenarios = [
        {"name": "arrival-600", "inputs": _rec(
            {200: 1, 201: CAROL, 202: 600, 205: 1, 213: DANA,
               231: ALICE, 2: 600, 5: T25_NOV})},
        {"name": "arrival-5-holds-nothing", "inputs": _rec(
            {200: 1, 201: CAROL, 202: 5, 205: 1, 213: DANA,
               231: ALICE, 2: 5, 5: T25_NOV})},
        {"name": "arrival-no-condition", "inputs": _rec(
            {200: 1, 201: CAROL, 202: 600, 205: 0, 213: DANA,
               231: ALICE, 2: 600, 5: T25_NOV})},
        {"name": "send-cause-is-noop", "inputs": _rec(
            {200: 5, 201: CAROL, 202: 600, 205: 1, 213: DANA,
               231: ALICE, 2: 600, 5: T25_NOV})},
    ]
    got = _step(tmp_path, "revisi_b01_A", TEXT_A, scenarios)
    assert got["arrival-600"] == _packet(60, _addr(DANA), 3)
    assert got["arrival-5-holds-nothing"] == _packet(0, _addr(DANA), 3)
    assert got["arrival-no-condition"] == _packet(0, _addr(ALICE), 0)
    assert got["send-cause-is-noop"] == _packet(0, _addr(ALICE), 0)


# --- Text W -------------------------------------------------------------------

def _w_inputs(now, asker, amount, balance, drawn, period_idx, cause=2):
    return _rec({
        200: cause, 201: CAROL, 202: amount, 205: 3,
        210: 120, 211: WEEK, 212: drawn, 213: ALICE,
        216: T20_DEC, 221: T1_DEC, 229: T25_NOV, 230: period_idx,
        231: CAROL, 232: asker, 233: ALICE, 2: balance, 5: now})


@requires_native
def test_allowance_text(tmp_path):
    scenarios = [
        {"name": "created", "inputs": _w_inputs(
            T25_NOV, ALICE, 0, 400, 0, 0, cause=4)},
        {"name": "request-before-lock", "inputs": _w_inputs(
            T25_NOV, ALICE, 120, 400, 0, 0)},
        {"name": "request-2dec", "inputs": _w_inputs(
            T2_DEC, ALICE, 120, 400, 0, 0)},
        {"name": "request-same-week-again", "inputs": _w_inputs(
            T2_DEC, ALICE, 120, 400, 120, 1)},
        {"name": "request-same-week-one-more", "inputs": _w_inputs(
            T2_DEC, ALICE, 1, 400, 120, 1)},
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
        {"name": "send-cause-refuses", "inputs": _w_inputs(
            T2_DEC, ALICE, 120, 400, 0, 0, cause=5)},
    ]
    got = _step(tmp_path, "revisi_b01_W", TEXT_W, scenarios)
    assert got["created"] == _packet(0, _addr(CAROL), 0, wake=T20_DEC)
    assert got["request-before-lock"] == _packet(
        0, _addr(CAROL), 0, reg0=0, reg1=0, wake=T20_DEC, refuse=1)
    assert got["request-2dec"] == _packet(
        120, _addr(ALICE), 0, reg0=120, reg1=1, wake=T20_DEC)
    assert got["request-same-week-again"] == _packet(
        0, _addr(CAROL), 0, reg0=120, reg1=1, wake=T20_DEC, refuse=1)
    assert got["request-same-week-one-more"] == _packet(
        0, _addr(CAROL), 0, reg0=120, reg1=1, wake=T20_DEC, refuse=1)
    assert got["request-next-week"] == _packet(
        120, _addr(ALICE), 0, reg0=120, reg1=2, wake=T20_DEC)
    assert got["request-by-other"] == _packet(
        0, _addr(CAROL), 0, reg0=0, reg1=0, wake=T20_DEC, refuse=1)
    assert got["request-after-deadline"] == _packet(
        0, _addr(CAROL), 0, reg0=120, reg1=2, wake=T20_DEC, refuse=1)
    assert got["request-over-balance"] == _packet(
        0, _addr(CAROL), 0, reg0=0, reg1=0, wake=T20_DEC, refuse=1)
    assert got["clock-before-deadline"] == _packet(
        0, _addr(CAROL), 0, reg0=120, reg1=1, wake=T20_DEC)
    assert got["clock-at-deadline"] == _packet(
        160, _addr(CAROL), 0, reg0=120, reg1=2, close=1)
    assert got["send-cause-refuses"] == _packet(
        0, _addr(CAROL), 0, reg0=0, reg1=0, wake=T20_DEC, refuse=1)


# --- Text R -------------------------------------------------------------------

def _r_inputs(now, balance, due, cause=3):
    return _rec({
        200: cause, 201: BOB, 202: 0, 205: 2,
        210: 100, 211: WEEK, 213: ALICE,
        216: T28_DEC, 229: T25_NOV, 230: due,
        231: BOB, 2: balance, 5: now})


@requires_native
def test_rent_text(tmp_path):
    scenarios = [
        {"name": "created", "inputs": _r_inputs(
            T25_NOV, 700, 0, cause=4)},
        {"name": "clock-due-funded", "inputs": _r_inputs(
            T2_DEC, 700, T2_DEC)},
        {"name": "clock-due-short", "inputs": _r_inputs(
            T2_DEC, 50, T2_DEC)},
        {"name": "clock-early", "inputs": _r_inputs(
            1796000000, 700, T2_DEC)},
        {"name": "clock-at-deadline", "inputs": _r_inputs(
            T28_DEC, 300, 1797984000)},
        {"name": "request-refuses", "inputs": _r_inputs(
            T2_DEC, 700, T2_DEC, cause=2)},
    ]
    got = _step(tmp_path, "revisi_b01_R", TEXT_R, scenarios)
    assert got["created"] == _packet(
        0, _addr(BOB), 0, reg1=T2_DEC, wake=T2_DEC)
    assert got["clock-due-funded"] == _packet(
        100, _addr(ALICE), 0, reg1=T9_DEC, wake=T9_DEC)
    assert got["clock-due-short"] == _packet(
        0, _addr(BOB), 0, reg1=T9_DEC, wake=T9_DEC)
    assert got["clock-early"] == _packet(
        0, _addr(BOB), 0, reg1=T2_DEC, wake=T2_DEC)
    assert got["clock-at-deadline"] == _packet(
        300, _addr(BOB), 0, reg1=1797984000, close=1)
    assert got["request-refuses"] == _packet(
        0, _addr(BOB), 0, reg1=T2_DEC, wake=T2_DEC, refuse=1)


# --- Text Y -------------------------------------------------------------------

@requires_native
def test_royalty_release_text(tmp_path):
    scenarios = [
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
    got = _step(tmp_path, "revisi_b01_Y", TEXT_Y, scenarios)
    assert got["created"] == _packet(0, _addr(ALICE), 0)
    assert got["request-by-party"] == _packet(
        60, _addr(DANA), 0, close=1)
    assert got["request-by-other"] == _packet(
        0, _addr(ALICE), 0, refuse=1)
    assert got["clock-refuses"] == _packet(
        0, _addr(ALICE), 0, refuse=1)


# --- tau CLI: valid / realizable (probe-gated) ---------------------------------

def _find_tau_cli():
    candidates = []
    found = shutil.which("tau")
    if found:
        candidates.append(found)
    for path in glob.glob("/app/tau-lang/build-Release/**/tau",
                          recursive=True):
        if os.path.isfile(path) and os.access(path, os.X_OK):
            candidates.append(path)
    return candidates


def _cli_answer(cli, formula):
    """The `%1:` line of `tau -b false -e <formula>`, or None."""
    try:
        proc = subprocess.run(
            [cli, "-b", "false", "-e", formula],
            capture_output=True, text=True, timeout=300)
    except Exception:
        return None
    if proc.returncode != 0:
        return None
    for line in proc.stdout.splitlines():
        if line.startswith("%1:"):
            return line[len("%1:"):].strip()
    return None


@requires_native
def test_install_check_lists_via_tau_cli(tmp_path):
    """Run `realizable` + the full §8 `valid` lists (all 25 statements)
    on the pinned-engine CLI. Probe-gated: the CLI must answer a
    trivially true and a trivially false probe differently, or this
    test skips (open gap 2) instead of failing. Run 47014911305 answered
    the first 13 checks 11/13: A2 and W1 came back F, which exposed
    under-gated hypotheses in the draft — fixed in §8 (A2 carries the
    `i205 >= 1` gate; W1/W2 carry the node invariant `i212 <= i210`;
    R1/R3/R5 carry their branch exclusions). This run checks the fixed
    lists in full, including the four disjunctive statements (S4/S5/A4/A5,
    `||` as used in test_rule_fragment_native.py).
    """
    clis = _find_tau_cli()
    if not clis:
        pytest.skip("tau CLI not present in this image")
    cli = clis[0]
    true_probe = ("valid always ( (o200[t]:bv[24] = { #x000000 }:bv[24]) -> "
                  "(o200[t]:bv[24] = { #x000000 }:bv[24]) ).")
    false_probe = ("valid always ( (o200[t]:bv[24] = { #x000000 }:bv[24]) -> "
                   "(o200[t]:bv[24] = { #x000001 }:bv[24]) ).")
    true_ans = _cli_answer(cli, true_probe)
    false_ans = _cli_answer(cli, false_probe)
    if true_ans is None or false_ans is None or true_ans == false_ans:
        pytest.skip(
            f"tau CLI did not answer probes distinctly "
            f"(true={true_ans!r} false={false_ans!r})")

    def body(text):
        assert text.startswith("always ( ") and text.endswith(" ).")
        return text[len("always ( "):-len(" ).")]

    def valid(text, hyp, conc):
        return (f"valid always ( ({body(text)}) -> "
                f"(({hyp}) -> ({conc})) ).")

    checks = []
    for text in (TEXT_S, TEXT_A, TEXT_W, TEXT_R, TEXT_Y):
        checks.append(("realizable-" + text[:12],
                       f"realizable always ( {body(text)} )."))
    checks += [
        ("S1", valid(TEXT_S, "{ 1 }:bv[8] = { 1 }:bv[8]",
                     "o200[t]:bv[24] <= i202[t]:bv[24]")),
        ("S2", valid(TEXT_S,
                     "(i200[t]:bv[8] = { 5 }:bv[8]) && "
                     "(i202[t]:bv[24] < { 8388608 }:bv[24])",
                     "(o200[t]:bv[24] * { 5 }:bv[24] <= i202[t]:bv[24] * "
                     "{ 2 }:bv[24]) && ((i202[t]:bv[24] * { 2 }:bv[24] - "
                     "o200[t]:bv[24] * { 5 }:bv[24]) < { 10 }:bv[24])")),
        ("S2b", valid(TEXT_S, "i200[t]:bv[8] = { 5 }:bv[8]",
                      "o200[t]:bv[24] <= i202[t]:bv[24]")),
        ("S3", valid(TEXT_S, "i200[t]:bv[8] != { 5 }:bv[8]",
                     "o200[t]:bv[24] = { 0 }:bv[24]")),
        ("S4", valid(TEXT_S, "{ 1 }:bv[8] = { 1 }:bv[8]",
                     "(o202[t]:bv[16] = { 0 }:bv[16]) || "
                     "(o202[t]:bv[16] = { 2 }:bv[16])")),
        ("S5", valid(TEXT_S, "{ 1 }:bv[8] = { 1 }:bv[8]",
                     "(o201[t]:bv[384] = i233[t]:bv[384]) || "
                     "(o201[t]:bv[384] = i231[t]:bv[384])")),
        ("A1", valid(TEXT_A, "i200[t]:bv[8] = { 1 }:bv[8]",
                     "o200[t]:bv[24] <= i202[t]:bv[24]")),
        ("A2", valid(TEXT_A,
                     "(i200[t]:bv[8] = { 1 }:bv[8]) && "
                     "(i205[t]:bv[8] >= { 1 }:bv[8]) && "
                     "(i202[t]:bv[24] < { 8388608 }:bv[24])",
                     "(o200[t]:bv[24] * { 10 }:bv[24] <= i202[t]:bv[24]) && "
                     "((i202[t]:bv[24] - o200[t]:bv[24] * { 10 }:bv[24]) "
                     "< { 10 }:bv[24])")),
        ("A2b", valid(TEXT_A, "i200[t]:bv[8] = { 1 }:bv[8]",
                      "o200[t]:bv[24] <= i202[t]:bv[24]")),
        ("A3", valid(TEXT_A, "i200[t]:bv[8] != { 1 }:bv[8]",
                     "o200[t]:bv[24] = { 0 }:bv[24]")),
        ("A4", valid(TEXT_A, "{ 1 }:bv[8] = { 1 }:bv[8]",
                     "(o202[t]:bv[16] = { 0 }:bv[16]) || "
                     "(o202[t]:bv[16] = { 3 }:bv[16])")),
        ("A5", valid(TEXT_A, "{ 1 }:bv[8] = { 1 }:bv[8]",
                     "(o201[t]:bv[384] = i213[t]:bv[384]) || "
                     "(o201[t]:bv[384] = i231[t]:bv[384])")),
        ("W1", valid(TEXT_W,
                     "(i200[t]:bv[8] = { 2 }:bv[8]) && "
                     "(o200[t]:bv[24] > { 0 }:bv[24]) && "
                     "(i212[t]:bv[24] <= i210[t]:bv[24])",
                     "o200[t]:bv[24] <= i210[t]:bv[24]")),
        ("W2", valid(TEXT_W,
                     "(i200[t]:bv[8] = { 2 }:bv[8]) && "
                     "(o200[t]:bv[24] > { 0 }:bv[24]) && "
                     "(o204[t]:bv[64] = i230[t]:bv[64]) && "
                     "(i212[t]:bv[24] <= i210[t]:bv[24])",
                     "(o203[t]:bv[24] <= i210[t]:bv[24]) && "
                     "((o203[t]:bv[24] - i212[t]:bv[24]) = "
                     "o200[t]:bv[24]) && "
                     "(o203[t]:bv[24] >= i212[t]:bv[24])")),
        ("W3", valid(TEXT_W,
                     "(i200[t]:bv[8] = { 2 }:bv[8]) && "
                     "(o200[t]:bv[24] > { 0 }:bv[24])",
                     "(i232[t]:bv[384] = i213[t]:bv[384]) && "
                     "(o201[t]:bv[384] = i213[t]:bv[384])")),
        ("W4", valid(TEXT_W,
                     "(i200[t]:bv[8] = { 2 }:bv[8]) && "
                     "(o200[t]:bv[24] > { 0 }:bv[24])",
                     "(i5[t]:bv[64] >= i221[t]:bv[64]) && "
                     "(i5[t]:bv[64] < i216[t]:bv[64])")),
        ("W5", valid(TEXT_W,
                     "(i200[t]:bv[8] = { 3 }:bv[8]) && "
                     "(i5[t]:bv[64] >= i216[t]:bv[64])",
                     "(o200[t]:bv[24] = i2[t]:bv[24]) && "
                     "(o201[t]:bv[384] = i201[t]:bv[384]) && "
                     "(o206[t]:bv[8] = { 1 }:bv[8])")),
        ("W6", valid(TEXT_W,
                     "(i200[t]:bv[8] != { 2 }:bv[8]) && "
                     "(i200[t]:bv[8] != { 3 }:bv[8]) && "
                     "(i200[t]:bv[8] != { 4 }:bv[8])",
                     "o207[t]:bv[8] = { 1 }:bv[8]")),
        ("W7", valid(TEXT_W,
                     "i212[t]:bv[24] <= i210[t]:bv[24]",
                     "o203[t]:bv[24] <= i210[t]:bv[24]")),
        ("R1", valid(TEXT_R,
                     "(i200[t]:bv[8] = { 3 }:bv[8]) && "
                     "(o200[t]:bv[24] > { 0 }:bv[24]) && "
                     "(i5[t]:bv[64] < i216[t]:bv[64])",
                     "o200[t]:bv[24] = i210[t]:bv[24]")),
        ("R2", valid(TEXT_R,
                     "(i200[t]:bv[8] = { 3 }:bv[8]) && "
                     "(i5[t]:bv[64] >= i216[t]:bv[64])",
                     "(o200[t]:bv[24] = i2[t]:bv[24]) && "
                     "(o201[t]:bv[384] = i201[t]:bv[384]) && "
                     "(o206[t]:bv[8] = { 1 }:bv[8])")),
        ("R3", valid(TEXT_R,
                     "(i200[t]:bv[8] = { 3 }:bv[8]) && "
                     "(i5[t]:bv[64] >= i230[t]:bv[64]) && "
                     "(i5[t]:bv[64] < i216[t]:bv[64]) && "
                     "(i2[t]:bv[24] < i210[t]:bv[24]) && "
                     "(i205[t]:bv[8] >= { 2 }:bv[8]) && "
                     "(i230[t]:bv[64] < { 4294967296 }:bv[64])",
                     "(o200[t]:bv[24] = { 0 }:bv[24]) && "
                     "(o205[t]:bv[64] = i230[t]:bv[64] + i211[t]:bv[64])")),
        ("R4", valid(TEXT_R, "i200[t]:bv[8] = { 2 }:bv[8]",
                     "o207[t]:bv[8] = { 1 }:bv[8]")),
        ("R5", valid(TEXT_R,
                     "(i200[t]:bv[8] = { 3 }:bv[8]) && "
                     "(i5[t]:bv[64] >= i230[t]:bv[64]) && "
                     "(i5[t]:bv[64] < i216[t]:bv[64]) && "
                     "(i205[t]:bv[8] >= { 2 }:bv[8]) && "
                     "(i230[t]:bv[64] < { 4294967296 }:bv[64])",
                     "o205[t]:bv[64] = i230[t]:bv[64] + i211[t]:bv[64]")),
        ("Y1", valid(TEXT_Y,
                     "(i200[t]:bv[8] = { 2 }:bv[8]) && "
                     "(o200[t]:bv[24] > { 0 }:bv[24])",
                     "(o200[t]:bv[24] = i2[t]:bv[24]) && "
                     "(o201[t]:bv[384] = i213[t]:bv[384]) && "
                     "(o206[t]:bv[8] = { 1 }:bv[8])")),
        ("Y2", valid(TEXT_Y,
                     "(i200[t]:bv[8] = { 2 }:bv[8]) && "
                     "(o200[t]:bv[24] > { 0 }:bv[24])",
                     "i232[t]:bv[384] = i213[t]:bv[384]")),
        ("Y3", valid(TEXT_Y, "i200[t]:bv[8] = { 4 }:bv[8]",
                     "o205[t]:bv[64] = { 0 }:bv[64]")),
    ]
    failures = []
    for name, formula in checks:
        ans = _cli_answer(cli, formula)
        if ans != true_ans:
            failures.append((name, ans))
    assert failures == [], f"install-check failures: {failures}"
