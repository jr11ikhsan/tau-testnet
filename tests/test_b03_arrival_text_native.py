"""Revisi B03 — the two arrival texts stepped on the REAL Tau engine
(pin 6ea436e8, via the docker image's native module).

Each text runs in its own child process with a bare TauInterface whose
whole spec is the text itself (one `always` unit): the engine types
streams process-wide, so texts never share a process. The child steps
the draft §9 scenarios with `communicate_multi` and returns the exact
action packet (o200–o207) per scenario; the parent asserts every field.

This proves the TEXTS on the real engine: that they build, that they
read the record at the declared widths, and that they write the action
the design needs — accept, refuse, or hold under the receiver's own
slot 3. It does NOT prove the node path (B01 §5 apply, sweep, two-node
runs) — that path is not implemented (design-first) and is a Stage-1
test (draft §12, open gap 1). The i2-independence scenarios prove the
arrival decision never reads the sender's balance: the same arrival
with i2 = 0 and i2 = 999999 steps identically.

A second test attempts the `valid` / `realizable` install-check lists
(draft §9) through the tau CLI when the image carries the executable.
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
from revisi_b03_texts import TEXT_C, TEXT_C_MIN
from test_reserved_output_native import _child_env, requires_native
from test_b03_arrival_streammap import build_record

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SENTINEL = "REVISI_B03_RESULT "

# Actors of the §10 composition. Dana (artist) uses SK_MALLORY's key —
# a test key, not a person; the draft names the role, the test the key.
CAROL = pubkey_hex(SK_CAROL)
ALICE = pubkey_hex(SK_ALICE)
BOB = pubkey_hex(SK_BOB)
DANA = pubkey_hex(SK_MALLORY)

T25_NOV = 1795564800
T2_DEC = 1796169600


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

SENTINEL = "REVISI_B03_RESULT "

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


# --- Text C: the full control entries ---------------------------------------
# Alice slot 0: slot 0 (tag 5, party Carol), slot 1 (tag 5, party Bob),
# slot 2 (tag 6, floor 100), slot 3 (tag 7, cap 50, party Dana).

def _c_inputs(amount, origin, *, cause=1, presented=4, admiss=1,
              trunc=0, slot0_tag=5, slot0_party=CAROL, slot0_paramA=0,
              slot1_tag=5,
              slot1_party=BOB, slot2_tag=6, slot2_party="0" * 96,
              floor=100, slot3_tag=7,
              cap=50, slot3_party=DANA, balance=5000, now=T25_NOV):
    return _rec({
        200: cause, 201: origin, 202: amount, 205: presented,
        206: trunc, 207: admiss,
        209: slot0_tag, 210: slot0_paramA, 213: slot0_party,
        214: slot1_tag, 215: 0, 218: slot1_party,
        219: slot2_tag, 220: floor, 223: slot2_party,
        224: slot3_tag, 225: cap, 228: slot3_party,
        231: ALICE, 233: ALICE, 2: balance, 5: now})


@requires_native
def test_arrival_controls_text(tmp_path):
    scenarios = [
        {"name": "arrival-1000-cap-binds", "inputs": _c_inputs(1000, CAROL)},
        {"name": "arrival-600-cap-binds", "inputs": _c_inputs(600, CAROL)},
        {"name": "arrival-400-below-cap", "inputs": _c_inputs(400, CAROL)},
        {"name": "arrival-5-holds-nothing",
         "inputs": _c_inputs(5, CAROL, slot2_tag=0, floor=0)},
        {"name": "arrival-bob-listed", "inputs": _c_inputs(500, BOB)},
        {"name": "arrival-mallory-unlisted",
         "inputs": _c_inputs(500, DANA)},
        {"name": "arrival-below-floor", "inputs": _c_inputs(50, CAROL)},
        {"name": "arrival-floor-boundary", "inputs": _c_inputs(100, CAROL)},
        {"name": "arrival-admiss-refused",
         "inputs": _c_inputs(1000, CAROL, admiss=2)},
        {"name": "arrival-admiss-unverified",
         "inputs": _c_inputs(1000, CAROL, admiss=0)},
        {"name": "arrival-truncated",
         "inputs": _c_inputs(1000, CAROL, trunc=1)},
        {"name": "arrival-slot0-allowance-tag",
         "inputs": _c_inputs(1000, CAROL, slot0_tag=1)},
        {"name": "arrival-slot3-allowlist-tag",
         "inputs": _c_inputs(1000, CAROL, slot3_tag=5)},
        {"name": "arrival-no-conditions",
         "inputs": _c_inputs(1000, CAROL, presented=0, slot0_tag=0,
                              slot1_tag=0, slot2_tag=0, slot3_tag=0)},
        {"name": "arrival-only-allowlist-listed",
         "inputs": _c_inputs(1000, CAROL, presented=1, slot1_tag=0,
                              slot2_tag=0, slot3_tag=0)},
        {"name": "arrival-only-allowlist-unlisted",
         "inputs": _c_inputs(1000, BOB, presented=1, slot1_tag=0,
                              slot2_tag=0, slot3_tag=0)},
        {"name": "arrival-royalty-uncapped",
         "inputs": _c_inputs(600, CAROL, slot3_tag=3)},
        {"name": "arrival-floor-in-slot0",
         "inputs": _c_inputs(99, CAROL, presented=1, slot0_tag=6,
                              slot0_party="0" * 96, slot0_paramA=100,
                              slot1_tag=0, slot2_tag=0,
                              slot3_tag=0)},
        {"name": "arrival-floor-in-slot0-boundary",
         "inputs": _c_inputs(100, CAROL, presented=1, slot0_tag=6,
                              slot0_party="0" * 96, slot0_paramA=100,
                              slot1_tag=0, slot2_tag=0,
                              slot3_tag=0)},
        {"name": "arrival-third-origin-listed",
         "inputs": _c_inputs(1000, DANA, slot2_tag=5, slot2_party=DANA,
                              floor=0)},
        {"name": "arrival-zero-amount-listed",
         "inputs": _c_inputs(0, CAROL, presented=1, slot1_tag=0,
                              slot2_tag=0, slot3_tag=0)},
        {"name": "send-cause-is-noop",
         "inputs": _c_inputs(1000, CAROL, cause=5)},
        {"name": "arrival-1000-i2-zero",
         "inputs": _c_inputs(1000, CAROL, balance=0)},
        {"name": "arrival-1000-i2-huge",
         "inputs": _c_inputs(1000, CAROL, balance=999999)},
    ]
    got = _step(tmp_path, "revisi_b03_C", TEXT_C, scenarios)
    assert got["arrival-1000-cap-binds"] == _packet(50, _addr(DANA), 3)
    assert got["arrival-600-cap-binds"] == _packet(50, _addr(DANA), 3)
    assert got["arrival-400-below-cap"] == _packet(40, _addr(DANA), 3)
    assert got["arrival-5-holds-nothing"] == _packet(0, _addr(DANA), 3)
    assert got["arrival-bob-listed"] == _packet(50, _addr(DANA), 3)
    assert got["arrival-mallory-unlisted"] == _packet(
        0, _addr(ALICE), 0, refuse=1)
    assert got["arrival-below-floor"] == _packet(
        0, _addr(ALICE), 0, refuse=1)
    assert got["arrival-floor-boundary"] == _packet(10, _addr(DANA), 3)
    assert got["arrival-admiss-refused"] == _packet(
        0, _addr(ALICE), 0, refuse=1)
    assert got["arrival-admiss-unverified"] == _packet(
        0, _addr(ALICE), 0, refuse=1)
    assert got["arrival-truncated"] == _packet(
        0, _addr(ALICE), 0, refuse=1)
    assert got["arrival-slot0-allowance-tag"] == _packet(
        0, _addr(ALICE), 0, refuse=1)
    assert got["arrival-slot3-allowlist-tag"] == _packet(
        0, _addr(ALICE), 0, refuse=1)
    assert got["arrival-no-conditions"] == _packet(0, _addr(ALICE), 0)
    assert got["arrival-only-allowlist-listed"] == _packet(
        0, _addr(ALICE), 0)
    assert got["arrival-only-allowlist-unlisted"] == _packet(
        0, _addr(ALICE), 0, refuse=1)
    assert got["arrival-royalty-uncapped"] == _packet(60, _addr(DANA), 3)
    assert got["arrival-floor-in-slot0"] == _packet(
        0, _addr(ALICE), 0, refuse=1)
    assert got["arrival-floor-in-slot0-boundary"] == _packet(
        0, _addr(ALICE), 0)
    assert got["arrival-third-origin-listed"] == _packet(50, _addr(DANA), 3)
    assert got["arrival-zero-amount-listed"] == _packet(0, _addr(ALICE), 0)
    assert got["send-cause-is-noop"] == _packet(0, _addr(ALICE), 0)
    # i2-independence: the sender's balance never changes the decision.
    assert got["arrival-1000-i2-zero"] == got["arrival-1000-cap-binds"]
    assert got["arrival-1000-i2-huge"] == got["arrival-1000-cap-binds"]


# --- Text C-min: one allow-list entry, closed by default ---------------------

def _cmin_inputs(origin, *, cause=1, tag=5, party=CAROL):
    return _rec({200: cause, 201: origin, 202: 1000,
                 209: tag, 213: party, 231: ALICE, 233: ALICE,
                 2: 5000, 5: T25_NOV})


@requires_native
def test_minimal_allow_list_text(tmp_path):
    scenarios = [
        {"name": "arrival-listed", "inputs": _cmin_inputs(CAROL)},
        {"name": "arrival-unlisted", "inputs": _cmin_inputs(BOB)},
        {"name": "arrival-no-entry",
         "inputs": _cmin_inputs(CAROL, tag=0, party="0" * 96)},
        {"name": "arrival-wrong-tag",
         "inputs": _cmin_inputs(CAROL, tag=6)},
        {"name": "send-cause-is-noop",
         "inputs": _cmin_inputs(CAROL, cause=5)},
    ]
    got = _step(tmp_path, "revisi_b03_C_MIN", TEXT_C_MIN, scenarios)
    assert got["arrival-listed"] == _packet(0, _addr(ALICE), 0)
    assert got["arrival-unlisted"] == _packet(0, _addr(ALICE), 0, refuse=1)
    assert got["arrival-no-entry"] == _packet(0, _addr(ALICE), 0, refuse=1)
    assert got["arrival-wrong-tag"] == _packet(0, _addr(ALICE), 0, refuse=1)
    assert got["send-cause-is-noop"] == _packet(0, _addr(ALICE), 0)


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
    """Run `realizable` + a load-bearing subset of the §9 `valid` lists
    on the pinned-engine CLI. Probe-gated: the CLI must answer a
    trivially true and a trivially false probe differently, or this
    test skips (open gap 2) instead of failing.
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
    for text in (TEXT_C, TEXT_C_MIN):
        checks.append(("realizable-" + text[:12],
                       f"realizable always ( {body(text)} )."))
    checks += [
        ("C1", valid(TEXT_C, "i200[t]:bv[8] = { 1 }:bv[8]",
                      "o200[t]:bv[24] <= i202[t]:bv[24]")),
        ("C2", valid(TEXT_C,
                     "(i200[t]:bv[8] = { 1 }:bv[8]) && "
                     "(i224[t]:bv[16] = { 7 }:bv[16]) && "
                     "(o200[t]:bv[24] > { 0 }:bv[24])",
                     "o200[t]:bv[24] <= i225[t]:bv[24]")),
        ("C5", valid(TEXT_C, "(T)",
                      "(o202[t]:bv[16] = { 0 }:bv[16]) || "
                      "(o202[t]:bv[16] = { 3 }:bv[16])")),
        ("Cmin1", valid(TEXT_C_MIN,
                        "(i200[t]:bv[8] = { 1 }:bv[8]) && "
                        "(o207[t]:bv[8] = { 0 }:bv[8])",
                        "i201[t]:bv[384] = i213[t]:bv[384]")),
    ]
    failures = []
    for name, formula in checks:
        ans = _cli_answer(cli, formula)
        if ans != true_ans:
            failures.append((name, ans))
    assert failures == [], f"install-check failures: {failures}"
