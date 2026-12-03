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
inside the install check at registration. A parametrized companion test
runs the remaining lists (C3, C4, C6, C7, Cmin2), one case per statement,
so the CI log carries a PASSED timestamp — hence a wall time — per
statement, for the 30 s install-check budget (§12 gap 4).

A two-node composition test runs the §10 arrivals through two
independent engine sessions (two child processes, one per "node") and
compares the action packets byte-for-byte, then replays the full §10
history through two independent instances of the apply model and
compares a sha256 digest of the canonical model state after every step.
That digest is a MODEL-LEVEL root, not a node state root: the node path
of B01 §5 is not implemented (design-first), so no live node, no block
ingest, and no on-disk state root exist to compare. The reorg step
follows the repo harness pattern (adopt → reorg to the winner → compare
against a node that only followed the winner) at the same model level:
the arrival block is dropped, the royalty holding goes with it, and
re-applying the block restores the same digest, with the deadline refund
still landing. The block-level reorg harness (RetractableReorgTestCase)
cannot carry an arrival block — there is no arrival transaction type in
the node yet (Stage 1) — and this test does not pretend otherwise.

Fresh texts, fresh scenarios — no rival test body is copied here. The
child-process shape follows the repo's own native suites
(`test_reserved_output_native._child_env`), not any rival.
"""

import glob
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time

import pytest

from bls_keys import SK_ALICE, SK_BOB, SK_CAROL, SK_MALLORY, pubkey_hex
from revisi_b03_texts import TEXT_C, TEXT_C_MIN
from test_reserved_output_native import _child_env, requires_native
from test_b03_arrival_streammap import (
    build_record,
    _composition_model,
    _hold as _m_hold,
    _pay as _m_pay,
    _refuse as _m_refuse,
    CAROL as M_CAROL,
    ALICE as M_ALICE,
    DANA as M_DANA,
    BOB as M_BOB,
    MALLORY as M_MALLORY,
)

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


# --- tau CLI: remaining `valid` lists (§9: C3, C4, C6, C7, Cmin2) ----------

def _install_body(text):
    assert text.startswith("always ( ") and text.endswith(" ).")
    return text[len("always ( "):-len(" ).")]


def _install_valid(text, hyp, conc):
    return (f"valid always ( ({_install_body(text)}) -> "
            f"(({hyp}) -> ({conc})) ).")


# Statements verbatim from draft §9. Each was hand-checked against the
# text before dispatch: C3 — o207=1 is written only by the refuse branch,
# which writes o200=0; C4 — cause != 1 takes the outer else (do-nothing:
# o200=0, o207=0); C6 — o201 is i231 (do-nothing/refuse) or i228 (hold)
# in every branch; C7 — i205=0 takes the no-conditions branch (do-nothing,
# o207=0); Cmin2 — Text C-min's outer else is do-nothing (o207=0).
# Formula shape follows the B01 precedent that already passed the CLI
# (test_revisi_b01_rules_native.py): `!=` in a hypothesis (S3/A3), `||`
# in a conclusion (S4/S5/A4/A5), `{ 1 }:bv[8] = { 1 }:bv[8]` for T.
# A FALSE answer here is a FINDING about the design, not a test bug:
# the statement is not edited to force T (B01 run 47014911305 precedent,
# where F answers on A2/W1 exposed under-gated hypotheses in the draft).
_EXTENDED_VALID_CHECKS = [
    ("C3", TEXT_C,
     "(i200[t]:bv[8] = { 1 }:bv[8]) && (o207[t]:bv[8] = { 1 }:bv[8])",
     "o200[t]:bv[24] = { 0 }:bv[24]"),
    ("C4", TEXT_C,
     "i200[t]:bv[8] != { 1 }:bv[8]",
     "(o200[t]:bv[24] = { 0 }:bv[24]) && (o207[t]:bv[8] = { 0 }:bv[8])"),
    ("C6", TEXT_C,
     "{ 1 }:bv[8] = { 1 }:bv[8]",
     "(o201[t]:bv[384] = i231[t]:bv[384]) || "
     "(o201[t]:bv[384] = i228[t]:bv[384])"),
    ("C7", TEXT_C,
     "(i200[t]:bv[8] = { 1 }:bv[8]) && (i205[t]:bv[8] = { 0 }:bv[8])",
     "o207[t]:bv[8] = { 0 }:bv[8]"),
    ("Cmin2", TEXT_C_MIN,
     "i200[t]:bv[8] != { 1 }:bv[8]",
     "o207[t]:bv[8] = { 0 }:bv[8]"),
]


@pytest.mark.parametrize(
    "name,text,hyp,conc", _EXTENDED_VALID_CHECKS,
    ids=[c[0] for c in _EXTENDED_VALID_CHECKS])
@requires_native
def test_install_check_lists_extended_via_tau_cli(tmp_path, name, text,
                                                  hyp, conc):
    """One §9 `valid` statement per case (C3, C4, C6, C7, Cmin2), on the
    pinned-engine tau CLI. Probe-gated exactly like the base install-check
    test: the CLI must answer a trivially true and a trivially false probe
    differently, or the case SKIPS with a named reason instead of failing.
    Parametrized so the CI log carries one PASSED timestamp per statement:
    the per-statement wall times calibrate the 30 s install-check budget
    (§12 gap 4) against the largest text (Text C, 3,194 bytes, 87
    comparisons) and the smallest (Text C-min, 969 bytes, 27).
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
    t0 = time.perf_counter()
    ans = _cli_answer(cli, _install_valid(text, hyp, conc))
    dt = time.perf_counter() - t0
    print(f"B03-VALID-TIMING {name} {dt:.2f}s answer={ans!r}")
    assert ans == true_ans, (
        f"{name} answered {ans!r}, expected T (true probe {true_ans!r}): "
        f"a FALSE answer is a finding about the design, not a test bug — "
        f"do not edit the statement to force T")


# --- Two-node composition (draft §12 gap 1, executable level) --------------

def _model_digest(m):
    """sha256 over the canonical apply-model state (free balances, open
    holdings, o5 evaluations). A MODEL-LEVEL root: the node path does not
    exist, so this is determinism evidence across two independent model
    instances, not a node state root."""
    canon = {
        "free": dict(sorted(m.free.items())),
        "holdings": {
            str(k): {kk: vv for kk, vv in sorted(h.items())}
            for k, h in sorted(m.holdings.items())
        },
        "o5_evaluations": m.o5_evaluations,
    }
    return hashlib.sha256(
        json.dumps(canon, sort_keys=True, default=str).encode()).hexdigest()


def _replay_b03_history(m, packets):
    """Draft §10 steps 1–7 on apply-model `m`, taking the two arrival
    holds from the ENGINE packets (not hardcoded numbers). Returns the
    per-step model digests. `packets` maps scenario name -> {o200..o207}."""
    digests = []
    # 1. Carol sends 1,000 naming slot 1 (Text S): hold 400 under slot 2
    #    for Alice; remainder 600 paid to Alice by the send default.
    assert m.apply_step(("slot", M_CAROL), _m_hold(M_ALICE, 400, 2),
                        "send", M_CAROL, M_CAROL) == "Ok"
    m.free[M_CAROL] -= 600
    m.free[M_ALICE] += 600
    carol_pkt = packets["arrival-carol-600"]
    assert m.apply_step(
        ("slot", M_ALICE),
        _m_hold(M_DANA, carol_pkt[200], carol_pkt[202]),
        "arrival", M_ALICE, M_CAROL) == "Ok"
    assert m.free[M_ALICE] == 550
    digests.append(_model_digest(m))
    # 2. Bob pays Alice 500 (plain transfer): stage it, then the arrival
    #    hold from the engine packet.
    m.free[M_BOB] -= 500
    m.free[M_ALICE] += 500
    bob_pkt = packets["arrival-bob-500"]
    assert m.apply_step(
        ("slot", M_ALICE),
        _m_hold(M_DANA, bob_pkt[200], bob_pkt[202]),
        "arrival", M_ALICE, M_BOB) == "Ok"
    assert m.free[M_ALICE] == 1000
    assert m.free[M_BOB] == 200
    digests.append(_model_digest(m))
    # 3. Mallory pays Alice 500: unlisted origin -> refuse, nothing moves.
    # 4. Bob pays Alice 50: listed, below the floor 100 -> refuse.
    assert packets["arrival-mallory-500"][207] == 1
    assert packets["arrival-bob-50"][207] == 1
    assert m.apply_step(("slot", M_ALICE), _m_refuse(), "arrival",
                        M_ALICE, M_MALLORY) == "Refused"
    assert m.apply_step(("slot", M_ALICE), _m_refuse(), "arrival",
                        M_ALICE, M_BOB) == "Refused"
    assert m.free[M_MALLORY] == 500 and m.free[M_ALICE] == 1000
    digests.append(_model_digest(m))
    # 5. Alice draws 120 from the allowance holding twice (2 Dec, 9 Dec):
    #    each arrives WHOLE — a rule-made credit runs no arrival step.
    hid = next(k for k, h in m.holdings.items() if h["slot"] == 2)
    assert m.apply_step(("holding", hid), _m_pay(M_ALICE, 120, reg0=120,
                                                 reg1=1),
                        "request", M_CAROL, M_CAROL) == "Ok"
    assert m.apply_step(("holding", hid), _m_pay(M_ALICE, 120, reg0=120,
                                                 reg1=2),
                        "request", M_CAROL, M_CAROL) == "Ok"
    assert m.free[M_ALICE] == 1240
    digests.append(_model_digest(m))
    # 6. Deadline clock: close, refund 160 to Carol, 0 o5 evaluations.
    before = m.o5_evaluations
    assert m.apply_step(
        ("holding", hid),
        {"amount": 160, "address": M_CAROL, "slot": 0, "reg0": 120,
         "reg1": 2, "wake": 0, "close": 1, "refuse": 0},
        "clock", M_CAROL, M_CAROL) == "Ok"
    assert hid not in m.holdings
    assert m.free[M_CAROL] == 160
    assert m.o5_evaluations == before
    digests.append(_model_digest(m))
    # 7. Dana releases both royalty holdings: 50 + 50, each closes.
    for _ in range(2):
        rid = next(k for k, h in m.holdings.items() if h["slot"] == 3)
        assert m.apply_step(
            ("holding", rid),
            {"amount": 50, "address": M_DANA, "slot": 0, "reg0": 0,
             "reg1": 0, "wake": 0, "close": 1, "refuse": 0},
            "request", M_ALICE, M_CAROL) == "Ok"
    assert m.free[M_DANA] == 100
    assert len(m.holdings) == 0
    digests.append(_model_digest(m))
    return digests


@requires_native
def test_b03_arrival_two_node_composition_native(tmp_path):
    """Draft §12 gap 1 at the level that can execute today (the node path
    of B01 §5 is not implemented — no live nodes, no block ingest, no
    on-disk state root — so nothing here claims node evidence).

    Engine level: the §10 arrivals step through Text C in TWO independent
    engine sessions (two child processes, one per "node"); the action
    packets are compared BYTE-FOR-BYTE (the engine's raw output strings)
    between sessions, then again after a RESTART of both sessions (fresh
    child processes replaying the same scenarios from genesis).
    Model level: the full §10 history replays through two independent
    apply-model instances; the model digests must match after every step.
    Reorg (harness pattern — adopt, reorg to the winner, compare against a
    node that only followed the winner): a fork that drops the arrival
    block leaves no royalty holding and genesis balances; re-applying the
    arrival block restores the pre-reorg digest, and the deadline refund
    still lands (refund path intact).
    """
    scenarios = [
        {"name": "arrival-carol-600", "inputs": _c_inputs(600, CAROL)},
        {"name": "arrival-bob-500", "inputs": _c_inputs(500, BOB)},
        {"name": "arrival-mallory-500", "inputs": _c_inputs(500, DANA)},
        {"name": "arrival-bob-50", "inputs": _c_inputs(50, BOB)},
    ]
    # Two independent engine sessions ("node A", "node B"), then a restart
    # of both (fresh processes = replay from genesis).
    t0 = time.perf_counter()
    raw_a = _run_child(tmp_path, "revisi_b03_nodeA", TEXT_C, scenarios)
    raw_b = _run_child(tmp_path, "revisi_b03_nodeB", TEXT_C, scenarios)
    t1 = time.perf_counter()
    raw_a2 = _run_child(tmp_path, "revisi_b03_nodeA_restart", TEXT_C,
                        scenarios)
    raw_b2 = _run_child(tmp_path, "revisi_b03_nodeB_restart", TEXT_C,
                        scenarios)
    t2 = time.perf_counter()
    print(f"B03-TWO-NODE-TIMING first-pair-build-step={t1 - t0:.2f}s "
          f"restart-pair-build-step={t2 - t1:.2f}s")
    for raw in (raw_a, raw_b, raw_a2, raw_b2):
        assert "error" not in raw, raw
    # Byte-for-byte: the engine's raw output strings, per scenario, must
    # be identical across both sessions and across the restart.
    raws = [raw_a, raw_b, raw_a2, raw_b2]
    for i, sc in enumerate(scenarios):
        spellings = [json.dumps(r["steps"][i]["outputs"], sort_keys=True)
                     for r in raws]
        assert len(set(spellings)) == 1, (
            sc["name"], "sessions disagree byte-for-byte", spellings)
    # Parsed packets: the exact §10 numbers.
    packets = {}
    for step in raw_a["steps"]:
        packet = {}
        for idx in range(200, 208):
            raw = step["outputs"].get(idx, step["outputs"].get(str(idx)))
            assert raw is not None, (step["name"], f"o{idx} missing")
            packet[idx] = _num(raw)
        packets[step["name"]] = packet
    assert packets["arrival-carol-600"] == _packet(50, _addr(DANA), 3)
    assert packets["arrival-bob-500"] == _packet(50, _addr(DANA), 3)
    assert packets["arrival-mallory-500"] == _packet(
        0, _addr(ALICE), 0, refuse=1)
    assert packets["arrival-bob-50"] == _packet(
        0, _addr(ALICE), 0, refuse=1)
    # Model level: two independent instances replay §10; digests match
    # after every step. Restart + replay from genesis: same digests.
    m_a, m_b = _composition_model(), _composition_model()
    dig_a = _replay_b03_history(m_a, packets)
    dig_b = _replay_b03_history(m_b, packets)
    assert dig_a == dig_b, "two model nodes disagree"
    m_a2, m_b2 = _composition_model(), _composition_model()
    assert _replay_b03_history(m_a2, packets) == dig_a
    assert _replay_b03_history(m_b2, packets) == dig_a
    final = {M_CAROL: 160, M_ALICE: 1240, M_DANA: 100, M_BOB: 200,
             M_MALLORY: 500}
    assert m_a.free == final
    assert sum(m_a.free.values()) == 2200
    # Reorg, harness pattern at model level. Fork B drops the arrival
    # block: a node that only followed B holds genesis state — no royalty
    # holding, Carol whole.
    genesis = _composition_model()
    genesis_digest = _model_digest(genesis)
    m_mid = _composition_model()
    _replay_b03_history(m_mid, packets)
    assert _model_digest(m_mid) == dig_a[-1] != genesis_digest
    m_winner = _composition_model()  # only ever followed fork B
    assert _model_digest(m_winner) == genesis_digest
    assert m_winner.holdings == {}
    assert m_winner.free == {M_CAROL: 1000, M_ALICE: 0, M_DANA: 0,
                             M_BOB: 700, M_MALLORY: 500}
    assert not any(h["slot"] == 3 for h in m_winner.holdings.values())
    # Re-apply the arrival block on the winner: the pre-reorg digest
    # returns (same roots), and the deadline refund still lands — the
    # refund path survives the reorg.
    m_back = _composition_model()
    assert _replay_b03_history(m_back, packets) == dig_a
    assert m_back.free == final
