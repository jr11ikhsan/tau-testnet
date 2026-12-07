"""Lane B — bare-engine probes for the restructured B01 payment texts.

Questions (see JARAK-B-RULEBUDGET-2026-12-07.md):
  Q-DEFAULT: what does the real engine return for an output stream the
    spec does not constrain — 0, absent, or arbitrary? The restructured
    texts (S1/A1/...) drop assignments whose value is always 0; they are
    equivalent to the originals ONLY if a dropped field reads back as
    absent-or-0 on every step.
  Q-COINSTALL: S1 and A1 conjoined in ONE spec (the live shared spec) —
    which steps stay coherent, which go unsatisfiable?

Method (fresh code, repo's own native-suite patterns only):
  Each text runs in its own child process with a bare TauInterface whose
  whole spec is the text itself (or S1+A1 for the conjoined probe).
  Scenarios are the §8 input vectors from our own lane's native tests
  (test_revisi_b01_rules_native.py), rebuilt here through a local record
  builder — no rival test body is used.
  The child records the RAW step output per scenario (keys as returned by
  the engine, per-scenario errors instead of aborting), so absence of a
  stream is visible instead of being defaulted away.

Check rule (uniform, no hidden defaults): for every o200..o207, an
ABSENT field passes only when the expected packet value is 0; a PRESENT
field must equal the expected packet value exactly. A dropped field that
comes back nonzero FAILS the test; a kept field that comes back wrong
FAILS the test.

A control test (S3/A3, implication form) asserts a DIFFERENCE on the
else-scenarios — proving the probe can detect non-equivalence rather
than passing vacuously.

Skip gate: native tau module must be importable (same gate as the other
*_native.py files). In the mock job the shape test below still runs
(pure-Python counter) and the native probes SKIP.
"""

import json
import os
import subprocess
import sys

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

from bls_keys import SK_ALICE, SK_BOB, SK_CAROL, SK_MALLORY, pubkey_hex  # noqa: E402
from laneb_b01_texts import (  # noqa: E402
    A1, A2, A3, R2, S1, S2, S3, TEXT_A, TEXT_R, TEXT_S, TEXT_W, TEXT_Y, W2, Y1, Y2,
)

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

SENTINEL = "LANEB_RESULT "


def _bindings_dir():
    candidates = (
        "build-Release/bindings/python/nanobind",
        "build/release/bindings/python/nanobind",
        "build/bindings/python/nanobind",
    )
    for rel in candidates:
        path = os.path.join(os.path.dirname(REPO), "tau-lang", rel)
        if os.path.isdir(path):
            return path
    return None


def _native_available():
    if _bindings_dir() is None:
        return False
    try:
        import tau_native

        tau_native.load_tau_module()
        return True
    except Exception:
        return False


requires_native = pytest.mark.skipif(
    not _native_available(), reason="native tau module not built")


def _log(msg):
    print(f"LANEB {msg}", flush=True)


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


# --- record builder (§2 widths; defaults 0 / 96-zero-hex) -------------------
# bv[384] inputs: origin 201, slot parties 213/218/223/228, owner 231,
# asker 232, named recipient 233.
_W384 = {201, 213, 218, 223, 228, 231, 232, 233}


def _rec(values):
    rec = {}
    for idx in list(range(200, 234)) + [2, 5]:
        rec[idx] = "0" * 96 if idx in _W384 else "0"
    for idx, val in values.items():
        rec[idx] = val if isinstance(val, str) else str(val)
    return rec


def _packet(amount=0, address=0, slot=0, reg0=0, reg1=0, wake=0,
            close=0, refuse=0):
    return {200: amount, 201: address, 202: slot, 203: reg0, 204: reg1,
            205: wake, 206: close, 207: refuse}


def _addr(hexkey):
    return int(hexkey, 16)


# --- child --------------------------------------------------------------------
_CHILD_BODY = r'''
import json, os, sys, tempfile

SENTINEL = "LANEB_RESULT "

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
for sc in scenarios:
    try:
        res = iface.communicate_multi(input_stream_values=sc["inputs"])
        out["steps"].append({
            "name": sc["name"],
            "outputs": {str(k): str(v) for k, v in (res or {}).items()},
        })
    except Exception as exc:
        out["steps"].append({"name": sc["name"], "error": repr(exc)})
emit(out)
'''


def _run_child(tmp_path, name, rule_text, scenarios):
    script = tmp_path / (name + ".py")
    script.write_text(_CHILD_BODY)
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(
        [p for p in [_bindings_dir(), REPO, os.path.join(REPO, "tests")] if p]
        + [env.get("PYTHONPATH", "")])
    env["RULE_TEXT"] = rule_text
    env["SCENARIOS"] = json.dumps(scenarios)
    env["TAU_ENV"] = "test"
    env["TAU_FORCE_TEST"] = "0"
    proc = subprocess.run(
        [sys.executable, str(script)],
        capture_output=True, text=True, env=env, cwd=REPO, timeout=600,
    )
    for line in proc.stdout.splitlines():
        if line.startswith(SENTINEL):
            return json.loads(line[len(SENTINEL):])
    pytest.fail(
        f"child {name} produced no result (rc={proc.returncode})\n"
        f"--- stdout ---\n{proc.stdout[-3000:]}\n"
        f"--- stderr ---\n{proc.stderr[-3000:]}"
    )


def _check_step(name, raw_outputs, expected):
    """Uniform rule: absent ok iff expected is 0; present must equal expected.

    Returns (absent_zero_fields, present_fields) for the report.
    """
    absent_zero, present = [], []
    for idx in range(200, 208):
        raw = raw_outputs.get(idx, raw_outputs.get(str(idx)))
        if raw is None:
            assert expected[idx] == 0, (
                f"{name}: o{idx} ABSENT but expected {expected[idx]}")
            absent_zero.append(idx)
        else:
            present.append(idx)
            assert _num(raw) == expected[idx], (
                f"{name}: o{idx}={_num(raw)} but expected {expected[idx]}")
    return absent_zero, present


def _check_pair(tmp_path, name, orig_text, var_text, scenarios, expected):
    """Step original and variant on the same scenarios; compare raw outputs."""
    got_orig = _run_child(tmp_path, name + "-orig", orig_text, scenarios)
    assert "error" not in got_orig, got_orig
    got_var = _run_child(tmp_path, name + "-var", var_text, scenarios)
    assert "error" not in got_var, got_var
    orig_steps = {s["name"]: s for s in got_orig["steps"]}
    var_steps = {s["name"]: s for s in got_var["steps"]}
    for sc in scenarios:
        nm = sc["name"]
        assert "error" not in orig_steps[nm], (nm, orig_steps[nm])
        assert "error" not in var_steps[nm], (nm, var_steps[nm])
        # Original must match its own expected packet exactly (guard: the
        # probe itself is sound — an original that mismatches means the
        # harness/scenarios drifted, not the variant).
        _check_step(nm + "-orig", orig_steps[nm]["outputs"], expected[nm])
        absent, _present = _check_step(
            nm + "-var", var_steps[nm]["outputs"], expected[nm])
        _log(f"{name} {nm}: variant absent-or-zero fields={absent} "
             f"(expected 0 there); kept fields exact")
    return got_var


# --- scenarios (§8 input vectors, our own lane's native tests) ---------------
def _s_scenarios():
    return [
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


def _s_expected():
    return {
        "send-1000": _packet(400, _addr(ALICE), 2),
        "send-999": _packet(398, _addr(ALICE), 2),
        "send-4-holds-nothing": _packet(0, _addr(ALICE), 2),
        "arrival-cause-is-noop": _packet(0, _addr(CAROL), 0),
    }


def _a_scenarios():
    return [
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


def _a_expected():
    return {
        "arrival-600": _packet(60, _addr(DANA), 3),
        "arrival-5-holds-nothing": _packet(0, _addr(DANA), 3),
        "arrival-no-condition": _packet(0, _addr(ALICE), 0),
        "send-cause-is-noop": _packet(0, _addr(ALICE), 0),
    }


def _w_inputs(now, asker, amount, balance, drawn, period_idx, cause=2):
    return _rec({
        200: cause, 201: CAROL, 202: amount, 205: 3,
        210: 120, 211: WEEK, 212: drawn, 213: ALICE,
        216: T20_DEC, 221: T1_DEC, 229: T25_NOV, 230: period_idx,
        231: CAROL, 232: asker, 233: ALICE, 2: balance, 5: now})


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


def _w_expected():
    return {
        "created": _packet(0, _addr(CAROL), 0, wake=T20_DEC),
        "request-before-lock": _packet(
            0, _addr(CAROL), 0, reg0=0, reg1=0, wake=T20_DEC, refuse=1),
        "request-2dec": _packet(
            120, _addr(ALICE), 0, reg0=120, reg1=1, wake=T20_DEC),
        "request-same-week-again": _packet(
            0, _addr(CAROL), 0, reg0=120, reg1=1, wake=T20_DEC, refuse=1),
        "request-same-week-one-more": _packet(
            0, _addr(CAROL), 0, reg0=120, reg1=1, wake=T20_DEC, refuse=1),
        "request-next-week": _packet(
            120, _addr(ALICE), 0, reg0=120, reg1=2, wake=T20_DEC),
        "request-by-other": _packet(
            0, _addr(CAROL), 0, reg0=0, reg1=0, wake=T20_DEC, refuse=1),
        "request-after-deadline": _packet(
            0, _addr(CAROL), 0, reg0=120, reg1=2, wake=T20_DEC, refuse=1),
        "request-over-balance": _packet(
            0, _addr(CAROL), 0, reg0=0, reg1=0, wake=T20_DEC, refuse=1),
        "clock-before-deadline": _packet(
            0, _addr(CAROL), 0, reg0=120, reg1=1, wake=T20_DEC),
        "clock-at-deadline": _packet(
            160, _addr(CAROL), 0, reg0=120, reg1=2, close=1),
        "send-cause-refuses": _packet(
            0, _addr(CAROL), 0, reg0=0, reg1=0, wake=T20_DEC, refuse=1),
    }


def _r_inputs(now, balance, due, cause=3):
    return _rec({
        200: cause, 201: BOB, 202: 0, 205: 2,
        210: 100, 211: WEEK, 213: ALICE,
        216: T28_DEC, 229: T25_NOV, 230: due,
        231: BOB, 2: balance, 5: now})


def _r_scenarios():
    return [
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


def _r_expected():
    return {
        "created": _packet(0, _addr(BOB), 0, reg1=T2_DEC, wake=T2_DEC),
        "clock-due-funded": _packet(
            100, _addr(ALICE), 0, reg1=T9_DEC, wake=T9_DEC),
        "clock-due-short": _packet(
            0, _addr(BOB), 0, reg1=T9_DEC, wake=T9_DEC),
        "clock-early": _packet(
            0, _addr(BOB), 0, reg1=T2_DEC, wake=T2_DEC),
        "clock-at-deadline": _packet(
            300, _addr(BOB), 0, reg1=1797984000, close=1),
        "request-refuses": _packet(
            0, _addr(BOB), 0, reg1=T2_DEC, wake=T2_DEC, refuse=1),
    }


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


def _y_expected():
    return {
        "created": _packet(0, _addr(ALICE), 0),
        "request-by-party": _packet(60, _addr(DANA), 0, close=1),
        "request-by-other": _packet(0, _addr(ALICE), 0, refuse=1),
        "clock-refuses": _packet(0, _addr(ALICE), 0, refuse=1),
    }


# --- probes -------------------------------------------------------------------
@requires_native
def test_laneb_s1_equivalent(tmp_path):
    """S1 (30 nodes) steps exactly like S on the §8 send scenarios."""
    _check_pair(tmp_path, "laneb-S1", TEXT_S, S1,
                _s_scenarios(), _s_expected())


@requires_native
def test_laneb_a1_equivalent(tmp_path):
    """A1 (32 nodes) steps exactly like A on the §8 arrival scenarios."""
    _check_pair(tmp_path, "laneb-A1", TEXT_A, A1,
                _a_scenarios(), _a_expected())


@requires_native
def test_laneb_s2_a2_equivalent(tmp_path):
    """S2/A2 (22/24 nodes): else-branch zeros also dropped."""
    _check_pair(tmp_path, "laneb-S2", TEXT_S, S2,
                _s_scenarios(), _s_expected())
    _check_pair(tmp_path, "laneb-A2", TEXT_A, A2,
                _a_scenarios(), _a_expected())


@requires_native
def test_laneb_y_tier2_equivalent(tmp_path):
    """Y tier-2 (37 nodes): all zero conjuncts dropped; still over budget
    (37 > 32) — this probe proves the pruning, not a budget pass."""
    _check_pair(tmp_path, "laneb-Y1", TEXT_Y, Y1,
                _y_scenarios(), _y_expected())
    _check_pair(tmp_path, "laneb-Y2", TEXT_Y, Y2,
                _y_scenarios(), _y_expected())


@requires_native
def test_laneb_r_w_tier2_equivalent(tmp_path):
    """R/W tier-2 (134/214 nodes): pruning preserves the §8 packets;
    budget still fails — this probe proves the floors, not a pass."""
    _check_pair(tmp_path, "laneb-R2", TEXT_R, R2,
                _r_scenarios(), _r_expected())
    _check_pair(tmp_path, "laneb-W2", TEXT_W, W2,
                _w_scenarios(), _w_expected())


@requires_native
def test_laneb_s3_a3_control_detects_difference(tmp_path):
    """CONTROL (must show a difference): S3/A3 drop the whole else branch,
    so o201 must NOT read back as the owner address on else-scenarios.
    If this test passes by finding equality, the probe is vacuous."""
    for name, orig, var, scenarios, expected in (
            ("laneb-S3", TEXT_S, S3, _s_scenarios(), _s_expected()),
            ("laneb-A3", TEXT_A, A3, _a_scenarios(), _a_expected())):
        got = _run_child(tmp_path, name, var, scenarios)
        assert "error" not in got, got
        steps = {s["name"]: s for s in got["steps"]}
        diffs = 0
        for sc in scenarios:
            nm = sc["name"]
            assert "error" not in steps[nm], (nm, steps[nm])
            raw = steps[nm]["outputs"].get("201", steps[nm]["outputs"].get(201))
            if raw is None or _num(raw) != expected[nm][201]:
                diffs += 1
                _log(f"{name} {nm}: o201 differs as expected "
                     f"(raw={raw}, expected={expected[nm][201]})")
        # The then-scenarios keep o201 (recipient); the else-scenarios lose
        # it. Exactly the else-scenarios must differ: 1 of 4 for S, 2 of 4
        # for A (arrival-no-condition + send-cause-is-noop).
        want = 1 if name == "laneb-S3" else 2
        assert diffs == want, (
            f"{name}: {diffs} o201 differences, expected {want} — "
            f"probe cannot distinguish the implication form")


# --- mock-safe: variant shapes (pure-Python counter, runs in mock too) -----
def test_laneb_variant_shapes_and_budget():
    """Pin the restructured texts' shapes with main's own fragment parser.

    No engine needed: parse_rule_unit is pure stdlib. S1/A1/S2/A2/S3/A3
    pass the per-rule budget (32/8/1024) and S1+A1 total 62 <= 80;
    R2/W2/Y2 stay over (floors, not passes) — asserted as measured.
    """
    from consensus.rule_fragment import parse_rule_unit

    from laneb_b01_texts import R1, TEXT_S, TEXT_A, W1, Y1

    def shape(text):
        s = parse_rule_unit(text)
        return (s.nodes, s.depth, s.comparisons, s.unit_bytes)

    assert shape(TEXT_S) == (70, 12, 17, 643)
    assert shape(TEXT_A) == (72, 11, 18, 663)
    assert shape(S1) == (30, 7, 7, 301)
    assert shape(A1) == (32, 6, 8, 321)
    assert shape(S1)[0] + shape(A1)[0] == 62
    assert shape(S2) == (22, 7, 5, 231)
    assert shape(A2) == (24, 6, 6, 251)
    assert shape(S3) == (19, 7, 4, 190)
    assert shape(A3) == (21, 6, 5, 210)
    for t in (S1, A1, S2, A2, S3, A3):
        n, d, _c, b = shape(t)
        assert n <= 32 and d <= 8 and b <= 1024, (n, d, b)
    assert shape(R1) == (194, 12, 47, 1819)
    assert shape(R2) == (134, 10, 32, 1314)
    assert shape(W1) == (278, 14, 66, 2596)
    assert shape(W2) == (214, 14, 50, 2056)
    assert shape(Y1) == (61, 7, 16, 581)
    assert shape(Y2) == (37, 6, 10, 379)


def _body(text):
    """Strip the 'always (...).' wrapper: S1/A1 are single 'always'
    formulas, so the bare ternary inside is the body. The conjoined
    spec wraps each body in parens, so '?:' precedence vs '&&' is
    explicit; G(P&Q) == GP&GQ, so one 'always ((B_S1) && (B_A1)).'
    is the conjunction of the two rules."""
    t = text.strip()
    assert t.startswith("always (") and t.endswith(")."), t[:40]
    return t[len("always ("):-2].strip()


@requires_native
def test_laneb_conjoined_s1_a1_single_formula_rejected(tmp_path):
    """S1+A1 as ONE formula is REJECTED by the engine at creation —
    measured, not assumed. (Run 2 showed the premise of the earlier
    conjoined probe was wrong: single-formula conjunction is NOT the
    live composition model. Live, S1 and A1 install as SEPARATE rule
    units — see test_laneb_b01_live_install_native.py test_02: always
    4->5->6 on A and B, arrival 600 whole afterwards.)

    The conjunction is well-formed (63 nodes / depth 8 / 15
    comparisons / 616 bytes by main's own rule_fragment.py), but the
    interpreter refuses it: "Specification part reduces to false; Tau
    specification is unsat". The conflict is real and local: under
    i200=5, S1-then demands o202=2 while A1-else demands o202=0; under
    i200=1 and i205>=1, S1-else demands o202=0 while A1-then demands
    o202=3. The two bodies cannot both fire their then-branches — they
    disagree on o202 (and o200). So S1 and A1 as written are not
    jointly satisfiable as ONE formula for every input.

    Live this conflict is latent: arrivals never feed payment-band
    inputs (i200+), so the co-installed units step fine on the inputs
    that actually occur. It would bite only if the band is ever fed —
    the missing-feed problem, already known. The composition evidence
    is therefore the live install (test_02), not this probe; this test
    pins the engine's verdict so a future engine change is noticed."""
    from consensus.rule_fragment import parse_rule_unit

    def _shape(text):
        s = parse_rule_unit(text)
        return (s.nodes, s.depth, s.comparisons, s.unit_bytes)

    conjoined = "always ((" + _body(S1) + ") && (" + _body(A1) + "))."
    assert _shape(conjoined) == (63, 8, 15, 616), _shape(conjoined)
    scenarios = _s_scenarios() + _a_scenarios()
    got = _run_child(tmp_path, "laneb-conjoined",
                     conjoined, scenarios)
    assert "error" in got, got
    assert "reduces to false" in got["error"], got
    _log(f"conjoined single-formula rejected at creation: "
         f"{got['error'][:200]}")
