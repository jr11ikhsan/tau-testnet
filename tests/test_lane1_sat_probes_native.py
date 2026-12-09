"""Lane 1 — SAT probes for the S1/A1 conjunction (engine creation-time).

Question (STRATEGI-PASCA-ANDREI-2026-12-07.md, B01 Prioritas 1): can S1/A1
be restructured so the pair is jointly satisfiable per step, closing
clHODL's objection (S1+A1 single formula UNSAT, o202 conflict) at the
root? The probe is interpreter creation: building a bare TauInterface
from a single formula fails with "Specification part reduces to false"
iff the engine judges the pair unsatisfiable for arbitrary step inputs
(Lane B run 2 measured this for S1+A1).

What is pinned vs measured (read the docstrings, not the test names):
- S1A1_CONJ rejected: PINNED — already measured firsthand in Lane B run 2.
- S3A3_CONJ accepted: PINNED — the implication guards are mutually
  exclusive (i200=5 vs i200=1), so at most one text constrains each
  output for any input vector; this holds under every engine-check model
  consistent with the evidence (each of S3, A3 builds alone).
- PRIO_MIN accepted: PINNED — a total function by construction — AND
  recorded CLOSED as an installable rule (43 nodes > 32 per-rule budget).
- S2A2_CONJ: MEASUREMENT, not pinned — it discriminates the engine's
  check model (existential SAT vs per-input consistency: o201=i233 vs
  o201=i231 under i200=5). The test requires a decisive verdict and logs
  it; the verdict is pinned only after it is measured.

The conjoined formulas are probes only: every one exceeds the 32-node
per-rule budget and can never be installed as one op-0 rule. What gets
installed is always two separate units (S3+A3 = 40 nodes total).

Method (repo's own native-suite pattern, fresh code): each text builds in
its own child process with a bare TauInterface whose whole spec is the
text; the child reports {"built": true} or {"built": false, "error": ...}.
No scenarios are stepped here — per-step behaviour with the band fed is
measured live in test_lane1_live_band_native.py.

Skip gate: native tau module must be importable (same gate as the other
*_native.py files). In the mock job the shape test below still runs
(pure-Python counter) and the build probes SKIP.
"""

import json
import os
import subprocess
import sys

import pytest

from lane1_sat_texts import (  # noqa: E402
    PRIO_FULL, PRIO_MIN, S1A1_CONJ, S2A2_CONJ, S3A3_CONJ,
)
from test_l2_b01_live_composition_native import _bindings_dir  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

ALL = {
    "S1A1_CONJ": S1A1_CONJ,
    "S2A2_CONJ": S2A2_CONJ,
    "S3A3_CONJ": S3A3_CONJ,
    "PRIO_MIN": PRIO_MIN,
    "PRIO_FULL": PRIO_FULL,
}

# (nodes, depth, comparisons, bytes, max_width) — native counter, eb292.
PINNED = {
    "S1A1_CONJ": (63, 8, 15, 618, 384),
    "S2A2_CONJ": (47, 8, 11, 478, 384),
    "S3A3_CONJ": (41, 8, 9, 396, 384),
    "PRIO_MIN": (43, 7, 10, 433, 384),
    "PRIO_FULL": (51, 7, 12, 507, 384),
}

SENTINEL = "LANE1SAT_RESULT "


def _log(msg):
    print(f"LANE1SAT {msg}", flush=True)


def _replicate_preprocess(text: str) -> str:
    t = " ".join(text.split()).strip()
    if not t.endswith("."):
        t += "."
    return t


def _pure_shape(text: str):
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "lane1sat_rule_fragment",
        os.path.join(REPO, "consensus", "rule_fragment.py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules["lane1sat_rule_fragment"] = mod
    spec.loader.exec_module(mod)
    s = mod.parse_rule_unit(_replicate_preprocess(text))
    return (s.nodes, s.depth, s.comparisons, s.unit_bytes, s.max_width)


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


def test_lane1sat_shape_pins_pure_python():
    """Candidate shapes equal the native-counter pins (pure Python; runs in
    both jobs). Every candidate exceeds the 32-node per-rule budget — the
    probes are not install candidates, and this test pins that fact."""
    from consensus.governance import DEFAULT_SHARED_RULE_LIMITS

    for name, text in ALL.items():
        got = _pure_shape(text)
        _log(f"PURE {name} shape={got} pinned={PINNED[name]}")
        assert got == PINNED[name], f"{name}: pure {got} != pin {PINNED[name]}"
        assert got[0] > DEFAULT_SHARED_RULE_LIMITS.rule_nodes, (
            f"{name}: {got[0]} nodes fits one rule — the probe/install "
            f"distinction in the module docstring would be wrong")


_CHILD_BUILD = r'''
import json, os, sys, tempfile

SENTINEL = "LANE1SAT_RESULT "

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
    emit({"built": False, "error": repr(exc)})
emit({"built": True})
'''


def _probe_build(tmp_path, name, rule_text):
    script = tmp_path / (name + ".py")
    script.write_text(_CHILD_BUILD)
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(
        [p for p in [_bindings_dir(), REPO, os.path.join(REPO, "tests")] if p]
        + [env.get("PYTHONPATH", "")])
    env["RULE_TEXT"] = rule_text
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


@requires_native
def test_lane1sat_s1_a1_single_formula_rejected(tmp_path):
    """Baseline, PINNED: S1+A1 as one formula is refused at interpreter
    creation (measured firsthand in Lane B run 2)."""
    got = _probe_build(tmp_path, "lane1sat-s1a1", S1A1_CONJ)
    _log(f"BUILD S1A1_CONJ {got}")
    assert got.get("built") is False, f"S1+A1 built unexpectedly: {got}"
    assert "reduces to false" in got.get("error", ""), (
        f"S1+A1 rejection is not the known UNSAT error: {got}")


@requires_native
def test_lane1sat_s3_a3_single_formula_accepted(tmp_path):
    """PINNED: the implication pair builds — guards mutually exclusive, at
    most one text constrains each output per input vector."""
    got = _probe_build(tmp_path, "lane1sat-s3a3", S3A3_CONJ)
    _log(f"BUILD S3A3_CONJ {got}")
    assert got.get("built") is True, (
        f"S3+A3 single formula refused — the pair is NOT jointly "
        f"satisfiable by the engine's check: {got}")


@requires_native
def test_lane1sat_prio_min_single_formula_accepted(tmp_path):
    """PINNED as buildable, RECORDED as not installable: the priority
    formula is a total function (builds), but at 43 nodes it exceeds the
    32-node per-rule budget, so it can never be one op-0 rule."""
    got = _probe_build(tmp_path, "lane1sat-prio-min", PRIO_MIN)
    _log(f"BUILD PRIO_MIN {got}")
    assert got.get("built") is True, f"priority formula refused: {got}"
    shape = _pure_shape(PRIO_MIN)
    assert shape[0] == 43 and shape[0] > 32


@requires_native
def test_lane1sat_s2_a2_single_formula_measured(tmp_path):
    """PINNED (run 3, 7 Des 2026): S2+A2 is refused at interpreter
    creation with the same UNSAT signature as S1+A1 — "Specification
    part reduces to false". The engine's check is per-input consistency,
    not existential SAT: o201=i233 vs o201=i231 under i200=5 cannot both
    hold, so the pair does not build. Run 3 measured built=False with
    the identical error; this test now pins that verdict."""
    got = _probe_build(tmp_path, "lane1sat-s2a2", S2A2_CONJ)
    _log(f"BUILD S2A2_CONJ {got}")
    assert got.get("built") is False, f"S2+A2 built unexpectedly: {got}"
    assert "reduces to false" in got.get("error", ""), (
        f"S2+A2 rejection is not the known UNSAT error: {got}")
