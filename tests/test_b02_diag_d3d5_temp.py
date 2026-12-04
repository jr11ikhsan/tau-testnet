"""TEMPORARY diagnostic for CI run 47324551847 follow-up (D3 + D5c-reset).

NOT part of the evidence: it prints the mechanism behind two failures
whose cause is not yet known, and asserts ONLY facts already proven, so it
stays green while it measures. DELETE this file before the final green run
(and before Draf A2): nothing in it is a claim, only printed output.

  DIAG-D3a  why does the spec child return the router-default spec for
            R_DISJ (the disjunction never enters the spec)? Captures the
            child's apply returns, and the two implications separately.
  DIAG-D3b  does the live WorkerSession accept R_DISJ at all (receipt +
            probe rows) -- i.e. is the rejection child-specific?
  DIAG-D5r  exact replay of test_d5c_reset with a print after every step
            (receipt outcome, spec revision, allocation delta, prepared
            runtime text, probes under four i12 encodings). The probe
            reads 0 where D5b-alone reads 3, same rule, same probe.
  DIAG-D5p  probe semantics cross-check: R_WIDTH_FIRST in force, guard
            false -- _rows_i12 (explicit i12) vs _probe_rows (i12 unfed).
"""
import json
import os
import subprocess
import sys

import tau_journal as tj
import tau_session as ts

from test_b02_reorg_replay_native import (
    NATIVE_ONLY,
    REPO,
    _env,
    _live_session,
    _probe_rows,
    _router,
    _spec_state,
    _SPEC_CHILD_PREAMBLE,
)
from test_b02_d3d4_holds_replay_native import R_DISJ, _probe_i1
from test_b02_d5d7_worker_width_lock_native import (
    R_BASELINE,
    R_WIDTH_CONFLICT,
    R_WIDTH_FIRST,
    _apply_outcome,
    _d5_live,
    _rows_i12,
)
from test_rule_change_requests import BOB, CAROL


def _run_child_capturing(tmp_path, name, rules, probes):
    """_run_spec_child, but the child's apply returns are captured too."""
    body = (
        "RULES = " + json.dumps(list(rules)) + "\n"
        "PROBES = " + json.dumps(probes) + "\n"
        "APPLIES = [apply_rule(_rule) for _rule in RULES]\n"
        "res = {\"spec\": iface.get_current_spec(), "
        "\"applies\": [str(a) for a in APPLIES], \"rows\": []}\n"
        "for _inp in PROBES:\n"
        "    _o = step(_inp)\n"
        "    res[\"rows\"].append({str(k): str(v) for k, v in _o.items()})\n"
        "emit(res)\n"
    )
    script = tmp_path / (name + ".py")
    script.write_text(
        "ROUTER = " + json.dumps(_router()) + "\n"
        + _SPEC_CHILD_PREAMBLE
        + "\n" + body)
    env = dict(os.environ)
    env["SPEC_DB"] = str(tmp_path / (name + ".db"))
    env["PYTHONPATH"] = REPO + os.pathsep + env.get("PYTHONPATH", "")
    proc = subprocess.run(
        [sys.executable, str(script)],
        capture_output=True, text=True, env=env, timeout=180)
    line = next((l for l in proc.stdout.splitlines()
                 if l.startswith("SPEC_RESULT ")), None)
    assert proc.returncode == 0, (
        f"spec child {name} exited {proc.returncode}\n"
        f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
    assert line is not None, (
        f"spec child {name} produced no result line\n"
        f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
    return json.loads(line[len("SPEC_RESULT "):])


@NATIVE_ONLY
def test_diag_d3_child_apply_returns(temp_database, tmp_path):
    """DIAG-D3a: what does the child return when it applies R_DISJ?"""
    probes = [{"1": "1"}, {"1": "2"}, {"1": "3"}]
    whole = _run_child_capturing(tmp_path, "b02-diag-d3-whole",
                                 [R_DISJ], probes)
    print(f"\n[DIAG-D3a] whole disjunction applies={whole['applies']!r}")
    print(f"[DIAG-D3a] whole disjunction spec={whole['spec']!r}")
    print(f"[DIAG-D3a] whole disjunction rows={whole['rows']!r}")
    r_impl1 = ("always ( ((i1[t]:bv[24] = { #x000001 }:bv[24]) -> "
               "(o26[t]:bv[24] = { #x000007 }:bv[24])) ).")
    r_impl2 = ("always ( ((i1[t]:bv[24] = { #x000002 }:bv[24]) -> "
               "(o27[t]:bv[24] = { #x000009 }:bv[24])) ).")
    separate = _run_child_capturing(tmp_path, "b02-diag-d3-separate",
                                    [r_impl1, r_impl2], probes)
    print(f"\n[DIAG-D3a] separate implications applies="
          f"{separate['applies']!r}")
    print(f"[DIAG-D3a] separate implications spec={separate['spec']!r}")
    print(f"[DIAG-D3a] separate implications rows={separate['rows']!r}")
    assert isinstance(whole["spec"], str)
    assert isinstance(separate["spec"], str)
    assert len(whole["applies"]) == 1 and len(separate["applies"]) == 2


@NATIVE_ONLY
def test_diag_d3_session_apply(temp_database):
    """DIAG-D3b: does the live WorkerSession accept R_DISJ?"""
    journal = tj.Journal(authoritative=False)
    live, _plan = _live_session([R_DISJ], journal)
    try:
        returned = live.apply_rule(R_DISJ)
        receipt = live.last_receipt()
        print(f"\n[DIAG-D3b] session apply returned={returned!r}")
        print(f"[DIAG-D3b] session receipt={receipt!r}")
        print(f"[DIAG-D3b] spec state={_spec_state(live)!r}")
        probes = {v: _probe_i1(live, v) for v in (1, 2, 3)}
        print(f"[DIAG-D3b] probes={probes!r}")
        assert receipt is not None
    finally:
        live.dispose()


@NATIVE_ONLY
def test_diag_d5c_reset_replay(temp_database):
    """DIAG-D5r: exact replay of test_d5c_reset, printing every step."""
    import tau_native
    import tau_shrink

    journal = tj.Journal(authoritative=False)
    live, plan = _d5_live(journal)
    try:
        refused, detail = _apply_outcome(live, R_WIDTH_FIRST)
        print(f"\n[DIAG-D5r] apply R_WIDTH_FIRST refused={refused} "
              f"detail={detail} receipt={live.last_receipt()!r} "
              f"rev={_spec_state(live)!r}")
        assert not refused
        assert _rows_i12(live, BOB)[26] == 5
        print("[DIAG-D5r] live allocation delta="
              f"{live.allocation.delta()!r}")
        journal.record(tj.RESET, phase=tj.PHASE_APPLY,
                       units=[(R_BASELINE, True)], outcome="RESET:1")
        live.dispose()
        live = ts.WorkerSession.spawn(_router(), cwd=REPO, env=_env(),
                                      plan=plan)
        live.journal = journal
        live.apply_rule(R_BASELINE, record=False, accumulate=True)
        print("[DIAG-D5r] post-RESET BOB probe="
              f"{_rows_i12(live, BOB)!r} rows="
              f"{_probe_rows(live, (26, 27, 28, 29))!r}")
        assert _rows_i12(live, BOB)[26] is None
        assert _probe_rows(live, (26, 27, 28, 29))[29] == 11
        # The runtime text the session is about to feed for the conflict
        # rule, prepared under THIS session's allocator (same call
        # apply_rule makes; preparing first only interns the same key).
        engine_text = tau_native.TauInterface.preprocess_spec_text(
            R_WIDTH_CONFLICT)
        with tau_shrink.speculative_allocation(
                allocator=live.allocation):
            prepared = tau_shrink.prepare_rule(
                engine_text,
                exclude_streams=live._excluded_streams(engine_text))
        print("[DIAG-D5r] prepared runtime text="
              f"{prepared.runtime_text!r}")
        print("[DIAG-D5r] prepared shrunk streams="
              f"{sorted(prepared.shrunk_streams)!r}")
        print("[DIAG-D5r] allocation delta before conflict apply="
              f"{live.allocation.delta()!r}")
        refused, detail = _apply_outcome(live, R_WIDTH_CONFLICT)
        print(f"[DIAG-D5r] apply R_WIDTH_CONFLICT refused={refused} "
              f"detail={detail} receipt={live.last_receipt()!r} "
              f"rev={_spec_state(live)!r}")
        print("[DIAG-D5r] allocation delta after conflict apply="
              f"{live.allocation.delta()!r}")
        print("[DIAG-D5r] probe 0001="
              f"{_rows_i12(live, '0001')!r}")
        print("[DIAG-D5r] probe 384-bit-1="
              f"{_rows_i12(live, '0' * 92 + '0001')!r}")
        print("[DIAG-D5r] probe BOB="
              f"{_rows_i12(live, BOB)!r}")
        print("[DIAG-D5r] probe CAROL="
              f"{_rows_i12(live, CAROL)!r}")
        # Comparison: the same rule prepared under a FRESH session.
        journal2 = tj.Journal(authoritative=False)
        fresh, _plan2 = _d5_live(journal2)
        try:
            with tau_shrink.speculative_allocation(
                    allocator=fresh.allocation):
                prepared2 = tau_shrink.prepare_rule(
                    engine_text,
                    exclude_streams=fresh._excluded_streams(engine_text))
            print("[DIAG-D5r] FRESH prepared runtime text="
                  f"{prepared2.runtime_text!r}")
            print("[DIAG-D5r] FRESH allocation delta="
                  f"{fresh.allocation.delta()!r}")
            refused2, detail2 = _apply_outcome(fresh, R_WIDTH_CONFLICT)
            print(f"[DIAG-D5r] FRESH apply refused={refused2} "
                  f"detail={detail2} receipt={fresh.last_receipt()!r}")
            print("[DIAG-D5r] FRESH probe 0001="
                  f"{_rows_i12(fresh, '0001')!r}")
        finally:
            fresh.dispose()
    finally:
        live.dispose()


@NATIVE_ONLY
def test_diag_d5_probe_semantics(temp_database):
    """DIAG-D5p: guard-false probe -- explicit i12 vs i12 unfed."""
    journal = tj.Journal(authoritative=False)
    live, _plan = _d5_live(journal)
    try:
        assert not _apply_outcome(live, R_WIDTH_FIRST)[0]
        print("\n[DIAG-D5p] _rows_i12 CAROL (guard false, explicit i12)="
              f"{_rows_i12(live, CAROL)!r}")
        print("[DIAG-D5p] _rows_i12 0001 (guard false, explicit i12)="
              f"{_rows_i12(live, '0001')!r}")
        print("[DIAG-D5p] _rows_i12 BOB (guard true)="
              f"{_rows_i12(live, BOB)!r}")
        print("[DIAG-D5p] _probe_rows (i12 unfed)="
              f"{_probe_rows(live, (26, 27, 28, 29))!r}")
        assert _rows_i12(live, BOB)[26] == 5
    finally:
        live.dispose()
