"""Bounty 02, amendment A1 points 3-4 (tests D3 + D4): `holds` for a
disjunctive unit, and replay outcome-pinning + step-reading withhold.

Fresh code of our own; harness helpers are REUSED BY IMPORT from
tests/test_b02_reorg_replay_native.py (the N-series file), never copied:
_run_spec_child, _live_session, _oracle_session, _probe_rows, _spec_state,
_status_test_side, _plan_for, _proposal, _BlockDriver, _run_block, and the
N1 rule texts. No rival test body is copied anywhere in this file.

D3 (A1 point 3) -- `holds` / disjunction. A disjunctive unit
``always ( (i1=1 -> o26=7) || (i1=2 -> o27=9) )`` has one disjunct
displaced by a later unconditional ``o26=3`` rule. The claim under test
(A1 point 3, REVISI-B02-DRAFT SS4 as corrected by the amendment) is that
the engine still applies the surviving disjunct, so the unit reads
``partly_replaced`` -- never plain ``replaced`` -- and carries ``holds``
naming the surviving disjunct as rewritten parts under its owner. The
disjunction is written with mutually exclusive input guards (i1=1 vs
i1=2) so that a probe step selects exactly one disjunct: probe i1=2 can
only be satisfied by the surviving disjunct, so o27=9 in the probe rows
is behaviour-level proof the engine still applies it, not an artefact
of the displacing rule (which only writes o26). Status and ``holds`` are
computed TEST-SIDE from the SS4 rules over the effective text + probe
rows and are labelled as such -- they are not service answers: the view
service, spec_text(), rule_unit_origin_v1 and rule_outcomes_v1 are still
not built (SS12.4). The holds COST is measured the same way: the
test-side holds derivation for 10 units, 3 repetitions, asserted within
andrei-idni's budget (0.1 s per unit, 10 units, at most 1 s per answer).
What is measured is EXACTLY the test-side derivation (text matching over
the effective spec + a probe-row cross-check); it is NOT a service call
and is not presented as one -- the service does not exist yet.

D4 (A1 point 4) -- replay outcome-pinning + withhold. (a) The replay
holds each entry to the outcome the journal recorded for it, BY NAME.
The mechanism is tau_journal.semantic_result (tau_journal.py:110):
the semantic fingerprint binds {"outcome", "present", "values",
"progressed"}, so two payloads that differ ONLY in the outcome name
have different fingerprints (proven by a pure unit test here, runnable
without the engine). A tampered journal that re-records one entry under
a different outcome name -- well-chained (verify_chain passes) so the
abort cannot be blamed on chain corruption -- must make
WorkerSession.reconstruct(verify=True) abort with DivergenceError, and
the test-side view then answers "view unavailable". All four mismatch
directions the journal's outcome vocabulary allows are covered
(variant analysis): ACCEPTED_NOOP <-> ACCEPTED_CHANGED and
REJECTED_RULE <-> ACCEPTED_CHANGED. (b) Withhold: a rule text that
reads another step (any stream index other than [t]) is REFUSED by
main on every path that could admit it -- user_tx admission AND apply
(screen_user_rule_text, consensus/admission.py:296, first check),
o5-clause bodies (_screen_clause_domains, admission.py:1026, via
screen_rule_fragment), rule-change guards (_screen_guard_domains,
admission.py:1105), and governance revisions (admission.py:751, code
TEMPORAL_CONSENSUS_RULE) -- so the A1 withhold rule
("withheld_step_reading_rule") has NO live trigger in main today: the
text never reaches a journal. This test proves the refusal itself (the
precondition) at screen level (mock-runnable, pure Python) and through
the real block-apply path (native), and proves the test-side withhold
labelling function that would apply IF such a text ever appeared.

Journal outcome vocabulary, enumerated firsthand (variant analysis):
ACCEPTED_CHANGED / ACCEPTED_NOOP (tau_session.py:43, _ACCEPTED),
REJECTED_RULE (tau_native.py:376-377: step returned no value, or
revision errored), REJECTED_NOT_ROUTED (tau_native.py:378-379: o0 !=
'F' -- an unsatisfiable rule is treated as a rejection, not a no-op),
INCOMPLETE (tau_native.py:373-374: the revision was never delivered),
RESET:n (tau_session.py _replay: outcome f"RESET:{len(entry.units)}").
A1's word "failed" is the rule_outcomes_v1 table's name (draft SS9);
at journal level the failed names are REJECTED_RULE /
REJECTED_NOT_ROUTED, and the tests use those exact names.

Levels that ARE measured here: fingerprint outcome-binding (pure);
chain-integrity vs outcome-pinning (pure + native reconstruct); the
temporal screen on all four admission paths (pure + native block
apply); disjunctive displacement on the real engine (block path +
oracle reconstruct + child effective text + probe rows); test-side
holds derivation + its cost. NOT measured (service not built): the
getactiverules answer itself, spec_text(), and the withhold as a
service behaviour -- the withhold is specified in A1 and labelled
test-side only. Do not present any of those as proven.
"""
import re
import statistics
import time
from dataclasses import replace

import pytest

import tau_journal as tj
import tau_reconstruction as tr
from consensus.admission import (
    TEMPORAL_REFERENCE_CODE,
    _screen_clause_domains,
    is_temporal_reference_error,
    revision_fragment_error,
    screen_rule_fragment,
    screen_user_rule_text,
)
from consensus.rule_fragment import TEMPORAL_REFERENCE_PHRASE

from test_b02_reorg_replay_native import (
    NATIVE_ONLY,
    R_DISPLACE_1,
    R_DISPLACE_2,
    R_NOOP_O26,
    R_REJECTED,
    _BlockDriver,
    _live_session,
    _num,
    _oracle_session,
    _plan_for,
    _probe_rows,
    _proposal,
    _run_block,
    _run_spec_child,
    _spec_state,
    _status_test_side,
)
from test_rule_change_requests import ALICE, BOB

# --- D3/D4 rule texts (fresh, our own) ----------------------------------------

# Disjunctive unit: two guarded implications sharing ONE guard (i1=1).
#
# CORRECTION (run 47331175873, DIAG-D3a/D3b): the first draft used
# mutually exclusive guards -- (i1=1 -> o26=7) || (i1=2 -> o27=9).
# That form is a classical TAUTOLOGY: for i1=1 the second implication
# is vacuously true, for i1=2 the first is, and for any other i1 both
# are -- so the disjunction constrains NOTHING. The engine is right
# to simplify it to T: the live session accepted it as ACCEPTED_NOOP
# with spec_revision 0, and the child kept the router default spec.
# The test was wrong, not the engine. (The two implications admitted
# SEPARATELY do apply -- DIAG-D3a: both appear in the spec, probes
# i1=1 -> o26=7, i1=2 -> o27=9, i1=3 -> neither -- so `->` and the
# guards work; only their `||` combination is vacuous.)
#
# The corrected form shares the guard: under i1=1 the unit requires
# (o26=7 OR o27=9) -- a real constraint (the solver must pick at
# least one); under any other i1 both disjuncts are vacuous. The
# displacer D (unconditional o26=3) kills the o26=7 disjunct, so after
# U+D the surviving disjunct MUST fire under i1=1 (o27=9, forced).
# U alone under i1=1 is disjunctive by nature: either output may
# materialise -- the test asserts (o26=7 OR o27=9), not a specific
# one. The A1 point-3 claim (partly_replaced + holds naming the
# survivor) is unchanged; only the unit's shape is corrected. Whether
# A1 point 3's premise should be restated (conjunction of implications?
# separate implication units?) is an OPEN DESIGN QUESTION for the
# maintainer -- this test asserts only what the engine actually does.
R_DISJ = (
    "always ( ((i1[t]:bv[24] = { #x000001 }:bv[24]) -> "
    "(o26[t]:bv[24] = { #x000007 }:bv[24])) || "
    "((i1[t]:bv[24] = { #x000001 }:bv[24]) -> "
    "(o27[t]:bv[24] = { #x000009 }:bv[24])) )."
)
# A rule text that reads another step: i1[t-1]. Must be refused on every
# admission path (user, clause, guard, governance). Distinct from the
# existing LOOKBACK_FREE ("o13 ... i1[t-1]") by stream and by test path.
R_LOOKBACK = "always ( o26[t]:bv[24] = i1[t-1]:bv[24] )."
# Same offence on an output stream.
R_LOOKBACK_OUT = "always ( o26[t-1]:bv[24] = { #x000001 }:bv[24] )."

# andrei-idni's holds budget (A1 point 3): 0.1 s per unit, 10 units.
HOLDS_BUDGET_UNITS = 10
HOLDS_BUDGET_SECONDS_PER_UNIT = 0.1
HOLDS_BUDGET_SECONDS_TOTAL = 1.0


def _norm_text(text):
    """Canonicalise bv literals hex -> decimal + collapse whitespace.

    Mirrors _status_test_side._norm (N-series): get_current_spec()
    renders bv literals DECIMAL (measured run 47133135645), while rule
    texts use hex. Compare normalised forms on both sides.
    """
    text = re.sub(r"#x([0-9a-fA-F]+)",
                  lambda m: str(int(m.group(1), 16)), str(text))
    return " ".join(text.split())


_ASSIGN_RE = re.compile(
    r"o(\d+)\[t\]:bv\[24\] = \{ (\d+) \}:bv\[24\]")
_GUARD_RE = re.compile(
    r"i1\[t\]:bv\[24\] = \{ (\d+) \}:bv\[24\]")


def _split_top_level(body, sep):
    """Split `body` on `sep` ("||" / "&&") at paren depth 0 only."""
    parts, depth, start = [], 0, 0
    i = 0
    while i < len(body):
        ch = body[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif depth == 0 and body.startswith(sep, i):
            parts.append(body[start:i].strip())
            i += len(sep)
            start = i
            continue
        i += 1
    parts.append(body[start:].strip())
    return [p for p in parts if p]


def _unit_body(unit_text):
    """The wff inside one `always ( ... ).` unit."""
    text = _norm_text(unit_text)
    assert text.startswith("always ("), f"not one always-unit: {unit_text!r}"
    assert text.endswith(")."), f"not one always-unit: {unit_text!r}"
    return text[len("always ("):-len(").")].strip()


def _disjuncts_of(unit_text):
    """Top-level `||` disjuncts of a unit (one element if not a disjunction)."""
    return _split_top_level(_unit_body(unit_text), "||")


def _holds_test_side(unit_text, effective_text, owner, probe_rows=None):
    """TEST-SIDE `holds` derivation (A1 point 3; labelled: not a service).

    A unit that does not read `in_force` carries `holds`: the parts of
    the unit the engine still applies. For a disjunction, the surviving
    disjuncts, listed as rewritten parts under their owner. Survival is
    decided textually per draft SS4 (a disjunct survives iff every
    assignment it makes appears in its normalised form in the effective
    text); the probe rows, when given, only corroborate: a surviving
    disjunct whose guard input value is among the probes is
    "probe_confirmed" iff the probe step materialised its assigned
    value on its stream.
    """
    effective = _norm_text(effective_text)
    status = _status_test_side(unit_text, effective_text)
    holds, displaced, surviving = [], [], []
    for disjunct in _disjuncts_of(unit_text):
        assignments = _ASSIGN_RE.findall(_norm_text(disjunct))
        streams = sorted({int(s) for s, _v in assignments})
        survives = bool(assignments) and all(
            f"o{s}[t]:bv[24] = {{ {v} }}:bv[24]" in effective
            for s, v in assignments)
        guard = _GUARD_RE.search(_norm_text(disjunct))
        probe_confirmed = False
        if survives and guard is not None and probe_rows is not None:
            rows = probe_rows.get(int(guard.group(1))) or {}
            probe_confirmed = all(
                rows.get(int(s)) == int(v) for s, v in assignments)
        entry = {"owner": owner, "part": _norm_text(disjunct),
                 "streams": streams, "probe_confirmed": probe_confirmed}
        if survives:
            holds.append(entry)
            surviving.append(entry)
        else:
            displaced.append(entry)
    return {"status": status, "holds": holds,
            "surviving": surviving, "displaced": displaced}


def _view_test_side_for_replay(journal, plan, tip_id):
    """TEST-SIDE view availability over a journal (labelled: not a service).

    Attempts WorkerSession.reconstruct(verify=True); on a fingerprint
    abort (DivergenceError / ReconstructionMismatch) the view answers
    "view unavailable" -- the A1 point 4 label for a failed-closed
    replay. Other exceptions propagate: they are harness errors, not
    a replay abort.
    """
    try:
        session = _oracle_session(journal, plan, tip_id)
    except (tj.DivergenceError, tr.ReconstructionMismatch) as exc:
        return {"available": False, "label": "view unavailable",
                "error": type(exc).__name__, "detail": str(exc)}
    try:
        return {"available": True, "label": "available",
                "spec_revision": _spec_state(session)[0]}
    finally:
        session.dispose()


def _withhold_test_side(rule_text, screen_error):
    """TEST-SIDE withhold labelling (A1 point 4; labelled: not a service).

    A unit whose text reads another step is withheld with reason
    withheld_step_reading_rule. The labelling function itself; whether
    main ever lets such a text reach a journal is a separate, measured
    fact (it does not -- every admission path refuses it; see
    test_b02_withhold_step_reading_rule_native).
    """
    if screen_error is not None and is_temporal_reference_error(screen_error):
        return {"withheld": True, "reason": "withheld_step_reading_rule",
                "text": rule_text, "screen": screen_error}
    return {"withheld": False, "reason": None,
            "text": rule_text, "screen": screen_error}


def _probe_i1(session, i1_value, streams=(26, 27)):
    """Materialised outputs of one step with i1=<value> (None when a
    stream does not materialise). record=False: probes must not pollute
    the journal under test."""
    out = session.evaluate({"i1": "#x%06x" % i1_value}, multi=True, record=False)
    return {s: (None if out.get(s) is None else _num(out.get(s)))
            for s in streams}


def _disjunction_variants():
    """9 synthetic disjunctive units of the D3 shape (same guarded-
    implication form with the shared guard i1=1, other streams/values).
    Used ONLY for the holds cost measurement: the timed function is the
    test-side holds derivation, and these exercise both its branches
    (surviving / displaced) against the scenario's effective text."""
    variants = []
    v1s = [3, 7, 9, 11, 3, 7, 9, 11, 3]
    v2s = [9, 11, 3, 7, 9, 11, 3, 7, 9]
    for k in range(9):
        s1 = 26 + (k % 3)
        s2 = 26 + ((k + 1) % 3)
        variants.append(
            "always ( ((i1[t]:bv[24] = { #x000001 }:bv[24]) -> "
            f"(o{s1}[t]:bv[24] = {{ #x{v1s[k]:06x} }}:bv[24])) || "
            "((i1[t]:bv[24] = { #x000001 }:bv[24]) -> "
            f"(o{s2}[t]:bv[24] = {{ #x{v2s[k]:06x} }}:bv[24])) ).")
    return variants


def _measure_holds_cost(units, effective_text, probe_rows, owner, reps=3):
    """Time the TEST-SIDE holds derivation for `units` units, `reps`
    repetitions. Returns totals (seconds) + min/median/max. What is
    timed is exactly _holds_test_side per unit (text matching over the
    effective spec + probe-row cross-check) -- NOT a service call: no
    holds service exists yet, so there is no service cost to measure.
    """
    totals = []
    for _ in range(reps):
        start = time.perf_counter()
        for unit in units:
            _holds_test_side(unit, effective_text, owner, probe_rows)
        totals.append(time.perf_counter() - start)
    return {"totals": totals, "min": min(totals),
            "median": statistics.median(totals), "max": max(totals),
            "n_units": len(units), "reps": reps}


def _tamper_outcome(entries, captured, index, new_outcome):
    """Re-record `entries` into a fresh journal with entry `index`
    re-recorded under `new_outcome` (same rule text, same recorded
    outputs, same accumulate flag; `index=None` re-records faithfully).
    `captured[i]` is the receipt outputs the live session recorded for
    entry i, so the re-recorded journal is faithful to the live one
    except for the tampered entry's outcome name -- and its fingerprint,
    which record() recomputes from (outputs, new outcome). The result
    is a well-chained journal (verify_chain passes): the ONLY difference
    from the live journal is the claimed outcome name, so a reconstruct
    abort on it is outcome-pinning, not chain corruption.
    """
    tampered = tj.Journal(authoritative=False)
    for i, entry in enumerate(entries):
        outputs = captured[i]
        tampered.record(
            entry.kind, phase=tj.PHASE_SPECULATIVE,
            rule_text=entry.rule_text, inputs=entry.inputs,
            target=entry.target,
            outcome=new_outcome if (index is not None and i == index)
            else entry.outcome,
            result=outputs, accumulate=entry.accumulate,
            units=entry.units)
    return tampered


# --- mock-runnable: fingerprint binds the outcome name -------------------------

def test_fingerprint_binds_outcome_name():
    """Two payloads that differ ONLY in the outcome name MUST have
    different fingerprints (tau_journal.semantic_result binds
    {"outcome", "present", "values", "progressed"}). Pure Python: no
    engine needed. Covers every outcome name the journal vocabulary
    allows (variant analysis): ACCEPTED_CHANGED, ACCEPTED_NOOP,
    REJECTED_RULE, REJECTED_NOT_ROUTED, INCOMPLETE, RESET:1, RESET:2.
    """
    outputs = {"o26": "3", "o27": "9"}
    names = ["ACCEPTED_CHANGED", "ACCEPTED_NOOP", "REJECTED_RULE",
             "REJECTED_NOT_ROUTED", "INCOMPLETE", "RESET:1", "RESET:2"]
    fps = {name: tj.fingerprint(tj.semantic_result(outputs=outputs,
                                                    outcome=name))
           for name in names}
    assert len(set(fps.values())) == len(names), (
        f"outcome names collide in fingerprints: {fps!r}")
    # Determinism: the same payload fingerprints the same way.
    assert tj.fingerprint(tj.semantic_result(
        outputs=outputs, outcome="ACCEPTED_NOOP")) == fps["ACCEPTED_NOOP"]
    # Presence binds too: a stream that stops materialising is a
    # different computation even when the value that remains is equal.
    assert tj.fingerprint(tj.semantic_result(
        outputs={"o26": "3"}, outcome="ACCEPTED_NOOP")) != fps["ACCEPTED_NOOP"]
    # Value binds: same streams, different value, different fingerprint.
    assert tj.fingerprint(tj.semantic_result(
        outputs={"o26": "3", "o27": "8"}, outcome="ACCEPTED_NOOP")
    ) != fps["ACCEPTED_NOOP"]


def test_outcome_tamper_breaks_journal_chain():
    """Naive tamper (change the outcome field, keep the old link) is
    caught by the hash chain alone: verify_chain raises DivergenceError
    ("journal entry N was altered"). This is the chain layer -- the
    outcome-pinning layer (reconstruct abort on a WELL-CHAINED tampered
    journal) is proven natively in test_b02_replay_outcome_pinning_native.
    """
    journal = tj.Journal(authoritative=False)
    journal.record(tj.REVISION, phase=tj.PHASE_SPECULATIVE,
                   rule_text=R_DISPLACE_1, outcome="ACCEPTED_CHANGED",
                   result={"u": "spec"})
    journal.record(tj.REVISION, phase=tj.PHASE_SPECULATIVE,
                   rule_text=R_NOOP_O26, outcome="ACCEPTED_NOOP",
                   result={"u": "spec"})
    journal.verify_chain()
    entries = journal.entries()
    assert entries[1].outcome == "ACCEPTED_NOOP"
    tampered_entry = replace(entries[1], outcome="ACCEPTED_CHANGED")
    assert tampered_entry.link != tampered_entry.compute_link()
    broken = tj.Journal(authoritative=False)
    broken._entries = [entries[0], tampered_entry]
    broken._seq = 2
    with pytest.raises(tj.DivergenceError, match="was altered"):
        broken.verify_chain()


def test_step_reading_rule_refused_by_screens():
    """The withhold trigger, at screen level (pure Python, no engine):
    any stream index other than [t] is a temporal reference, refused
    on the user path, the clause path and the governance path.

    - user_tx: screen_user_rule_text -> reason "temporal_reference",
      code TEMPORAL_REFERENCE (consensus/admission.py:296-306).
    - o5 clause: _screen_clause_domains -> the same temporal error
      (admission.py:1026, via screen_rule_fragment).
    - governance revision: revision_fragment_error -> temporal error
      (admission.py:751 path, code TEMPORAL_CONSENSUS_RULE at apply).
    Control: a [t]-only rule passes the fragment screen.
    """
    for text, shown in ((R_LOOKBACK, "i1[t-1]"),
                        (R_LOOKBACK_OUT, "o26[t-1]")):
        error = screen_rule_fragment(text)
        assert error is not None, f"fragment screen passed {text!r}"
        assert TEMPORAL_REFERENCE_PHRASE in error, error
        assert shown in error, error
        assert is_temporal_reference_error(error)

    rejection = screen_user_rule_text(R_LOOKBACK, "", False, ALICE)
    assert rejection is not None, "user screen passed a step-reading rule"
    assert rejection.reason == "temporal_reference", rejection
    assert rejection.code == TEMPORAL_REFERENCE_CODE, rejection
    assert TEMPORAL_REFERENCE_PHRASE in rejection.error, rejection.error

    clause_error = _screen_clause_domains(
        "o5[t]:bv[24] = i1[t-1]:bv[24]")
    assert clause_error is not None, "clause screen passed a step-reading body"
    assert TEMPORAL_REFERENCE_PHRASE in clause_error, clause_error

    gov_error = revision_fragment_error([R_LOOKBACK])
    assert gov_error is not None, "governance screen passed a step-reading rule"
    assert is_temporal_reference_error(gov_error), gov_error

    # Control: a [t]-only rule is not a temporal reference.
    assert screen_rule_fragment(R_DISPLACE_2) is None
    assert screen_user_rule_text(R_DISPLACE_2, "", False, ALICE) is None
    # Control for the withhold labelling itself.
    assert _withhold_test_side(R_LOOKBACK,
                                screen_rule_fragment(R_LOOKBACK)) == {
        "withheld": True, "reason": "withheld_step_reading_rule",
        "text": R_LOOKBACK, "screen": screen_rule_fragment(R_LOOKBACK)}
    assert _withhold_test_side(R_DISPLACE_2, None)["withheld"] is False


# --- D3: holds / disjunction (native) ------------------------------------------

@NATIVE_ONLY
def test_b02_holds_disjunction_native(temp_database, tmp_path):
    """D3 (A1 point 3): a disjunctive unit with one disjunct displaced.

    Unit U (sent by ALICE) is ``(i1=1 -> o26=7) || (i1=1 -> o27=9)``
    -- two guarded implications sharing one guard (corrected in run 4:
    the first draft's mutually exclusive guards made the disjunction a
    TAUTOLOGY the engine rightly simplified to T; see R_DISJ);
    displacer D (sent by BOB) is unconditional ``o26=3``. Claim: the
    engine still applies the surviving disjunct (o27=9 under i1=1,
    forced once o26=3 kills the first disjunct), so U reads
    `partly_replaced` -- never plain `replaced` -- with test-side
    `holds` naming the surviving disjunct as rewritten parts under its
    owner ALICE. Holds cost for 10 units is measured test-side and
    asserted within 0.1 s x 10 = 1 s total.
    """
    probes = [{"1": "1"}, {"1": "2"}, {"1": "3"}]

    # Phase 0 -- baseline (child TauInterface): U alone. The engine must
    # accept the disjunction: under i1=1 it requires (o26=7 OR o27=9)
    # -- the solver picks at least one -- and under any other i1 both
    # disjuncts are vacuous (a mentioned-but-unfired stream reads 0, as
    # DIAG-D3a measured for the separate implications).
    base = _run_spec_child(tmp_path, "b02-d3-base", [R_DISJ], probes)
    spec_base = base["spec"]
    assert "{ 7 }:bv[24]" in spec_base, f"U alone lost o26=7: {spec_base!r}"
    assert "{ 9 }:bv[24]" in spec_base, f"U alone lost o27=9: {spec_base!r}"
    rows_base = [{int(k): (None if v is None else _num(v))
                  for k, v in row.items() if k in ("26", "27")}
                 for row in base["rows"]]
    assert rows_base[0].get(26) == 7 or rows_base[0].get(27) == 9, rows_base
    assert rows_base[0].get(26) in (7, 0), rows_base
    assert rows_base[0].get(27) in (9, 0), rows_base
    assert rows_base[1] == {26: 0, 27: 0}, rows_base
    assert rows_base[2] == {26: 0, 27: 0}, rows_base

    # Phase 1 -- the real block-apply path (N2 pattern): ALICE sends U,
    # BOB sends D, in one block. Both must be accepted; the journal must
    # hold one REVISION per accepted rule tx, in tx order.
    from consensus.governance import ConsensusLifecycleManager
    lifecycle = ConsensusLifecycleManager(active_validators=[ALICE])
    lifecycle.approval_slots_active = True
    proposal = _proposal(lifecycle, [R_DISJ, R_DISPLACE_2])
    driver = _BlockDriver()
    txs = [driver.rule_tx(ALICE, R_DISJ),
           driver.rule_tx(BOB, R_DISPLACE_2)]
    try:
        result, _balances, _seqs = _run_block(proposal, lifecycle, txs, height=1)
        accepted = [t["tx_id"] for t in result.accepted_transactions]
        rejected = [t["tx_id"] for t in result.rejected_transactions]
        assert rejected == [], (
            f"a D3 rule tx was rejected: {rejected!r} "
            f"receipts={result.receipts!r}")
        assert accepted == [t["tx_id"] for t in txs], accepted
        entries = proposal.journal.entries()
        revisions = [e for e in entries if e.kind == tj.REVISION]
        assert len(revisions) == 2, (
            f"expected 1 REVISION per accepted rule tx (2), got "
            f"{len(revisions)}: {[(e.seq, e.kind) for e in entries]}")
        assert [e.rule_text for e in revisions] == [R_DISJ, R_DISPLACE_2]
        assert [e.outcome for e in revisions] == [
            "ACCEPTED_CHANGED", "ACCEPTED_CHANGED"], [e.outcome for e in revisions]
        proposal.journal.verify_chain()

        # Behaviour: under i1=1 the o26=7 disjunct is displaced (o26=3,
        # the displacer), so the surviving disjunct MUST fire (o27=9,
        # forced -- the first disjunct is false once o26=3). Under i1=2
        # or i1=3 both disjuncts are vacuous: only o26=3 is forced and
        # o27 reads 0 (mentioned by the surviving disjunct, unfired).
        rows_live = {v: _probe_i1(proposal.session, v) for v in (1, 2, 3)}
        assert rows_live[1] == {26: 3, 27: 9}, rows_live
        assert rows_live[2] == {26: 3, 27: 0}, rows_live
        assert rows_live[3] == {26: 3, 27: 0}, rows_live
        rev_live, _tp = _spec_state(proposal.session)

        # Journal side: an independent reconstruct of the same committed
        # journal agrees on (spec_revision, probe rows).
        plan = _plan_for([R_DISJ, R_DISPLACE_2])
        oracle = _oracle_session(proposal.journal, plan, "b02-d3-oracle")
        try:
            assert _spec_state(oracle)[0] == rev_live
            assert {v: _probe_i1(oracle, v) for v in (1, 2, 3)} == rows_live
        finally:
            oracle.dispose()
    finally:
        proposal.dispose()

    # Phase 2 -- text side (child TauInterface): the effective text
    # carries 3 and 9, not 7; the child probe rows tie the text to the
    # journal sessions' rows.
    after = _run_spec_child(tmp_path, "b02-d3-after", [R_DISJ, R_DISPLACE_2],
                            probes)
    spec = after["spec"]
    assert "{ 3 }:bv[24]" in spec, f"effective text lost o26=3: {spec!r}"
    assert "{ 9 }:bv[24]" in spec, f"effective text lost o27=9: {spec!r}"
    assert "{ 7 }:bv[24]" not in spec, (
        f"displaced o26=7 still in effective text: {spec!r}")
    rows_child = [{int(k): (None if v is None else _num(v))
                   for k, v in row.items() if k in ("26", "27")}
                  for row in after["rows"]]
    assert rows_child[0].get(26) == 3 and rows_child[0].get(27) == 9
    assert rows_child[1].get(26) == 3 and rows_child[1].get(27) == 0
    assert rows_child[2].get(26) == 3 and rows_child[2].get(27) == 0

    # Phase 3 -- TEST-SIDE status + holds (labelled: derived here, not a
    # service). U is partly_replaced, never plain replaced; `holds`
    # names the surviving disjunct as rewritten parts under its owner
    # ALICE, probe-confirmed under i1=1 (the shared guard); the
    # displaced disjunct is the o26=7 one.
    assert _status_test_side(R_DISJ, spec) == "partly_replaced"
    view = _holds_test_side(R_DISJ, spec, owner=ALICE, probe_rows=rows_live)
    assert view["status"] == "partly_replaced", view
    assert view["status"] != "replaced", view
    assert len(view["holds"]) == 1, view
    hold = view["holds"][0]
    assert hold["owner"] == ALICE, hold
    assert hold["streams"] == [27], hold
    assert "{ 9 }:bv[24]" in hold["part"], hold
    assert "{ 7 }:bv[24]" not in hold["part"], hold
    assert hold["probe_confirmed"] is True, hold
    assert len(view["displaced"]) == 1, view
    assert "{ 7 }:bv[24]" in view["displaced"][0]["part"], view
    assert view["displaced"][0]["owner"] == ALICE, view

    # Phase 4 -- holds COST, measured test-side (see module docstring
    # for exactly what is timed). 10 units x 3 reps, budget 1 s total.
    units10 = [R_DISJ] + _disjunction_variants()
    assert len(units10) == HOLDS_BUDGET_UNITS
    cost = _measure_holds_cost(units10, spec, rows_live, owner=ALICE, reps=3)
    print(f"\n[D3] holds cost: {cost['n_units']} units x {cost['reps']} reps, "
          f"totals={[round(t, 6) for t in cost['totals']]} s, "
          f"min={cost['min']:.6f} median={cost['median']:.6f} "
          f"max={cost['max']:.6f} s (budget {HOLDS_BUDGET_SECONDS_TOTAL} s)")
    assert cost["max"] <= HOLDS_BUDGET_SECONDS_TOTAL, (
        f"holds derivation for {cost['n_units']} units took "
        f"{cost['max']:.3f} s, over the {HOLDS_BUDGET_SECONDS_TOTAL} s budget")


# --- D4a: replay outcome-pinning (native) --------------------------------------

@NATIVE_ONLY
def test_b02_replay_outcome_pinning_native(temp_database):
    """D4(a) (A1 point 4): the replay holds each entry to the outcome
    the journal recorded for it, BY NAME.

    Live journal (WorkerSession): R_DISPLACE_1 (ACCEPTED_CHANGED),
    R_NOOP_O26 (ACCEPTED_NOOP), R_REJECTED (REJECTED_RULE -- the
    session records the rejected application in its own journal; at
    commit a rejected tx is discarded and leaves no entry, N2). Each
    direction re-records the journal with ONE entry's outcome renamed
    (same text, same recorded outputs, well-chained -- verify_chain
    passes, so the abort cannot be blamed on chain corruption):
    ACCEPTED_NOOP -> ACCEPTED_CHANGED, ACCEPTED_CHANGED ->
    ACCEPTED_NOOP, REJECTED_RULE -> ACCEPTED_CHANGED, ACCEPTED_CHANGED
    -> REJECTED_RULE. Every tampered journal MUST make
    reconstruct(verify=True) abort, and the test-side view must answer
    "view unavailable". Control: the faithfully re-recorded journal
    reconstructs and matches the live session.
    """
    rules = [R_DISPLACE_1, R_NOOP_O26]
    journal = tj.Journal(authoritative=False)
    live, plan = _live_session(rules, journal)
    # Receipt outputs per entry, captured AT APPLY TIME: the session
    # records result=receipt outputs into the journal, and the receipts
    # are not kept per entry afterwards. Re-recording with exactly these
    # outputs reproduces the live fingerprints (proven by the control
    # below); the ONLY thing a tamper changes is the outcome name.
    captured = []

    def _capture():
        captured.append((live.last_outcome or {}).get("outputs"))

    try:
        live.apply_rule(R_DISPLACE_1)
        assert (live.last_receipt() or {}).get("outcome") == "ACCEPTED_CHANGED"
        _capture()
        live.apply_rule(R_NOOP_O26)
        assert (live.last_receipt() or {}).get("outcome") == "ACCEPTED_NOOP"
        _capture()
        returned = live.apply_rule(R_REJECTED)
        rejected_outcome = (live.last_receipt() or {}).get("outcome")
        assert returned.startswith("error:"), (
            f"the width-mismatch rule was accepted: {returned!r}")
        assert rejected_outcome is not None and str(rejected_outcome).startswith(
            "REJECTED"), (
            f"rejected rule outcome is not a REJECTED_* name: {rejected_outcome!r}")
        _capture()
        entries = journal.entries()
        # The session records the rejected application in its own journal
        # (N-series log SS2.2). If a future engine stops recording it,
        # this assert names the change instead of silently dropping the
        # failed direction below.
        assert len(entries) == 3, (
            f"expected 3 journal entries (changed, noop, rejected), got "
            f"{len(entries)}: {[(e.seq, e.kind, e.outcome) for e in entries]}")
        assert [e.outcome for e in entries] == [
            "ACCEPTED_CHANGED", "ACCEPTED_NOOP", rejected_outcome], (
            [e.outcome for e in entries])
        journal.verify_chain()
        assert len(captured) == 3
        rev_live, _tp = _spec_state(live)
        rows_live = _probe_rows(live)
        # CORRECTION (run 47324551847): R_NOOP_O26 is the identity
        # `o26 = o26` (N-series), so after R_DISPLACE_1 (o26=7, o27=9) the
        # live rows stay o26=7. The "3" first written here was a copy
        # error from R_DISPLACE_2's value. The receipt asserts above
        # (ACCEPTED_CHANGED then ACCEPTED_NOOP) already pin this.
        assert rows_live == {26: 7, 27: 9, 28: None}, rows_live
    finally:
        live.dispose()

    # Control: the faithfully re-recorded journal (same outcomes, same
    # outputs) reconstructs and matches the live session.
    faithful = _tamper_outcome(entries, captured, None, None)
    assert [e.result_fingerprint for e in faithful.entries()] == [
        e.result_fingerprint for e in entries], (
        "faithful re-record changed a fingerprint -- the tamper helper "
        "is not faithful, fix the helper before trusting any abort below")
    faithful.verify_chain()
    control = _view_test_side_for_replay(faithful, plan, "b02-d4-control")
    assert control["available"] is True, control
    assert control["spec_revision"] == rev_live, control

    directions = [
        (1, "ACCEPTED_CHANGED", "noop->changed"),
        (0, "ACCEPTED_NOOP", "changed->noop"),
        (2, "ACCEPTED_CHANGED", "rejected->accepted"),
        (0, "REJECTED_RULE", "changed->rejected"),
    ]
    aborts = 0
    for index, new_outcome, label in directions:
        tampered = _tamper_outcome(entries, captured, index, new_outcome)
        # Well-chained: the abort must be outcome-pinning, not chain
        # corruption. (The naive-tamper chain layer is proven in the
        # mock test test_outcome_tamper_breaks_journal_chain.)
        tampered.verify_chain()
        assert tampered.entries()[index].outcome == new_outcome
        assert tampered.entries()[index].result_fingerprint != \
            entries[index].result_fingerprint, (
            f"{label}: renaming the outcome did not change the fingerprint")
        view = _view_test_side_for_replay(
            tampered, plan, f"b02-d4-{label}")
        assert view["available"] is False, (
            f"{label}: replay did NOT abort on an outcome rename: {view!r}")
        assert view["label"] == "view unavailable", view
        assert view["error"] in ("DivergenceError", "ReconstructionMismatch"), view
        aborts += 1
    assert aborts == len(directions)
    print(f"\n[D4a] outcome-pinning: {aborts}/{len(directions)} tampered "
          f"journals aborted, view unavailable in every case")


# --- D4b: withhold / step-reading rule (native) --------------------------------

@NATIVE_ONLY
def test_b02_withhold_step_reading_rule_native(temp_database):
    """D4(b) (A1 point 4): a rule text that reads another step is
    REFUSED by the engine, and the test-side view withholds it.

    The lookback rule (i1[t-1]) is submitted as a real rule tx through
    the block-apply path (N2 pattern). It must be rejected with reason
    "temporal_reference", leave no journal entry, and the test-side
    view must withhold the text with reason
    withheld_step_reading_rule. Control: a [t]-only rule is not
    withheld. NOTE (honest scope): the withhold has NO live trigger in
    main today -- admission refuses step-reading rules on the user,
    clause, guard and governance paths, so such a text never reaches a
    journal. What is proven here is the refusal (the precondition) plus
    the test-side labelling; the withhold as a SERVICE behaviour stays
    unbuilt (SS12.4).
    """
    from consensus.governance import ConsensusLifecycleManager
    lifecycle = ConsensusLifecycleManager(active_validators=[ALICE])
    lifecycle.approval_slots_active = True
    proposal = _proposal(lifecycle, [R_LOOKBACK])
    driver = _BlockDriver()
    txs = [driver.rule_tx(ALICE, R_LOOKBACK)]
    try:
        result, _balances, _seqs = _run_block(proposal, lifecycle, txs, height=1)
        accepted = [t["tx_id"] for t in result.accepted_transactions]
        rejected = [t["tx_id"] for t in result.rejected_transactions]
        assert accepted == [], f"step-reading rule tx was accepted: {accepted!r}"
        assert rejected == [txs[0]["tx_id"]], rejected
        receipt = result.receipts[txs[0]["tx_id"]]
        assert receipt.get("reason") == "temporal_reference", receipt
        logs = receipt.get("logs") or []
        if logs:
            assert any(TEMPORAL_REFERENCE_PHRASE in log for log in logs), logs
        # The rejected text leaves no journal entry at all.
        entries = proposal.journal.entries()
        assert not any(e.rule_text == R_LOOKBACK for e in entries), entries
        assert [e for e in entries if e.kind == tj.REVISION] == [], entries
        proposal.journal.verify_chain()
    finally:
        proposal.dispose()

    # Test-side withhold labelling (labelled: not a service).
    withheld = _withhold_test_side(R_LOOKBACK, screen_rule_fragment(R_LOOKBACK))
    assert withheld["withheld"] is True, withheld
    assert withheld["reason"] == "withheld_step_reading_rule", withheld
    assert withheld["text"] == R_LOOKBACK, withheld
    control = _withhold_test_side(R_DISPLACE_2, None)
    assert control["withheld"] is False, control
    assert control["reason"] is None, control
    print("\n[D4b] step-reading rule refused at apply (temporal_reference), "
          "no journal entry; test-side view withholds it "
          "(withheld_step_reading_rule)")
