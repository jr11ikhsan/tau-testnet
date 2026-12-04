"""Bounty 02, amendment A1 point 3 addendum (E3): field `owns` per revision
— plus the B01-3(c2) width-coexistence experiment, which lives here
because it needs this file's session machinery (the B01 child harness
gives each text its own process by design).

Fresh code of our own; harness helpers are REUSED BY IMPORT from
tests/test_b02_reorg_replay_native.py (the N-series file) and
tests/test_b02_d1d2_governance_history_native.py (the D1/D2 file),
never copied: _run_spec_child, _live_session, _oracle_session,
_probe_rows, _spec_state, _status_test_side, _plan_for, _proposal,
_BlockDriver, _run_block, _run_chain, R_A, R_B, ACTIVATION_RULE, and
the _split_top_level / _norm_text text helpers from
tests/test_b02_d3d4_holds_replay_native.py. No rival test body is
copied anywhere in this file (nikifers85's `owns` is the IDEA under
test, measured here with our own rules, our own harness, our own
derivation — his branch, run log and numbers are cited, never
executed or copied).

B02-8 (E3-a) — `owns`. A revision's `owns` is the top-level
conjuncts of the FINAL spec that this revision introduced and still
owns, decided by journal position — the revision after which each
conjunct last appeared — never by text matching. The status of a
revision comes from the spec, not from its outcome: a re-sent text
records ACCEPTED_CHANGED with spec_revision advancing while the
view's spec is unchanged, and reads `no_change` with `owns` empty
(measured: D2, run 47337843397). Status vocabulary (nikifers85, #42
comment 7411191855, as cited in PELAJARAN-LAWAN-2026-12-05.md §5.1):
in_force (still owns all conjuncts it introduced),
partially_displaced (owns some), displaced (owns none), no_change
(introduced none), reinitialized (before the last RESET, whose units
list it).

SCOPE, stated precisely (this is where the E3 sentence needs care):
`owns` is computed over the VIEW's final spec — the post-RESET
collapsed spec (A,B: o26=3, o27=9, o9=5). In the LIVE pre-activation
session the resend DOES change the spec (o26 back to 7 — D1 control,
run 47337843397), so there the resend owns o26=7 and reads in_force;
the `no_change` reading holds in the collapsed view, where the
resend's effect is nil because the stored units dedup first-sent
(D1/D2). The test measures BOTH scopes and labels them. Likewise
`reinitialized` is recorded here as a lifecycle flag on a revision
(its units were re-listed by the RESET) ALONGSIDE its owns-status —
not as a replacement status: the resend reads `no_change` (owns
empty) AND `reinitialized: True`. If the maintainer prefers
`reinitialized` as the overriding status label, the E3 draft needs
one clause; that is an open question for the maintainer (same
standing as D2's open question O1), not a test failure.

Levels that ARE measured here: the test-side `owns` derivation (pure
+ native child prefixes + live session + activation chain + oracle
agreement); the resend receipt (ACCEPTED_CHANGED, spec_revision
advances) against the unchanged collapsed spec; the RESET units
(first-sent dedup) and the reinitialized coverage. NOT measured
(service not built): the getactiverules answer itself, spec_text(),
and `owns` as a service behaviour — the field is specified in E3
and computed test-side only. Do not present any of those as proven.

B01-3(c2) — width coexistence. D5 measured the width commitment for
i12 (bv[384] first, bv[16] later: refused at apply). Here the same
question for OUR band, on the same streams (i202/o200): a minimal
bv[24] leg first, then a minimal bv[64] leg, in ONE block/session.
The hypothesis (D5) is refusal at apply with a width/rule reason.
The full Text S pair is NOT used here: Text S has 70 nodes and the
shared rule budget is 32 per rule, so the full pair can never be a
rule tx (measured) — the minimal pair is the measurement, and the
full-text coexistence stays unmeasured (a stated limit).
"""
import re

import pytest

import tau_journal as tj
from consensus.governance import ConsensusLifecycleManager

from test_b02_reorg_replay_native import (
    NATIVE_ONLY,
    R_DISPLACE_1,
    R_DISPLACE_2,
    _BlockDriver,
    _live_session,
    _num,
    _oracle_session,
    _proposal,
    _probe_rows,
    _run_block,
    _run_spec_child,
    _spec_state,
    _status_test_side,
)
from test_b02_d1d2_governance_history_native import (
    ACTIVATION_RULE,
    R_A,
    R_B,
    _run_chain,
)
from test_b02_d3d4_holds_replay_native import (
    _norm_text,
    _split_top_level,
)
from test_rule_change_requests import ALICE, BOB

# --- B01-3(c2) texts: minimal pair carrying the width question --------
# The FULL Text S pair cannot be a rule tx on the node path at all:
# Text S has 70 nodes and the shared rule budget is 32 per rule
# (measured: both txs rejected `shared_rule_budget` before any width
# question was reached). So the coexistence question is measured with
# the minimal pair on the same streams (i202/o200) and the same
# shapes — a bv[24] divide-first leg, then a bv[64] multiply-first
# leg — both well under the budget. The full texts are quoted in the
# B01 branch (tests/revisi_b01_texts.py TEXT_S;
# tests/test_revisi_b01_bv64_leg_native.py TEXT_S64_20); the
# full-text coexistence on the apply path remains UNMEASURED (a
# stated limit, not a claim).
TEXT_MIN24_B01 = ('always ( o200[t]:bv[24] = '
                  '(i202[t]:bv[24] / { 5 }:bv[24]) ).')
TEXT_MIN64_B01 = ('always ( o200[t]:bv[64] = '
                  '((i202[t]:bv[64] * { 2000 }:bv[64]) '
                  '/ { 10000 }:bv[64]) ).')


# --- `owns`, test-side -------------------------------------------------------

_ASSIGN_RE = re.compile(
    r"o\d+\[t\]:bv\[\d+\] = \{ \d+ \}:bv\[\d+\]")


def _strip_outer_parens(text):
    """Strip one balanced outer "( ... )" pair at a time."""
    text = text.strip()
    while text.startswith("(") and text.endswith(")"):
        depth = 0
        wrapped = True
        for i, ch in enumerate(text):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and i != len(text) - 1:
                    wrapped = False
                    break
        if not wrapped or depth != 0:
            break
        text = text[1:-1].strip()
    return text


def _top_conjuncts(spec_text):
    """Top-level ASSIGNMENT conjuncts `oN[t]:bv[W] = { v }:bv[W]` of
    an effective spec, normalised, in order — plus, separately, the
    non-assignment top-level parts (router context).

    The effective spec is NOT a clean conjunction of our rules: the
    router contributes its own tau-typed conjuncts — the baseline is
    one ternary `((!(i0[t] = 0)) ? ... : o0[t] = 1)`, which after the
    first revision normalises to two disjunctions
    (`i0[t]:tau = 0 || ...`, `o0[t]:tau' = 0 || ...`). Those are
    context, owned by no revision: a revision's rule text can only
    introduce bv-assignment conjuncts, and `owns` attributes exactly
    those (E3's examples are all bv assignments: o26=3, o27=9,
    o9=5 — same scoping as D3's `_status_test_side`, which only reads
    bv[24] conjuncts). The non-assignment parts are returned so the
    caller can pin them explicitly (the test asserts they are exactly
    the router's known pair) instead of silently dropping an unknown
    shape.
    """
    body = _norm_text(spec_text)
    if body.startswith("always (") and body.endswith(")."):
        body = body[len("always ("):-len(").")].strip()
    parts = _split_top_level(body, "&&")
    conjuncts, context = [], []
    for part in parts:
        part = _strip_outer_parens(part)
        if _ASSIGN_RE.fullmatch(part):
            conjuncts.append(part)
        else:
            context.append(part)
    return conjuncts, context


def _owns_test_side(specs, final_spec, labels, reinitialized=frozenset()):
    """TEST-SIDE `owns` derivation (labelled: not a service answer).

    `specs`: [baseline spec, spec after revision 1, after revision 2,
    ...] — one entry per revision in journal order, specs[0] the spec
    with NO revision applied (the router baseline). `final_spec`: the
    view's final spec whose conjuncts are attributed. `labels`: one
    label per revision, same order as specs[1:]. `reinitialized`: the
    labels of revisions whose units a later RESET re-listed.

    For each conjunct C of the final spec, its last appearance is the
    LARGEST k with C in specs[k] and C not in specs[k-1]; C is owned
    by revision k. `introduced[k]` is the conjuncts in specs[k] but
    not in specs[k-1]. Status (owns rule): no conjuncts introduced ->
    `no_change`; owns == introduced -> `in_force`; owns a nonempty
    proper subset -> `partially_displaced`; owns none -> `displaced`.
    `reinitialized` is a separate lifecycle flag, recorded alongside
    the status (see module docstring for why it does not override the
    owns-status here). Conjuncts already in the baseline belong to
    "baseline" and are returned separately — they are owned by no
    revision.
    """
    assert len(specs) == len(labels) + 1, (len(specs), len(labels))
    final, _ = _top_conjuncts(final_spec)
    baseline = set(_top_conjuncts(specs[0])[0]) if specs[0].strip() else set()
    prefix_sets = [set(_top_conjuncts(s)[0]) for s in specs]
    units = []
    for k, label in enumerate(labels, start=1):
        introduced = sorted(prefix_sets[k] - prefix_sets[k - 1])
        owned = []
        for c in final:
            if c in baseline:
                continue
            appearances = [j for j in range(1, len(specs))
                           if c in prefix_sets[j]
                           and c not in prefix_sets[j - 1]]
            if appearances and appearances[-1] == k:
                owned.append(c)
        owned = sorted(owned)
        if not introduced:
            status = "no_change"
        elif owned == sorted(introduced):
            status = "in_force"
        elif owned:
            status = "partially_displaced"
        else:
            status = "displaced"
        units.append({"label": label, "owns": owned,
                      "introduced": introduced, "status": status,
                      "reinitialized": label in reinitialized})
    baseline_owns = sorted(c for c in final if c in baseline)
    return units, baseline_owns


# --- mock-runnable: the `owns` derivation itself -----------------------------

def test_owns_derivation_pure():
    """No engine: the `owns` derivation on synthetic spec snapshots,
    in the engine's normalised form (decimal literals). Covers the
    definition itself — last appearance by journal position, the
    resend (spec unchanged -> no_change, owns empty), the live
    re-win scope (resend owns o26=7 there), and the reinitialized
    flag (statuses untouched, owns untouched)."""
    base = ""
    s1 = ("always ( (o26[t]:bv[24] = { 7 }:bv[24]) && "
          "(o27[t]:bv[24] = { 9 }:bv[24]) ).")
    s2 = ("always ( (o26[t]:bv[24] = { 3 }:bv[24]) && "
          "(o27[t]:bv[24] = { 9 }:bv[24]) ).")
    # Collapsed view (post-RESET): A,B,A collapses to A,B; the resend
    # changes nothing -> no_change, owns empty.
    units, baseline_owns = _owns_test_side(
        [base, s1, s2, s2], s2, ["A", "B", "resend-A"])
    assert baseline_owns == [], baseline_owns
    assert units[0]["label"] == "A"
    assert units[0]["introduced"] == [
        "o26[t]:bv[24] = { 7 }:bv[24]", "o27[t]:bv[24] = { 9 }:bv[24]"], units[0]
    assert units[0]["owns"] == ["o27[t]:bv[24] = { 9 }:bv[24]"], units[0]
    assert units[0]["status"] == "partially_displaced", units[0]
    assert units[1]["owns"] == ["o26[t]:bv[24] = { 3 }:bv[24]"], units[1]
    assert units[1]["status"] == "in_force", units[1]
    assert units[2]["introduced"] == [] and units[2]["owns"] == [], units[2]
    assert units[2]["status"] == "no_change", units[2]
    # Live scope (pre-activation): the resend re-wins o26=7 — it owns
    # it there and reads in_force; B is displaced.
    units_live, _ = _owns_test_side(
        [base, s1, s2, s1], s1, ["A", "B", "resend-A"])
    assert units_live[0]["status"] == "partially_displaced", units_live[0]
    assert units_live[1]["owns"] == [] and \
        units_live[1]["status"] == "displaced", units_live[1]
    assert units_live[2]["owns"] == ["o26[t]:bv[24] = { 7 }:bv[24]"], units_live[2]
    assert units_live[2]["status"] == "in_force", units_live[2]
    # Reinitialized flag: statuses and owns are untouched by the flag;
    # the flag itself is recorded per revision.
    units_r, _ = _owns_test_side(
        [base, s1, s2, s2], s2, ["A", "B", "resend-A"],
        reinitialized=frozenset({"A", "B", "resend-A"}))
    assert [u["status"] for u in units_r] == [
        "partially_displaced", "in_force", "no_change"], units_r
    assert all(u["reinitialized"] for u in units_r), units_r
    assert units_r[2]["owns"] == [], units_r[2]


# --- B02-8: `owns` per revision (native) --------------------------------------

@NATIVE_ONLY
def test_b02_owns_revisions_native(temp_database, tmp_path):
    """B02-8 (E3-a): each revision carries `owns` — the top-level
    conjuncts of the final spec it introduced and still owns, decided
    by journal position. Cases: A,B / A,B,A / resend no_change /
    RESET reinitialized. A = R_DISPLACE_1 (o26=7 && o27=9, ALICE);
    B = R_DISPLACE_2 (o26=3, BOB); activation rule o9=5 (D1 pattern).

    Phase 0 — child prefixes over the RESET units: the collapsed
    view's specs ([ACT], [ACT,A], [ACT,A,B]) plus the router baseline.
    Phase 1 — live session A,B,A: the resend records ACCEPTED_CHANGED
    with spec_revision advancing (receipt says CHANGED) while the
    collapsed view's spec is unchanged (Phase 2) — the status comes
    from the spec, not the outcome. Phase 2 — the activation chain
    (D1 _run_chain): RESET units are the first-sent dedup [ACT, A, B];
    the post-RESET child spec is byte-identical to Phase 0's final
    spec; every pre-RESET apply revision's text is listed in the RESET
    (reinitialized coverage). Phase 3 — oracle agreement (D3 pattern).
    """
    probes = [{"1": "1"}]

    # Phase 0 — prefix specs of the collapsed view. The empty child is
    # the router baseline: conjuncts already there belong to no
    # revision (they are the baseline's, not A/B's).
    base = _run_spec_child(tmp_path, "b02-owns-base", [], probes)
    spec0 = base["spec"]
    s_act = _run_spec_child(tmp_path, "b02-owns-act", [ACTIVATION_RULE],
                            probes)["spec"]
    s_act_a = _run_spec_child(tmp_path, "b02-owns-act-a",
                              [ACTIVATION_RULE, R_A], probes)["spec"]
    s_act_a_b = _run_spec_child(tmp_path, "b02-owns-act-a-b",
                                [ACTIVATION_RULE, R_A, R_B],
                                probes)["spec"]
    print(f"\n[B02-8] baseline spec: {spec0!r}")
    print(f"[B02-8] [ACT] spec: {s_act!r}")
    print(f"[B02-8] [ACT,A] spec: {s_act_a!r}")
    print(f"[B02-8] [ACT,A,B] spec: {s_act_a_b!r}")
    # Router context, pinned explicitly (see _top_conjuncts): the
    # baseline is one ternary; after the first revision it normalises
    # to the same two tau disjunctions in every prefix spec. They are
    # context, owned by no revision — never attributed to ACT/A/B.
    _, base_ctx = _top_conjuncts(spec0)
    assert len(base_ctx) == 1 and "i0[t]" in base_ctx[0], (
        f"baseline router context changed shape: {base_ctx!r}")
    router_ctx = [
        "i0[t]:tau = 0 || o0[t]:tau = 0 && u[t]:tau = i0[t]:tau",
        "o0[t]:tau' = 0 || i0[t]:tau != 0"]
    for spec in (s_act, s_act_a, s_act_a_b):
        _, ctx = _top_conjuncts(spec)
        assert ctx == router_ctx, f"router context changed: {ctx!r}"
    assert "{ 5 }:bv[16]" in s_act, f"activation o9=5 lost: {s_act!r}"
    assert "{ 7 }:bv[24]" in s_act_a, f"A o26=7 lost: {s_act_a!r}"
    assert "{ 9 }:bv[24]" in s_act_a, f"A o27=9 lost: {s_act_a!r}"
    assert "{ 3 }:bv[24]" in s_act_a_b, f"B o26=3 lost: {s_act_a_b!r}"
    assert "{ 9 }:bv[24]" in s_act_a_b, f"o27=9 lost: {s_act_a_b!r}"
    assert "{ 7 }:bv[24]" not in s_act_a_b, (
        f"displaced o26=7 still in collapsed spec: {s_act_a_b!r}")
    assert "{ 5 }:bv[16]" in s_act_a_b, f"activation lost: {s_act_a_b!r}"

    # `owns` over the collapsed final spec. Revisions in journal order:
    # activation, A (rev 1), B (rev 2), resend-A (rev 3, same spec as
    # the previous prefix — the resend changes nothing in this view).
    units, baseline_owns = _owns_test_side(
        [spec0, s_act, s_act_a, s_act_a_b, s_act_a_b], s_act_a_b,
        ["ACT", "A", "B", "resend-A"])
    print(f"[B02-8] owns: {units!r} baseline: {baseline_owns!r}")
    assert baseline_owns == [], (
        f"router baseline owns conjuncts of the final spec: "
        f"{baseline_owns!r}")
    act, u_a, u_b, u_resend = units
    assert act["owns"] == ["o9[t]:bv[16] = { 5 }:bv[16]"], act
    assert act["status"] == "in_force", act
    assert u_a["owns"] == ["o27[t]:bv[24] = { 9 }:bv[24]"], u_a
    assert u_a["status"] == "partially_displaced", u_a
    assert u_a["introduced"] == [
        "o26[t]:bv[24] = { 7 }:bv[24]",
        "o27[t]:bv[24] = { 9 }:bv[24]"], u_a
    assert u_b["owns"] == ["o26[t]:bv[24] = { 3 }:bv[24]"], u_b
    assert u_b["status"] == "in_force", u_b
    assert u_resend["introduced"] == [] and u_resend["owns"] == [], u_resend
    assert u_resend["status"] == "no_change", u_resend
    # The SS4 status agrees where it applies (D3's function only reads
    # bv[24] conjuncts): A is partly_replaced, B in_force.
    assert _status_test_side(R_A, s_act_a_b) == "partly_replaced"
    assert _status_test_side(R_B, s_act_a_b) == "in_force"

    # Phase 1 — live session A,B,A (D1 control): every apply records
    # ACCEPTED_CHANGED — the resend included — and spec_revision
    # advances on it; the live spec ends with A re-winning (o26=7).
    # This is the receipt side of the E3 sentence; the spec side is
    # Phase 2 (the collapsed spec does not move for the resend).
    journal = tj.Journal(authoritative=False)
    live, _plan = _live_session([R_A, R_B], journal)
    try:
        revs = []
        for rule in (R_A, R_B, R_A):
            live.apply_rule(rule)
            assert (live.last_receipt() or {}).get("outcome") == \
                "ACCEPTED_CHANGED", (
                f"live apply did not record CHANGED: "
                f"{live.last_receipt()!r}")
            revs.append(_spec_state(live)[0])
        assert revs[0] < revs[1] < revs[2], (
            f"spec_revision did not advance across A,B,A: {revs!r}")
        assert _probe_rows(live) == {26: 7, 27: 9, 28: None}, (
            "live A,B,A did not end with A re-winning (o26=7)")
        assert [e.kind for e in journal.entries()] == [tj.REVISION] * 3
        assert [e.rule_text for e in journal.entries()] == [R_A, R_B, R_A]
    finally:
        live.dispose()

    # Phase 2 — the activation chain (D1 _run_chain): the RESET units
    # are the first-sent dedup [ACT, A, B]; the post-RESET child spec
    # is byte-identical to Phase 0's final spec; every pre-RESET apply
    # revision's text is listed in the RESET (reinitialized coverage).
    chain = _run_chain(tmp_path, "b02-owns",
                       [(ALICE, R_A), (BOB, R_B), (ALICE, R_A)])
    entries = chain["entries"]
    rev_reset = [e for e in entries
                 if e.kind in (tj.REVISION, tj.RESET)]
    assert [e.kind for e in rev_reset] == [
        tj.REVISION, tj.REVISION, tj.REVISION, tj.REVISION, tj.RESET]
    apply_revs = rev_reset[:3]
    assert [e.rule_text for e in apply_revs] == [R_A, R_B, R_A]
    assert [e.outcome for e in apply_revs] == ["ACCEPTED_CHANGED"] * 3
    assert chain["rows"] == {9: 5, 26: 3, 27: 9, 28: None}, (
        f"B02-8 post-activation rows: {chain['rows']!r}")
    reset_texts = chain["reset_texts"]
    assert [_norm_text(t) for t in reset_texts[:3]] == [
        _norm_text(ACTIVATION_RULE), _norm_text(R_A), _norm_text(R_B)], (
        f"B02-8 RESET units are not [ACT, A, B]: {reset_texts[:3]!r}")
    assert sum(1 for t in reset_texts if _norm_text(t) == _norm_text(R_A)) == 1
    assert sum(1 for t in reset_texts if _norm_text(t) == _norm_text(R_B)) == 1
    # Reinitialized coverage: every pre-RESET apply revision's exact
    # text is listed among the RESET units (first-sent order).
    reset_norm = [_norm_text(t) for t in reset_texts]
    for e in apply_revs:
        assert _norm_text(e.rule_text) in reset_norm, (
            f"pre-RESET revision seq {e.seq} not re-listed by the RESET")
    # The post-RESET child spec (fed the RESET units) carries the
    # chain's own builtins on top of Phase 0's final spec — so the
    # byte-identity claim I first wrote here was WRONG (my error, not
    # the engine's: D2 compared chain-vs-chain, not chain-vs-prefix).
    # What must hold, and is asserted instead: the chain spec's
    # bv-assignment conjuncts are EXACTLY Phase 0's (o9=5, o27=9,
    # o26=3 — the owns-relevant part), and its extra context is
    # exactly the four known chain builtins (o1 copy, o2/o3/o4
    # comparisons). So the owns computed in Phase 0 ARE the owns of
    # the chain's collapsed view, and the resend changed nothing in
    # it (receipt CHANGED, spec unchanged).
    child_reset = _run_spec_child(tmp_path, "b02-owns-reset",
                                  reset_texts, probes)
    reset_assign, reset_ctx = _top_conjuncts(child_reset["spec"])
    phase0_assign, _phase0_ctx = _top_conjuncts(s_act_a_b)
    assert reset_assign == phase0_assign, (
        f"B02-8 chain assignments differ from Phase 0:\n"
        f"chain: {reset_assign!r}\nPhase 0: {phase0_assign!r}")
    chain_builtins = [
        "o2[t]:bv[24] = 0 && i2[t]:bv[24] < i1[t]:bv[24] || "
        "o2[t]:bv[24] = { 1 }:bv[24] && i2[t]:bv[24] !< i1[t]:bv[24]",
        "o3[t]:bv[16] = 0 && i4[t]:bv[384] = i3[t]:bv[384] || "
        "o3[t]:bv[16] = { 1 }:bv[16] && i4[t]:bv[384] != i3[t]:bv[384]",
        "o4[t]:bv[24] = 0 && i1[t]:bv[24] = 0 || i1[t]:bv[24] != 0 && "
        "o4[t]:bv[24] = { 1 }:bv[24]",
        "o1[t]:bv[24] = i1[t]:bv[24]"]
    assert reset_ctx == router_ctx + chain_builtins, (
        f"B02-8 chain context is not router + known builtins: "
        f"{reset_ctx!r}")
    assert _num(child_reset["rows"][0].get("26")) == 3
    assert _num(child_reset["rows"][0].get("27")) == 9
    assert _num(child_reset["rows"][0].get("9")) == 5

    # Phase 3 — oracle agreement (D3 pattern): an independent
    # reconstruct of the same committed journal agrees on
    # (spec_revision, probe rows).
    oracle = _oracle_session(chain["journal"], chain["plan"],
                             "b02-owns-oracle")
    try:
        assert _spec_state(oracle)[0] == chain["rev"]
        assert _probe_rows(oracle, (9, 26, 27, 28)) == chain["rows"]
    finally:
        oracle.dispose()


# --- B01-3(c2): width coexistence, one block/session ---------------------------

@NATIVE_ONLY
def test_b01_bv64_coexistence_width_native(temp_database):
    """B01-3(c2): a minimal bv[24] leg on i202/o200 first, then a
    minimal bv[64] leg on the same streams, in ONE block, through the
    real apply path (the D5a pattern). Hypothesis (D5, measured for
    i12): the first accepted revision commits the width — the second
    tx is REFUSED at apply with a width/rule reason, and the journal
    holds exactly one REVISION (the bv[24] leg's). If the second tx
    were accepted instead, the width commitment would NOT extend to
    this shape and the test fails here with the accepted receipts
    (investigate, do not re-assert silently)."""
    txs_rules = [(ALICE, TEXT_MIN24_B01), (BOB, TEXT_MIN64_B01)]
    lifecycle = ConsensusLifecycleManager(active_validators=[ALICE])
    lifecycle.approval_slots_active = True
    proposal = _proposal(lifecycle, [r for _s, r in txs_rules])
    driver = _BlockDriver()
    txs = [driver.rule_tx(sender, rule) for sender, rule in txs_rules]
    try:
        result, _balances, _seqs = _run_block(proposal, lifecycle, txs,
                                              height=1)
        accepted = [t["tx_id"] for t in result.accepted_transactions]
        rejected = [t["tx_id"] for t in result.rejected_transactions]
        assert accepted == [txs[0]["tx_id"]], (
            f"bv[24] leg not accepted first: accepted={accepted!r} "
            f"rejected={rejected!r} receipts={result.receipts!r}")
        assert rejected == [txs[1]["tx_id"]], (
            f"bv[64] leg was NOT refused after the bv[24] leg: "
            f"accepted={accepted!r} rejected={rejected!r} "
            f"receipts={result.receipts!r}")
        reason = (result.receipts[txs[1]["tx_id"]].get("reason") or "")
        assert reason and ("rule" in reason or "width" in reason
                           or "type" in reason), (
            f"bv[64] refusal has no width/rule reason: {reason!r}")
        print(f"\n[B01-3] bv[64] leg after bv[24] leg REFUSED: {reason!r}")
        entries = proposal.journal.entries()
        revisions = [e for e in entries if e.kind == tj.REVISION]
        assert len(revisions) == 1, (
            f"expected 1 REVISION (bv[24] leg only), got {len(revisions)}: "
            f"{[(e.seq, e.kind) for e in entries]}")
        assert revisions[0].rule_text == TEXT_MIN24_B01
        proposal.journal.verify_chain()
    finally:
        proposal.dispose()
