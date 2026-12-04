"""Bounty 02, amendment points 5 and 7: second worker (width) + read-lock cost.

D5 (test_b02_second_worker_width_native) and D7 (test_b02_read_lock_cost_native)
from ANALISIS-LAWAN-B01-B03-2026-12-04.md SS6, answering andrei-idni's points
(e) and (g) in #42 comment 7408812323 as stated in amendment A1, points 5 and 7
(POST-B02-AMANDEMEN-7POIN-2026-12-04.txt).

MECHANISM, VERIFIED FIRSTHAND against main 95ad719 (see the evidence log
BUKTI-B02-D5D7-LOG.md for file:line anchors -- do not trust this header alone):

D5 -- width commitment:
  * tau_evaluator_state.py: a stream's width is committed by the first ACCEPTED
    revision that mentions it, and the commitment OUTLIVES that rule. The
    bookkeeping (ProcessTypeCommitments) is additive with deliberately NO
    clear(): "A fresh process is the only way to be rid of one." An interface
    replacement (tau_manager.kill_tau_process builds another interface in the
    SAME process) does NOT clear it -- only new_generation() is bumped.
    A conflicting commit raises ValueError; tau_manager
    ._assert_representation_compatible raises ShrinkTypeConflict before a
    conflicting preparation can be dispatched.
  * The screens are PER BODY, not cross-revision: consensus/approvals.py
    screen_stream_widths / screen_slot_widths / screen_policy_widths reject a
    single body that types one stream at two widths, and admission.py
    screen_user_rule_text does NOT check i12's width at all (i12 is readable
    in the user-rule context; only o5/o8 widths are screened there). So a
    rule typing i12 at bv[16] passes every admission screen and reaches the
    worker -- the cross-revision commitment, if any, is enforced by the
    native engine (get_interpreter fails closed), not by admission. There is
    NO admission-level registry of previously committed widths in main.
  * The dedicated lookup session is a WorkerSession (tau_session.py): it runs
    in CANONICAL representation and "interns nothing ... pins no width"
    (WorkerSession docstring). Each spawn is a FRESH child process
    (SpeculationSession), so width commitments are per-process: two sessions
    never share one, and disposal + respawn is the replacement that clears
    them. A RESET respawns the worker the same way (N4 pattern).
  * The view itself (getactiverules / width_refused answer) is NOT built
    (SS12.4). The refused-width answer is therefore tested TEST-SIDE only,
    labelled as such -- it is a shape test of the specified A1 SS5 behaviour,
    not a service measurement.

D5(b) honest outcome, stated up front: for rules that do NOT touch a
width the worker already committed, a used worker evaluates the same unit
EXACTLY like a fresh worker (probe rows identical) -- that is the expected
outcome, because the canonical worker interns nothing and pins no width.
The difference appears ONLY for the conflicting-width unit: accepted alone
in a fresh worker, refused in a worker that already committed the stream.
CORRECTION (run 47324551847): the BLOCK path cannot carry the alone-control
to full acceptance -- the rule step accepts and stages it, but the fee-query
step then fails (it feeds i12 as the 384-bit sender while the staged rule
types i12 at bv[16]; consensus/engine.py:3112 + :3140). That is a SECOND,
independent mechanism (fee query assumes i12 is bv[384]), documented in the
control test itself; full acceptance alone is proven without the fee query
in D5b (direct WorkerSession apply, o26=3). The pair is therefore NOT
replaced: the evaluator-layer commitment (rule step refuses after a commit,
accepts alone) stands, and the fee-query limit is named as its own finding.

D7 -- read-lock cost:
  * andrei-idni's claim ("read holds the commit lock for a time that grows
    with the chain") is about jimb000o's tree @348be2f (PR #144), which is
    NOT in this repo and CANNOT be verified here. What IS verified in main
    95ad719: NO read path takes _chain_lock. The only holders are the commit
    paths -- commands/createblock.py (block production), chain_state
    .process_new_block (head read + durable commit, whole attempt), and
    network/service.py _ingest_blocks (ingest + head choice, one batch).
    Reads (consensus/facade.py clause_for / get_offer, commands/getruleoffers
    / getapprovalslots) read the persisted tables under db._db_lock only.
    D7a proves that at runtime: while _chain_lock is held, the reads still
    complete on another thread and a writer's try-lock fails.
  * What DOES grow with the chain in main is the work done UNDER the lock by
    the commit path: maybe_update_canonical_head holds _chain_lock for the
    candidate scan + reorg, and a reorg rebuild replays from the fork point;
    rebuild_state_from_blockchain() replays from genesis. D7b measures both
    the per-block commit hold time and the full-rebuild time at chain lengths
    100 / 1,000 / 10,000, 3 reps, min/median/max. NO bound is asserted: no
    bound was measured that would justify one.

Levels: tests marked NATIVE_ONLY need the real engine (CI). The mock tests
(ProcessTypeCommitments, screens, test-side view answer, D7a, D7b) run
locally with the mock engine (TAU_FORCE_TEST=1 from conftest).
"""
import json
import os
import statistics
import time
import types

import pytest

import chain_state
import db
import tau_allocator
import tau_evaluator_state
import tau_journal as tj
import tau_manager
import tau_session as ts
import tau_shrink
from commands import getapprovalslots, getruleoffers
from consensus.approvals import (
    screen_policy_widths,
    screen_slot_widths,
    screen_stream_widths,
)
from consensus.admission import revision_policy_width_error

from test_b02_reorg_replay_native import (
    NATIVE_ONLY,
    REPO,
    R_BASELINE,
    _BlockDriver,
    _env,
    _live_session,
    _num,
    _oracle_session,
    _plan_for,
    _proposal,
    _probe_rows,
    _router,
    _run_block,
    _run_spec_child,
    _spec_state,
)
from test_reorg_deep_chain import DeepChainTestCase, quiet
from test_rule_change_release import Chain
from test_rule_change_requests import ALICE, BOB, CAROL, MALLORY, _lm

# --- D5 rule texts -------------------------------------------------------------
# R_WIDTH_FIRST types i12 at its canonical bv[384] (guard on BOB, the N2 shape
# -- accepted there). R_WIDTH_CONFLICT types the SAME stream i12 at bv[16]:
# it passes every admission screen (screen_user_rule_text never checks i12's
# width; only o5/o8 are width-screened for user rules), so the worker/engine
# is the layer that must refuse it once the width is committed.
R_WIDTH_FIRST = (
    "always ( (i12[t]:bv[384] = { #x%s }:bv[384]) -> "
    "(o26[t]:bv[24] = { #x000005 }:bv[24]) )." % BOB)
R_WIDTH_CONFLICT = (
    "always ( (i12[t]:bv[16] = { #x0001 }:bv[16]) -> "
    "(o26[t]:bv[24] = { #x000003 }:bv[24]) ).")
# Plain units with no width interaction, for the fresh-vs-used comparison.
R_PLAIN_O26_7 = "always ( o26[t]:bv[24] = { #x000007 }:bv[24] )."
R_PLAIN_O28_5 = "always ( o28[t]:bv[24] = { #x000005 }:bv[24] )."

# The representation plan must cover every rule a session in this file may
# apply, including the conflicting-width one applied after reconstruction.
D5_PLAN_RULES = [R_WIDTH_FIRST, R_WIDTH_CONFLICT, R_PLAIN_O26_7, R_PLAIN_O28_5,
                 R_BASELINE]


def _d5_plan():
    return _plan_for(D5_PLAN_RULES)


def _d5_live(journal):
    """A WorkerSession under the D5 plan, recording into `journal`."""
    plan = _d5_plan()
    session = ts.WorkerSession.spawn(_router(), cwd=REPO, env=_env(), plan=plan)
    session.journal = journal
    return session, plan


def _apply_outcome(session, rule):
    """Apply `rule` on a live session; return (refused, detail).

    Mirrors the N6 _attempt_bad_rule shape: a refusal is an "error:" return,
    a non-accepted receipt outcome, or a raise. `refused == False` means the
    engine accepted the rule (receipt ACCEPTED_CHANGED / ACCEPTED_NOOP).
    """
    try:
        returned = session.apply_rule(rule)
        receipt = session.last_receipt() or {}
        outcome = receipt.get("outcome")
        refused = (isinstance(returned, str) and returned.startswith("error:")) \
            or outcome not in ("ACCEPTED_CHANGED", "ACCEPTED_NOOP")
        detail = f"returned {returned!r} outcome={outcome!r}"
    except Exception as exc:  # noqa: BLE001 -- a raise IS a refusal here
        refused = True
        detail = f"raised {type(exc).__name__}: {exc}"
    return refused, detail


def _rows_i12(session, i12_hex):
    """Probe rows under one i12 value (BOB / CAROL / the bv[16] value 1)."""
    out = session.evaluate({"i1": "#x000001", "i12": "#x" + i12_hex},
                           multi=True, record=False)
    return {s: (None if out.get(s) is None else _num(out.get(s)))
            for s in (26, 27, 28, 29)}


# --- D5(a): width commitment, process state (mock) ----------------------------

def test_d5a_width_commitment_survives_interface_replacement():
    """ProcessTypeCommitments: first commit wins, conflict raises, and an
    interface replacement (kill_tau_process, same process) does NOT clear it.

    Mock (pure python, no engine): tau_evaluator_state.py + tau_manager.py.
    """
    state = tau_evaluator_state.EvaluatorState()
    # The shrink width of this process: bv[8] (tau_shrink.DEFAULT_SHRINK_WIDTH).
    assert tau_shrink.current_shrink_width() == 8
    # Commit i12 the way _commit_runtime_spec does after a successful
    # preparation: canonical bv[384] interned as runtime bv[8].
    state.set_encoding(
        ("i", 12),
        tau_evaluator_state.StreamEncoding(
            canonical_width=384, runtime_width=8,
            encoding=tau_evaluator_state.INTERNED, mapping_epoch=1))
    assert state.process.width_of(("i", 12)) == 8
    # Re-committing the same width is fine; a different width raises.
    state.process.commit(("i", 12), 8)
    with pytest.raises(ValueError, match=r"i12 is already committed at bv\[8\]"):
        state.process.commit(("i", 12), 16)
    assert state.process.width_of(("i", 12)) == 8
    # The interface replacement path: kill_tau_process builds another
    # interface in the SAME process and only bumps the generation
    # (tau_manager._note_interface_replaced). Commitments survive it.
    state.new_generation("kill_tau_process")
    assert state.process.width_of(("i", 12)) == 8
    # conflicts(): a preparation that would shrink i12 at another width, or
    # type it wide while the process holds it interned, has NO correct text.
    assert state.conflicts(
        types.SimpleNamespace(shrunk_streams=frozenset({12}),
                              wide_streams_unshrunk=frozenset()),
        width=16) == frozenset({12})
    assert state.conflicts(
        types.SimpleNamespace(shrunk_streams=frozenset(),
                              wide_streams_unshrunk=frozenset({12})),
        width=8) == frozenset({12})
    # The dispatch gate: _assert_representation_compatible refuses a wide
    # occurrence of an already-shrunk stream (ShrinkTypeConflict), naming i12.
    saved_state = tau_manager._evaluator_state
    saved_shrunk = tau_manager._runtime_shrunk_streams
    try:
        tau_manager._evaluator_state = state
        tau_manager._runtime_shrunk_streams = frozenset({12})
        with pytest.raises(tau_shrink.ShrinkTypeConflict, match=r"i12"):
            tau_manager._assert_representation_compatible(
                types.SimpleNamespace(
                    shrunk_streams=frozenset(),
                    wide_streams_unshrunk=frozenset({12}),
                    canonical_text=""))
    finally:
        tau_manager._evaluator_state = saved_state
        tau_manager._runtime_shrunk_streams = saved_shrunk
    # reset_evaluator_state() clears -- but its own docstring says that is
    # ONLY honest when the native process really is gone (a fresh process,
    # or a test). It must never be called to imitate a rollback in-process.
    assert not hasattr(state.process, "clear")
    saved_prepared = tau_manager._current_prepared_spec
    tau_manager.reset_evaluator_state()
    try:
        assert tau_manager.get_evaluator_state().process.width_of(("i", 12)) is None
    finally:
        tau_manager._evaluator_state = saved_state
        tau_manager._runtime_shrunk_streams = saved_shrunk
        tau_manager._current_prepared_spec = saved_prepared


def test_d5a_admission_screens_are_per_body_only():
    """The width screens reject a conflicting width INSIDE one body -- and
    pass each body on its own. There is no cross-revision width registry in
    admission: the cross-revision enforcement lives in tau_manager / the
    native engine (previous test + D5a native), not here.

    Mock (pure regex screens, no engine).
    """
    # One body typing i200 at two widths: rejected, naming the stream.
    two_widths = ("always ( (i200[t]:bv[24] = { #x000001 }:bv[24]) && "
                  "(i200[t]:bv[16] = { #x0001 }:bv[16]) ).")
    err = screen_stream_widths(two_widths)
    assert err is not None and "i200" in err and "several widths" in err, err
    # Each half on its own passes: the screen cannot see across revisions.
    assert screen_stream_widths(
        "always ( i200[t]:bv[24] = { #x000001 }:bv[24] ).") is None
    assert screen_stream_widths(
        "always ( i200[t]:bv[16] = { #x0001 }:bv[16] ).") is None
    # Approval slots: bv[384] only, annotated only.
    assert screen_slot_widths(
        "always ( (i18[t]:bv[384] = { #x%s }:bv[384]) -> "
        "(o5[t]:bv[24] = { #x000001 }:bv[24]) )." % BOB) is None
    err = screen_slot_widths(
        "always ( (i18[t]:bv[24] = { #x000001 }:bv[24]) -> "
        "(o5[t]:bv[24] = { #x000001 }:bv[24]) ).")
    assert err is not None and "i18" in err and "bv[384]" in err, err
    err = screen_slot_widths("always ( i18[t] = 0 ).")
    assert err is not None and "i18" in err, err
    # o5/o8: bv[24] only (the frozen policy width).
    assert screen_policy_widths(
        "always ( o5[t]:bv[24] = { #x000001 }:bv[24] ).") is None
    err = screen_policy_widths(
        "always ( o5[t]:bv[16] = { #x0001 }:bv[16] ).")
    assert err is not None and "o5" in err and "bv[24]" in err, err
    # Consensus revisions carry the same o5/o8 check (engine.py:2132).
    assert revision_policy_width_error(
        ["always ( o5[t]:bv[24] = { #x000001 }:bv[24] )."]) is None
    assert revision_policy_width_error(
        ["always ( o5[t]:bv[16] = { #x0001 }:bv[16] )."]) is not None
    # And the i12 pair itself: NEITHER body trips any user-rule width screen
    # (i12's width is unchecked by screen_user_rule_text) -- that is why the
    # native test below is the commitment experiment, not this one.
    assert screen_policy_widths(R_WIDTH_FIRST) is None
    assert screen_policy_widths(R_WIDTH_CONFLICT) is None
    assert screen_stream_widths(R_WIDTH_FIRST) is None
    assert screen_stream_widths(R_WIDTH_CONFLICT) is None


# --- D5(a): width commitment through the real apply path (native) -------------

@NATIVE_ONLY
def test_d5a_first_revision_commits_width_apply_path(temp_database):
    """A1 SS5, first half: the first accepted revision naming i12 commits
    bv[384]; a later revision typing i12 at bv[16] is REFUSED at apply and
    the spec does not move.

    The conflicting rule passes every admission screen (previous test), so a
    refusal here is the engine's width commitment, not a screen.
    """
    from consensus.governance import ConsensusLifecycleManager
    txs_rules = [(ALICE, R_WIDTH_FIRST), (BOB, R_WIDTH_CONFLICT)]
    lifecycle = ConsensusLifecycleManager(active_validators=[ALICE])
    lifecycle.approval_slots_active = True
    proposal = _proposal(lifecycle, [r for _s, r in txs_rules])
    driver = _BlockDriver()
    txs = [driver.rule_tx(sender, rule) for sender, rule in txs_rules]
    try:
        result, _balances, _seqs = _run_block(proposal, lifecycle, txs, height=1)
        accepted = [t["tx_id"] for t in result.accepted_transactions]
        rejected = [t["tx_id"] for t in result.rejected_transactions]
        assert accepted == [txs[0]["tx_id"]], (
            f"first (bv[384]) rule not accepted: accepted={accepted!r} "
            f"rejected={rejected!r} receipts={result.receipts!r}")
        assert rejected == [txs[1]["tx_id"]], (
            f"conflicting-width rule was NOT refused: accepted={accepted!r} "
            f"rejected={rejected!r} receipts={result.receipts!r}")
        reason = (result.receipts[txs[1]["tx_id"]].get("reason") or "")
        assert reason and "rule" in reason, (
            f"conflicting-width refusal has no rule reason: {reason!r}")
        # One REVISION, the first rule's, in order; the refused rule left none.
        entries = proposal.journal.entries()
        revisions = [e for e in entries if e.kind == tj.REVISION]
        assert len(revisions) == 1, (
            f"expected 1 REVISION (first rule only), got {len(revisions)}: "
            f"{[(e.seq, e.kind, (e.rule_text or '')[:40]) for e in entries]}")
        assert revisions[0].rule_text == R_WIDTH_FIRST
        proposal.journal.verify_chain()
        # Behaviour: the first rule governs (BOB -> o26=5); the refused rule
        # never fires (i12 == 1 must NOT produce o26=3).
        assert _rows_i12(proposal.session, BOB)[26] == 5
        # CORRECTION (run 47324551847): under an explicit i12 step a stream
        # an in-force rule mentions materialises as 0 when its guard is
        # false -- the evaluator returns a model value for a mentioned
        # output -- while a stream no rule mentions stays None (D5c-reset:
        # post-RESET BOB reads None). CAROL and "0001" both fail the
        # i12==BOB guard, so both read 0, not None; the refused rule never
        # fires either way (neither reads 3).
        assert _rows_i12(proposal.session, CAROL)[26] == 0
        assert _rows_i12(proposal.session, "0001")[26] == 0
    finally:
        proposal.dispose()


@NATIVE_ONLY
def test_d5a_conflicting_width_rule_alone_control(temp_database):
    """CONTROL for the commitment claim, rewritten after run 47324551847.

    The conflicting-width rule, applied alone in a fresh proposal, is
    ACCEPTED AT THE RULE STEP (receipt logs: 'Tau(rule) outcome:
    ACCEPTED_CHANGED', 'Rule applied (staged)') -- the evaluator does not
    reject the text per se. The tx as a whole is then REJECTED at the
    fee-query step: the fee query feeds i12 as the 384-bit sender
    (consensus/engine.py:3112 `12: "{ #x" + str(sender) + " }:bv[384]"`)
    while the staged rule types i12 at bv[16], so the engine refuses to
    build the 384-bit sender constant at width 16 (engine.py:3140). That
    is a SECOND, independent mechanism -- the fee query assumes i12 is
    bv[384] -- not a width commitment: it fires with NO prior commit at
    all. The two layers separate cleanly:

    * rule step, alone: ACCEPTED (this test) vs rule step, after a
      bv[384] commit: REJECTED_RULE (previous test, 'rejected after
      stepping the evaluator') -- the commitment, at the evaluator layer.
    * fee-query step: rejects ANY block-path tx whose staged rules type
      i12 below bv[384], committed or not -- a separate limit on the
      block path, not on the rule.

    Full acceptance of the rule alone (o26=3 under i12 == 1) is proven
    without the fee query in the way by test_d5b (direct WorkerSession
    apply in a fresh worker). The i12 pair is therefore NOT replaced: the
    commitment claim rests on the rule-step split + D5b, and the fee-query
    limit is reported as its own finding instead of being silently
    re-labelled as a commitment.
    """
    from consensus.governance import ConsensusLifecycleManager
    lifecycle = ConsensusLifecycleManager(active_validators=[ALICE])
    lifecycle.approval_slots_active = True
    proposal = _proposal(lifecycle, [R_WIDTH_CONFLICT])
    driver = _BlockDriver()
    txs = [driver.rule_tx(BOB, R_WIDTH_CONFLICT)]
    try:
        result, _balances, _seqs = _run_block(proposal, lifecycle, txs, height=1)
        accepted = [t["tx_id"] for t in result.accepted_transactions]
        rejected = [t["tx_id"] for t in result.rejected_transactions]
        receipt = result.receipts[txs[0]["tx_id"]]
        logs = receipt.get("logs") or []
        # The rule step itself accepted and staged the rule: the evaluator
        # does not reject this text on its own.
        assert any("ACCEPTED_CHANGED" in str(log) for log in logs), (
            f"control: rule step did not accept the rule alone: {logs!r}")
        assert any("Rule applied (staged)" in str(log) for log in logs), (
            f"control: rule was not staged: {logs!r}")
        # ... and the tx as a whole was rejected at the fee-query step,
        # because the fee query feeds the 384-bit sender into bv[16].
        assert rejected == [txs[0]["tx_id"]], (
            f"control: tx was unexpectedly accepted whole: {accepted!r} "
            f"receipts={result.receipts!r}")
        assert any("Error (fee query)" in str(log) for log in logs), (
            f"control: no fee-query error in the receipt: {logs!r}")
        assert any("does not fit in the width (width=16)" in str(log)
                   for log in logs), (
            f"control: fee-query error is not the width-16 fit error: "
            f"{logs!r}")
        print(f"\n[D5a-control] rule step ACCEPTED+staged alone; tx rejected "
              f"at the fee-query step (sender@bv[384] into bv[16])")
    finally:
        proposal.dispose()


# --- D5(b): same unit, fresh worker vs worker that already read another ------

@NATIVE_ONLY
def test_d5b_same_unit_fresh_vs_used_worker(temp_database, tmp_path):
    """A1 SS5, second half. Two legs:

    (1) NO width interaction: the same unit evaluated alone in a fresh worker
        vs in a worker that already read another unit -- probe rows for the
        unit's streams are IDENTICAL. This is the EXPECTED outcome, not a
        null result to hide: a WorkerSession runs in canonical representation
        and interns nothing, so a prior read cannot re-type anything.
    (2) Width interaction, inside ONE worker: after the worker accepted the
        bv[384] i12 rule, the bv[16] i12 rule is refused and the spec does
        not move; in a FRESH worker the same bv[16] rule is accepted.
    """
    # Leg 1 -- behaviour level (spec_revision, probe rows).
    journal_fresh = tj.Journal(authoritative=False)
    fresh, _plan = _d5_live(journal_fresh)
    try:
        assert not _apply_outcome(fresh, R_PLAIN_O26_7)[0]
        rev_fresh, _tp = _spec_state(fresh)
        rows_fresh = _probe_rows(fresh)
        assert rows_fresh == {26: 7, 27: None, 28: None}
    finally:
        fresh.dispose()
    journal_used = tj.Journal(authoritative=False)
    used, _plan = _d5_live(journal_used)
    try:
        assert not _apply_outcome(used, R_PLAIN_O28_5)[0]
        assert not _apply_outcome(used, R_PLAIN_O26_7)[0]
        rev_used, _tp = _spec_state(used)
        rows_used = _probe_rows(used)
        # The unit's own streams read identically; only the revision count
        # differs (the other unit is a real revision, not a re-typing).
        assert rows_used == {26: 7, 27: None, 28: 5}
        assert rows_used[26] == rows_fresh[26]
        assert rows_used[27] == rows_fresh[27]
        assert rev_used == rev_fresh + 1
    finally:
        used.dispose()
    # Leg 1 -- text level (child TauInterface, the N1 pattern): the unit's
    # conjunct is present in both texts; the used text additionally carries
    # the other unit. Decimal literals: get_current_spec() normalises bv
    # literals (measured run 47133135645).
    probes = [{"1": "1"}]
    child_fresh = _run_spec_child(tmp_path, "b02-d5b-fresh", [R_PLAIN_O26_7], probes)
    child_used = _run_spec_child(tmp_path, "b02-d5b-used",
                                 [R_PLAIN_O28_5, R_PLAIN_O26_7], probes)
    assert "{ 7 }:bv[24]" in child_fresh["spec"], child_fresh["spec"]
    assert "{ 7 }:bv[24]" in child_used["spec"], child_used["spec"]
    assert "{ 5 }:bv[24]" in child_used["spec"], child_used["spec"]
    assert _num(child_fresh["rows"][0].get("26")) == 7
    assert _num(child_used["rows"][0].get("26")) == 7
    assert _num(child_used["rows"][0].get("28")) == 5

    # Leg 2 -- width interaction, one worker process.
    journal_one = tj.Journal(authoritative=False)
    one, _plan = _d5_live(journal_one)
    try:
        refused_first, detail_first = _apply_outcome(one, R_WIDTH_FIRST)
        assert not refused_first, f"first (bv[384]) rule refused: {detail_first}"
        rev_before, _tp = _spec_state(one)
        rows_before = _rows_i12(one, BOB)
        assert rows_before[26] == 5
        refused, detail = _apply_outcome(one, R_WIDTH_CONFLICT)
        assert refused, (
            f"conflicting-width rule was ACCEPTED in a worker that already "
            f"committed i12 at bv[384]: {detail}")
        assert _spec_state(one)[0] == rev_before, "refused rule moved the spec"
        assert _rows_i12(one, BOB) == rows_before, "refused rule moved outputs"
    finally:
        one.dispose()
    # ... and the same rule alone in a fresh worker is accepted (control).
    journal_alone = tj.Journal(authoritative=False)
    alone, _plan = _d5_live(journal_alone)
    try:
        refused, detail = _apply_outcome(alone, R_WIDTH_CONFLICT)
        assert not refused, (
            f"control: conflicting-width rule alone refused in a fresh "
            f"worker: {detail} -- the i12 pair is uninformative for "
            f"commitment; see test_d5a_conflicting_width_rule_alone_control.")
        assert _rows_i12(alone, "0001")[26] == 3
    finally:
        alone.dispose()


# --- D5(c): process replacement -- restart, reorg, RESET ----------------------

@NATIVE_ONLY
def test_d5c_restart_clears_width_commitment(temp_database):
    """A1 SS5: the lookup's dedicated session is replaced by a fresh process
    on node restart. Restart here is disposal + respawn (a new child
    process): the width the old process committed is gone, and the
    conflicting-width rule that the old process refused is accepted by the
    new one. Contrast with the mock test: kill_tau_process (same process,
    new interface) does NOT clear it.
    """
    journal = tj.Journal(authoritative=False)
    old, _plan = _d5_live(journal)
    try:
        assert not _apply_outcome(old, R_WIDTH_FIRST)[0]
        refused, detail = _apply_outcome(old, R_WIDTH_CONFLICT)
        assert refused, f"old process accepted the conflicting rule: {detail}"
    finally:
        old.dispose()
    # Fresh process, fresh journal: the conflicting rule applies cleanly.
    journal2 = tj.Journal(authoritative=False)
    new, _plan = _d5_live(journal2)
    try:
        refused, detail = _apply_outcome(new, R_WIDTH_CONFLICT)
        assert not refused, f"restarted process still refuses: {detail}"
        assert _rows_i12(new, "0001")[26] == 3
        # Same probe semantics as test_d5a (run 47324551847): BOB fails
        # the i12==1 guard, but o26 is mentioned by the in-force rule, so
        # it materialises as 0, not None.
        assert _rows_i12(new, BOB)[26] == 0
    finally:
        new.dispose()


@NATIVE_ONLY
def test_d5c_reset_clears_width_commitment(temp_database):
    """A1 SS5: RESET of the engine replaces the session. The N4 pattern: the
    pre-RESET rule (i12 at bv[384]) is gone with the reset baseline, so the
    conflicting-width rule applies after the RESET -- and the pre-RESET
    behaviour (BOB -> o26=5) is gone with it. The rule's effect is probed
    with the value the session interned as id 1 (BOB here -- see the
    inline comment for why '0001' reads 0 after a RESET).
    """
    journal = tj.Journal(authoritative=False)
    live, plan = _d5_live(journal)
    try:
        assert not _apply_outcome(live, R_WIDTH_FIRST)[0]
        assert _rows_i12(live, BOB)[26] == 5
        journal.record(tj.RESET, phase=tj.PHASE_APPLY,
                       units=[(R_BASELINE, True)], outcome="RESET:1")
        # Faithful to the node: a RESET respawns the worker. The new session
        # starts at the baseline and applies the RESET units unrecorded.
        live.dispose()
        live = ts.WorkerSession.spawn(_router(), cwd=REPO, env=_env(), plan=plan)
        live.journal = journal
        live.apply_rule(R_BASELINE, record=False, accumulate=True)
        # The pre-RESET rule is gone: BOB no longer yields o26=5.
        assert _rows_i12(live, BOB)[26] is None
        assert _probe_rows(live, (26, 27, 28, 29))[29] == 11
        # ... and the conflicting-width rule now applies (fresh process).
        refused, detail = _apply_outcome(live, R_WIDTH_CONFLICT)
        assert not refused, f"post-RESET process still refuses: {detail}"
        # The rule governs post-RESET -- but the probe input must be the
        # value this session interned as id 1. DIAG-D5r (run 47331175873):
        # the respawned session's allocation still carries the pre-RESET
        # binding {'bv384:<BOB>': 1} (the mapping is shared, not
        # per-process -- the RESET replaced the worker, not the mapping),
        # so probing with "0001" interns it as id 2, and the guard
        # literal 1 (bv[16], NOT shrunk -- the prepared rule's shrunk
        # streams are []) is compared against the interned id as an
        # integer: 2 != 1, the guard is false, o26 reads 0. Probing
        # with BOB -- the value interned as id 1 -- matches the literal
        # and yields o26=3. (A fresh session interns "0001" first, id 1,
        # so it yields 3 there -- test_d5b alone control.) The width
        # commitment is what the RESET cleared: the apply above was
        # ACCEPTED. The mapping surviving the RESET is the shrink
        # layer's behaviour, not a width commitment.
        assert live.allocation.delta().get("bv384:" + BOB) == 1, (
            live.allocation.delta())
        assert _rows_i12(live, BOB)[26] == 3
        assert _rows_i12(live, "0001")[26] == 0
        assert _rows_i12(live, "0001")[29] == 11
    finally:
        live.dispose()


@NATIVE_ONLY
def test_d5c_reorg_dropping_the_revision_clears_its_width(temp_database):
    """A1 SS5: a reorganisation that drops a revision the session holds
    replaces the session with one rebuilt from the WINNING journal. Modelled
    at session level (the journal is the chain here): an oracle rebuilt from
    a journal that HOLDS the bv[384] rule refuses the conflicting rule,
    while an oracle rebuilt from a journal WITHOUT it accepts it. The
    winner's journal never saw the dropped revision, so its width was never
    committed in the rebuilt worker.
    """
    # Winner journal WITH the first rule: rebuild refuses the conflict.
    journal_with = tj.Journal(authoritative=False)
    live_with, plan_with = _d5_live(journal_with)
    try:
        assert not _apply_outcome(live_with, R_WIDTH_FIRST)[0]
        # Publish the live session's allocator delta: the replay allocator
        # is read-only against the COMMITTED mapping (ReplayAllocator), and
        # a bare WorkerSession never publishes -- its interning of the
        # 384-bit BOB literal stays overlay-private, so the replay aborts
        # with ReconstructionMismatch (run 47324551847). A real node
        # publishes the accepted block's delta to the DB
        # (tau_allocator.publish_to_db, exact bindings, never renumbered);
        # this call stands in for that acceptance step.
        tau_allocator.publish_to_db(live_with.allocation)
    finally:
        live_with.dispose()
    oracle_with = _oracle_session(journal_with, plan_with, "b02-d5c-with")
    try:
        refused, detail = _apply_outcome(oracle_with, R_WIDTH_CONFLICT)
        assert refused, (
            f"oracle rebuilt from the holding journal accepted the "
            f"conflicting rule: {detail}")
        assert _rows_i12(oracle_with, BOB)[26] == 5
    finally:
        oracle_with.dispose()
    # Winner journal WITHOUT the first rule (it was dropped by the reorg):
    # rebuild accepts the conflict.
    journal_without = tj.Journal(authoritative=False)
    live_without, plan_without = _d5_live(journal_without)
    try:
        assert not _apply_outcome(live_without, R_BASELINE)[0]
        # Intern the probe input's key first: the oracle's probe encodes
        # i12="0001" at the canonical bv[384] (key 'bv384:...0001'), and
        # the read-only replay allocator refuses to mint it (run
        # 47328817542). Probing the live session interns the key in its
        # overlay; the publish below then commits it with the exact id.
        # (o26 reads None here -- no rule mentions it yet; the probe is
        # for the interning, not the value.) NOTE: the committed id for
        # "0001" is 2, not 1 -- the with-leg already published BOB as
        # id 1 -- so the oracle probe with "0001" reads 0 (the guard
        # literal 1 compares against the interned id; DIAG-D5r). The
        # effect below is probed with BOB, the value held as id 1.
        assert _rows_i12(live_without, "0001")[26] is None
        # Same publication as the "with" leg (its delta is the small
        # literals only, but the oracle reads the same committed mapping).
        tau_allocator.publish_to_db(live_without.allocation)
    finally:
        live_without.dispose()
    oracle_without = _oracle_session(journal_without, plan_without,
                                     "b02-d5c-without")
    try:
        refused, detail = _apply_outcome(oracle_without, R_WIDTH_CONFLICT)
        assert not refused, (
            f"oracle rebuilt from the journal WITHOUT the first rule still "
            f"refuses: {detail}")
        # "0001" is id 2 in the committed mapping (BOB is id 1), so the
        # guard literal 1 does not match it -- o26 reads 0. BOB is id 1,
        # so it matches: the rule governs in the rebuilt oracle.
        assert _rows_i12(oracle_without, "0001")[26] == 0
        assert _rows_i12(oracle_without, BOB)[26] == 3
    finally:
        oracle_without.dispose()


# --- D5(d): refused width -> TEST-SIDE view answer -----------------------------

def _view_unit_test_side(unit_text, width_error=None):
    """TEST-SIDE rendering of the A1 SS5 refused-width answer. The view
    service is NOT built (SS12.4); this is the specified answer shape only:
    a unit whose width is refused reads NOTHING -- the view answers
    unavailable with reason width_refused and names the refused width.
    `width_error` is (stream, refused_width) as the engine/screen reported it.
    """
    if width_error is not None:
        stream, refused_width = width_error
        return {"status": "unavailable", "reason": "width_refused",
                "stream": stream, "refused_width": refused_width,
                "unit": unit_text, "reads": []}
    return {"status": "in_force", "reason": "", "unit": unit_text}


def test_d5d_refused_width_view_answer_test_side():
    """A1 SS5, last clause: a unit whose width is refused reads nothing.
    The answer is unavailable, reason width_refused, and the refused width
    is named. TEST-SIDE ONLY -- no view service exists to answer this.
    """
    ans = _view_unit_test_side(R_WIDTH_CONFLICT, ("i12", "bv[16]"))
    assert ans["status"] == "unavailable"
    assert ans["reason"] == "width_refused"
    assert ans["stream"] == "i12"
    assert ans["refused_width"] == "bv[16]"
    assert ans["reads"] == []
    # A unit with no width error is not unavailable.
    ok = _view_unit_test_side(R_WIDTH_FIRST)
    assert ok["status"] == "in_force" and ok["reason"] == ""
    # The refused width named must be the width the unit ASKED for (bv[16]),
    # not the committed one (bv[384]): the reader needs to know what was
    # refused, and the committed width is already visible in the first unit.
    assert ans["refused_width"] != "bv[384]"


# --- D7(a): reads do not hold the commit lock (mock) ---------------------------

def _chain_fixture():
    lm = _lm()
    c = Chain(lm)
    c.balances = {ALICE: 100000, CAROL: 100000, MALLORY: 100000, BOB: 0}
    return c


def test_d7a_reads_do_not_hold_the_commit_lock(temp_database, isolated_chain_state):
    """A1 SS7, main-95ad719 verification: NO read path takes _chain_lock.
    While the main thread holds the lock, the registry reads complete on
    worker threads -- and a writer's try-lock fails, proving the lock really
    is held (so the reads' completion is evidence, not a vacuous pass).

    Mock (no engine): the reads are the persisted-table lookups the view
    would use (getruleoffers / getapprovalslots over rule_clauses_v1).
    """
    from concurrent.futures import ThreadPoolExecutor
    _chain_fixture()  # installs the lifecycle manager the lookups read

    def _read_offers():
        return getruleoffers.execute(
            "getruleoffers " + ALICE, types.SimpleNamespace(db=db))

    def _read_slots():
        return getapprovalslots.execute("getapprovalslots " + ALICE, None)

    def _read_tables():
        return (db.load_rule_clauses(), db.load_rule_change_requests())

    def _try_write_lock():
        with chain_state.chain_write_lock(timeout=0) as acquired:
            return acquired

    # Control, lock free: every read completes and a writer CAN take the lock.
    with ThreadPoolExecutor(max_workers=4) as pool:
        assert pool.submit(_read_offers).result(timeout=15) is not None
        assert pool.submit(_read_slots).result(timeout=15) is not None
        assert pool.submit(_read_tables).result(timeout=15) == ([], [])
        assert pool.submit(_try_write_lock).result(timeout=15) is True
    # Lock held by the main thread: reads STILL complete, writer try-lock fails.
    assert chain_state._chain_lock.acquire(timeout=5)
    try:
        with ThreadPoolExecutor(max_workers=4) as pool:
            offers = pool.submit(_read_offers).result(timeout=15)
            slots = pool.submit(_read_slots).result(timeout=15)
            tables = pool.submit(_read_tables).result(timeout=15)
            writer = pool.submit(_try_write_lock).result(timeout=15)
        assert offers is not None and slots is not None
        assert tables == ([], [])
        assert writer is False, (
            "writer try-lock succeeded while the main thread holds "
            "_chain_lock -- the lock was not really held, the test is vacuous")
    finally:
        chain_state._chain_lock.release()
    # The lock's holders in main are exactly the commit paths (grep-verified):
    # createblock.create_block_from_mempool, process_new_block (whole attempt,
    # chain_state.py:744-750), network/service.py _ingest_blocks (whole batch),
    # maybe_update_canonical_head (candidate scan + reorg). No command in
    # commands/ takes it; facade reads use db._db_lock only.


# --- D7(b): lock-hold time vs chain length (mock) ------------------------------

def _median_ms(samples):
    return statistics.median(samples) * 1000.0


def _report_d7(length, commit_samples, rebuild_samples, rebuild_reps):
    c_min, c_med, c_max = (min(commit_samples), _median_ms(commit_samples),
                           max(commit_samples) * 1000.0)
    if rebuild_samples:
        r_min = min(rebuild_samples) * 1000.0
        r_med = _median_ms(rebuild_samples)
        r_max = max(rebuild_samples) * 1000.0
        r_txt = f"rebuild_ms min={r_min:.1f} med={r_med:.1f} max={r_max:.1f} (n={len(rebuild_samples)})"
    else:
        r_txt = "rebuild_ms NOT MEASURED (over budget; see log)"
    print(f"\n[D7] length={length} "
          f"commit_one_block_ms min={c_min * 1000.0:.1f} med={c_med:.1f} max={c_max:.1f} (n=3) "
          f"{r_txt}")
    return {"length": length, "commit_ms": (c_min * 1000.0, c_med, c_max),
            "rebuild_ms": (tuple(s * 1000.0 for s in rebuild_samples)
                           if rebuild_samples else None),
            "rebuild_reps": rebuild_reps}


class TestB02ReadLockCostVsChainLength(DeepChainTestCase):
    """D7 measurement, mock engine (TAU_FORCE_TEST=1 from conftest).

    Two quantities at chain lengths 100 / 1,000 / 10,000 blocks:
      (a) per-block commit hold time: ingest one block + head update, i.e.
          the time a read would WAIT behind the commit lock -- 3 reps;
      (b) full-rebuild time: rebuild_state_from_blockchain() replays from
          genesis under the lock path -- 3 reps at 100/1,000, budget-capped
          at 10,000 (at least 1 rep; further reps skipped over a 120 s
          cumulative budget, and the 10,000 value is then a single sample,
          NOT a median -- see the log).
    NO bound is asserted: no bound was measured that would justify one.
    Lengths may be capped with B02_D7_MAX_LENGTH (local runs only; CI runs
    the default 10,000).
    """

    def test_d7b_commit_lock_hold_time_vs_chain_length(self):
        lengths = [100, 1000, 10000]
        cap = int(os.environ.get("B02_D7_MAX_LENGTH", "10000"))
        lengths = [n for n in lengths if n <= cap]
        head_hash, head_num = self.genesis_hash, 0
        results = {}
        for target in lengths:
            # Grow the chain to `target` in 700-block batches (the sync
            # batch size), exactly as _ingest_blocks would deliver them.
            while head_num < target:
                batch = min(700, target - head_num)
                blocks = self.extend(head_hash, head_num, batch)
                self.ingest(blocks)
                with quiet():
                    assert chain_state.maybe_update_canonical_head()
                head_hash = blocks[-1].block_hash
                # extend() numbers the batch parent_number+1 .. +count.
                head_num += batch
            assert head_num == target, (head_num, target)
            # (a) One more block's commit, 3 reps (each advances the head).
            commit_samples = []
            for _ in range(3):
                nxt = self.extend(head_hash, head_num, 1)
                t0 = time.perf_counter()
                self.ingest(nxt)
                with quiet():
                    chain_state.maybe_update_canonical_head()
                commit_samples.append(time.perf_counter() - t0)
                head_hash = nxt[-1].block_hash
                head_num += 1
            # (b) Full rebuild from genesis. At 10,000, stop after the
            # cumulative budget: at least one sample, then label it.
            rebuild_samples = []
            budget = 120.0 if target >= 10000 else float("inf")
            spent = 0.0
            for _ in range(3):
                t0 = time.perf_counter()
                with quiet():
                    chain_state.rebuild_state_from_blockchain()
                dt = time.perf_counter() - t0
                rebuild_samples.append(dt)
                spent += dt
                if spent >= budget:
                    break
            results[target] = _report_d7(target, commit_samples,
                                         rebuild_samples, len(rebuild_samples))
        # The table is the result; the only scaling assertion is the one the
        # mechanism forces: a full replay MUST take longer on a longer chain.
        # (If this fails, either the measurement is broken or the replay is
        # not actually replaying -- both worth failing on, with the table.)
        if 100 in results and 1000 in results and results[100]["rebuild_ms"] \
                and results[1000]["rebuild_ms"]:
            med100 = statistics.median(results[100]["rebuild_ms"])
            med1000 = statistics.median(results[1000]["rebuild_ms"])
            assert med1000 > med100, (
                f"rebuild did not grow with the chain: 100 blocks med "
                f"{med100:.1f} ms vs 1000 blocks med {med1000:.1f} ms; "
                f"table={results!r}")
        if 10000 in results and results[10000]["rebuild_ms"]:
            longest = results[10000]["rebuild_ms"]
            med1000 = statistics.median(results[1000]["rebuild_ms"])
            assert max(longest) > med1000, (
                f"10,000-block rebuild not slower than 1,000-block rebuild: "
                f"{longest!r} vs med {med1000:.1f} ms; table={results!r}")
        print(f"\n[D7] table={json.dumps(results, default=str)}")
