"""Bounty 03 refusal bound, implemented (issue #47): the admission
bucket and the evaluation ceilings.

The design text proposed two bounds and stated neither was implemented:
charge recipient-gate evaluations to the sender's existing admission
estimate bucket, and a hard per-transaction evaluation ceiling above
which the clause is judged once and any refusal reads as the plain
block. This suite pins both, plus one stated addition: a per-block
ceiling on attribution probes in apply, because apply runs the same
probes as admission for every transaction in a block.

Parameters, derived in consensus/sender_policy.py from this gate's own
measurements: the worst measured refusal is 20 evaluations, so the
per-transaction ceiling is 40; one native evaluation of the combined
clause is about 9 ms, so 320 block probes are about a tenth of the
30-second block interval. The bucket is not a new parameter at all --
capacity 0.5 slot-seconds, refill 0.25 per second, per sender key,
exactly as fee estimates already use it.

Mock evaluator, like test_b03_revisi: counts are deterministic. Time is
an injected clock each evaluation advances by the measured native cost,
so bucket arithmetic is exact rather than slept through.
"""
import pytest

from commands import sendtx
from consensus import sender_policy
from consensus.policy_mock import MockPolicyEvaluator
from consensus.rule_offers import (
    MAX_CLAUSE_COMPARISONS,
    clause_comparison_count,
)
from rate_limit import KeyedBuckets

import test_approval_apply as ap
from test_b03_revisi import (
    ALLOWLIST_PLUS_TERMS_BODY,
    FLIPPED_BODY,
    LISTED,
    OTHER,
    REFUSE_ALL_BODY,
    _ctx,
)

EVAL_SECONDS = 0.00913  # measured native median, one combined-clause evaluation


@pytest.fixture(autouse=True)
def _reset():
    sender_policy.set_evaluator("apply", None)
    sender_policy.set_evaluator("admission", None)
    yield
    sender_policy.set_evaluator("apply", None)
    sender_policy.set_evaluator("admission", None)


def _wide_body(n_listed=6):
    """A wide refusal inside the deploy limits, found by sweeping the
    shape space: listed-sender literals, a hold cap, and change points
    on every condition fact (each point costs the probe families its
    value and its successor). 31 of the 32 comparisons a clause may
    carry; 61 evaluations unbounded."""
    listed = " || ".join(
        "i3[t]:bv[384] = { #x%096x }:bv[384]" % (i + 1)
        for i in range(n_listed))
    parts = ["(" + listed + ")",
             "i17[t]:bv[64] <= { #x0258 }:bv[64]"]
    for idx, n, base in ((28, 9, 1000), (29, 6, 2000), (32, 6, 3000)):
        parts += ["i%d[t]:bv[64] <= { #x%05x }:bv[64]" % (idx, base + 37 * i)
                  for i in range(n)]
    return ("(i16[t]:bv[64] = { #x0000 }:bv[64] || ("
            + " && ".join(parts) + ")) "
            "? (o5[t]:bv[24] = { #x000001 }:bv[24]) "
            ": (o5[t]:bv[24] = { #x000000 }:bv[24])")


def _refuse_inbound(inputs):
    return "1" if _ctx(inputs) == 0 else "0"


def _judge(body, verdict, *, sender=LISTED, hold=0, context=1, facts=None,
           budget=None, pool="apply", evaluator=None):
    ev = evaluator or MockPolicyEvaluator(pool=pool)
    ev.set_verdict(body, verdict)
    sender_policy.set_evaluator(pool, ev)
    values = {1: "100", 3: "{ #x" + sender + " }:bv[384]"}
    blocked, info = sender_policy.recipient_clause_blocks(
        lambda addr, stream: body if addr == ap.BOB else None,
        ap.BOB, values, hold=hold, context=context, pool=pool,
        facts=facts, eval_budget=budget)
    return blocked, info, ev


WIDE_KW = dict(sender="ee" * 48, hold=700, context=2,
               facts={28: 9999, 29: 99999, 32: 999999})


# --- per-transaction ceiling ---------------------------------------------

def test_widest_deployable_refusal_stops_at_the_ceiling():
    body = _wide_body()
    # Inside the deploy limit, so this shape can really be registered.
    assert clause_comparison_count(body) <= MAX_CLAUSE_COMPARISONS
    blocked, info, ev = _judge(body, _refuse_inbound, **WIDE_KW)
    unbounded = len(ev.verdict_calls)
    budget = sender_policy.GateEvaluationBudget()
    blocked, info, ev = _judge(body, _refuse_inbound, budget=budget,
                               **WIDE_KW)
    print("wide refusal evaluations: unbounded", unbounded,
          "ceilinged", len(ev.verdict_calls))
    assert unbounded > sender_policy.GATE_TX_EVALUATION_CEILING
    assert blocked
    assert len(ev.verdict_calls) == sender_policy.GATE_TX_EVALUATION_CEILING
    assert budget.evaluations == 40 and budget.probes == 39
    assert info["reason"] == "recipient_policy_block"
    assert info["attribution"] == "evaluation_ceiling"
    assert "code" not in info  # never a guessed reason


def test_measured_shapes_keep_full_attribution_under_the_ceiling():
    # Every shape measured in the revision (6-20 evaluations) attributes
    # exactly as before with the default ceiling in force.
    budget = sender_policy.GateEvaluationBudget()
    blocked, info, ev = _judge(
        FLIPPED_BODY,
        lambda i: "1" if _ctx(i) == 0 or int(i.get("i17") or 0) <= 600
        else "0",
        hold=700, context=2, budget=budget)
    assert blocked and info["code"] == "RECIPIENT_MAX_HOLD"
    assert info["max_hold_seconds"] == 600
    assert not budget.ceiling_reached

    budget = sender_policy.GateEvaluationBudget()
    blocked, info, ev = _judge(
        REFUSE_ALL_BODY, _refuse_inbound, hold=700, context=2,
        facts={28: 100, 29: 5, 32: 100}, budget=budget)
    assert blocked and info["reason"] == "recipient_policy_block"
    assert "attribution" not in info  # plain because unattributable
    print("refuse-all evaluations under ceiling:", budget.evaluations)

    budget = sender_policy.GateEvaluationBudget()
    blocked, info, ev = _judge(
        ALLOWLIST_PLUS_TERMS_BODY, _refuse_inbound, sender=OTHER, hold=0,
        context=1, facts={28: 2142, 29: 0, 32: 0}, budget=budget)
    assert blocked and not budget.ceiling_reached
    print("allowlist+terms evaluations under ceiling:", budget.evaluations)


@pytest.mark.parametrize("ceiling", [1, 2, 7, 13, 39, 40, 41])
def test_ceiling_is_exact_at_odd_boundaries(ceiling):
    budget = sender_policy.GateEvaluationBudget(ceiling=ceiling)
    blocked, info, ev = _judge(_wide_body(), _refuse_inbound,
                               budget=budget, **WIDE_KW)
    assert blocked
    assert len(ev.verdict_calls) == min(ceiling, 61)
    if ceiling < 61:
        assert info["attribution"] == "evaluation_ceiling"


def test_judging_is_never_ceilinged_verdict_never_changes():
    # A spent budget loses reasons, never verdicts: an admitted payment
    # still admits and a refused one still refuses, one judging
    # evaluation each, however many transfers share the transaction.
    budget = sender_policy.GateEvaluationBudget(ceiling=1)
    hold_verdict = lambda i: "1" if _ctx(i) == 0 or \
        int(i.get("i17") or 0) <= 600 else "0"
    verdicts = []
    for hold in (700, 100, 701, 0, 600, 601):
        blocked, info, ev = _judge(FLIPPED_BODY, hold_verdict, hold=hold,
                                   context=2, budget=budget)
        verdicts.append((hold, blocked, len(ev.verdict_calls)))
    print("spent-budget verdicts:", verdicts)
    assert [b for _, b, _ in verdicts] == [True, False, True, False,
                                           False, True]
    assert all(calls == 1 for _, _, calls in verdicts)


def test_multi_transfer_transaction_shares_one_ceiling():
    # Admitted gated legs cost one judging evaluation each; the refusing
    # leg's probes stop at the same transaction ceiling.
    budget = sender_policy.GateEvaluationBudget()
    ev = MockPolicyEvaluator(pool="apply")
    for _ in range(5):
        blocked, _, _ = _judge(FLIPPED_BODY, lambda i: "1", hold=0,
                               context=1, budget=budget, evaluator=ev)
        assert not blocked
    blocked, info, _ = _judge(_wide_body(), _refuse_inbound,
                              budget=budget, evaluator=ev, **WIDE_KW)
    assert blocked and info["attribution"] == "evaluation_ceiling"
    assert budget.evaluations == 40
    assert len(ev.verdict_calls) == 40


# --- per-block probe ceiling ----------------------------------------------

def _block_of_refusals(n_txs, bodies=None):
    block = sender_policy.GateEvaluationBudget(
        ceiling=sender_policy.GATE_BLOCK_PROBE_CEILING)
    results = []
    for n in range(n_txs):
        body = (bodies or [_wide_body()])[n % len(bodies or [1])]
        budget = sender_policy.GateEvaluationBudget(block=block)
        blocked, info, ev = _judge(body, _refuse_inbound, budget=budget,
                                   **WIDE_KW)
        results.append((blocked, info.get("attribution"),
                        budget.evaluations, budget.probes))
    return block, results


def test_block_probes_cap_at_320_however_many_refusals():
    block, results = _block_of_refusals(30)
    print("30 wide refusals: block probes", block.probes,
          "per-tx evaluations", [r[2] for r in results])
    assert all(r[0] for r in results)          # every verdict stands
    assert block.probes == 320                  # reasons stop there
    # 8 full-ceiling transactions (39 probes each = 312), the ninth gets
    # the remaining 8 probes, the rest are judged once and read plain.
    assert [r[3] for r in results[:10]] == [39] * 8 + [8, 0]
    assert all(r[2] == 1 for r in results[9:])
    assert all(r[1] == "evaluation_ceiling" for r in results)


def test_block_order_changes_reasons_never_verdicts_or_total():
    wide, narrow = _wide_body(), REFUSE_ALL_BODY
    forward = [wide] * 9 + [narrow] * 9
    block_a, a = _block_of_refusals(18, forward)
    block_b, b = _block_of_refusals(18, list(reversed(forward)))
    print("forward probes", block_a.probes, "reversed", block_b.probes)
    assert all(r[0] for r in a + b)
    assert block_a.probes <= 320 and block_b.probes <= 320
    # Deterministic in block order: the same order again, byte for byte.
    block_c, c = _block_of_refusals(18, forward)
    assert c == a and block_c.probes == block_a.probes


def test_block_of_admitted_payments_spends_no_probes():
    block = sender_policy.GateEvaluationBudget(
        ceiling=sender_policy.GATE_BLOCK_PROBE_CEILING)
    for _ in range(500):
        budget = sender_policy.GateEvaluationBudget(block=block)
        blocked, _, _ = _judge(FLIPPED_BODY, lambda i: "1", hold=100,
                               context=2, budget=budget)
        assert not blocked and budget.evaluations == 1
    assert block.probes == 0


# --- admission bucket ------------------------------------------------------

class _Tip:
    def __init__(self, body):
        self._body = body

    def clause_for(self, addr, stream):
        return self._body if addr == ap.BOB else None


@pytest.fixture
def bucket_env(monkeypatch):
    """The real sendtx bucket parameters over an injected clock that each
    clause evaluation advances by the measured native cost."""
    now = [1000.0]
    buckets = KeyedBuckets(sendtx._ESTIMATE_SLOT_SECONDS_BURST,
                           sendtx._ESTIMATE_SLOT_SECONDS_PER_SEC,
                           sendtx._ESTIMATE_MAX_KEYS,
                           clock=lambda: now[0])
    monkeypatch.setattr(sendtx, "_estimate_buckets", buckets)
    sendtx._gate_answer_cache.clear()
    ev = MockPolicyEvaluator(pool="admission")
    sender_policy.set_evaluator("admission", ev)
    return now, buckets, ev


def _admit(env, body, verdict, *, sender=LISTED, recipient=None, hold=700,
           context=2, facts=None, charge=True):
    now, buckets, ev = env

    def timed(inputs):
        now[0] += EVAL_SECONDS
        return verdict(inputs)

    ev.set_verdict(body, timed)
    # A distinct amount each call: these tests pin bucket charging of
    # distinct questions; identical repeats are the answer cache's lane.
    _admit.counter = getattr(_admit, "counter", 100) + 1
    values = {1: str(_admit.counter), 3: "{ #x" + sender + " }:bv[384]"}
    return sendtx._recipient_gate_refusal(
        _Tip(body), recipient or ap.BOB, values, hold=hold,
        context=context, budget=None, transfer_details=("a", "b", 100),
        transfer_index=1, facts=facts, sender_pubkey=sender,
        eval_budget=sender_policy.GateEvaluationBudget(),
        charge_bucket=charge)


def test_refusal_flood_exhausts_own_bucket_then_zero_evaluations(bucket_env):
    now, buckets, ev = bucket_env
    body = _wide_body()
    outcomes = []
    for _ in range(6):
        before = len(ev.verdict_calls)
        refusal = _admit(bucket_env, body, _refuse_inbound,
                         facts={28: 9999, 29: 99999, 32: 999999})
        outcomes.append((refusal["code"], len(ev.verdict_calls) - before))
    print("flood outcomes (code, evaluations):", outcomes)
    # 40 evaluations x 9.13 ms = 0.365 slot-seconds per ceilinged refusal
    # against a 0.5 burst: the second runs (the bucket admits above zero
    # and can go negative by one bounded gate run), the third is refused
    # before the gate -- zero evaluations, labelled, retryable.
    assert outcomes[0][1] == 40 and outcomes[1][1] == 40
    assert outcomes[2] == ("ADMISSION_RATE_LIMITED", 0)
    assert all(code == "ADMISSION_RATE_LIMITED" and calls == 0
               for code, calls in outcomes[2:])


def test_bucket_is_per_key_and_ungated_recipients_are_free(bucket_env):
    now, buckets, ev = bucket_env
    body = _wide_body()
    for _ in range(3):
        _admit(bucket_env, body, _refuse_inbound,
               facts={28: 9999, 29: 99999, 32: 999999})
    limited = _admit(bucket_env, body, _refuse_inbound,
                     facts={28: 9999, 29: 99999, 32: 999999})
    assert limited["code"] == "ADMISSION_RATE_LIMITED"
    # Another sender's honest payment is untouched by the flood.
    before = len(ev.verdict_calls)
    assert _admit(bucket_env, FLIPPED_BODY, lambda i: "1", sender=OTHER,
                  hold=100) is None
    assert len(ev.verdict_calls) - before == 1
    # The limited sender paying a recipient with no inbound clause is
    # not checked or charged at all.
    before = len(ev.verdict_calls)
    assert _admit(bucket_env, body, _refuse_inbound,
                  recipient="cc" * 48) is None
    assert len(ev.verdict_calls) == before


def test_refill_restores_share_at_the_existing_rate(bucket_env):
    now, buckets, ev = bucket_env
    body = _wide_body()
    for _ in range(3):
        _admit(bucket_env, body, _refuse_inbound,
               facts={28: 9999, 29: 99999, 32: 999999})
    assert _admit(bucket_env, body, _refuse_inbound,
                  facts={28: 9999, 29: 99999,
                         32: 999999})["code"] == "ADMISSION_RATE_LIMITED"
    # Balance after two ceilinged refusals: 0.5 - 2x0.3652 + refill
    # during the runs themselves. At 0.25 slot-seconds per second the
    # share is back above zero within a second, and a full burst within
    # three; measured, not assumed.
    now[0] += 1.0
    before = len(ev.verdict_calls)
    refusal = _admit(bucket_env, body, _refuse_inbound,
                     facts={28: 9999, 29: 99999, 32: 999999})
    print("after 1s refill:", refusal["code"],
          "evaluations", len(ev.verdict_calls) - before)
    assert refusal["code"] != "ADMISSION_RATE_LIMITED"
    assert len(ev.verdict_calls) - before == 40


def test_admitted_payments_are_never_charged_or_throttled(bucket_env):
    now, buckets, ev = bucket_env
    for _ in range(500):
        assert _admit(bucket_env, FLIPPED_BODY, lambda i: "1",
                      hold=100) is None
    # 500 gated payments, one judging evaluation each, bucket untouched:
    # an admitted payment pays its fee, the bucket bounds only the work
    # no fee covers.
    assert len(ev.verdict_calls) == 500
    assert buckets.admit(LISTED)
    # And the full burst is still there for what it bounds.
    outcomes = []
    for _ in range(3):
        before = len(ev.verdict_calls)
        refusal = _admit(bucket_env, _wide_body(), _refuse_inbound,
                         facts={28: 9999, 29: 99999, 32: 999999})
        outcomes.append((refusal["code"], len(ev.verdict_calls) - before))
    print("after 500 admitted, refusal burst:", outcomes)
    assert outcomes[2] == ("ADMISSION_RATE_LIMITED", 0)


def test_replayed_refusal_charges_every_time_and_estimate_never_double(bucket_env):
    now, buckets, ev = bucket_env
    body = _wide_body()
    _admit(bucket_env, body, _refuse_inbound,
           facts={28: 9999, 29: 99999, 32: 999999})
    # The identical refusal again: no cache makes the second one free.
    before = len(ev.verdict_calls)
    _admit(bucket_env, body, _refuse_inbound,
           facts={28: 9999, 29: 99999, 32: 999999})
    assert len(ev.verdict_calls) - before == 40
    assert not buckets.admit(LISTED)
    # An estimate request charges its whole elapsed time itself; the gate
    # inside it must not charge the bucket a second time, and is not
    # bucket-checked again either.
    before = len(ev.verdict_calls)
    refusal = _admit(bucket_env, body, _refuse_inbound, charge=False,
                     facts={28: 9999, 29: 99999, 32: 999999})
    assert refusal["code"] != "ADMISSION_RATE_LIMITED"
    assert len(ev.verdict_calls) - before == 40


def test_bucket_state_is_local_and_clears_on_restart(bucket_env):
    now, buckets, ev = bucket_env
    for _ in range(3):
        _admit(bucket_env, _wide_body(), _refuse_inbound,
               facts={28: 9999, 29: 99999, 32: 999999})
    assert not buckets.admit(LISTED)
    buckets.clear()  # what a restart does: in-memory, never consensus
    assert buckets.admit(LISTED)
