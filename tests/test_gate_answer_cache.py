"""Remembered receive answers at admission (issues #47 and #76).

A receive question with the same clause and the same facts has the
same answer. Admission remembers it under a key carrying the clause
body and every fact the gate is fed, so a repeat payment needs no
evaluation and no reservation, and a changed clause or fact is a
different key -- never a stale answer. Apply re-judges directly and
never reads the cache.
"""
import pytest

from commands import sendtx
from consensus import sender_policy
from consensus.policy_mock import MockPolicyEvaluator
from rate_limit import KeyedBuckets, SharedBucket

import test_approval_apply as ap
from test_b03_bucket import EVAL_SECONDS, _Tip, _refuse_inbound, _wide_body

FACTS = {28: 9999, 29: 99999, 32: 999999}


@pytest.fixture(autouse=True)
def _reset():
    sender_policy.set_evaluator("apply", None)
    sender_policy.set_evaluator("admission", None)
    yield
    sender_policy.set_evaluator("apply", None)
    sender_policy.set_evaluator("admission", None)


@pytest.fixture
def env(monkeypatch):
    now = [1000.0]
    buckets = KeyedBuckets(sendtx._ESTIMATE_SLOT_SECONDS_BURST,
                           sendtx._ESTIMATE_SLOT_SECONDS_PER_SEC,
                           sendtx._ESTIMATE_MAX_KEYS,
                           clock=lambda: now[0])
    aggregate = SharedBucket(sendtx._GATE_AGGREGATE_SLOT_SECONDS_BURST,
                             sendtx._GATE_AGGREGATE_SLOT_SECONDS_PER_SEC,
                             clock=lambda: now[0])
    monkeypatch.setattr(sendtx, "_estimate_buckets", buckets)
    monkeypatch.setattr(sendtx, "_gate_aggregate_bucket", aggregate)
    sendtx._gate_answer_cache.clear()
    ev = MockPolicyEvaluator(pool="admission")
    sender_policy.set_evaluator("admission", ev)
    return now, buckets, aggregate, ev


def _gate(env, body, *, sender, amount="100", facts=FACTS, hold=700):
    now, buckets, aggregate, ev = env

    def timed(inputs):
        now[0] += EVAL_SECONDS
        return _refuse_inbound(inputs)

    ev.set_verdict(body, timed)
    values = {1: amount, 3: "{ #x" + sender + " }:bv[384]"}
    before = len(ev.verdict_calls)
    refusal = sendtx._recipient_gate_refusal(
        _Tip(body), ap.BOB, values, hold=hold, context=2, budget=None,
        transfer_details=("a", "b", 100), transfer_index=1,
        facts=facts, sender_pubkey=sender,
        eval_budget=sender_policy.GateEvaluationBudget(),
        charge_bucket=True)
    return refusal, len(ev.verdict_calls) - before


def test_identical_repeat_needs_no_evaluation(env):
    body = _wide_body()
    sender = "%096x" % 7
    first, calls = _gate(env, body, sender=sender)
    assert calls == 40
    # 1,000 identical repeats: same refusal, zero evaluations, and no
    # reservation is taken, so the aggregate share is untouched by
    # repeats however many arrive.
    total = 0
    for _ in range(1000):
        refusal, calls = _gate(env, body, sender=sender)
        assert refusal["code"] == first["code"]
        total += calls
    print("identical repeats: 1000, evaluations", total)
    assert total == 0


def test_changed_fact_or_clause_is_a_miss_not_a_stale_answer(env):
    body = _wide_body()
    sender = "%096x" % 7
    _, calls = _gate(env, body, sender=sender)
    assert calls == 40
    # Each changed fact is a different question and is evaluated.
    now, buckets, aggregate, ev = env
    for kwargs in ({"amount": "101"},
                   {"facts": {28: 9998, 29: 99999, 32: 999999}},
                   {"hold": 701}):
        buckets.clear(); aggregate.clear()
        _, calls = _gate(env, body, sender=sender, **kwargs)
        print("changed", kwargs, "evaluations", calls)
        assert calls == 40
    # A different sender is a different question.
    buckets.clear(); aggregate.clear()
    _, calls = _gate(env, body, sender="%096x" % 8)
    assert calls == 40
    # A changed clause body is a different question.
    buckets.clear(); aggregate.clear()
    _, calls = _gate(env, _wide_body(5), sender=sender)
    assert calls > 0
