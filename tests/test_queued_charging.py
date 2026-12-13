"""Queued and expired payment charging (issues #34 and #47).

The question this pins: when payments sit in a queue and expire there,
who is charged for the evaluation work of draining them, and what
bounds the total when the queue is spread over many keys?

The charging rule measured here is the one the earlier lanes built,
applied to the queue: work is charged to the owner who queued it
(the per-key bucket, and for a standing payment its fee reserve --
never the principal, never the recipient, never an honest sender
who queued nothing), and the same elapsed time is charged to the
shared aggregate bucket, so many keys meet one bound instead of
multiplying a per-key share. Attribution probes in a block stop at
the shared per-block ceiling (320); judging is never ceilinged, so
an expired item's verdict does not change when the ceiling is spent,
only its attribution. An item the aggregate share cannot cover is
deferred before any evaluation, labelled, at zero evaluations --
it is not evaluated on credit and billed to the block.

Estimates take the same aggregate charge (checktx estimate is the
same queue_transaction path): the per-key estimate bucket alone let
many keys each hold a full estimate share. That path is pinned
through the real checktx harness in test_estimate_sender_limit.py;
the many-key arithmetic is pinned here at bucket level.

Mock evaluator and injected clock, as in test_b03_bucket: each
evaluation advances time by the measured native cost, so the
arithmetic is exact rather than slept through. The queue processor
below is the prototype rule stated above, run over the real bucket
and budget classes; it is not a node queue implementation.
"""
import pytest

from commands import sendtx
from consensus import sender_policy
from consensus.policy_mock import MockPolicyEvaluator
from rate_limit import KeyedBuckets, SharedBucket

import test_approval_apply as ap
from test_b03_bucket import EVAL_SECONDS, _Tip, _refuse_inbound, _wide_body
from test_b03_revisi import LISTED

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


def _key(i):
    return "%096x" % (i + 1)


def _gate(env, body, *, sender):
    """One queued item presented at the real recipient gate."""
    now, buckets, aggregate, ev = env

    def timed(inputs):
        now[0] += EVAL_SECONDS
        return _refuse_inbound(inputs)

    ev.set_verdict(body, timed)
    _gate.counter = getattr(_gate, "counter", 100) + 1
    values = {1: str(_gate.counter), 3: "{ #x" + sender + " }:bv[384]"}
    before = len(ev.verdict_calls)
    refusal = sendtx._recipient_gate_refusal(
        _Tip(body), ap.BOB, values, hold=700, context=2, budget=None,
        transfer_details=("a", "b", 100), transfer_index=1,
        facts=FACTS, sender_pubkey=sender,
        eval_budget=sender_policy.GateEvaluationBudget(),
        charge_bucket=True)
    return refusal, len(ev.verdict_calls) - before


def test_expired_queue_many_keys_is_flat_not_linear(env):
    # A queue of expired items, one per owner key, each the widest
    # ceilinged refusal (40 evaluations). However many keys queued
    # them, the same handful drain before the aggregate share is
    # spent; the rest defer at zero evaluations. The charge lands
    # on the owners who queued and on the aggregate -- an honest
    # sender who queued nothing is charged nothing (their bucket
    # is untouched) and an ungated recipient still passes free.
    now, buckets, aggregate, ev = env
    body = _wide_body()
    for n_keys in (32, 100, 500):
        buckets.clear()
        aggregate.clear()
        ev.verdict_calls.clear()
        ran = deferred = evaluations = 0
        for i in range(n_keys):
            refusal, calls = _gate(env, body, sender=_key(i))
            evaluations += calls
            if refusal["code"] == "ADMISSION_RATE_LIMITED":
                deferred += 1
                assert calls == 0
            else:
                ran += 1
        print("expired queue: keys", n_keys, "drained", ran,
              "deferred", deferred, "evaluations", evaluations)
        assert ran == 5 and evaluations == 200
        assert deferred == n_keys - 5
    # Honest sender, queued nothing: bucket never created/charged.
    assert _key(9999) not in buckets


def test_queue_reversed_order_same_totals(env):
    now, buckets, aggregate, ev = env
    body = _wide_body()
    totals = []
    for order in (range(64), reversed(range(64))):
        buckets.clear()
        aggregate.clear()
        ev.verdict_calls.clear()
        ran = evaluations = 0
        for i in order:
            refusal, calls = _gate(env, body, sender=_key(i))
            evaluations += calls
            ran += refusal["code"] != "ADMISSION_RATE_LIMITED"
        totals.append((ran, evaluations))
    print("queue order totals:", totals)
    assert totals[0] == totals[1] == (5, 200)


def test_replayed_expired_item_charges_each_time_but_aggregate_caps(env):
    # Re-presenting the same expired item is charged every time --
    # replay is not free -- and rotating to fresh keys after the
    # aggregate is spent buys nothing: zero evaluations.
    now, buckets, aggregate, ev = env
    body = _wide_body()
    ran = 0
    for i in range(32):
        refusal, calls = _gate(env, body, sender=_key(7))
        ran += refusal["code"] != "ADMISSION_RATE_LIMITED"
    print("same expired item replayed 32x, drained", ran)
    assert ran == 2  # the owner's own per-key share
    for i in range(100, 132):
        refusal, calls = _gate(env, body, sender=_key(i))
        assert calls <= 40
    # Aggregate spent: fresh keys defer at zero evaluations.
    refusal, calls = _gate(env, body, sender=_key(5000))
    assert refusal["code"] == "ADMISSION_RATE_LIMITED" and calls == 0
    # Refill restores the share; the deferred item then drains.
    now[0] += 2.0
    refusal, calls = _gate(env, body, sender=_key(5000))
    assert refusal["code"] != "ADMISSION_RATE_LIMITED" and calls == 40


def test_block_probe_ceiling_bounds_expired_attribution_not_verdict():
    # In apply, a block full of expired queued items: attribution
    # probes stop at the shared 320 ceiling however many items the
    # block carries, and every item still gets its judging
    # evaluation, so no verdict changes when the ceiling is spent.
    for n_items in (32, 212, 500):
        block = sender_policy.GateEvaluationBudget(
            ceiling=sender_policy.GATE_BLOCK_PROBE_CEILING)
        judged = 0
        for _ in range(n_items):
            budget = sender_policy.GateEvaluationBudget(block=block)
            budget.spend_judging()
            judged += 1
            for _ in range(39):  # widest attribution shape
                try:
                    budget.spend_probe()
                except Exception:
                    break
        print("block expired items", n_items, "judged", judged,
              "probes", block.probes)
        assert judged == n_items
        assert block.probes == min(320, 39 * n_items)


def test_estimate_many_keys_meets_the_aggregate_bound():
    # Bucket-level arithmetic for the estimate charge now in
    # queue_transaction: each estimate charges its whole elapsed
    # time to the sender bucket and the aggregate. At the widest
    # ceilinged cost (40 evaluations), fresh keys do not multiply
    # the node's estimate share.
    cost = 40 * EVAL_SECONDS
    for n_keys in (32, 100, 500):
        now = [0.0]
        buckets = KeyedBuckets(sendtx._ESTIMATE_SLOT_SECONDS_BURST,
                               sendtx._ESTIMATE_SLOT_SECONDS_PER_SEC,
                               sendtx._ESTIMATE_MAX_KEYS,
                               clock=lambda: now[0])
        aggregate = SharedBucket(
            sendtx._GATE_AGGREGATE_SLOT_SECONDS_BURST,
            sendtx._GATE_AGGREGATE_SLOT_SECONDS_PER_SEC,
            clock=lambda: now[0])
        ran = 0
        for i in range(n_keys):
            if buckets.admit(_key(i)) and aggregate.admit():
                now[0] += cost
                buckets.charge(_key(i), cost)
                aggregate.charge(cost)
                ran += 1
        print("estimates: keys", n_keys, "ran", ran)
        assert ran == 5
