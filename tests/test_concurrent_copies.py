"""Concurrent copies of one transaction (issues #34 and #47).

Copies judged at the same time each do the work. An admit check that
takes nothing lets every concurrent copy through before the first
charge lands, so the bound serial copies meet is not the bound
concurrent copies meet. Admission reserves the widest ceilinged
refusal atomically in both buckets before any evaluation and settles
the actual elapsed time afterwards; a copy that cannot reserve is
refused before the gate, labelled retryable, at zero evaluations.
"""
import threading

import pytest

from commands import sendtx
from consensus import sender_policy
from consensus.policy_mock import MockPolicyEvaluator
from rate_limit import KeyedBuckets, SharedBucket

import test_approval_apply as ap
from test_b03_bucket import EVAL_SECONDS, _Tip, _refuse_inbound, _wide_body

FACTS = {28: 9999, 29: 99999, 32: 999999}
RESERVE = sendtx._ADMISSION_RESERVE_SLOT_SECONDS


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


def test_reserve_bounds_concurrent_copies_at_bucket_level():
    now = [0.0]
    agg = SharedBucket(1.0, 0.5, clock=lambda: now[0])
    # 32 copies at once: burst 1.0 admits 3 reservations of 0.365
    # (balance minus in-flight stays positive for the third), the
    # rest meet the bound before doing any work.
    results = [agg.reserve(RESERVE) for _ in range(32)]
    print("aggregate concurrent copies admitted:", sum(results), "of 32")
    assert sum(results) == 3
    # Settling one at its actual cost does not reopen the bound while
    # the other reservations are still in flight.
    agg.settle(RESERVE, RESERVE)
    assert not agg.reserve(RESERVE)
    # After all settle and the refill restores the share, copies run.
    agg.settle(RESERVE, RESERVE)
    agg.settle(RESERVE, RESERVE)
    now[0] += 4.0
    assert agg.reserve(RESERVE)
    agg.settle(RESERVE, 0.0)

    keyed = KeyedBuckets(0.5, 0.25, 4096, clock=lambda: now[0])
    # One key: burst 0.5 admits 2 concurrent reservations, not 32.
    results = [keyed.reserve(_key(0), RESERVE) for _ in range(32)]
    print("per-key concurrent copies admitted:", sum(results), "of 32")
    assert sum(results) == 2
    # A fresh key is bounded by the aggregate, not by this key.
    assert keyed.reserve(_key(1), RESERVE)


def test_concurrent_gate_copies_meet_aggregate_bound(env):
    now, buckets, aggregate, ev = env
    body = _wide_body()
    entered = []
    release = threading.Event()

    def blocking(inputs):
        entered.append(1)
        release.wait(timeout=10)
        return _refuse_inbound(inputs)

    ev.set_verdict(body, blocking)
    results = []

    def copy(i):
        sender = _key(i)
        values = {1: "100", 3: "{ #x" + sender + " }:bv[384]"}
        refusal = sendtx._recipient_gate_refusal(
            _Tip(body), ap.BOB, values, hold=700, context=2, budget=None,
            transfer_details=("a", "b", 100), transfer_index=1,
            facts=FACTS, sender_pubkey=sender,
            eval_budget=sender_policy.GateEvaluationBudget(),
            charge_bucket=True)
        results.append(refusal)

    threads = [threading.Thread(target=copy, args=(i,)) for i in range(16)]
    for t in threads:
        t.start()
    # Copies that cannot reserve return at once; the admitted ones
    # block inside evaluation. Wait until only blocked copies remain.
    for _ in range(200):
        if len(results) >= 13:
            break
        threading.Event().wait(0.01)
    limited = [r for r in results if r and r["code"] == "ADMISSION_RATE_LIMITED"]
    print("concurrent gate copies: limited before evaluation",
          len(limited), "of 16, entered evaluation", len(entered))
    assert len(limited) == 13
    assert all(r["details"].get("retryable") for r in limited)
    release.set()
    for t in threads:
        t.join(timeout=10)
    assert len(results) == 16
    judged = [r for r in results
              if not (r and r["code"] == "ADMISSION_RATE_LIMITED")]
    print("concurrent gate copies judged:", len(judged))
    assert len(judged) == 3


def test_serial_copies_unchanged(env):
    # Serial copies meet exactly the bound the earlier lanes measured:
    # the reservation is released at settle, so nothing accumulates.
    now, buckets, aggregate, ev = env
    body = _wide_body()

    def timed(inputs):
        now[0] += EVAL_SECONDS
        return _refuse_inbound(inputs)

    ev.set_verdict(body, timed)
    ran = deferred = 0
    for i in range(32):
        sender = _key(i)
        values = {1: "100", 3: "{ #x" + sender + " }:bv[384]"}
        refusal = sendtx._recipient_gate_refusal(
            _Tip(body), ap.BOB, values, hold=700, context=2, budget=None,
            transfer_details=("a", "b", 100), transfer_index=1,
            facts=FACTS, sender_pubkey=sender,
            eval_budget=sender_policy.GateEvaluationBudget(),
            charge_bucket=True)
        if refusal["code"] == "ADMISSION_RATE_LIMITED":
            deferred += 1
        else:
            ran += 1
    print("serial copies: ran", ran, "deferred", deferred)
    assert (ran, deferred) == (5, 27)
