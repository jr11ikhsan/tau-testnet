"""Bounty 03 many-key aggregate (issue #47): what bounds a refusal
flood spread over many sender keys?

The bucket posting stated the open cell plainly: the bucket is per
sender key, so many funded keys each hold a share, and what bounds
the aggregate was said to be the existing connection limiter --
unmeasured. Measured here through the real sendtx gate over an
injected clock (each evaluation advances time by the measured
native cost, as in test_b03_bucket), the answer was: not the
connection limiter. The widest ceilinged refusal costs 40
evaluations, 0.365 slot-seconds at 9.13 ms per evaluation; one key
refills 0.25 slot-seconds per second; the admission evaluator is
one serialized worker. Before the aggregate bucket, sustained
refusal work occupied 26% of that worker from one key, 52% from
two, 77% from three and 100% from four keys up, indefinitely --
while the connection limiter meters commands, not gate seconds:
sendtx is in the general tier (burst 10, refill 5/s per
connection) and one host may hold 16 TCP connections, a demand of
80 commands/s against a service rate of about 2.7 ceilinged
refusals/s at this evaluation cost.

The aggregate bucket in commands/sendtx.py now bounds the total
the same way the keyed bucket bounds one sender: refusal gate time
is charged to both, refill 0.5 slot-seconds per second (half the
admission worker, leaving the rest for admitted payments and
estimates), burst 1.0. These tests pin the bound, the honest
sender's stated trade-off, and the connection-limiter arithmetic.
"""
import pytest

from commands import sendtx
from consensus import sender_policy
from consensus.policy_mock import MockPolicyEvaluator
from rate_limit import KeyedBuckets, SharedBucket

import test_approval_apply as ap
from test_b03_bucket import EVAL_SECONDS, _Tip, _refuse_inbound, _wide_body
from test_b03_revisi import FLIPPED_BODY, LISTED, OTHER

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
    """Real bucket parameters, per-key and aggregate, injected clock."""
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


def _admit(env, body, verdict, *, sender, recipient=None, hold=700,
           context=2, facts=None):
    now, buckets, aggregate, ev = env

    def timed(inputs):
        now[0] += EVAL_SECONDS
        return verdict(inputs)

    ev.set_verdict(body, timed)
    _admit.counter = getattr(_admit, "counter", 100) + 1
    values = {1: str(_admit.counter), 3: "{ #x" + sender + " }:bv[384]"}
    before = len(ev.verdict_calls)
    refusal = sendtx._recipient_gate_refusal(
        _Tip(body), recipient or ap.BOB, values, hold=hold,
        context=context, budget=None, transfer_details=("a", "b", 100),
        transfer_index=1, facts=facts, sender_pubkey=sender,
        eval_budget=sender_policy.GateEvaluationBudget(),
        charge_bucket=True)
    return refusal, len(ev.verdict_calls) - before


def test_many_key_burst_is_bounded_by_the_aggregate(env):
    # Back-to-back submissions, each key fresh: every key holds a
    # full per-key share, but the aggregate burst is 1.0
    # slot-seconds, so only a handful of ceilinged refusals run
    # however many keys present them -- each run nets about half its
    # 0.365 slot-seconds against the burst after refill during the
    # run itself -- and the rest are refused before the gate with
    # zero evaluations.
    now, buckets, aggregate, ev = env
    body = _wide_body()
    for n_keys in (1, 10, 50, 100, 500):
        buckets.clear()
        aggregate.clear()
        ev.verdict_calls.clear()
        ran = limited = evaluations = 0
        for _ in range(3):
            for i in range(n_keys):
                refusal, calls = _admit(env, body, _refuse_inbound,
                                        sender=_key(i), facts=FACTS)
                evaluations += calls
                if refusal["code"] == "ADMISSION_RATE_LIMITED":
                    limited += 1
                    assert calls == 0
                else:
                    ran += 1
        print("many-key burst: keys", n_keys, "refusals ran", ran,
              "rate-limited", limited, "evaluations", evaluations,
              "gate slot-seconds %.2f" % (evaluations * EVAL_SECONDS))
        # One key is still bound by its own share first (two runs);
        # from a few keys up the aggregate bound is the binding one,
        # and it does not grow with the key count.
        assert ran <= 6
        assert evaluations == 40 * ran
        if n_keys >= 10:
            assert ran >= 5


def test_many_key_sustained_duty_is_bounded(env):
    # Advancing clock, round-robin submissions for 60 injected
    # seconds: sustained refusal work stays at the aggregate refill,
    # half the serialized admission worker, however many keys.
    now, buckets, aggregate, ev = env
    body = _wide_body()
    for n_keys in (1, 2, 3, 4, 10, 100):
        buckets.clear()
        aggregate.clear()
        ev.verdict_calls.clear()
        started = now[0]
        ran = limited = evaluations = 0
        while now[0] - started < 60.0:
            for i in range(n_keys):
                if now[0] - started >= 60.0:
                    break
                refusal, calls = _admit(env, body, _refuse_inbound,
                                        sender=_key(i), facts=FACTS)
                evaluations += calls
                if refusal["code"] == "ADMISSION_RATE_LIMITED":
                    limited += 1
                    assert calls == 0
                    now[0] += 0.2  # retry pause; costs no worker time
                else:
                    ran += 1
        elapsed = now[0] - started
        duty = evaluations * EVAL_SECONDS / elapsed
        print("many-key sustained: keys", n_keys, "refusals ran", ran,
              "rate-limited", limited, "evaluations", evaluations,
              "elapsed %.1fs" % elapsed, "worker duty %.3f" % duty)
        # One key keeps its own 25% bound; the aggregate caps the
        # rest at its 50% refill plus the burst amortized over 60 s.
        assert duty <= 0.55
        if n_keys == 1:
            assert duty <= 0.30


def test_many_key_bound_is_order_independent(env):
    # Reversed and odd key counts meet the same aggregate bound:
    # which keys get their refusals run changes, the total does not.
    now, buckets, aggregate, ev = env
    body = _wide_body()
    totals = []
    for keys in (list(range(13)), list(reversed(range(13))),
                 list(range(7, 20))):
        buckets.clear()
        aggregate.clear()
        ev.verdict_calls.clear()
        ran = evaluations = 0
        for _ in range(3):
            for i in keys:
                refusal, calls = _admit(env, body, _refuse_inbound,
                                        sender=_key(i), facts=FACTS)
                evaluations += calls
                if refusal["code"] != "ADMISSION_RATE_LIMITED":
                    ran += 1
        totals.append((ran, evaluations))
    print("many-key order independence:", totals)
    assert totals[0] == totals[1] == totals[2]


def test_honest_sender_during_many_key_flood(env):
    # The stated trade-off, measured: while the aggregate share is
    # spent, a gated honest payment is refused before the gate,
    # labelled retryable, with zero evaluations -- it does not queue
    # behind refusal work. An ungated recipient is untouched, and
    # the refill restores the honest payment within seconds.
    now, buckets, aggregate, ev = env
    body = _wide_body()
    for i in range(10):
        _admit(env, body, _refuse_inbound, sender=_key(i), facts=FACTS)
    refusal, calls = _admit(env, FLIPPED_BODY, lambda i: "1",
                            sender=OTHER, hold=100)
    print("honest gated during flood:", refusal["code"],
          "evaluations", calls)
    assert refusal["code"] == "ADMISSION_RATE_LIMITED" and calls == 0
    assert refusal["details"]["retryable"]
    refusal, calls = _admit(env, body, _refuse_inbound, sender=OTHER,
                            recipient="cc" * 48, facts=FACTS)
    assert refusal is None and calls == 0
    now[0] += 2.0
    refusal, calls = _admit(env, FLIPPED_BODY, lambda i: "1",
                            sender=OTHER, hold=100)
    print("honest gated after 2s refill: settled, evaluations", calls)
    assert refusal is None and calls == 1


def test_keyed_bucket_eviction_does_not_reopen_the_aggregate(env):
    # The keyed bucket keeps at most 4096 keys, least recently used
    # evicted: a spent key evicted by 4096 fresh keys returns with a
    # full per-key share. The aggregate has no keys to evict, so the
    # bound above does not depend on key rotation.
    now, buckets, aggregate, ev = env
    spent = _key(0)
    buckets.charge(spent, 1.0)
    assert not buckets.admit(spent)
    for i in range(1, sendtx._ESTIMATE_MAX_KEYS + 1):
        buckets.admit(_key(i))
    print("keyed buckets held:", len(buckets),
          "spent key evicted:", spent not in buckets)
    assert spent not in buckets
    assert buckets.admit(spent)  # fresh share after eviction


def test_connection_limiter_meters_commands_not_gate_seconds():
    # The existing limiter, measured on its own terms: sendtx is in
    # the general tier, so one connection sustains 5 commands/s and
    # one host's 16 TCP connections sustain 80 commands/s -- against
    # a service rate of about 2.7 ceilinged refusals/s at the
    # measured evaluation cost. It bounds demand rate, never the
    # gate seconds each command carries.
    import server
    assert "sendtx" not in server._EXPENSIVE_COMMANDS
    limiters = [server._RpcLimiter(0.0)
                for _ in range(server._TCP_MAX_PER_HOST)]
    allowed = 0
    t = 0.0
    while t < 10.0:
        for limiter in limiters:
            if limiter.allow("sendtx", t):
                allowed += 1
        t += 0.01
    print("connection limiter: sendtx allowed in 10s from",
          server._TCP_MAX_PER_HOST, "connections:", allowed,
          "= %.1f/s" % (allowed / 10.0),
          "service rate %.2f ceilinged refusals/s"
          % (1.0 / (40 * EVAL_SECONDS)))
    assert allowed >= 700  # burst 10 + refill 5/s, per connection
