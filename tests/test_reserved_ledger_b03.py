"""B03 prototype evidence: part-aware recipient decision, reserved ledger.

Prototype only (B03 opens after B01); not wired into consensus apply.
Parent state is a clause registry read through main's policy_parts lookup.
"""
import threading

import tau_defs
from consensus import sender_policy
from consensus.policy_mock import MockPolicyEvaluator
from consensus.reserved_ledger_b03 import (
    RESERVED_CAP, Leg, RecipientDecider, ReservedLedger, SettlementState)


def registry(parts_by_recipient):
    """clause_for(recipient, index) over a parent-state snapshot dict."""
    store = {}
    for recipient, parts in parts_by_recipient.items():
        for part, body in parts.items():
            store[(recipient, tau_defs.policy_part_index(part))] = body
    return lambda recipient, index: store.get((recipient, index))


def install_evaluator(blocked_bodies=()):
    mock = MockPolicyEvaluator(
        decide=lambda body, inputs: 0 if body in blocked_bodies else 1)
    sender_policy.set_evaluator("apply", mock)
    return mock


def teardown_function():
    sender_policy.set_evaluator("apply", None)


def four_parts(name):
    return {part: f"{name}-part-{part}" for part in (1, 2, 3, 4)}


def test_all_four_parts_evaluated_ascending_and_accepted():
    install_evaluator()
    decider = RecipientDecider(registry({"carol": four_parts("carol")}))
    state = SettlementState(balances={"alice": 1000})
    d = decider.decide([Leg("carol", 100)], state, sender="alice", fee=10)
    assert d.accepted and d.reserved == 4 and d.evaluated == 4
    assert [v.part for v in d.verdicts] == [1, 2, 3, 4]
    assert state.balances == {"alice": 890, "carol": 100}
    assert state.fees_paid == 10 and state.sequences == {"alice": 1}


def test_refusal_part_1_2_4_reported_exactly_no_partial_settlement():
    for refusing in (1, 2, 4):
        install_evaluator(blocked_bodies={f"carol-part-{refusing}"})
        decider = RecipientDecider(registry({"carol": four_parts("carol")}))
        state = SettlementState(balances={"alice": 1000},
                                escrow={"alice": 50},
                                sequences={"alice": 7})
        before = state.snapshot()
        d = decider.decide([Leg("carol", 100)], state, sender="alice", fee=10)
        assert not d.accepted and d.reason == "refused"
        # Every part evaluated even after an early refusal; reservation whole.
        assert [v.part for v in d.verdicts] == [1, 2, 3, 4]
        assert [v.part for v in d.verdicts if v.blocked] == [refusing]
        assert d.reserved == 4
        assert state.snapshot() == before


def test_multi_recipient_atomic_one_refusal_settles_nothing():
    install_evaluator(blocked_bodies={"dave-part-3"})
    decider = RecipientDecider(registry(
        {"carol": four_parts("carol"), "dave": four_parts("dave")}))
    state = SettlementState(balances={"alice": 1000})
    before = state.snapshot()
    d = decider.decide([Leg("carol", 100), Leg("dave", 200)], state,
                       sender="alice", fee=10)
    assert not d.accepted and d.reserved == 8
    assert [(v.recipient, v.part) for v in d.verdicts if v.blocked] == [
        ("dave", 3)]
    assert state.snapshot() == before


def test_reserved_counted_before_evaluation_refusal_does_not_reduce():
    mock = install_evaluator(blocked_bodies={"carol-part-1"})
    decider = RecipientDecider(registry({"carol": four_parts("carol")}))
    legs = [Leg("carol", 1)] * 10
    assert decider.reserved_for(legs) == 40
    assert mock.verdict_calls == []  # counting evaluated nothing
    state = SettlementState(balances={"alice": 1000})
    d = decider.decide(legs, state, sender="alice", fee=10)
    assert d.reserved == 40 and not d.accepted


def test_cap_boundary_320_accepted_324_over_cap_no_state_change():
    install_evaluator()
    decider = RecipientDecider(registry({"carol": four_parts("carol")}))
    state = SettlementState(balances={"alice": 10 ** 9})
    d = decider.decide([Leg("carol", 1)] * 80, state, sender="alice", fee=10)
    assert d.accepted and d.reserved == RESERVED_CAP == 320

    state2 = SettlementState(balances={"alice": 10 ** 9},
                             escrow={"alice": 5}, sequences={"alice": 3})
    before = state2.snapshot()
    d2 = decider.decide([Leg("carol", 1)] * 81, state2, sender="alice",
                        fee=10)
    assert not d2.accepted and d2.reason == "over_cap"
    assert d2.reserved == 324 and d2.evaluated == 0 and d2.verdicts == ()
    assert state2.snapshot() == before


def test_cold_warm_cache_same_reservation_and_verdict():
    install_evaluator()
    decider = RecipientDecider(registry({"carol": four_parts("carol")}))
    legs = [Leg("carol", 5)]
    cold = decider.decide(legs, SettlementState(balances={"alice": 100}),
                          sender="alice", fee=1)
    warm = decider.decide(legs, SettlementState(balances={"alice": 100}),
                          sender="alice", fee=1)
    assert cold.evaluated == 4 and warm.evaluated == 0
    assert cold.reserved == warm.reserved == 4
    assert cold.digest() == warm.digest()


def test_concurrent_copies_reservation_atomic_never_oversubscribed():
    ledger = ReservedLedger()
    admitted = []

    def copy():
        if ledger.reserve(40):
            admitted.append(1)

    threads = [threading.Thread(target=copy) for _ in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(admitted) == 8  # 8 * 40 = 320 exactly
    assert ledger.reserved == RESERVED_CAP


def test_replay_and_reorg_verdict_follows_parent_state():
    install_evaluator(blocked_bodies={"carol-part-2"})
    legs = [Leg("carol", 5)]
    branch_a = RecipientDecider(registry({"carol": {1: "carol-part-1"}}))
    branch_b = RecipientDecider(registry({"carol": four_parts("carol")}))
    a1 = branch_a.decide(legs, SettlementState(balances={"alice": 100}),
                         sender="alice", fee=1)
    a2 = branch_a.decide(legs, SettlementState(balances={"alice": 100}),
                         sender="alice", fee=1)  # replay
    b1 = branch_b.decide(legs, SettlementState(balances={"alice": 100}),
                         sender="alice", fee=1)  # reorg to branch B
    assert a1.accepted and a1.digest() == a2.digest()
    assert not b1.accepted
    assert [v.part for v in b1.verdicts if v.blocked] == [2]


def test_two_nodes_identical_decision_digest():
    install_evaluator(blocked_bodies={"dave-part-4"})
    parts = {"carol": four_parts("carol"), "dave": four_parts("dave")}
    legs = [Leg("carol", 100), Leg("dave", 200)]
    digests = []
    for _ in range(2):  # two independent deciders, same parent state
        decider = RecipientDecider(registry(parts))
        d = decider.decide(legs, SettlementState(balances={"alice": 1000}),
                           sender="alice", fee=10)
        digests.append((d.digest(), d.reserved, d.evaluated))
    assert digests[0] == digests[1]
    assert digests[0][1] == 8
