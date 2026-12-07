"""Stage A part 3b (Bounty 01, Amendment 1 section 1): the fire
verdict on o37.

The clause decides firing explicitly: o37 = 1 fires, o37 = 0
skips -- the due point is consumed with a zero settlement, no
firing counted, nothing spent -- and o37 = 2 fires from the held
balance (the clock refund; revision 2 Dec 2026). All-zero outputs
with no verdict stay a missed firing (nothing is recorded, the
period is not consumed by a skip). A submitted execution whose
clause verdicts 0 is refused; a submitted execution whose clause
verdicts 2 is refused too -- the refund firing belongs to the
clock.
"""

import pytest

from consensus.payouts import PayoutShapeError, clock_settlement_id, fire_verdict

from test_payout_triggers import (
    ALICE, BOB, CAROL, NOW, PROPOSER, SK_ALICE, SK_BOB,
    Chain, _ts, transfer_tx,
)
from test_payouts_apply import execute_tx


def test_fire_verdict_parsing():
    assert fire_verdict({}) is None
    assert fire_verdict({37: "0"}) == 0
    assert fire_verdict({37: "1"}) == 1
    # Revision (2 Dec 2026): 2 is the held-refund verdict.
    assert fire_verdict({37: "2"}) == 2
    with pytest.raises(PayoutShapeError):
        fire_verdict({37: "3"})


def test_clock_skip_consumes_the_due_point_without_firing():
    ch = Chain({ALICE: 10_000, BOB: 0, CAROL: 0, PROPOSER: 0})
    terms = ch.install_rule(
        ALICE, SK_ALICE, height=20, ts=_ts(2026, 1, 15),
        recipients=[BOB], anchor_ts=_ts(2026, 1, 31),
        extra={"due": True, "max_fires": 3})
    clock_steps = []

    def legs(vals):
        if vals.get(30) == "3":
            clock_steps.append(dict(vals))
        return {37: "0"}

    ch.legs_fn = legs
    ch.block([], height=21, ts=_ts(2026, 2, 28))
    state = ch.book.get(ALICE)
    assert ch.bal[BOB] == 0
    assert ch.bal[ALICE] == 10_000
    assert state.fires == 0
    assert state.total_spent == 0
    assert state.settlements == [clock_settlement_id(terms.rule_id, 1)]
    assert len(clock_steps) == 1

    # Same period, later block: the due point is consumed, the
    # clause is not stepped again.
    ch.block([], height=22, ts=_ts(2026, 3, 15))
    assert len(clock_steps) == 1

    # Next period: stepped again, skipped again.
    ch.block([], height=23, ts=_ts(2026, 3, 31))
    assert len(clock_steps) == 2
    state = ch.book.get(ALICE)
    assert state.fires == 0
    assert state.settlements == [
        clock_settlement_id(terms.rule_id, 1),
        clock_settlement_id(terms.rule_id, 2),
    ]


def test_clock_verdict_1_fires_normally():
    ch = Chain({ALICE: 10_000, BOB: 0, CAROL: 0, PROPOSER: 0})
    ch.install_rule(
        ALICE, SK_ALICE, height=20, ts=_ts(2026, 1, 15),
        recipients=[BOB], anchor_ts=_ts(2026, 1, 31),
        extra={"due": True, "max_fires": 3})
    ch.legs_fn = lambda vals: {37: "1", 20: "1", 21: "500", 22: "0"}
    ch.block([], height=21, ts=_ts(2026, 2, 28))
    assert ch.bal[BOB] == 500
    assert ch.book.get(ALICE).fires == 1


def test_arrival_verdict_0_settles_and_records_nothing():
    ch = Chain({ALICE: 10_000, BOB: 0, CAROL: 0, PROPOSER: 0})
    ch.install_rule(BOB, SK_BOB, height=20, recipients=[CAROL],
                    extra={"on_arrival": True})
    ch.legs_fn = lambda vals: {37: "0"}
    tx = transfer_tx(BOB, 700, SK_ALICE, sender=ALICE, seq=0)
    ch.block([tx], height=21, ts=NOW)
    assert ch.accepted(tx), ch.receipt(tx)
    assert ch.bal[BOB] == 700
    assert ch.bal[CAROL] == 0
    assert ch.book.get(BOB).settlements == []


def test_submitted_execution_with_verdict_0_is_refused():
    ch = Chain({ALICE: 10_000, BOB: 0, CAROL: 0, PROPOSER: 0})
    ch.install_rule(ALICE, SK_ALICE, height=20, recipients=[BOB])
    ch.legs_fn = lambda vals: {37: "0", 20: "1", 21: "100", 22: "0"}
    tx = execute_tx(settlement_id="v0", gross=100, seq=0)
    ch.block([tx], height=21, ts=NOW)
    assert not ch.accepted(tx)
    assert ch.bal[BOB] == 0
    assert ch.bal[ALICE] == 10_000
