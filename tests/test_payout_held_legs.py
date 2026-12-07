"""Stage A part 3 (Bounty 01, Amendment 1 section 3): held legs.

A leg may name the rule's own held balance (recipient index 255)
instead of an account: the restricted balance is a rule output,
created by the leg itself, with no fund transaction. Money comes
back out through a held-source execution, bounded by the held
balance. These tests run the Amendment 1 composition shape --
split on arrival, part free and part held, then paced draws out
of the held share -- on the production paths.
"""

import pytest

from consensus.payouts import (
    HELD_LEG_INDEX,
    PayoutBook,
    PayoutShapeError,
    held_amount,
    held_recipient_key,
    is_held_recipient,
    legs_from_outputs,
)

from test_payout_triggers import (
    ALICE, BOB, CAROL, MALLORY, NOW, PROPOSER, SK_ALICE, SK_BOB,
    Chain, _terms, _ts, transfer_tx,
)
from test_payouts_apply import execute_tx


def test_legs_from_outputs_names_the_held_balance():
    terms = _terms()
    legs = legs_from_outputs(
        {20: "2", 21: "600", 22: "0", 23: "300", 24: str(HELD_LEG_INDEX)},
        terms)
    assert legs[0] == (BOB, 600)
    assert legs[1][0] == held_recipient_key(terms)
    assert is_held_recipient(legs[1][0])
    assert held_amount(legs) == 300
    # An index that is neither declared nor the held slot refuses.
    with pytest.raises(PayoutShapeError):
        legs_from_outputs({20: "1", 21: "5", 22: "7"}, terms)


def test_book_held_accounting_and_snapshot_round_trip():
    book = PayoutBook()
    terms = _terms()
    book.install(terms)
    book.settle(ALICE, "s1", 900, ts=NOW, held_delta=300)
    state = book.get(ALICE)
    assert state.held == 300
    with pytest.raises(PayoutShapeError):
        book.settle(ALICE, "s2", 100, ts=NOW, held_delta=-301)
    book.settle(ALICE, "s2", 100, ts=NOW, held_delta=-100)
    assert book.get(ALICE).held == 200
    restored = PayoutBook.restore(book.snapshot_rows())
    assert restored.get(ALICE).held == 200
    assert restored.root() == book.root()


def test_arrival_split_pays_part_into_the_held_balance():
    ch = Chain({ALICE: 10_000, BOB: 0, CAROL: 0, MALLORY: 0,
                PROPOSER: 0})
    ch.install_rule(BOB, SK_BOB, height=20, recipients=[CAROL, MALLORY],
                    extra={"on_arrival": True})
    # The route clause's split: 600 free to CAROL, 300 into the
    # rule's held balance, 100 free to MALLORY.
    ch.legs = {20: "3", 21: "600", 22: "0",
               23: "300", 24: str(HELD_LEG_INDEX),
               25: "100", 26: "1"}
    tx = transfer_tx(BOB, 1000, SK_ALICE, sender=ALICE, seq=0)
    ch.block([tx], height=21, ts=NOW)
    assert ch.accepted(tx), ch.receipt(tx)
    assert ch.bal[CAROL] == 600
    assert ch.bal[MALLORY] == 100
    assert ch.bal[BOB] == 0
    assert ch.book.get(BOB).held == 300


def test_clock_firing_can_pay_into_the_held_balance():
    ch = Chain({ALICE: 10_000, BOB: 0, CAROL: 0, PROPOSER: 0})
    ch.install_rule(
        ALICE, SK_ALICE, height=20, ts=_ts(2026, 1, 15),
        recipients=[BOB], anchor_ts=_ts(2026, 1, 31),
        extra={"due": True, "max_fires": 3})
    ch.legs = {20: "1", 21: "500", 22: str(HELD_LEG_INDEX)}
    ch.block([], height=21, ts=_ts(2026, 2, 28))
    assert ch.bal[BOB] == 0
    assert ch.bal[ALICE] == 10_000 - 500
    state = ch.book.get(ALICE)
    assert state.held == 500
    assert state.fires == 1


def test_held_source_execution_draws_the_held_balance_down():
    ch = Chain({ALICE: 10_000, BOB: 0, CAROL: 0, PROPOSER: 0})
    ch.install_rule(ALICE, SK_ALICE, height=20, recipients=[BOB, CAROL])

    def legs(vals):
        gross = int(vals.get(1, 0))
        if gross == 1000:
            return {20: "1", 21: "400", 22: str(HELD_LEG_INDEX)}
        if gross == 999:
            return {20: "1", 21: "100", 22: str(HELD_LEG_INDEX)}
        return {20: "1", 21: str(gross), 22: "0"}

    ch.legs_fn = legs

    # Fund the held balance with a free-source execution: 400 of
    # ALICE's free balance moves under the rule.
    seed = execute_tx(settlement_id="seed", gross=1000, seq=0)
    ch.block([seed], height=21, ts=NOW)
    assert ch.accepted(seed), ch.receipt(seed)
    assert ch.bal[ALICE] == 10_000 - 400
    assert ch.book.get(ALICE).held == 400

    # A held-source execution pays 150 to BOB out of the held
    # balance; the free balance does not move.
    draw = execute_tx(settlement_id="draw1", gross=150, seq=1,
                      extra={"source": "held"})
    ch.block([draw], height=22, ts=NOW)
    assert ch.accepted(draw), ch.receipt(draw)
    assert ch.bal[BOB] == 150
    assert ch.bal[ALICE] == 10_000 - 400
    assert ch.book.get(ALICE).held == 250

    # 300 out of a 250 held balance refuses; nothing moves.
    too_much = execute_tx(settlement_id="draw2", gross=300, seq=2,
                          extra={"source": "held"})
    ch.block([too_much], height=23, ts=NOW)
    assert not ch.accepted(too_much)
    assert ch.bal[BOB] == 150
    assert ch.book.get(ALICE).held == 250

    # A held-source execution may not pay back into the held
    # balance (no held-to-held loop).
    loop = execute_tx(settlement_id="draw3", gross=999, seq=3,
                      extra={"source": "held"})
    ch.block([loop], height=24, ts=NOW)
    assert not ch.accepted(loop)
    assert ch.book.get(ALICE).held == 250
