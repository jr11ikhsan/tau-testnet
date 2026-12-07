"""Stage A part 2 (Bounty 01): the book facts feed.

A payout clause paces itself -- period caps, total caps, end
conditions -- instead of the signed terms deciding. For that the
evaluation must be fed the book's counters: i30 trigger kind
(1 arrival, 2 submitted execution, 3 clock), i27 period index,
i26 settled in the current period, i28 firings, i29 total paid,
i31 held balance remaining, i32 total drawn from held. These
tests pin the feed on both engine paths (the shared trigger
helper and the submitted execution) and prove a clause can pace
itself from i26.

Revision (2 Dec 2026, maintainer review 7347398876): the facts
moved off i14..i18 -- on main, i14/i15/i16 are consensus inputs
(proposer stake, eligibility mode, cooldown) and i18/i19 are
approval slots, so Amendment 1's map collided with their
canonical meaning. The band i26..i32 is fed only in payout
evaluations.
"""

from consensus import periods
from consensus.payouts import payout_values

from test_payout_triggers import (
    ALICE, BOB, CAROL, JAN1, NOW, PROPOSER, SK_ALICE, SK_BOB,
    Chain, _pct, _terms, _ts, transfer_tx,
)


def test_payout_values_feeds_the_book_facts_when_given():
    terms = _terms()
    bare = payout_values({2: "1000", 5: "123"}, terms,
                         executor=ALICE, gross=500)
    for stream in (26, 27, 28, 29, 30, 31, 32):
        assert stream not in bare
    fed = payout_values({2: "1000", 5: "123"}, terms,
                        executor=ALICE, gross=500,
                        trigger_kind=3, period_index=7,
                        settled_in_period=250, firings=2, total_paid=900,
                        held_balance=150, held_drawn_total=250)
    assert fed[26] == "250"
    assert fed[27] == "7"
    assert fed[28] == "2"
    assert fed[29] == "900"
    assert fed[30] == "3"
    assert fed[31] == "150"
    assert fed[32] == "250"
    # The pre-existing feed is untouched.
    assert fed[1] == "500"
    assert fed[2] == "1000"
    assert fed[5] == "123"
    # The collision streams are never fed by the payout map.
    for stream in (14, 15, 16, 17, 18):
        assert stream not in fed


def test_arrival_evaluation_is_fed_trigger_1_and_the_counters():
    ch = Chain({ALICE: 10_000, BOB: 1_000, CAROL: 0, PROPOSER: 0})
    ch.install_rule(BOB, SK_BOB, height=20, recipients=[CAROL],
                    extra={"on_arrival": True})
    seen = []

    def legs(vals):
        seen.append(dict(vals))
        return _pct(20)(vals)

    ch.legs_fn = legs
    tx = transfer_tx(BOB, 101, SK_ALICE, sender=ALICE, seq=0)
    ch.block([tx], height=21, ts=NOW)
    assert ch.accepted(tx), ch.receipt(tx)
    assert seen, "the arrival clause was never stepped"
    vals = seen[-1]
    assert vals[30] == "1"
    assert vals[27] == str(periods.period_index_at(JAN1, 2, NOW))
    assert vals[26] == "0"
    assert vals[28] == "0"
    assert vals[29] == "0"
    assert vals[31] == "0"
    assert vals[32] == "0"


def test_clock_evaluation_is_fed_trigger_3_and_advancing_counters():
    ch = Chain({ALICE: 10_000, BOB: 0, CAROL: 0, PROPOSER: 0})
    terms = ch.install_rule(
        ALICE, SK_ALICE, height=20, ts=_ts(2026, 1, 15),
        recipients=[BOB], anchor_ts=_ts(2026, 1, 31),
        extra={"due": True, "max_fires": 3})
    seen = []

    def legs(vals):
        seen.append(dict(vals))
        return {20: "1", 21: "500", 22: "0"}

    ch.legs_fn = legs
    ch.block([], height=21, ts=_ts(2026, 2, 28))
    assert ch.bal[BOB] == 500
    first = seen[-1]
    assert first[30] == "3"
    assert first[27] == str(periods.period_index_at(
        terms.anchor_ts, terms.period_kind, _ts(2026, 2, 28)))
    assert first[26] == "0"
    assert first[28] == "0"
    assert first[29] == "0"
    assert first[31] == "0"
    assert first[32] == "0"

    ch.block([], height=22, ts=_ts(2026, 3, 31))
    assert ch.bal[BOB] == 1000
    second = seen[-1]
    assert second[30] == "3"
    assert second[27] == str(periods.period_index_at(
        terms.anchor_ts, terms.period_kind, _ts(2026, 3, 31)))
    # A new period: settled resets, firings and total carry over.
    assert second[26] == "0"
    assert second[28] == "1"
    assert second[29] == "500"


def test_a_clause_paces_itself_from_i26():
    # The clause's own arithmetic is the period cap: pay 100 while
    # settled + 100 <= 150, nothing past it. Two 500 credits land in
    # the same period; only the first pays.
    ch = Chain({ALICE: 10_000, BOB: 0, CAROL: 0, PROPOSER: 0})
    ch.install_rule(BOB, SK_BOB, height=20, recipients=[CAROL],
                    extra={"on_arrival": True})

    def legs(vals):
        settled = int(vals.get(26, 0))
        if settled + 100 <= 150:
            return {20: "1", 21: "100", 22: "0"}
        return {20: "0"}

    ch.legs_fn = legs
    first = transfer_tx(BOB, 500, SK_ALICE, sender=ALICE, seq=0)
    ch.block([first], height=21, ts=NOW)
    assert ch.accepted(first), ch.receipt(first)
    assert ch.bal[CAROL] == 100

    second = transfer_tx(BOB, 500, SK_ALICE, sender=ALICE, seq=1)
    ch.block([second], height=22, ts=NOW)
    assert ch.accepted(second), ch.receipt(second)
    assert ch.bal[CAROL] == 100
    assert ch.bal[BOB] == 1000 - 100
