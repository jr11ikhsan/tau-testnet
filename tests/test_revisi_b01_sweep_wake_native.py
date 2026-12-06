"""B01-1 — sweep-vs-wake-tx: no double-step in one block (Draf B §1).

LEVEL OF THIS PROOF — read first, it is the whole point of this file.
The claim (Draf B, #34 comment 7409606093): "A wake stepped by a
transaction in a block is not stepped again by the sweep in the same
block (cursor)." The sweep does NOT exist in main 95ad719 — no sweep
driver, no `rule_wake` transaction, no persisted cursor — so nothing
here executes the node sweep, and nothing here claims it does. What is
proven here, at the same level as the rest of our B01 evidence:

* NATIVE ENGINE — Text W's clock step is a pure function of the input
  record: after the deadline step refunds the whole balance and closes
  (o206 = 1), a second step fed the post-step holding state (balance 0,
  drawn/period from the first packet's registers) pays 0 — the refund
  cannot be paid twice even if the sweep re-stepped the wake. Before
  the deadline the clock step is idempotent: the same inputs give the
  same packet, and it pays 0 both times. This is the register-feedback
  layer of Draf B §2(a): the payment is `o200 = i2`, the holding's
  CURRENT balance, which apply debits on the first step.
* APPLY MODEL (§5) — a holding closed by the deadline step is gone:
  a second step has no holding left to source an amount from (the
  model raises KeyError); a pre-deadline clock step applied twice pays
  0 in total and leaves the holding untouched.
* CURSOR REFERENCE MODEL (Draf B §1) — the specified sweep rule as a
  pure function: due wakes in (wake, holding id) order, the cursor
  skips wakes a transaction already stepped in this block, each wake
  stepped at most once per block and exactly once until the queue
  drains. Cross-checked against the pinned §9 arithmetic
  (`blocks_to_drain`): with no tx the cursor model drains exactly
  like §9.

What is NOT proven here (remaining gaps, stated plainly): the real
sweep execution in the node and the real `rule_wake` transaction
(Stage 1, draft §11); and whether the 16-wake block budget counts
tx-stepped wakes or sweep steps only — the draft does not say, so both
accountings are tested and the choice is an open question for the
maintainer (see §5 of the log), not a decision taken here.

Fresh tests, fresh scenarios — no rival test body is copied here. The
child-process shape follows our own `test_revisi_b01_rules_native.py`;
the cursor model follows our own `blocks_to_drain` in
`test_revisi_b01_streammap.py`.
"""

import pytest

from test_revisi_b01_rules_native import (
    ALICE,
    CAROL,
    T2_DEC,
    T20_DEC,
    _addr,
    _packet,
    _step,
    _w_inputs,
)
from test_revisi_b01_streammap import (
    ALICE as M_ALICE,
    CAROL as M_CAROL,
    _composition_model,
    _hold,
    blocks_to_drain,
)
from test_reserved_output_native import requires_native
from revisi_b01_texts import TEXT_W


# --- Native engine: register feedback makes the second step pay 0 ----------

@requires_native
def test_sweep_wake_no_double_step_native(tmp_path):
    """Text W clock step, stepped twice in one engine session.

    First the deadline step refunds the whole balance (160) and closes;
    then the SAME wake is stepped again with the post-step holding state
    fed back (balance 0, drawn 120, period 2 — the first packet's own
    registers). The second packet must pay 0: the refund cannot be paid
    twice. Before the deadline the clock step is idempotent: identical
    inputs give the identical packet, and it pays 0 both times.
    """
    scenarios = [
        {"name": "clock-at-deadline", "inputs": _w_inputs(
            T20_DEC, ALICE, 0, 160, 120, 2, cause=3)},
        # The wake-tx stepped it; the sweep (if its cursor failed) would
        # re-step it with the post-step state: balance already refunded.
        {"name": "clock-again-post-close", "inputs": _w_inputs(
            T20_DEC, ALICE, 0, 0, 120, 2, cause=3)},
        {"name": "clock-before-deadline", "inputs": _w_inputs(
            T2_DEC, ALICE, 0, 280, 120, 1, cause=3)},
        {"name": "clock-before-deadline-again", "inputs": _w_inputs(
            T2_DEC, ALICE, 0, 280, 120, 1, cause=3)},
    ]
    got = _step(tmp_path, "b01_1_sweep_wake", TEXT_W, scenarios)

    # The deadline step refunds 160 and closes (already proven in the
    # two-node run; re-pinned here so the second step means something).
    assert got["clock-at-deadline"] == _packet(
        160, _addr(CAROL), 0, reg0=120, reg1=2, close=1)
    # The re-step pays 0 — no second refund of the same 160.
    assert got["clock-again-post-close"] == _packet(
        0, _addr(CAROL), 0, reg0=120, reg1=2, close=1)
    assert got["clock-again-post-close"][200] == 0
    # Before the deadline the clock step pays nothing, twice over.
    assert got["clock-before-deadline"] == _packet(
        0, _addr(CAROL), 0, reg0=120, reg1=1, wake=T20_DEC)
    assert got["clock-before-deadline-again"] == got["clock-before-deadline"]
    assert got["clock-before-deadline-again"][200] == 0


# --- Apply model: a closed holding cannot be stepped again -------------------

def test_sweep_wake_closed_holding_cannot_pay_twice():
    """A deadline refund closes the holding; a second step has nothing
    left to pay from. The holding of 160 is the remainder after two 120
    draws of the §8 composition (the draws themselves are covered by
    the composition test); only the double-step property is new here.
    """
    m = _composition_model()
    assert m.apply_step(("slot", M_CAROL),
                        _hold(M_ALICE, 160, 2, wake=T20_DEC,
                              deadline=T20_DEC),
                        "send", M_CAROL, M_CAROL) == "Ok"
    hid = next(k for k, h in m.holdings.items() if h["slot"] == 2)
    assert m.free[M_CAROL] == 840  # 1,000 - 160 held

    refund = {"amount": 160, "address": M_CAROL, "slot": 0,
              "reg0": 120, "reg1": 2, "wake": 0, "close": 1, "refuse": 0}
    assert m.apply_step(("holding", hid), refund, "clock",
                        M_CAROL, M_CAROL) == "Ok"
    assert hid not in m.holdings
    assert m.free[M_CAROL] == 1000  # whole 160 refunded to Carol

    # The sweep's second step finds no holding to source an amount
    # from — there is no path in the model that pays it twice.
    with pytest.raises(KeyError):
        m.apply_step(("holding", hid), refund, "clock", M_CAROL, M_CAROL)
    assert m.free[M_CAROL] == 1000  # nothing moved


def test_sweep_wake_predeadline_clock_step_pays_zero_twice():
    """A pre-deadline clock step applied twice pays 0 in total and
    leaves the holding untouched — there is nothing to double-pay."""
    m = _composition_model()
    assert m.apply_step(("slot", M_CAROL),
                        _hold(M_ALICE, 400, 2, wake=T20_DEC,
                              deadline=T20_DEC),
                        "send", M_CAROL, M_CAROL) == "Ok"
    hid = next(k for k, h in m.holdings.items() if h["slot"] == 2)
    tick = {"amount": 0, "address": M_CAROL, "slot": 0,
            "reg0": 120, "reg1": 1, "wake": T20_DEC,
            "close": 0, "refuse": 0}
    assert m.apply_step(("holding", hid), tick, "clock",
                        M_CAROL, M_CAROL) == "Ok"
    assert m.apply_step(("holding", hid), tick, "clock",
                        M_CAROL, M_CAROL) == "Ok"
    assert m.holdings[hid]["amount"] == 400
    assert m.free[M_CAROL] == 600
    assert m.free[M_ALICE] == 0


# --- Cursor reference model (Draf B §1) --------------------------------------

def sweep_block(due, tx_stepped, *, budget):
    """One block of the Draft B §1 sweep, as a reference model.

    `due` = [(wake, holding_id)] in any order; `tx_stepped` = holding
    ids a wake transaction stepped in this block; `budget` = how many
    wakes the sweep may still step in this block. The caller fixes the
    budget accounting — the draft does not say whether tx-stepped wakes
    count against the 16-wake cap (open question, log §5).

    Returns (swept, remaining): `swept` = ids the sweep steps this
    block, in (wake, id) order; `remaining` = due wakes not stepped
    this block, in the same order. Tx-stepped wakes are in neither:
    they are done, not due.
    """
    swept, remaining = [], []
    for _wake, hid in sorted(due):
        if hid in tx_stepped:
            continue  # cursor already passed it: stepped by tx, not again
        if len(swept) < budget:
            swept.append(hid)
        else:
            remaining.append(hid)
    return swept, remaining


def test_sweep_cursor_never_revisits_tx_stepped_wake():
    """The cursor rule: order is (wake, id); tx-stepped wakes are
    skipped; no wake is stepped twice in a block; every wake is
    stepped exactly once until the queue drains. Both budget
    accountings are checked — the invariant holds under either."""
    # Order check: due list deliberately unsorted; tx took wakes 7, 5.
    due = [(5, 3), (1, 7), (3, 2), (2, 9), (4, 5), (6, 1)]
    swept, remaining = sweep_block(due, {7, 5}, budget=16)
    assert swept == [9, 2, 3, 1]  # wake order 2, 3, 5, 6
    assert remaining == []
    assert set(swept).isdisjoint({7, 5})

    # 20 due wakes, tx stepped 1..5 in this block.
    due20 = [(w, w) for w in range(1, 21)]
    tx20 = set(range(1, 6))
    # (i) Budget counts sweep steps only: sweep takes 15, drained in
    #     this block — but the block served 20 steps in total.
    swept, remaining = sweep_block(due20, tx20, budget=16)
    assert swept == list(range(6, 21)) and remaining == []
    assert sorted(set(tx20) | set(swept)) == list(range(1, 21))
    # (ii) Budget counts every step in the block: sweep takes 11, 4
    #      remain for the next block.
    swept, remaining = sweep_block(due20, tx20, budget=16 - len(tx20))
    assert swept == list(range(6, 17)) and remaining == [17, 18, 19, 20]
    swept2, remaining2 = sweep_block(
        [(w, w) for w in remaining], set(), budget=16)
    assert swept2 == [17, 18, 19, 20] and remaining2 == []
    assert sorted(set(tx20) | set(swept) | set(swept2)) == list(range(1, 21))
    # Cross-check: with no tx the cursor model drains exactly like §9.
    assert blocks_to_drain([(w, w, "tW") for w in range(20)]) == 2
    _, rem0 = sweep_block(due20, set(), budget=16)
    assert len(rem0) == 4  # 16 + 4: the same 2-block drain as §9
