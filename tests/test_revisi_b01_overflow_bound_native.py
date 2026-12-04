"""B01-2 — split/royalty arithmetic ABOVE the bv[24] wrap bound (8,388).

LEVEL OF THIS PROOF — read first, it is the whole point of this file.
Trigger (verified firsthand): marox-cyber, #35 comment 7416644232
(4 Dec 22:56 WIB), measured on engine 2458705 — NOT our pin — that the
multiply-first formula `(i1*2000)/10000` in bv[24] wraps silently:
8388 -> 1677 correct, 8389 -> 0 wrong (8389*2000 = 16,778,000 > 2^24-1),
10000 -> 322 wrong. Our texts divide first from the start — Text S
`(amount/5)*2`, Text A `amount/10` — so the wrap cannot hit our texts,
but we had never MEASURED above 8,388 (all our earlier amounts were
<= 5,000). This file measures it, on our pin (main 95ad719, engine
6ea436e8), at the engine level — the same level as the rest of our B01
evidence, not the node path.

What is proven here:

* NATIVE ENGINE — Text S: at amounts 8388 / 8389 / 10000 / 100000 /
  8388607 the hold is exactly floor(amount/5)*2, with no wrap, and the
  under-hold against the exact two-fifths is < 2 (in fact <= 1, see the
  pure-arithmetic test below). Text A: the hold is exactly
  floor(amount/10) at the same amounts.
* NATIVE ENGINE, CONTROL — the multiply-first formula, run on our pin
  with identical inputs and the identical output stream as Text S, so
  the ONLY difference is the order of operations: 101 -> 20, 8388 ->
  1677, 8389 -> 0, 10000 -> 322. The wrap is real on our pin too — it
  is the formula, not the engine version, that is wrong. This control
  is what differentiates our design from the wrapped formula.
* NATIVE ENGINE — Text W near the cap (cap 8,388,607, large drawn):
  drawn + amount <= cap pays exactly with reg0 = drawn + amount and
  no wrap, because the guard `amount <= cap - drawn` makes the
  addition exact; one unit over the cap, and any amount once the cap
  is fully drawn, refuses.

What is NOT proven here (remaining gaps, stated plainly): the node
path (engine evidence only, as with all our B01 evidence); and the
drawn > cap case for Text W — the guard `cap - drawn` wraps in bv[24]
when fed drawn above the cap, and the draft already records this
(§8 audit note) as relying on the node's reg0 <= cap invariant. Every
case tested here feeds drawn <= cap, so the guard is exact in all of
them; drawn > cap stays outside this file's scope and still rests on
the node invariant, as the draft states.

Fresh tests, fresh scenarios — no rival test body is copied here. The
control uses only the formula marox quoted (the claim under test),
with our own amount/output streams (i202/o200) so its inputs and
outputs are identical to Text S. The child-process shape follows our
own `test_revisi_b01_rules_native.py`.
"""

import pytest

from test_revisi_b01_rules_native import (
    ALICE,
    CAROL,
    DANA,
    T1_DEC,
    T2_DEC,
    T9_DEC,
    T20_DEC,
    T25_NOV,
    WEEK,
    _addr,
    _packet,
    _rec,
    _step,
)
from test_reserved_output_native import requires_native
from revisi_b01_texts import TEXT_A, TEXT_S, TEXT_W


# The wrap bound: 2^24 = 16,777,216. The largest amount whose
# multiply-first 20% (x*2000) still fits is floor((2^24-1)/2000) = 8388.
BV24_MAX = 2 ** 24 - 1
WRAP_BOUND = BV24_MAX // 2000  # 8388
AMOUNTS = [8388, 8389, 10000, 100000, 8388607]
CAP = 8388607  # 2^23 - 1, the Text W cap used in these scenarios


def _s_inputs(amount):
    """Text S inputs, same shape as test_send_split_text."""
    return _rec({200: 5, 201: CAROL, 202: amount, 231: CAROL, 233: ALICE,
                 2: 5000, 5: T25_NOV})


def _a_inputs(amount):
    """Text A inputs, same shape as test_arrival_royalty_text."""
    return _rec({200: 1, 201: CAROL, 202: amount, 205: 1, 213: DANA,
                 231: ALICE, 2: amount, 5: T25_NOV})


# The multiply-first formula under test, in our own text shape:
# identical inputs (i202 amount) and identical output stream (o200)
# to Text S, so the only difference is the order of operations.
TEXT_MULTIPLY_FIRST = (
    'always ( (o200[t]:bv[24] = ((i202[t]:bv[24] * { 2000 }:bv[24])'
    ' / { 10000 }:bv[24]))'
    ' && (o201[t]:bv[384] = i231[t]:bv[384])'
    ' && (o202[t]:bv[16] = { 0 }:bv[16])'
    ' && (o203[t]:bv[24] = { 0 }:bv[24])'
    ' && (o204[t]:bv[64] = { 0 }:bv[64])'
    ' && (o205[t]:bv[64] = { 0 }:bv[64])'
    ' && (o206[t]:bv[8] = { 0 }:bv[8])'
    ' && (o207[t]:bv[8] = { 0 }:bv[8]) ).'
)


def _w_inputs_cap(now, asker, amount, balance, drawn, period_idx,
                  cap=CAP, cause=2):
    """Text W inputs with a caller-chosen cap (the shared _w_inputs
    hardcodes cap 120). Period is WEEK, created T25_NOV, deadline
    T20_DEC, lock T1_DEC — the same shape as _w_inputs."""
    return _rec({
        200: cause, 201: CAROL, 202: amount, 205: 3,
        210: cap, 211: WEEK, 212: drawn, 213: ALICE,
        216: T20_DEC, 221: T1_DEC, 229: T25_NOV, 230: period_idx,
        231: CAROL, 232: asker, 233: ALICE, 2: balance, 5: now})


# --- Text S: divide-first holds exactly above the wrap bound --------------

@requires_native
def test_split_hold_above_wrap_bound_native(tmp_path):
    """Text S `(amount/5)*2` at 8388 / 8389 / 10000 / 100000 /
    8388607. Every hold is exactly (amount//5)*2 — no wrap anywhere,
    including the two amounts (8389, 10000) where the multiply-first
    formula wraps to 0 and 322. The under-hold against the exact
    two-fifths is < 2 in every case (see the pure test below)."""
    scenarios = [
        {"name": f"split-{a}", "inputs": _s_inputs(a)} for a in AMOUNTS
    ]
    got = _step(tmp_path, "b01_2_split_bound", TEXT_S, scenarios)
    for a in AMOUNTS:
        expected = (a // 5) * 2
        assert got[f"split-{a}"] == _packet(expected, _addr(ALICE), 2), a
        assert got[f"split-{a}"][200] == expected
        # Exact two-fifths, and the under-hold is < 2.
        exact = (2 * a) // 5
        assert 0 <= exact - expected < 2, (a, expected, exact)


# --- Text A: divide-only holds exactly above the wrap bound ---------------

@requires_native
def test_royalty_hold_above_wrap_bound_native(tmp_path):
    """Text A `amount/10` at the same five amounts. Every hold is
    exactly amount//10 — pure division, nothing to wrap."""
    scenarios = [
        {"name": f"royalty-{a}", "inputs": _a_inputs(a)} for a in AMOUNTS
    ]
    got = _step(tmp_path, "b01_2_royalty_bound", TEXT_A, scenarios)
    for a in AMOUNTS:
        expected = a // 10
        assert got[f"royalty-{a}"] == _packet(expected, _addr(DANA), 3), a
        assert got[f"royalty-{a}"][200] == expected


# --- Control: the multiply-first formula DOES wrap on our pin --------------

@requires_native
def test_multiply_first_wraps_at_bound_native(tmp_path):
    """CONTROL. The formula marox measured, `(i202*2000)/10000` in
    bv[24], run on our pin with the same inputs and output stream as
    Text S: 101 -> 20, 8388 -> 1677, 8389 -> 0, 10000 -> 322. The wrap
    is real on 6ea436e8 too — 8389*2000 = 16,778,000 exceeds 2^24-1
    by 784, and 784//10000 = 0. This is the control that shows our
    divide-first texts avoid a real hazard, not an imaginary one."""
    amounts = [101, 8388, 8389, 10000]
    scenarios = [
        {"name": f"mulfirst-{a}", "inputs": _s_inputs(a)}
        for a in amounts
    ]
    got = _step(tmp_path, "b01_2_mulfirst_control",
                TEXT_MULTIPLY_FIRST, scenarios)
    # Expected values computed in Python with bv[24] wrap, NOT copied
    # from the rival comment — the arithmetic is checked independently.
    for a in amounts:
        wrapped = (a * 2000) % (2 ** 24)
        expected = wrapped // 10000
        assert got[f"mulfirst-{a}"] == _packet(expected, _addr(CAROL), 0), a
    assert got["mulfirst-101"][200] == 20
    assert got["mulfirst-8388"][200] == 1677
    assert got["mulfirst-8389"][200] == 0
    assert got["mulfirst-10000"][200] == 322


# --- Text W: drawn + amount stays exact near the cap ------------------------

@requires_native
def test_allowance_near_cap_no_wrap_native(tmp_path):
    """Text W with cap 8,388,607 and large drawn. Same-period draws
    that land exactly on the cap pay exactly (reg0 = drawn + amount,
    no wrap); one unit over the cap refuses; a fully drawn cap refuses
    any further amount. A new period resets reg0 to the amount drawn
    in that period."""
    scenarios = [
        # drawn 8,388,000 + 607 = cap exactly: pays, reg0 = cap.
        {"name": "draw-to-cap-exactly", "inputs": _w_inputs_cap(
            T2_DEC, ALICE, 607, CAP, 8388000, 1)},
        # drawn 8,000,000 + 388,607 = cap exactly: pays, reg0 = cap.
        {"name": "draw-to-cap-large", "inputs": _w_inputs_cap(
            T2_DEC, ALICE, 388607, CAP, 8000000, 1)},
        # Cap fully drawn: any further amount refuses.
        {"name": "cap-fully-drawn-refuses", "inputs": _w_inputs_cap(
            T2_DEC, ALICE, 1, CAP, CAP, 1)},
        # One unit over the cap: refuses.
        {"name": "one-over-cap-refuses", "inputs": _w_inputs_cap(
            T2_DEC, ALICE, 608, CAP, 8388000, 1)},
        # New period (now T9_DEC, period 2, fed reg1 1 with the old
        # period's drawn 8,388,000): pays 100, reg0 resets to 100.
        {"name": "new-period-resets-drawn", "inputs": _w_inputs_cap(
            T9_DEC, ALICE, 100, CAP, 8388000, 1)},
    ]
    got = _step(tmp_path, "b01_2_allowance_cap", TEXT_W, scenarios)
    assert got["draw-to-cap-exactly"] == _packet(
        607, _addr(ALICE), 0, reg0=CAP, reg1=1, wake=T20_DEC)
    assert got["draw-to-cap-large"] == _packet(
        388607, _addr(ALICE), 0, reg0=CAP, reg1=1, wake=T20_DEC)
    assert got["cap-fully-drawn-refuses"] == _packet(
        0, _addr(CAROL), 0, reg0=CAP, reg1=1, wake=T20_DEC, refuse=1)
    assert got["one-over-cap-refuses"] == _packet(
        0, _addr(CAROL), 0, reg0=8388000, reg1=1, wake=T20_DEC, refuse=1)
    assert got["new-period-resets-drawn"] == _packet(
        100, _addr(ALICE), 0, reg0=100, reg1=2, wake=T20_DEC)


# --- Pure arithmetic: the divide-first under-hold bound ---------------------

def test_divide_first_under_hold_bound():
    """No engine: for every amount, (amount//5)*2 under-holds the exact
    two-fifths by at most 1. amount = 5q+r gives 2q against
    2q + floor(2r/5), and floor(2r/5) is 0 or 1 for r in 0..4. Checked
    at the five measured amounts and across the whole bv[24] range
    boundary (every residue class, plus the wrap-bound neighbourhood).
    """
    for a in AMOUNTS:
        assert 0 <= (2 * a) // 5 - (a // 5) * 2 <= 1, a
    for r in range(5):
        for q in (0, 1, 1677, 1677721):
            a = 5 * q + r
            assert (a // 5) * 2 == 2 * q
            assert (2 * a) // 5 - 2 * q == (2 * r) // 5
    # The multiply-first formula wraps exactly where marox measured:
    # 8388*2000 fits, 8389*2000 does not.
    assert (8388 * 2000) < 2 ** 24
    assert (8389 * 2000) % (2 ** 24) // 10000 == 0
    assert (10000 * 2000) % (2 ** 24) // 10000 == 322
