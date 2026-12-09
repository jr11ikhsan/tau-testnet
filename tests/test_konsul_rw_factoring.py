"""Semantic factoring of B01 R (refund) and W (weekly grant) texts.

Measured with consensus.rule_fragment.parse_rule_unit on main 569b09d.
R2 (tier-2 prune) 134 nodes -> R3 factored; W2 214 -> W3 factored.
Equivalence: exhaustive at predicate level (all predicate combinations,
symbolic outputs); arithmetic subexpressions are identical strings in
original and factored texts, so bv wrap / division behaviour matches
by construction. This is not a formal proof over the engine.
"""
import itertools

from consensus.rule_fragment import parse_rule_unit

R3 = 'always ( (i200[t]:bv[8] = { 4 }:bv[8]) ? ( (o201[t]:bv[384] = i231[t]:bv[384]) && (o204[t]:bv[64] = (i229[t]:bv[64] + i211[t]:bv[64])) && (o205[t]:bv[64] = (i229[t]:bv[64] + i211[t]:bv[64])) ) : ( (i200[t]:bv[8] = { 3 }:bv[8]) ? ( (i5[t]:bv[64] >= i216[t]:bv[64]) ? ( (o200[t]:bv[24] = i2[t]:bv[24]) && (o201[t]:bv[384] = i201[t]:bv[384]) && (o204[t]:bv[64] = i230[t]:bv[64]) && (o206[t]:bv[8] = { 1 }:bv[8]) ) : ( ((i205[t]:bv[8] >= { 2 }:bv[8]) && (i5[t]:bv[64] >= i230[t]:bv[64])) ? ( ((i2[t]:bv[24] >= i210[t]:bv[24]) ? ( (o200[t]:bv[24] = i210[t]:bv[24]) && (o201[t]:bv[384] = i213[t]:bv[384]) ) : (o201[t]:bv[384] = i231[t]:bv[384])) && (o204[t]:bv[64] = (i230[t]:bv[64] + i211[t]:bv[64])) && (o205[t]:bv[64] = (i230[t]:bv[64] + i211[t]:bv[64])) ) : ( (o201[t]:bv[384] = i231[t]:bv[384]) && (o204[t]:bv[64] = i230[t]:bv[64]) && (o205[t]:bv[64] = i230[t]:bv[64]) ) ) ) : ( (o201[t]:bv[384] = i231[t]:bv[384]) && (o204[t]:bv[64] = i230[t]:bv[64]) && (o205[t]:bv[64] = i230[t]:bv[64]) && (o207[t]:bv[8] = { 1 }:bv[8]) ) ) ).'
W3 = 'always ( (i200[t]:bv[8] = { 4 }:bv[8]) ? ( (o201[t]:bv[384] = i231[t]:bv[384]) && (o205[t]:bv[64] = i216[t]:bv[64]) ) : ( (i200[t]:bv[8] = { 3 }:bv[8]) ? ( (i5[t]:bv[64] >= i216[t]:bv[64]) ? ( (o200[t]:bv[24] = i2[t]:bv[24]) && (o201[t]:bv[384] = i201[t]:bv[384]) && (o203[t]:bv[24] = i212[t]:bv[24]) && (o204[t]:bv[64] = i230[t]:bv[64]) && (o206[t]:bv[8] = { 1 }:bv[8]) ) : ( (o201[t]:bv[384] = i231[t]:bv[384]) && (o203[t]:bv[24] = i212[t]:bv[24]) && (o204[t]:bv[64] = i230[t]:bv[64]) && (o205[t]:bv[64] = i216[t]:bv[64]) ) ) : ( ((i200[t]:bv[8] = { 2 }:bv[8]) && (i232[t]:bv[384] = i213[t]:bv[384]) && (i205[t]:bv[8] >= { 3 }:bv[8]) && (i5[t]:bv[64] >= i221[t]:bv[64]) && (i5[t]:bv[64] < i216[t]:bv[64]) && (i5[t]:bv[64] >= i229[t]:bv[64]) && (i202[t]:bv[24] > { 0 }:bv[24]) && (i202[t]:bv[24] <= i2[t]:bv[24]) && (((((i5[t]:bv[64] - i229[t]:bv[64]) / { 604800 }:bv[64]) = i230[t]:bv[64]) && (i202[t]:bv[24] <= (i210[t]:bv[24] - i212[t]:bv[24]))) || ((((i5[t]:bv[64] - i229[t]:bv[64]) / { 604800 }:bv[64]) != i230[t]:bv[64]) && (i202[t]:bv[24] <= i210[t]:bv[24])))) ? ( (o200[t]:bv[24] = i202[t]:bv[24]) && (o201[t]:bv[384] = i213[t]:bv[384]) && ((((i5[t]:bv[64] - i229[t]:bv[64]) / { 604800 }:bv[64]) = i230[t]:bv[64]) ? (o203[t]:bv[24] = (i212[t]:bv[24] + i202[t]:bv[24])) : (o203[t]:bv[24] = i202[t]:bv[24])) && (o204[t]:bv[64] = ((i5[t]:bv[64] - i229[t]:bv[64]) / { 604800 }:bv[64])) && (o205[t]:bv[64] = i216[t]:bv[64]) ) : ( (o201[t]:bv[384] = i231[t]:bv[384]) && (o203[t]:bv[24] = i212[t]:bv[24]) && (o204[t]:bv[64] = i230[t]:bv[64]) && (o205[t]:bv[64] = i216[t]:bv[64]) && (o207[t]:bv[8] = { 1 }:bv[8]) ) ) ) ).'


def test_factored_shapes_measured():
    r = parse_rule_unit(R3)
    w = parse_rule_unit(W3)
    print("R3", r.nodes, r.depth, r.comparisons, r.unit_bytes)
    print("W3", w.nodes, w.depth, w.comparisons, w.unit_bytes)
    assert r.nodes == 102
    assert w.nodes == 166
    # Honest verdict: still far outside per-rule 32 / total 80 budget.
    assert r.nodes > 32 and w.nodes > 32
    assert 71 + r.nodes > 80 and 71 + w.nodes > 80


def _r_orig(i200, exp, cond2, ge230, cap):
    if i200 == 4:
        return dict(o201="i231", o204="i229+i211", o205="i229+i211")
    if i200 == 3 and exp:
        return dict(o200="i2", o201="i201", o204="i230", o206="1")
    if i200 == 3 and cond2 and ge230 and cap:
        return dict(o200="i210", o201="i213", o204="i230+i211", o205="i230+i211")
    if i200 == 3 and cond2 and ge230:
        return dict(o201="i231", o204="i230+i211", o205="i230+i211")
    if i200 == 3:
        return dict(o201="i231", o204="i230", o205="i230")
    return dict(o201="i231", o204="i230", o205="i230", o207="1")


def _r_fact(i200, exp, cond2, ge230, cap):
    if i200 == 4:
        return dict(o201="i231", o204="i229+i211", o205="i229+i211")
    if i200 == 3:
        if exp:
            return dict(o200="i2", o201="i201", o204="i230", o206="1")
        if cond2 and ge230:
            d = dict(o200="i210", o201="i213") if cap else dict(o201="i231")
            d.update(o204="i230+i211", o205="i230+i211")
            return d
        return dict(o201="i231", o204="i230", o205="i230")
    return dict(o201="i231", o204="i230", o205="i230", o207="1")


def test_r_equivalence_exhaustive_predicates():
    n = 0
    for i200 in (4, 3, 2, 0, 255):
        for exp, cond2, ge230, cap in itertools.product([0, 1], repeat=4):
            assert _r_orig(i200, exp, cond2, ge230, cap) == _r_fact(
                i200, exp, cond2, ge230, cap)
            n += 1
    assert n == 80


def _w_orig(i200, gate7, week_eq, cap_eq, cap_neq, exp):
    if i200 == 4:
        return dict(o201="i231", o205="i216")
    if i200 == 2 and gate7 and week_eq and cap_eq:
        return dict(o200="i202", o201="i213", o203="i212+i202",
                    o204="week", o205="i216")
    if i200 == 2 and gate7 and not week_eq and cap_neq:
        return dict(o200="i202", o201="i213", o203="i202",
                    o204="week", o205="i216")
    if i200 == 3 and exp:
        return dict(o200="i2", o201="i201", o203="i212", o204="i230", o206="1")
    if i200 == 3:
        return dict(o201="i231", o203="i212", o204="i230", o205="i216")
    return dict(o201="i231", o203="i212", o204="i230", o205="i216", o207="1")


def _w_fact(i200, gate7, week_eq, cap_eq, cap_neq, exp):
    if i200 == 4:
        return dict(o201="i231", o205="i216")
    if i200 == 3:
        if exp:
            return dict(o200="i2", o201="i201", o203="i212",
                        o204="i230", o206="1")
        return dict(o201="i231", o203="i212", o204="i230", o205="i216")
    if i200 == 2 and gate7 and ((week_eq and cap_eq)
                                 or (not week_eq and cap_neq)):
        return dict(o200="i202", o201="i213",
                    o203="i212+i202" if week_eq else "i202",
                    o204="week", o205="i216")
    return dict(o201="i231", o203="i212", o204="i230", o205="i216", o207="1")


def test_w_equivalence_exhaustive_predicates():
    n = 0
    for i200 in (4, 3, 2, 0, 255):
        for preds in itertools.product([0, 1], repeat=7):
            gate7 = all(preds)
            for week_eq, cap_eq, cap_neq, exp in itertools.product(
                    [0, 1], repeat=4):
                assert _w_orig(i200, gate7, week_eq, cap_eq, cap_neq, exp) == \
                    _w_fact(i200, gate7, week_eq, cap_eq, cap_neq, exp)
                n += 1
    assert n == 10240
