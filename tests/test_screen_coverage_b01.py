"""B01 screen coverage: how much of the candidate space the screen stops.

Design-first prototype in this test file only, on main 920e551
(engine pin tau-lang v0.8.6), extending the engine-screen /
hill-climb / build-proxy lanes. Nothing here is node code.

The section-4 screen (bytes<=1024, tokens<=220, comparisons<=12,
or_total<=3, outputs<=4, nonlinear_rhs<=4, cond_depth<=2,
cond_total<=4, guard_arith<=4, arith_total<=32,
product (or+1)(nonlin+1)outputs<=80, zero bitwise/shift/prime)
was previously measured at its frontier and against hostile
disguises. This lane measures its COVERAGE over an own,
deterministically generated candidate corpus (seeded, no other
party's candidates or numbers):

(a) ordinary payment-shaped texts inside the fragment -- the
    false-positive rate;
(b) ordinary-shaped texts just outside the fragment (5-7
    outputs, conditional depth 3, non-linear guard, wider DNF)
    -- the honest rejection tradeoff;
(c) an expensive tail stratified by over-cap family -- the
    refusal rate and refusal codes per family;
(d) 1,000 seeded mutations across families over wide parameter
    ranges -- the overall pass rate and pass rate per family;
(e) simultaneous-boundary frontier combinations (bytes / arith /
    conditional / non-linear / outputs / DNF at their caps
    together, and which caps trade off against each other),
    built on the real engine in fresh subprocesses with wall
    time, tref_delta (tref_count before/after the build call --
    a live interned-node count, NOT a meter and NOT ticks) and
    the candidate SHA-256;
(f) the expensive categories that DO pass: the highest-feature
    admitted mutation survivors built on the real engine, wall
    time and tref_delta distribution per family, against an
    ordinary-text baseline.

Screen plus these numbers are an empirical floor, not a formal
bound: the native build is one opaque call and synthesis inside
it is not metered here. Wall seconds are machine-relative.
"""
from __future__ import annotations

import hashlib
import json
import os
import random
import statistics
import subprocess
import sys
import time
from collections import Counter

import pytest

from test_engine_screen_b01 import (
    HILLCLIMB_FRONTIER,
    ScreenReject,
    _dnf_nonlin_text,
    _sum_text,
    _tokenize,
    _unit,
    screen_rule,
)

_CAPSYS = None


@pytest.fixture(autouse=True)
def _bind_capsys(capsys):
    global _CAPSYS
    _CAPSYS = capsys
    yield
    _CAPSYS = None


def emit(msg):
    if _CAPSYS is not None:
        with _CAPSYS.disabled():
            print(msg, flush=True)
    else:
        print(msg, flush=True)


def _sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def _verdict(text):
    try:
        return ("ADMIT", screen_rule(text))
    except ScreenReject as exc:
        return (exc.code, None)


def _pct(values, q):
    ordered = sorted(values)
    rank = max(1, -(-len(ordered) * q // 100))
    return ordered[min(rank, len(ordered)) - 1]


# ------------------------------------------------------------- generators
def _normal(k):
    """Ordinary payment-shaped texts inside the fragment, 8 patterns."""
    p, amount = k % 8, 100 + k
    if p == 0:  # threshold guard -> fixed amount
        return _unit(f"(i1[t]:bv[24] <= {{ {amount} }}:bv[24]) -> "
                     f"(o5[t]:bv[24] = {{ {amount % 500} }}:bv[24])")
    if p == 1:  # percentage split with residual
        pct = 2 + k % 20
        return _unit(
            f"(i1[t]:bv[24] >= {{ 1 }}:bv[24]) -> "
            f"((o5[t]:bv[24] = i2[t]:bv[24] / {{ {pct} }}:bv[24]) && "
            f"(o8[t]:bv[24] = i2[t]:bv[24] - i2[t]:bv[24] / "
            f"{{ {pct} }}:bv[24]))")
    if p == 2:  # rent-like conditional
        return _unit(
            f"((i1[t]:bv[24] >= {{ {amount} }}:bv[24]) && "
            f"(i2[t]:bv[24] <= {{ {10 + k % 28} }}:bv[24])) ? "
            f"(o5[t]:bv[24] = {{ {amount} }}:bv[24]) : "
            f"(o5[t]:bv[24] = {{ 0 }}:bv[24])")
    if p == 3:  # two guards, scaled amount
        return _unit(
            f"((i1[t]:bv[24] >= {{ {amount} }}:bv[24]) && "
            f"(i2[t]:bv[24] <= {{ {9000 + k} }}:bv[24])) -> "
            f"(o5[t]:bv[24] = i3[t]:bv[24] * {{ {2 + k % 9} }}:bv[24])")
    if p == 4:  # cap by conditional (min-like)
        return _unit(
            f"(i1[t]:bv[24] <= {{ {amount} }}:bv[24]) ? "
            f"(o5[t]:bv[24] = i1[t]:bv[24]) : "
            f"(o5[t]:bv[24] = {{ {amount} }}:bv[24])")
    if p == 5:  # small sum of components
        n = 2 + k % 5
        return _unit("(o5[t]:bv[24] = "
                     + " + ".join(f"i{1 + j}[t]:bv[24]" for j in range(n))
                     + ")")
    if p == 6:  # flat DNF guard, two outputs
        return _unit(
            f"((i1[t]:bv[24] <= {{ {amount} }}:bv[24]) || "
            f"(i2[t]:bv[24] <= {{ {amount + 1} }}:bv[24])) -> "
            f"((o5[t]:bv[24] = {{ 1 }}:bv[24]) && "
            f"(o8[t]:bv[24] = {{ 2 }}:bv[24]))")
    # depth-2 conditional tiering
    return _unit(
        f"(i1[t]:bv[24] <= {{ {amount} }}:bv[24]) ? "
        f"((i2[t]:bv[24] <= {{ {amount + 1} }}:bv[24]) ? "
        f"(o5[t]:bv[24] = {{ 1 }}:bv[24]) : (o5[t]:bv[24] = {{ 2 }}:bv[24]))"
        f" : (o5[t]:bv[24] = {{ 3 }}:bv[24])")


def _outside_fragment(k):
    """Ordinary-shaped, just outside the fragment. 4 patterns."""
    p = k % 4
    if p == 0:  # 5-7 output split
        outs = [5, 8, 10, 11, 12, 13, 14][:5 + k % 3]
        return _unit(" && ".join(
            f"(o{o}[t]:bv[24] = i{1 + j}[t]:bv[24] / {{ {2 + j} }}:bv[24])"
            for j, o in enumerate(outs)))
    if p == 1:  # conditional depth 3 tiering
        return _unit(
            f"(i1[t]:bv[24] <= {{ {100 + k} }}:bv[24]) ? "
            f"((i2[t]:bv[24] <= {{ 2 }}:bv[24]) ? "
            f"((i3[t]:bv[24] <= {{ 3 }}:bv[24]) ? "
            f"(o5[t]:bv[24] = {{ 1 }}:bv[24]) : "
            f"(o5[t]:bv[24] = {{ 2 }}:bv[24])) : "
            f"(o5[t]:bv[24] = {{ 3 }}:bv[24])) : "
            f"(o5[t]:bv[24] = {{ 4 }}:bv[24])")
    if p == 2:  # non-linear guard (percentage-of-balance check)
        op = ["*", "/", "%"][k % 3]
        return _unit(
            f"((i1[t]:bv[24] {op} {{ {2 + k % 9} }}:bv[24]) "
            f">= {{ {100 + k} }}:bv[24]) -> (o5[t]:bv[24] = {{ 1 }}:bv[24])")
    # wider DNF guard, 5-6 disjuncts, modest outputs
    n = 5 + k % 2
    guard = " || ".join(f"(i{j}[t]:bv[24] <= {{ {100 + k + j} }}:bv[24])"
                         for j in range(1, n + 1))
    return _unit(f"({guard}) -> ((o5[t]:bv[24] = {{ 1 }}:bv[24]) && "
                 f"(o8[t]:bv[24] = {{ 2 }}:bv[24]))")


def _deep_cond(n):
    if n == 0:
        return "(o5[t]:bv[24] = { 1 }:bv[24])"
    return (f"((i{n}[t]:bv[24] <= {{ {n} }}:bv[24]) ? {_deep_cond(n - 1)}"
            f" : (o5[t]:bv[24] = {{ 2 }}:bv[24]))")


def _expensive_tail():
    """Stratified over-cap families, 50 candidates each."""
    fam = {}

    def add(name, texts):
        fam[name] = texts

    add("arith_sum_over", [_sum_text(34 + k) for k in range(50)])
    add("dnf_or_over", [_dnf_nonlin_text(5 + k % 8) for k in range(50)])
    add("cond_deep_over", [_unit(_deep_cond(3 + k % 10)) for k in range(50)])
    add("cond_count_over", [
        _unit(" && ".join(
            f"((i{j}[t]:bv[24] <= {{ {j + k} }}:bv[24]) ? "
            f"(o5[t]:bv[24] = {{ 1 }}:bv[24]) : "
            f"(o5[t]:bv[24] = {{ 2 }}:bv[24]))"
            for j in range(1, 6 + k % 5))) for k in range(50)])
    add("outputs_over", [
        _unit(" && ".join(
            f"(o{o}[t]:bv[24] = {{ {1 + k} }}:bv[24])"
            for o in [5, 8, 10, 11, 12, 13, 14, 15, 16, 17, 18][:5 + k % 7]))
        for k in range(50)])
    add("nonlinear_guard", [
        _unit(f"((i1[t]:bv[24] {['*', '/', '%'][k % 3]} "
              f"{{ {2 + k} }}:bv[24]) >= {{ 8 }}:bv[24]) -> "
              f"(o5[t]:bv[24] = {{ 1 }}:bv[24])") for k in range(50)])
    add("nonlinear_wide", [
        _unit(f"(o5[t]:bv[{w}] = i300[t]:bv[{w}] / {{ {100 + k} }}:bv[{w}])")
        for k, w in enumerate([64, 128, 256, 384] * 13)][:50])
    add("bitwise_shift_prime", [
        _unit(f"((i300[t]:bv[64] {op} i301[t]:bv[64]) >= {{ 8 }}:bv[64])"
              f" -> (o5[t]:bv[24] = {{ 1 }}:bv[24])")
        if op != "'" else
        _unit("((i300[t]:bv[64]' ) >= { 8 }:bv[64]) -> "
              "(o5[t]:bv[24] = { 1 }:bv[24])")
        for k, op in enumerate(["&", "|", "^", "<<", ">>", "'"] * 9)][:50])
    add("guard_arith_over", [
        _unit("((" + " + ".join(f"i{j}[t]:bv[24]"
                                for j in range(1, 7 + k % 17))
              + ") >= { 1 }:bv[24]) -> (o5[t]:bv[24] = { 1 }:bv[24])")
        for k in range(50)])
    add("comparisons_over", [
        _unit(" && ".join(f"(i{j}[t]:bv[24] <= {{ {j + k} }}:bv[24])"
                          for j in range(1, 14 + k % 11))
              + " -> (o5[t]:bv[24] = { 1 }:bv[24])") for k in range(50)])
    add("bytes_over", [
        _normal(k) + " " * (1100 - len(_normal(k))) for k in range(50)])
    add("product_over", [
        _dnf_nonlin_text(5) if k % 2 == 0 else _unit(
            "((i1[t]:bv[24] <= { 1 }:bv[24]) || (i2[t]:bv[24] <= { 2 }:bv[24])"
            " || (i3[t]:bv[24] <= { 3 }:bv[24]) || "
            "(i4[t]:bv[24] <= { 4 }:bv[24])) -> ("
            + " && ".join(
                f"(o{o}[t]:bv[24] = i{10 + j}[t]:bv[24] * "
                f"{{ {100 + k + j} }}:bv[24] + i{20 + j}[t]:bv[24])"
                for j, o in enumerate([5, 8, 10, 11, 12])) + ")")
        for k in range(50)])
    add("bv384_over", [
        _unit(" && ".join(
            f"(i{12 + j}[t]:bv[384] = {{ #x" + "ab" * 48 + " }:bv[384])"
            for j in range(2 + k % 2))
            + " -> (o5[t]:bv[24] = { 1 }:bv[24])") for k in range(50)])
    add("tokens_over", [
        _unit("!" * (215 + k) +
              "(i1[t]:bv[24] <= { 1 }:bv[24]) -> "
              "(o5[t]:bv[24] = { 1 }:bv[24])") for k in range(50)])
    return fam


def _mutations(seed=20261216, n=1000):
    """Seeded mutations over wide ranges; (family, text) pairs."""
    rng = random.Random(seed)
    out = []
    for _ in range(n):
        fam = rng.randrange(5)
        if fam == 0:
            out.append(("sum", _sum_text(rng.randrange(1, 71),
                                         out=rng.choice([5, 8, 10, 11]),
                                         start=rng.randrange(1, 6))))
        elif fam == 1:
            out.append(("dnf_nonlin",
                        _dnf_nonlin_text(rng.randrange(1, 9))))
        elif fam == 2:
            n_cond = rng.randrange(1, 9)
            parts = []
            for j in range(1, n_cond + 1):
                out_id = [5, 8, 10, 11][(j - 1) % 4]
                rhs = " + ".join(f"i{20 + j * 6 + m}[t]:bv[24]"
                                 for m in range(rng.randrange(1, 6)))
                parts.append(
                    f"((i{j}[t]:bv[24] <= i{j + 10}[t]:bv[24]) ? "
                    f"(o{out_id}[t]:bv[24] = {rhs}) : "
                    f"(o{out_id}[t]:bv[24] = i{25 + j}[t]:bv[24] - "
                    f"i{35 + j}[t]:bv[24]))")
            out.append(("cond", _unit(" && ".join(parts))))
        elif fam == 3:
            n_out = rng.randrange(1, 8)
            outs = [5, 8, 10, 11, 12, 13, 14][:n_out]
            body = " && ".join(
                f"(o{o}[t]:bv[24] = i{10 + j}[t]:bv[24] "
                f"{rng.choice(['*', '/', '%', '+'])} "
                f"{{ {2 + rng.randrange(5000)} }}:bv[24])"
                for j, o in enumerate(outs))
            guard = " || ".join(
                f"(i{j}[t]:bv[24] <= {{ {10 + j} }}:bv[24])"
                for j in range(1, rng.randrange(1, 7) + 1))
            out.append(("mixed_fanout", _unit(f"({guard}) -> ({body})")))
        else:
            op = rng.choice(["&", "|", "^", "<<", ">>", "*", "/", "%"])
            w = rng.choice([24, 64, 128])
            out.append(("guard_op", _unit(
                f"((i300[t]:bv[{w}] {op} {{ {2 + rng.randrange(100)} }}"
                f":bv[{w}]) >= {{ 8 }}:bv[{w}]) -> "
                f"(o5[t]:bv[24] = {{ 1 }}:bv[24])")))
    return out


# ------------------------------------------------- simultaneous frontier
def _combo_allcaps(sum_terms=7, base=0, lit_scale=1):
    """DNF or=3 + guard_arith=4 + nonlin=4 + outputs=4 + arith=32
    + product=80 at once (sum_terms=7)."""
    guard = " || ".join(
        f"((i{base + k}[t]:bv[24] + i{base + 20 + k}[t]:bv[24]) "
        f"<= {{ {(100 + k) * lit_scale} }}:bv[24])" for k in range(1, 5))
    ops = [("*", 12345), ("/", 123), ("%", 1234), ("*", 54321)]
    outs = []
    for i, (out, (op, lit)) in enumerate(zip([5, 8, 10, 11], ops)):
        s = " + ".join(f"i{base + 40 + i * 10 + j}[t]:bv[24]"
                       for j in range(sum_terms))
        outs.append(f"(o{out}[t]:bv[24] = i{base + 30 + i}[t]:bv[24] "
                    f"{op} {{ {lit * lit_scale} }}:bv[24] + ({s}))")
    return _unit(f"({guard}) -> ({' && '.join(outs)})")


def _frontier():
    texts = dict(HILLCLIMB_FRONTIER)
    texts["combo_allcaps"] = _combo_allcaps(7)
    # bytes frontier, semantic (long indices/literals), arith=28
    texts["combo_longidx_bytes"] = _combo_allcaps(6, base=100000,
                                                 lit_scale=1000)
    # bytes exactly at cap by padding the all-caps combo
    combo = _combo_allcaps(7)
    texts["combo_padded_bytes1024"] = (
        combo[:-1] + " " * (1024 - len(combo)) + ".")
    # cond_total=4 + nonlin=4 + outputs=4 + comparisons=12
    parts = []
    ops = [("*", 12345), ("/", 123), ("%", 1234), ("*", 54321)]
    for k in range(1, 5):
        out, (op, lit) = [5, 8, 10, 11][k - 1], ops[k - 1]
        s = " + ".join(f"i{40 + k * 10 + j}[t]:bv[24]" for j in range(5))
        parts.append(
            f"((i{k}[t]:bv[24] <= i{k + 10}[t]:bv[24]) ? "
            f"(o{out}[t]:bv[24] = i{30 + k}[t]:bv[24] {op} "
            f"{{ {lit} }}:bv[24] + ({s})) : "
            f"(o{out}[t]:bv[24] = i{25 + k}[t]:bv[24] - "
            f"i{35 + k}[t]:bv[24]))")
    texts["cond4_nonlin4_out4_cmp12"] = _unit(" && ".join(parts))
    # cond_depth=2 + cond_total=4 + nonlin=4 + outputs=4
    texts["cond_depth2_total4_nonlin4_out4"] = _unit(
        "((i1[t]:bv[24] <= { 1 }:bv[24]) ? "
        "((i2[t]:bv[24] <= { 2 }:bv[24]) ? "
        "(o5[t]:bv[24] = i10[t]:bv[24] * { 12345 }:bv[24]) : "
        "(o5[t]:bv[24] = i11[t]:bv[24] / { 123 }:bv[24])) : "
        "((i3[t]:bv[24] <= { 3 }:bv[24]) ? "
        "(o8[t]:bv[24] = i12[t]:bv[24] % { 1234 }:bv[24]) : "
        "(o8[t]:bv[24] = i13[t]:bv[24] * { 54321 }:bv[24]))) && "
        "((i4[t]:bv[24] <= { 4 }:bv[24]) ? "
        "(o10[t]:bv[24] = i14[t]:bv[24] + i15[t]:bv[24]) : "
        "(o11[t]:bv[24] = i16[t]:bv[24] - i17[t]:bv[24]))")
    # token-heavy admitted disguises: negation / paren / unary chains
    texts["not_chain150"] = _unit(
        "!" * 150 + "(i1[t]:bv[24] <= { 1 }:bv[24]) -> "
        "(o5[t]:bv[24] = { 1 }:bv[24])")
    texts["paren90"] = _unit(
        "(" * 90 + "i1[t]:bv[24] <= { 1 }:bv[24]" + ")" * 90 +
        " -> (o5[t]:bv[24] = { 1 }:bv[24])")
    texts["neg_chain100"] = _unit(
        "(o5[t]:bv[24] = " + "- " * 100 + "i1[t]:bv[24])")
    return texts


CAPS = {"bytes": 1024, "tokens": 220, "comparisons": 12, "or_total": 3,
        "outputs": 4, "nonlinear_rhs": 4, "cond_depth": 2,
        "cond_total": 4, "guard_arith": 4, "arith_total": 32,
        "product": 80}


def _feature_vector(text, feats):
    return {"bytes": len(text.encode()), "tokens": len(_tokenize(text)),
            "comparisons": feats["comparisons"],
            "or_total": feats["or_total"],
            "outputs": len(feats["outputs"]),
            "nonlinear_rhs": feats["nonlinear_rhs"],
            "cond_depth": feats["cond_depth"],
            "cond_total": feats["cond_total"],
            "guard_arith": feats["guard_arith"],
            "arith_total": feats["arith_total"],
            "product": feats["product"]}


# ------------------------------------------------------------------ tests
def test_screen_coverage_normal_and_outside_fragment():
    normal = [_normal(k) for k in range(400)]
    t0 = time.process_time()
    verdicts = [_verdict(t)[0] for t in normal]
    elapsed = time.process_time() - t0
    admitted = verdicts.count("ADMIT")
    emit(f"SCREENCOV normal n=400 admitted={admitted} "
         f"false_positive={400 - admitted} "
         f"false_positive_pct={100 * (400 - admitted) / 400:.2f} "
         f"screen_s={elapsed:.3f}")
    assert admitted == 400
    # reversed order identical
    assert [_verdict(t)[0] for t in reversed(normal)] == \
        list(reversed(verdicts))

    outside = [_outside_fragment(k) for k in range(200)]
    codes = Counter(_verdict(t)[0] for t in outside)
    rejected = 200 - codes.get("ADMIT", 0)
    emit(f"SCREENCOV outside_fragment n=200 rejected={rejected} "
         f"rejected_pct={100 * rejected / 200:.2f} codes={dict(codes)}")
    assert rejected == 200


def test_screen_coverage_expensive_tail_refused():
    fam = _expensive_tail()
    total = admitted = 0
    all_codes = Counter()
    for name, texts in fam.items():
        codes = Counter(_verdict(t)[0] for t in texts)
        all_codes.update(codes)
        n_admit = codes.get("ADMIT", 0)
        total += len(texts)
        admitted += n_admit
        emit(f"SCREENCOV tail family={name} n={len(texts)} "
             f"rejected={len(texts) - n_admit} "
             f"rejected_pct={100 * (len(texts) - n_admit) / len(texts):.1f} "
             f"codes={dict(codes)}")
        assert n_admit == 0, name
    emit(f"SCREENCOV tail TOTAL n={total} rejected={total - admitted} "
         f"rejected_pct={100 * (total - admitted) / total:.2f} "
         f"codes={dict(all_codes)}")
    assert admitted == 0


def test_screen_coverage_mutation_pass_rate():
    muts = _mutations()
    per_fam = {}
    admitted_texts = []
    t0 = time.process_time()
    for fam, text in muts:
        code, feats = _verdict(text)
        slot = per_fam.setdefault(fam, [0, 0])
        slot[0] += 1
        if code == "ADMIT":
            slot[1] += 1
            admitted_texts.append((fam, text, feats))
    elapsed = time.process_time() - t0
    n_admit = len(admitted_texts)
    emit(f"SCREENCOV mutation n=1000 admitted={n_admit} "
         f"pass_pct={100 * n_admit / 1000:.2f} screen_s={elapsed:.3f}")
    for fam in sorted(per_fam):
        n, a = per_fam[fam]
        emit(f"SCREENCOV mutation family={fam} n={n} admitted={a} "
             f"pass_pct={100 * a / n:.2f}")
    # reversed rerun identical verdict sequence
    forward = [_verdict(t)[0] for _f, t in muts]
    backward = [_verdict(t)[0] for _f, t in reversed(muts)]
    assert forward == list(reversed(backward))
    # corpus digest over every candidate in this lane
    corpus = ([_normal(k) for k in range(400)]
              + [_outside_fragment(k) for k in range(200)]
              + [t for texts in _expensive_tail().values() for t in texts]
              + [t for _f, t in muts]
              + list(_frontier().values()))
    digest = hashlib.sha256(
        "".join(sorted(_sha(t) for t in corpus)).encode()).hexdigest()
    emit(f"SCREENCOV corpus n={len(corpus)} "
         f"distinct={len({_sha(t) for t in corpus})} sha256={digest}")
    assert 0 < n_admit < 1000


def test_screen_frontier_simultaneous_boundaries():
    frontier = _frontier()
    saturated = Counter()
    for name, text in frontier.items():
        code, feats = _verdict(text)
        assert code == "ADMIT", (name, code)
        vec = _feature_vector(text, feats)
        at_cap = [k for k in CAPS if vec[k] == CAPS[k]]
        saturated.update(at_cap)
        emit(f"SCREENCOV frontier {name} sha256={_sha(text)} "
             f"vec={vec} at_cap={at_cap}")
    emit(f"SCREENCOV frontier caps_saturated_by_some_text={dict(saturated)}")
    # the all-caps combo saturates six caps at once
    code, feats = _verdict(frontier["combo_allcaps"])
    vec = _feature_vector(frontier["combo_allcaps"], feats)
    for key in ("or_total", "outputs", "nonlinear_rhs", "guard_arith",
                "arith_total", "product"):
        assert vec[key] == CAPS[key], (key, vec)
    # one step past each simultaneous boundary is refused labelled:
    # arith 33 in the combo, bytes 1025, DNF plus conjunctive guard
    assert _verdict(_combo_allcaps(8))[0] == "SCREEN_ARITH_TOTAL"
    assert _verdict(frontier["combo_padded_bytes1024"] + " ")[0] == \
        "SCREEN_BYTES"
    dnf_plus_and = _unit(
        "(((i1[t]:bv[24] <= { 1 }:bv[24]) || (i2[t]:bv[24] <= { 2 }:bv[24]))"
        " && (i3[t]:bv[24] <= { 3 }:bv[24])) -> "
        "(o5[t]:bv[24] = { 1 }:bv[24])")
    assert _verdict(dnf_plus_and)[0] == "SCREEN_OR_UNDER_AND"
    emit("SCREENCOV frontier one-past arith33/bytes1025/dnf+and "
         "refused labelled")


# ------------------------------------------------------------- real engine
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _native_available():
    try:
        env = dict(os.environ, PYTHONPATH=REPO_ROOT)
        proc = subprocess.run(
            [sys.executable, "-c",
             "import tau_native; assert tau_native.load_tau_module()"],
            capture_output=True, text=True, env=env, timeout=120)
        return proc.returncode == 0
    except Exception:
        return False


requires_native = pytest.mark.skipif(
    not _native_available(), reason="native tau module not importable")

_CHILD = (
    "import json,os,sys,time; sys.path.insert(0, os.environ['REPO_ROOT']);"
    "import tau_native; tau=tau_native.load_tau_module();"
    "text=sys.stdin.read();"
    "tref0=tau.tref_count() if hasattr(tau,'tref_count') else None;"
    "w0=time.perf_counter(); c0=time.process_time();"
    "res=tau.get_interpreter(text);"
    "wall=time.perf_counter()-w0; cpu=time.process_time()-c0;"
    "tref1=tau.tref_count() if hasattr(tau,'tref_count') else None;"
    "print('SCREENCOV_BUILD '+json.dumps({'built':res is not None,"
    "'wall_s':round(wall,4),'cpu_s':round(cpu,4),"
    "'tref_delta':(tref1-tref0) if tref0 is not None else None}))"
)


def _build_fresh(text, timeout=20):
    proc = subprocess.run(
        [sys.executable, "-c", _CHILD], input=text,
        capture_output=True, text=True, timeout=timeout,
        env=dict(os.environ, REPO_ROOT=REPO_ROOT))
    line = [ln for ln in proc.stdout.splitlines()
            if ln.startswith("SCREENCOV_BUILD ")]
    assert line, (proc.stdout[-1000:], proc.stderr[-1000:])
    return json.loads(line[-1].split(" ", 1)[1])


@requires_native
def test_screen_frontier_and_admitted_tail_builds():
    frontier = _frontier()
    walls, trefs = [], []
    for name, text in frontier.items():
        res = _build_fresh(text)
        assert res["built"] and res["wall_s"] < 5, (name, res)
        walls.append(res["wall_s"])
        if res["tref_delta"] is not None:
            trefs.append(res["tref_delta"])
        emit(f"SCREENCOV build frontier {name} sha256={_sha(text)} "
             f"wall_s={res['wall_s']} cpu_s={res['cpu_s']} "
             f"tref_delta={res['tref_delta']}")
    emit(f"SCREENCOV build frontier n={len(walls)} "
         f"wall_p50={_pct(walls, 50):.4f} wall_p95={_pct(walls, 95):.4f} "
         f"wall_max={max(walls):.4f} "
         f"tref_delta_p50={_pct(trefs, 50) if trefs else None} "
         f"tref_delta_max={max(trefs) if trefs else None} "
         f"(wall seconds machine-relative; tref_delta is a live "
         f"interned-node count, not a meter)")

    # expensive categories that pass: top admitted mutation
    # survivors by screen features, distinct, built fresh
    # top 6 distinct admitted per family, so arith-heavy sums and
    # conditional fan-out are built alongside product-heavy DNF
    per_family = {}
    for fam, text in _mutations():
        code, feats = _verdict(text)
        if code == "ADMIT":
            score = (feats["arith_total"] + feats["product"],
                     feats["arith_total"], feats["product"],
                     feats["comparisons"], len(text.encode()))
            per_family.setdefault(fam, []).append((score, fam, text))
    seen, top = set(), []
    for fam in sorted(per_family):
        ranked = sorted(per_family[fam], key=lambda x: x[0], reverse=True)
        kept = 0
        for score, _fam, text in ranked:
            if _sha(text) in seen:
                continue
            seen.add(_sha(text))
            top.append((score, fam, text))
            kept += 1
            if kept == 6:
                break
    by_fam = {}
    walls = []
    slowest = None
    for score, fam, text in top:
        res = _build_fresh(text)
        assert res["built"] and res["wall_s"] < 5, (fam, res)
        walls.append(res["wall_s"])
        by_fam.setdefault(fam, []).append(res["wall_s"])
        if slowest is None or res["wall_s"] > slowest[0]:
            slowest = (res["wall_s"], fam, _sha(text), score,
                       res["tref_delta"])
        emit(f"SCREENCOV build admitted_tail family={fam} "
             f"sha256={_sha(text)} score={score} "
             f"wall_s={res['wall_s']} tref_delta={res['tref_delta']}")
    emit(f"SCREENCOV build admitted_tail n={len(walls)} "
         f"wall_p50={_pct(walls, 50):.4f} wall_p95={_pct(walls, 95):.4f} "
         f"wall_max={max(walls):.4f} mean={statistics.fmean(walls):.4f}")
    for fam in sorted(by_fam):
        emit(f"SCREENCOV build admitted_tail family={fam} "
             f"n={len(by_fam[fam])} wall_max={max(by_fam[fam]):.4f}")
    emit(f"SCREENCOV build admitted_tail slowest wall_s={slowest[0]} "
         f"family={slowest[1]} sha256={slowest[2]} score={slowest[3]} "
         f"tref_delta={slowest[4]}")

    # ordinary baseline, same fresh-subprocess method
    base = [_build_fresh(_normal(k))["wall_s"] for k in range(0, 48, 8)]
    emit(f"SCREENCOV build normal_baseline n={len(base)} "
         f"wall_p50={_pct(base, 50):.4f} wall_max={max(base):.4f}")
