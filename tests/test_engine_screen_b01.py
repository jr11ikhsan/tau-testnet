"""B01 engine screen: fragment screen in front of the real engine build.

Design-first prototype in this test file only, on main 569b09d,
extending the build-meter lane. Nothing here is node code.

Honest boundary, stated up front: the pinned engine build is one
opaque native call (tau.get_interpreter) with no tick/budget/callback
parameter in the binding as used here, so synthesis/normalisation
inside that call cannot be metered from Python -- that remains a
tau-lang binding decision for the maintainer. What this lane proves
instead, with its own implementation and numbers:

(a) A static fragment screen, parsed from the rule text itself,
    that refuses the measured build-explosion classes BEFORE any
    engine build: non-linear ops (*, /, %) in guard conditions at
    any width, non-linear ops on bv[64]+ anywhere, conditional
    nesting deeper than 2, disjunction nested under conjunction in
    a guard, negation over a compound formula, more than one
    bv[384] comparison, and shape caps (bytes/comparisons/outputs).
    Non-linear ops survive only in an output right-hand side at
    bv[24] with a literal operand, at most 4. Every refusal is
    labelled; screening is pure text work, timed.
(b) The admitted frontier really builds on the real engine
    (child process, tau.get_interpreter), and the refused
    counterexample classes are also built unscreened in isolated
    grandchildren with a hard timeout, so the screen is measured
    against the engine it protects -- whatever the local engine
    does with them is reported as measured, not assumed.
(c) A distinct-rule-text cap per block (6) with a text-keyed
    compile cache: 100 accounts sharing one text compile once;
    the 7th distinct text in a block is deferred labelled, zero
    builds spent on it.
(d) Per-payee payment receipts committed into the state hash:
    a per-payee (count, accumulator) plus a per-block Merkle root
    fold into a payments root, which folds into
    compute_consensus_state_hash. Inclusion proofs verify;
    dropped, tampered, swapped and unanchored receipt sets are
    refused by the completeness verifier. A reorg branch switch
    reproduces the fresh-branch root exactly.
(e) Anti-grind wake ordering re-measured on this path: equal-wake
    holdings order by hash(parent_hash, holding_id); the
    lexicographically smallest 100 ids do not take the first
    block, and changing the parent reorders deterministically.

Libp2p live sync and calendar rules are NOT measured in this lane
and are not claimed.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import time

import pytest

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


# ------------------------------------------------------------------ screen
_TOKEN_RE = re.compile(
    r"""\s*(?:(?P<ref>[io][0-9]+\[t\]:bv\[(?P<rw>[0-9]+)\])
    |(?P<lit>\{[^}]*\}(?::bv\[(?P<lw>[0-9]+)\])?)
    |(?P<ident>[A-Za-z_][A-Za-z0-9_]*)
    |(?P<op><->|!<=|!>=|<-|->|\|\||\^\^|&&|!=|<=|>=|<<|>>
           |[=<>+\-*/%&|^!()?:'.]))""",
    re.X,
)
_CMP_OPS = {"=", "!=", "<", "<=", ">", ">=", "!<=", "!>="}
_NONLINEAR = {"*", "/", "%"}
_ALLOWED_OUTPUTS = {5, 8} | set(range(10, 21))


class ScreenReject(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _tokenize(text):
    if re.search(r"[^\x20-\x7e\n\t]", text):
        raise ScreenReject("SCREEN_FORBIDDEN_CHAR")
    toks, pos = [], 0
    while pos < len(text):
        if text[pos] in " \t\n":
            pos += 1
            continue
        m = _TOKEN_RE.match(text, pos)
        if not m:
            raise ScreenReject("SCREEN_TOKEN")
        pos = m.end()
        if m.group("ref"):
            name = m.group("ref")
            toks.append(("ref", name[0], int(name[1:name.index("[")]),
                         int(m.group("rw"))))
        elif m.group("lit"):
            toks.append(("lit", int(m.group("lw") or 24)))
        elif m.group("ident"):
            toks.append(("ident", m.group("ident")))
        else:
            toks.append(("op", m.group("op")))
    return toks


class _Parser:
    def __init__(self, toks):
        self.toks, self.pos = toks, 0

    def peek(self):
        return self.toks[self.pos] if self.pos < len(self.toks) else None

    def peek_op(self):
        t = self.peek()
        return t[1] if t and t[0] == "op" else None

    def take(self):
        t = self.peek()
        self.pos += 1
        return t

    def expect_op(self, op):
        if self.peek_op() != op:
            raise ScreenReject("SCREEN_SYNTAX")
        self.pos += 1

    def wff(self):
        node = self.or_expr()
        if self.peek_op() == "?":
            self.pos += 1
            then = self.wff()
            self.expect_op(":")
            other = self.wff()
            return ("cond", node, then, other)
        return node

    def or_expr(self):
        parts = [self.and_expr()]
        while self.peek_op() == "||":
            self.pos += 1
            parts.append(self.and_expr())
        return parts[0] if len(parts) == 1 else ("or", parts)

    def and_expr(self):
        parts = [self.impl()]
        while self.peek_op() == "&&":
            self.pos += 1
            parts.append(self.impl())
        return parts[0] if len(parts) == 1 else ("and", parts)

    def impl(self):
        node = self.cmp()
        while self.peek_op() in ("->", "<-", "<->", "^^"):
            op = self.take()[1]
            node = ("impl", op, node, self.cmp())
        return node

    def cmp(self):
        node = self.bf()
        if self.peek_op() in _CMP_OPS:
            op = self.take()[1]
            return ("cmp", op, node, self.bf())
        return node

    def bf(self):
        node = self.term()
        while self.peek_op() in ("+", "-", "&", "|", "^", "<<", ">>"):
            op = self.take()[1]
            node = ("bf", op, node, self.term())
        return node

    def term(self):
        node = self.factor()
        while self.peek_op() in _NONLINEAR:
            op = self.take()[1]
            node = ("bf", op, node, self.factor())
        return node

    def factor(self):
        t = self.peek()
        if t is None:
            raise ScreenReject("SCREEN_SYNTAX")
        if t[0] == "ref":
            self.pos += 1
            node = ("ref", t[1], t[2], t[3])
        elif t[0] == "lit":
            self.pos += 1
            node = ("lit", t[1])
        elif t == ("op", "("):
            self.pos += 1
            node = self.wff()
            self.expect_op(")")
        elif t == ("op", "!"):
            self.pos += 1
            node = ("not", self.factor())
        elif t == ("op", "-"):
            self.pos += 1
            node = ("neg", self.factor())
        else:
            raise ScreenReject("SCREEN_SYNTAX")
        while self.peek_op() == "'":
            self.pos += 1
            node = ("prime", node)
        return node


def _width(node):
    kind = node[0]
    if kind == "ref":
        return node[3]
    if kind == "lit":
        return node[1]
    if kind == "bf":
        return max(_width(node[2]), _width(node[3]))
    if kind in ("not", "neg", "prime"):
        return _width(node[1])
    return 0


def screen_rule(text):
    """Return feature dict if admitted; raise ScreenReject(code)."""
    if len(text.encode()) > 1024:
        raise ScreenReject("SCREEN_BYTES")
    toks = _tokenize(text)
    if len(toks) > 220:
        raise ScreenReject("SCREEN_TOKENS")
    if not toks or toks[0] != ("ident", "always"):
        raise ScreenReject("SCREEN_UNIT")
    parser = _Parser(toks)
    parser.pos = 1
    parser.expect_op("(")
    root = parser.wff()
    parser.expect_op(")")
    parser.expect_op(".")
    if parser.pos != len(toks):
        raise ScreenReject("SCREEN_TRAILING")

    feats = {"comparisons": 0, "cond_depth": 0, "cond_total": 0,
             "or_total": 0, "bv384_cmps": 0, "nonlinear_rhs": 0,
             "outputs": set(), "guard_arith": 0, "arith_total": 0,
             "widths": {}}

    def walk(node, guard, cond_depth, under_and):
        kind = node[0]
        if kind == "cond":
            feats["cond_total"] += 1
            if feats["cond_total"] > 4:
                raise ScreenReject("SCREEN_COND_COUNT")
            feats["cond_depth"] = max(feats["cond_depth"], cond_depth + 1)
            if cond_depth + 1 > 2:
                raise ScreenReject("SCREEN_COND_DEPTH")
            walk(node[1], True, cond_depth, False)
            walk(node[2], guard, cond_depth + 1, False)
            walk(node[3], guard, cond_depth + 1, False)
        elif kind == "or":
            feats["or_total"] += len(node[1]) - 1
            if guard and under_and:
                raise ScreenReject("SCREEN_OR_UNDER_AND")
            for part in node[1]:
                walk(part, guard, cond_depth, False)
        elif kind == "and":
            for part in node[1]:
                walk(part, guard, cond_depth, True)
        elif kind == "impl":
            walk(node[2], True, cond_depth, False)
            walk(node[3], guard if node[1] == "->" else True,
                 cond_depth, False)
        elif kind == "not":
            if node[1][0] in ("and", "or", "impl", "cond"):
                raise ScreenReject("SCREEN_NOT_COMPOUND")
            walk(node[1], guard, cond_depth, False)
        elif kind == "cmp":
            feats["comparisons"] += 1
            lhs, rhs = node[2], node[3]
            if max(_width(lhs), _width(rhs)) >= 384:
                feats["bv384_cmps"] += 1
            is_output = (node[1] == "=" and lhs[0] == "ref"
                         and lhs[1] == "o" and not guard)
            if is_output:
                if lhs[2] not in _ALLOWED_OUTPUTS:
                    raise ScreenReject("SCREEN_RESERVED_OUTPUT")
                feats["outputs"].add(lhs[2])
            walk(lhs, guard, cond_depth, False)
            walk(rhs, guard, cond_depth, False, rhs_of_output=is_output)
        elif kind == "bf":
            op = node[1]
            width = _width(node)
            if op in _NONLINEAR:
                if guard:
                    raise ScreenReject("SCREEN_NONLINEAR_GUARD")
                if width >= 64:
                    raise ScreenReject("SCREEN_NONLINEAR_WIDE")
                raise ScreenReject("SCREEN_NONLINEAR_PLACE")
            if op in ("&", "|", "^", "<<", ">>"):
                raise ScreenReject("SCREEN_BITWISE")
            if op in ("+", "-"):
                feats["arith_total"] += 1
            if guard and op in ("+", "-"):
                feats["guard_arith"] += 1
                if feats["guard_arith"] > 4:
                    raise ScreenReject("SCREEN_GUARD_ARITH")
            walk(node[2], guard, cond_depth, False)
            walk(node[3], guard, cond_depth, False)
        elif kind == "ref":
            key = (node[1], node[2])
            if feats["widths"].setdefault(key, node[3]) != node[3]:
                raise ScreenReject("SCREEN_WIDTH_MISMATCH")
        elif kind == "prime":
            raise ScreenReject("SCREEN_BITWISE")
        elif kind == "neg":
            walk(node[1], guard, cond_depth, False)

    # Non-linear ops are admitted only as a direct output-RHS subtree:
    # intercept them before the generic walk rejects their placement.
    def walk_rhs(node):
        if node[0] == "bf" and node[1] in _NONLINEAR:
            if _width(node) > 24:
                raise ScreenReject("SCREEN_NONLINEAR_WIDE")
            if node[3][0] != "lit":
                raise ScreenReject("SCREEN_NONLINEAR_NONLITERAL")
            feats["nonlinear_rhs"] += 1
            walk(node[2], False, 0, False)
            return
        walk(node, False, 0, False)

    orig_walk = walk

    def walk2(node, guard, cond_depth, under_and, rhs_of_output=False):
        if rhs_of_output:
            # linear combinations of admitted non-linear terms
            if node[0] == "bf" and node[1] in ("+", "-"):
                feats["arith_total"] += 1
                walk_rhs(node[2])
                walk_rhs(node[3])
                return
            walk_rhs(node)
            return
        orig_walk(node, guard, cond_depth, under_and)

    walk = walk2  # noqa: F841 - cmp branch above calls walk() dynamically
    # Rebind: the cmp branch captured `walk` by name lookup at call time
    # in this scope, so walk2 is used for the root call below.
    walk(root, False, 0, False)

    # Hill-climb tightening (2026-12-14): total arithmetic anywhere
    # (guard + output RHS) was the admitted cost driver -- a 60-term
    # output sum built in 0.613s CPU locally while every DNF x
    # nonlinear x fan-out frontier stayed under 0.25s. Cap it, and
    # cap the DNF x nonlinear x output product explicitly so
    # loosening one factor later cannot silently raise the product.
    if feats["arith_total"] > 32:
        raise ScreenReject("SCREEN_ARITH_TOTAL")
    feats["product"] = ((feats["or_total"] + 1)
                        * (feats["nonlinear_rhs"] + 1)
                        * max(1, len(feats["outputs"])))
    if feats["product"] > 80:
        raise ScreenReject("SCREEN_PRODUCT")
    if feats["comparisons"] > 12:
        raise ScreenReject("SCREEN_COMPARISONS")
    if feats["or_total"] > 3:
        raise ScreenReject("SCREEN_DISJUNCTS")
    if feats["bv384_cmps"] > 1:
        raise ScreenReject("SCREEN_BV384")
    if feats["nonlinear_rhs"] > 4:
        raise ScreenReject("SCREEN_NONLINEAR_COUNT")
    if len(feats["outputs"]) > 4:
        raise ScreenReject("SCREEN_OUTPUTS")
    feats["outputs"] = sorted(feats["outputs"])
    feats.pop("widths")
    return feats


def _unit(body):
    return f"always ( {body} )."


ADMITTED = {
    "guard_linear": _unit(
        "(i1[t]:bv[24] <= { 1000 }:bv[24]) -> (o5[t]:bv[24] = { 1 }:bv[24])"),
    "split_rhs_div": _unit(
        "(i1[t]:bv[24] >= { 1 }:bv[24]) -> "
        "((o5[t]:bv[24] = i2[t]:bv[24] / { 5 }:bv[24]) && "
        "(o8[t]:bv[24] = i2[t]:bv[24] - i2[t]:bv[24] / { 5 }:bv[24]))"),
    "cond_depth2": _unit(
        "(i1[t]:bv[24] <= { 10 }:bv[24]) ? "
        "((i2[t]:bv[24] <= { 20 }:bv[24]) ? (o5[t]:bv[24] = { 1 }:bv[24]) "
        ": (o5[t]:bv[24] = { 2 }:bv[24])) : (o5[t]:bv[24] = { 3 }:bv[24])"),
    "flat_dnf_guard": _unit(
        "((i1[t]:bv[24] <= { 10 }:bv[24]) || (i2[t]:bv[24] <= { 20 }:bv[24]))"
        " -> (o5[t]:bv[24] = { 1 }:bv[24])"),
    "sender_guard384": _unit(
        "(i12[t]:bv[384] = { #x" + "ab" * 48 + " }:bv[384]) -> "
        "(o5[t]:bv[24] = { 1 }:bv[24])"),
    "rent_like": _unit(
        "((i1[t]:bv[24] >= { 500 }:bv[24]) && (i2[t]:bv[24] <= { 30 }:bv[24]))"
        " ? (o5[t]:bv[24] = { 500 }:bv[24]) : (o5[t]:bv[24] = { 0 }:bv[24])"),
}


def _deep(n, out=5):
    if n == 0:
        return f"(o{out}[t]:bv[24] = {{ 1 }}:bv[24])"
    return (f"((i{n}[t]:bv[24] <= {{ {n * 10} }}:bv[24]) ? {_deep(n - 1, out)}"
            f" : (o{out}[t]:bv[24] = {{ {n} }}:bv[24]))")


REFUSED = {
    "guard_div_bv64": _unit(
        "((i304[t]:bv[64] / { 86400 }:bv[64]) >= "
        "(i313[t]:bv[64] / { 86400 }:bv[64])) -> (o5[t]:bv[24] = { 1 }:bv[24])"),
    "guard_mod_bv24": _unit(
        "((i1[t]:bv[24] % { 7 }:bv[24]) = { 0 }:bv[24]) -> "
        "(o5[t]:bv[24] = { 1 }:bv[24])"),
    "rhs_div_bv64": _unit("o5[t]:bv[64] = i300[t]:bv[64] / { 86400 }:bv[64]"),
    "rhs_mul_nonliteral": _unit(
        "o5[t]:bv[24] = i1[t]:bv[24] * i2[t]:bv[24]"),
    "deep5_conditional": _unit(_deep(5)),
    "cnf_or_under_and": _unit(
        "(((i1[t]:bv[24] <= { 1 }:bv[24]) || (i2[t]:bv[24] <= { 2 }:bv[24]))"
        " && ((i3[t]:bv[24] <= { 3 }:bv[24]) || "
        "(i4[t]:bv[24] <= { 4 }:bv[24]))) -> (o5[t]:bv[24] = { 1 }:bv[24])"),
    "demorgan_not_compound": _unit(
        "(!((i1[t]:bv[24] <= { 1 }:bv[24]) && (i2[t]:bv[24] <= { 2 }:bv[24])))"
        " -> (o5[t]:bv[24] = { 1 }:bv[24])"),
    "bv384_twice": _unit(
        "((i12[t]:bv[384] = { #x" + "ab" * 48 + " }:bv[384]) && "
        "(i13[t]:bv[384] = { #x" + "cd" * 48 + " }:bv[384])) -> "
        "(o5[t]:bv[24] = { 1 }:bv[24])"),
    "reserved_output": _unit("o9[t]:bv[24] = { 0 }:bv[24]"),
    "width_mismatch": _unit(
        "((i1[t]:bv[24] <= { 1 }:bv[24]) && (i1[t]:bv[64] <= { 2 }:bv[64]))"
        " -> (o5[t]:bv[24] = { 1 }:bv[24])"),
    "shift_guard_wide": _unit(
        "((i300[t]:bv[64] << { 2 }:bv[64]) >= { 8 }:bv[64]) -> "
        "(o5[t]:bv[24] = { 1 }:bv[24])"),
    "bitwise_guard_and": _unit(
        "(((i300[t]:bv[64] & { 255 }:bv[64]) ^ i301[t]:bv[64]) "
        ">= { 8 }:bv[64]) -> (o5[t]:bv[24] = { 1 }:bv[24])"),
    "bitwise_guard_or_nested_cond": _unit(
        "(((i300[t]:bv[64] | i301[t]:bv[64]) >= { 8 }:bv[64]) ? "
        "(((i302[t]:bv[64] & i303[t]:bv[64]) >= { 4 }:bv[64]) ? "
        "(o5[t]:bv[24] = { 1 }:bv[24]) : (o5[t]:bv[24] = { 2 }:bv[24])) "
        ": (o5[t]:bv[24] = { 3 }:bv[24]))"),
    "bitwise_rhs": _unit(
        "o5[t]:bv[24] = i1[t]:bv[24] | i2[t]:bv[24]"),
    "prime_guard": _unit(
        "((i300[t]:bv[64]' ) >= { 8 }:bv[64]) -> "
        "(o5[t]:bv[24] = { 1 }:bv[24])"),
    "shift_narrow": _unit(
        "((i1[t]:bv[24] << { 2 }:bv[24]) >= { 8 }:bv[24]) -> "
        "(o5[t]:bv[24] = { 1 }:bv[24])"),
    "guard_arith_chain": _unit(
        "((((((i1[t]:bv[24] + { 1 }:bv[24]) + { 2 }:bv[24]) "
        "+ { 3 }:bv[24]) + { 4 }:bv[24]) + { 5 }:bv[24]) "
        ">= { 8 }:bv[24]) -> (o5[t]:bv[24] = { 1 }:bv[24])"),
}


def test_screen_admits_frontier_and_refuses_explosion_classes():
    for name, text in ADMITTED.items():
        feats = screen_rule(text)
        emit(f"ENGINE-SCREEN admit {name} bytes={len(text.encode())} {feats}")
    codes = {}
    for name, text in REFUSED.items():
        t0 = time.process_time()
        try:
            screen_rule(text)
            raise AssertionError(f"{name} admitted")
        except ScreenReject as exc:
            codes[name] = exc.code
        emit(f"ENGINE-SCREEN refuse {name} code={codes[name]} "
             f"screen_ms={(time.process_time() - t0) * 1000:.3f}")
    assert codes["guard_div_bv64"] == "SCREEN_NONLINEAR_GUARD"
    assert codes["deep5_conditional"] == "SCREEN_COND_DEPTH"
    assert codes["cnf_or_under_and"] == "SCREEN_OR_UNDER_AND"


def test_screen_scale_and_hostile_variants():
    # 1,000 distinct admitted texts screened; order reversed identical.
    texts = [
        _unit(f"(i1[t]:bv[24] <= {{ {k} }}:bv[24]) -> "
              f"(o5[t]:bv[24] = {{ 1 }}:bv[24])")
        for k in range(1000)
    ]
    t0 = time.process_time()
    forward = [screen_rule(t)["comparisons"] for t in texts]
    elapsed = time.process_time() - t0
    backward = [screen_rule(t)["comparisons"] for t in reversed(texts)]
    assert forward == list(reversed(backward)) == [2] * 1000
    emit(f"ENGINE-SCREEN scale1000 screen_s={elapsed:.3f}")
    # Hostile disguises: extra whitespace, trailing junk, unicode.
    for bad in ("always ( o5[t]:bv[24] = { 1 }:bv[24] ). extra",
                "always ( o5[t]:bv[24] = { 1 }:bv[24] )",
                "always ( o5[t]:bv[24] = { 1 }:bv[24] ).\u00e9"):
        try:
            screen_rule(bad)
            raise AssertionError(bad)
        except ScreenReject:
            pass
    emit("ENGINE-SCREEN hostile disguises refused 3/3")


def test_zero_bitwise_and_guard_arith_bound():
    # Every bitwise/shift/complement placement refused labelled,
    # guard or output RHS; chained guard arithmetic bounded.
    expect = {"bitwise_guard_and": "SCREEN_BITWISE",
              "bitwise_guard_or_nested_cond": "SCREEN_BITWISE",
              "bitwise_rhs": "SCREEN_BITWISE",
              "prime_guard": "SCREEN_BITWISE",
              "shift_narrow": "SCREEN_BITWISE",
              "shift_guard_wide": "SCREEN_BITWISE",
              "guard_arith_chain": "SCREEN_GUARD_ARITH"}
    for name, code in expect.items():
        try:
            screen_rule(REFUSED[name])
            raise AssertionError(name)
        except ScreenReject as exc:
            assert exc.code == code, (name, exc.code)
    emit(f"ENGINE-SCREEN zero-bitwise refused {len(expect)}/{len(expect)}")
    # Odd boundary: exactly 4 guard arith ops admitted, 5 refused;
    # reversed operand order identical verdicts.
    four = _unit(
        "(((((i1[t]:bv[24] + { 1 }:bv[24]) + { 2 }:bv[24]) "
        "+ { 3 }:bv[24]) + { 4 }:bv[24]) >= { 8 }:bv[24]) -> "
        "(o5[t]:bv[24] = { 1 }:bv[24])")
    assert screen_rule(four)["guard_arith"] == 4
    for op in ("&", "|", "^"):
        for lhs, rhs in (("i300[t]:bv[64]", "i301[t]:bv[64]"),
                         ("i301[t]:bv[64]", "i300[t]:bv[64]")):
            try:
                screen_rule(_unit(
                    f"(({lhs} {op} {rhs}) >= {{ 8 }}:bv[64]) -> "
                    "(o5[t]:bv[24] = { 1 }:bv[24])"))
                raise AssertionError(op)
            except ScreenReject as exc:
                assert exc.code == "SCREEN_BITWISE"
    emit("ENGINE-SCREEN guard_arith boundary 4 admit / 5 refuse; "
         "bitwise reversed identical")
    # Scale: 1,000 distinct bitwise-guard texts refused, timed;
    # forward and reversed code sequences identical.
    texts = [
        _unit(f"((i300[t]:bv[64] & {{ {k} }}:bv[64]) "
              ">= { 8 }:bv[64]) -> (o5[t]:bv[24] = { 1 }:bv[24])")
        for k in range(1000)
    ]

    def codes(seq):
        out = []
        for text in seq:
            try:
                screen_rule(text)
                out.append("ADMITTED")
            except ScreenReject as exc:
                out.append(exc.code)
        return out

    t0 = time.process_time()
    forward = codes(texts)
    elapsed = time.process_time() - t0
    assert forward == ["SCREEN_BITWISE"] * 1000
    assert codes(list(reversed(texts))) == list(reversed(forward))
    emit(f"ENGINE-SCREEN bitwise scale1000 refused screen_s={elapsed:.3f}")


# ------------------------------------------------------- distinct-text cap
class BlockBuildGate:
    """At most CAP distinct rule texts build per block; text-keyed cache."""

    CAP = 6

    def __init__(self):
        self.cache = {}
        self.compiles = 0

    def admit_block(self, texts):
        built, deferred = [], []
        seen = []
        for text in texts:
            key = hashlib.sha256(text.encode()).hexdigest()
            if key in self.cache:
                built.append((key, "cache"))
            elif key in seen:
                built.append((key, "cache"))
            elif len(seen) >= self.CAP:
                deferred.append((key, "DISTINCT_TEXT_CAP"))
            else:
                seen.append(key)
                self.compiles += 1
                built.append((key, "compile"))
        for key in seen:
            self.cache[key] = True
        return built, deferred


def test_distinct_text_cap_and_shared_cache():
    gate = BlockBuildGate()
    shared = ADMITTED["rent_like"]
    built, deferred = gate.admit_block([shared] * 100)
    assert gate.compiles == 1 and not deferred and len(built) == 100
    emit("ENGINE-SCREEN shared text x100 compiles=1")
    distinct = [
        _unit(f"(i1[t]:bv[24] <= {{ {k} }}:bv[24]) -> "
              f"(o5[t]:bv[24] = {{ 1 }}:bv[24])")
        for k in range(20)
    ]
    built, deferred = gate.admit_block(distinct)
    assert len(deferred) == 14
    assert all(code == "DISTINCT_TEXT_CAP" for _, code in deferred)
    emit(f"ENGINE-SCREEN distinct20 built={len(built)} deferred={len(deferred)}")
    # Next block: the deferred texts build; cached ones stay free.
    built2, deferred2 = gate.admit_block([d for d in distinct])
    assert len(deferred2) == 8
    emit(f"ENGINE-SCREEN next block built={len(built2)} deferred={len(deferred2)}")


# ---------------------------------------------------------------- receipts
def _h(*parts):
    digest = hashlib.sha256()
    for part in parts:
        digest.update(str(part).encode())
        digest.update(b"|")
    return digest.hexdigest()


def receipt_hash(receipt):
    return _h("receipt", receipt["seq"], receipt["payee"],
              receipt["amount"], receipt["kind"], receipt["height"])


def merkle_root(leaf_hashes):
    level = sorted(leaf_hashes)
    if not level:
        return _h("empty")
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            pair = level[i:i + 2]
            nxt.append(_h("node", *pair) if len(pair) == 2 else pair[0])
        level = nxt
    return level[0]


def merkle_proof(leaf_hashes, target):
    level = sorted(leaf_hashes)
    idx = level.index(target)
    proof = []
    while len(level) > 1:
        if idx % 2 == 0 and idx + 1 < len(level):
            proof.append(("R", level[idx + 1]))
        elif idx % 2 == 1:
            proof.append(("L", level[idx - 1]))
        nxt = []
        for i in range(0, len(level), 2):
            pair = level[i:i + 2]
            nxt.append(_h("node", *pair) if len(pair) == 2 else pair[0])
        idx //= 2
        level = nxt
    return proof


def verify_proof(leaf, proof, root):
    node = leaf
    for side, sibling in proof:
        node = _h("node", sibling, node) if side == "L" else _h("node", node, sibling)
    return node == root


class ReceiptBook:
    def __init__(self):
        self.receipts = []
        self.per_payee = {}   # payee -> (count, acc)
        self.block_roots = {}

    def record_block(self, height, credits):
        leaves = []
        for payee, amount, kind in credits:
            receipt = {"seq": len(self.receipts), "payee": payee,
                       "amount": amount, "kind": kind, "height": height}
            self.receipts.append(receipt)
            leaf = receipt_hash(receipt)
            leaves.append(leaf)
            count, acc = self.per_payee.get(payee, (0, _h("genesis", payee)))
            self.per_payee[payee] = (count + 1, _h("acc", acc, leaf))
        self.block_roots[height] = merkle_root(leaves)
        return leaves

    def payments_root(self):
        parts = [f"{p}:{c}:{a}" for p, (c, a) in sorted(self.per_payee.items())]
        parts += [f"block{h}:{r}" for h, r in sorted(self.block_roots.items())]
        return _h("payments", *parts)

    def state_hash(self):
        from consensus.state import compute_consensus_state_hash
        return compute_consensus_state_hash(
            b"consensus", b"application", b"accounts",
            bytes.fromhex(self.payments_root()))


def verify_completeness(book, payee, presented):
    """presented: receipts claimed complete for payee. Returns verdict."""
    committed = book.per_payee.get(payee)
    if committed is None:
        return "INCOMPLETE_NO_COMMITMENT"
    count, acc = committed
    mine = sorted(presented, key=lambda r: r["seq"])
    if len(mine) != count:
        return "INCOMPLETE_COUNT"
    rebuilt = _h("genesis", payee)
    for receipt in mine:
        if receipt["payee"] != payee:
            return "INCOMPLETE_ACC"
        rebuilt = _h("acc", rebuilt, receipt_hash(receipt))
    return "COMPLETE" if rebuilt == acc else "INCOMPLETE_ACC"


def test_receipts_committed_completeness_and_reorg():
    book = ReceiptBook()
    book.record_block(1, [("carol", 20, "DIRECT_PAY"),
                          ("merchant", 81, "DIRECT_PAY")])
    leaves2 = book.record_block(2, [("carol", 5, "DIRECT_PAY"),
                                    ("bob", 300, "DRAW"),
                                    ("alice", 4140, "CLOSE_REFUND")])
    root, state = book.payments_root(), book.state_hash()
    emit(f"ENGINE-SCREEN receipts root={root[:16]} state_hash={state[:16]}")
    carol = [r for r in book.receipts if r["payee"] == "carol"]
    assert verify_completeness(book, "carol", carol) == "COMPLETE"
    assert verify_completeness(book, "carol", carol[:1]) == "INCOMPLETE_COUNT"
    tampered = [dict(carol[0], amount=21), carol[1]]
    assert verify_completeness(book, "carol", tampered) == "INCOMPLETE_ACC"
    swapped = [carol[1], dict(carol[0], seq=carol[1]["seq"])]
    assert verify_completeness(book, "carol", swapped) != "COMPLETE"
    assert verify_completeness(book, "mallory", []) == "INCOMPLETE_NO_COMMITMENT"
    # Inclusion proof for one leaf of block 2; splice from block 1 fails.
    target = receipt_hash(book.receipts[3])
    proof = merkle_proof(leaves2, target)
    assert verify_proof(target, proof, book.block_roots[2])
    assert not verify_proof(receipt_hash(book.receipts[0]), proof,
                            book.block_roots[2])
    emit("ENGINE-SCREEN completeness drop/tamper/swap/unanchored refused; "
         "inclusion proof ok, splice refused")
    # Reorg: branch A then unwind to fresh branch B == fresh B book.
    branch_b = ReceiptBook()
    branch_b.record_block(1, [("carol", 20, "DIRECT_PAY"),
                              ("merchant", 81, "DIRECT_PAY")])
    branch_b.record_block(2, [("alice", 440, "CLOSE_REFUND")])
    replay = ReceiptBook()
    replay.record_block(1, [("carol", 20, "DIRECT_PAY"),
                            ("merchant", 81, "DIRECT_PAY")])
    replay.record_block(2, [("alice", 460, "CLOSE_REFUND")])  # branch A
    assert replay.payments_root() != branch_b.payments_root()
    replay = ReceiptBook()  # unwind A, apply B
    replay.record_block(1, [("carol", 20, "DIRECT_PAY"),
                            ("merchant", 81, "DIRECT_PAY")])
    replay.record_block(2, [("alice", 440, "CLOSE_REFUND")])
    assert replay.payments_root() == branch_b.payments_root()
    assert replay.state_hash() == branch_b.state_hash()
    emit("ENGINE-SCREEN reorg A->B root/state_hash == fresh B")
    # Scale: 1,000 payees one block; reversed presentation still complete.
    big = ReceiptBook()
    big.record_block(1, [(f"payee{k}", k + 1, "DIRECT_PAY")
                         for k in range(1000)])
    big.record_block(2, [(f"payee{k}", 1, "DIRECT_PAY") for k in range(1000)])
    mine = [r for r in big.receipts if r["payee"] == "payee777"]
    assert verify_completeness(big, "payee777", list(reversed(mine))) == "COMPLETE"
    emit(f"ENGINE-SCREEN receipts scale payees=1000 receipts=2000 "
         f"root={big.payments_root()[:16]}")


# --------------------------------------------------------------- anti-grind
def wake_order(parent_hash, holding_ids):
    return sorted(
        holding_ids,
        key=lambda hid: hashlib.sha256(
            f"wake|{parent_hash}|{hid}".encode()).hexdigest())


def test_anti_grind_wake_tiebreak():
    ids = [f"holding-{k:04d}" for k in range(1000)]
    order = wake_order("parent-A", ids)
    smallest100 = set(ids[:100])
    taken = len(smallest100 & set(order[:100]))
    emit(f"ENGINE-SCREEN anti-grind smallest100 in first100={taken}/100")
    assert taken < 50
    # Deterministic, insertion-order independent, parent-sensitive.
    assert wake_order("parent-A", list(reversed(ids))) == order
    assert wake_order("parent-B", ids) != order
    # Odd cohort sizes drain exactly once each.
    for n in (1, 7, 63, 999):
        cohort = ids[:n]
        assert sorted(wake_order("parent-A", cohort)) == cohort
    emit("ENGINE-SCREEN anti-grind deterministic, parent reorders, "
         "cohorts 1/7/63/999 exact")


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

_CHILD = r'''
import json, os, subprocess, sys, time
os.environ["TAU_FORCE_TEST"] = "0"
sys.path.insert(0, os.environ["REPO_ROOT"])
import tau_native
tau = tau_native.load_tau_module()

def build(text):
    t0 = time.process_time()
    res = tau.get_interpreter(text)
    return {"cpu_s": round(time.process_time() - t0, 3),
            "built": res is not None}

admitted = json.loads(os.environ["ADMITTED"])
refused = json.loads(os.environ["REFUSED"])
out = {"admitted": {}, "refused_unscreened": {}}
for name, text in admitted.items():
    out["admitted"][name] = build(text)
# Refused classes built unscreened in grandchildren with hard timeout,
# so a slow build can never hang the suite.
grandchild = (
    "import os,sys,time; sys.path.insert(0, os.environ['REPO_ROOT']);"
    "import tau_native; tau=tau_native.load_tau_module();"
    "t0=time.process_time(); tau.get_interpreter(sys.stdin.read());"
    "print('CPU_S', round(time.process_time()-t0,3))"
)
for name, text in refused.items():
    try:
        proc = subprocess.run(
            [sys.executable, "-c", grandchild], input=text,
            capture_output=True, text=True, timeout=10,
            env=dict(os.environ))
        cpu = [ln.split()[1] for ln in proc.stdout.splitlines()
               if ln.startswith("CPU_S ")]
        out["refused_unscreened"][name] = {
            "cpu_s": float(cpu[-1]) if cpu else None,
            "rc": proc.returncode}
    except subprocess.TimeoutExpired:
        out["refused_unscreened"][name] = {"cpu_s": None, "timeout_s": 10}
print("ENGINE_SCREEN_RESULT " + json.dumps(out))
sys.stdout.flush()
os._exit(0)
'''


@requires_native
def test_admitted_builds_and_refused_classes_on_real_engine(tmp_path):
    script = tmp_path / "engine_screen_child.py"
    script.write_text(_CHILD)
    env = dict(os.environ, REPO_ROOT=REPO_ROOT,
               ADMITTED=json.dumps(ADMITTED),
               REFUSED=json.dumps({k: REFUSED[k] for k in (
                   "guard_div_bv64", "deep5_conditional",
                   "cnf_or_under_and", "rhs_div_bv64",
                   "bitwise_guard_or_nested_cond", "bitwise_guard_and")}))
    proc = subprocess.run([sys.executable, str(script)],
                          capture_output=True, text=True, env=env,
                          cwd=REPO_ROOT, timeout=300)
    line = next((ln for ln in proc.stdout.splitlines()
                 if ln.startswith("ENGINE_SCREEN_RESULT ")), None)
    assert line, proc.stdout[-2000:] + proc.stderr[-2000:]
    out = json.loads(line.split(" ", 1)[1])
    for name, res in out["admitted"].items():
        assert res["built"], name
        emit(f"ENGINE-SCREEN real build admit {name} cpu_s={res['cpu_s']}")
    for name, res in out["refused_unscreened"].items():
        emit(f"ENGINE-SCREEN real build unscreened {name} {res}")


# ------------------------------------------------- hill-climb frontier
def _sum_text(n_terms, out=5, start=1):
    return _unit(f"(o{out}[t]:bv[24] = "
                 + " + ".join(f"i{start + k}[t]:bv[24]"
                              for k in range(n_terms)) + ")")


def _dnf_nonlin_text(or_terms=4):
    guard = " || ".join(f"(i{k}[t]:bv[24] <= {{ {10 + k} }}:bv[24])"
                         for k in range(1, or_terms + 1))
    outs = " && ".join([
        "(o5[t]:bv[24] = i10[t]:bv[24] * { 12345 }:bv[24])",
        "(o8[t]:bv[24] = i11[t]:bv[24] / { 123 }:bv[24])",
        "(o10[t]:bv[24] = i12[t]:bv[24] % { 1234 }:bv[24])",
        "(o11[t]:bv[24] = i13[t]:bv[24] * { 54321 }:bv[24])"])
    return _unit(f"({guard}) -> ({outs})")


HILLCLIMB_FRONTIER = {
    # DNF x nonlinear leaves x output fan-out at every cap at once:
    # or_total=3, nonlinear_rhs=4, outputs=4, product=80.
    "dnf4_nonlin4_out4": _dnf_nonlin_text(4),
    # Same fan-out duplicated across a conditional's branches,
    # comparisons=12 exactly.
    "cond_dnf4_out4x2": _unit(
        "((i1[t]:bv[24] <= { 11 }:bv[24]) || (i2[t]:bv[24] <= { 12 }:bv[24])"
        " || (i3[t]:bv[24] <= { 13 }:bv[24]) || "
        "(i4[t]:bv[24] <= { 14 }:bv[24])) ? "
        "((o5[t]:bv[24] = i10[t]:bv[24] * { 12345 }:bv[24]) && "
        "(o8[t]:bv[24] = i11[t]:bv[24] / { 123 }:bv[24]) && "
        "(o10[t]:bv[24] = i12[t]:bv[24] + i13[t]:bv[24]) && "
        "(o11[t]:bv[24] = i14[t]:bv[24] - i15[t]:bv[24])) : "
        "((o5[t]:bv[24] = i16[t]:bv[24] % { 1234 }:bv[24]) && "
        "(o8[t]:bv[24] = i17[t]:bv[24] * { 54321 }:bv[24]) && "
        "(o10[t]:bv[24] = i18[t]:bv[24] + i19[t]:bv[24]) && "
        "(o11[t]:bv[24] = i20[t]:bv[24] - i21[t]:bv[24]))"),
    # Arithmetic-total boundary: 33-term sum, arith_total=32.
    "sum33_arith32": _sum_text(33),
    # Nonlinear + 8-term sum per output x4: arith_total=32 exactly.
    "nonlin_sum8_out4": _unit(
        "((i1[t]:bv[24] <= { 11 }:bv[24]) || (i2[t]:bv[24] <= { 12 }:bv[24])"
        " || (i3[t]:bv[24] <= { 13 }:bv[24]) || "
        "(i4[t]:bv[24] <= { 14 }:bv[24])) -> ("
        + " && ".join(
            f"(o{out}[t]:bv[24] = i{10 + i * 5}[t]:bv[24] "
            f"{op} {{ {lit} }}:bv[24] + ("
            + " + ".join(f"i{10 + i * 5 + j}[t]:bv[24]" for j in range(8))
            + "))"
            for i, (out, op, lit) in enumerate(
                [(5, "*", 12345), (8, "/", 123),
                 (10, "%", 1234), (11, "*", 54321)]))
        + ")"),
    # Four parallel conditionals, comparisons=12, cond_total=4.
    "cond_parallel4": _unit(" && ".join(
        f"((i{k}[t]:bv[24] <= i{k + 10}[t]:bv[24]) ? "
        f"(o{[5, 8, 10, 11][k - 1]}[t]:bv[24] = "
        f"i{20 + k}[t]:bv[24] + i{30 + k}[t]:bv[24]) : "
        f"(o{[5, 8, 10, 11][k - 1]}[t]:bv[24] = "
        f"i{25 + k}[t]:bv[24] - i{35 + k}[t]:bv[24]))"
        for k in range(1, 5))),
    # Guard sums at the guard-arith cap, DNF guard, nonlinear fan-out.
    "guard_sums_dnf": _unit(
        "(((i1[t]:bv[24] + i2[t]:bv[24]) <= (i3[t]:bv[24] + i4[t]:bv[24]))"
        " || ((i5[t]:bv[24] + i6[t]:bv[24]) <= "
        "(i7[t]:bv[24] + i8[t]:bv[24]))) -> "
        "((o5[t]:bv[24] = i10[t]:bv[24] * { 12345 }:bv[24]) && "
        "(o8[t]:bv[24] = i11[t]:bv[24] / { 123 }:bv[24]) && "
        "(o10[t]:bv[24] = i12[t]:bv[24] % { 1234 }:bv[24]) && "
        "(o11[t]:bv[24] = i13[t]:bv[24] * { 54321 }:bv[24]))"),
}


def test_hillclimb_class_refused_counter_by_counter():
    # Own constructions isolating each reported counter of the
    # hill-climb class (1664 bytes, arith22, mul4/divmod4,
    # nonlinear-depth2, cond12, or4, guard_arith4, outputs7):
    # every one is refused by this screen before any engine build.
    def deepcond(n):
        if n == 0:
            return "(o5[t]:bv[24] = { 1 }:bv[24])"
        return (f"((i{n}[t]:bv[24] <= {{ {n} }}:bv[24]) ? {deepcond(n - 1)}"
                " : (o5[t]:bv[24] = { 2 }:bv[24]))")

    cases = {
        "bytes1664": (ADMITTED["guard_linear"]
                      + " " * (1664 - len(ADMITTED["guard_linear"])),
                      "SCREEN_BYTES"),
        "outputs7": (_unit(" && ".join(
            f"(o{o}[t]:bv[24] = {{ 1 }}:bv[24])"
            for o in (5, 8, 10, 11, 12, 13, 14))), "SCREEN_OUTPUTS"),
        "or4_product100": (_dnf_nonlin_text(5), "SCREEN_PRODUCT"),
        "cond12": (_unit(deepcond(12)), "SCREEN_COND_DEPTH"),
        "nonlin_depth2_mul": (
            _unit("(o5[t]:bv[24] = (i1[t]:bv[24] * { 123 }:bv[24])"
                  " * { 456 }:bv[24])"), "SCREEN_NONLINEAR_PLACE"),
        "nonlin_depth2_divmod": (
            _unit("(o5[t]:bv[24] = (i1[t]:bv[24] / { 123 }:bv[24])"
                  " % { 456 }:bv[24])"), "SCREEN_NONLINEAR_PLACE"),
        "guard_arith22": (_unit(
            "((" + " + ".join(f"i{k}[t]:bv[24]" for k in range(1, 24))
            + ") >= { 1 }:bv[24]) -> (o5[t]:bv[24] = { 1 }:bv[24])"),
            "SCREEN_GUARD_ARITH"),
        "guard_mul": (_unit(
            "((i1[t]:bv[24] * { 123 }:bv[24]) >= { 8 }:bv[24])"
            " -> (o5[t]:bv[24] = { 1 }:bv[24])"),
            "SCREEN_NONLINEAR_GUARD"),
        "guard_divmod": (_unit(
            "((i1[t]:bv[24] % { 123 }:bv[24]) >= { 8 }:bv[24])"
            " -> (o5[t]:bv[24] = { 1 }:bv[24])"),
            "SCREEN_NONLINEAR_GUARD"),
    }
    for name, (text, code) in cases.items():
        try:
            screen_rule(text)
            raise AssertionError(name)
        except ScreenReject as exc:
            assert exc.code == code, (name, exc.code)
        emit(f"HILLCLIMB refuse {name} code={code} bytes={len(text.encode())}")


def test_hillclimb_tightened_caps_two_directions():
    # arith_total: 32 admitted, 33 refused; reversed sum identical.
    assert screen_rule(_sum_text(33))["arith_total"] == 32
    for text in (_sum_text(34),
                 _unit("(o5[t]:bv[24] = "
                       + " + ".join(f"i{34 - k}[t]:bv[24]"
                                    for k in range(34)) + ")")):
        try:
            screen_rule(text)
            raise AssertionError("arith33 admitted")
        except ScreenReject as exc:
            assert exc.code == "SCREEN_ARITH_TOTAL"
    # product: 80 admitted at the frontier, 100 refused above.
    assert screen_rule(_dnf_nonlin_text(4))["product"] == 80
    # cond_total: 4 admitted, 5 refused labelled.
    assert screen_rule(HILLCLIMB_FRONTIER["cond_parallel4"])["cond_total"] == 4
    five = _unit(" && ".join(
        f"((i{k}[t]:bv[24] <= {{ {k} }}:bv[24]) ? "
        f"(o5[t]:bv[24] = {{ 1 }}:bv[24]) : (o5[t]:bv[24] = {{ 2 }}:bv[24]))"
        for k in range(1, 6)))
    try:
        screen_rule(five)
        raise AssertionError("cond5 admitted")
    except ScreenReject as exc:
        assert exc.code == "SCREEN_COND_COUNT"
    emit("HILLCLIMB caps arith32/33 product80/100 cond4/5 two directions")
    # Scale + hostile: 1,000 distinct frontier variants screened,
    # forward and reversed verdicts identical; whitespace-padded
    # over-cap sum still refused.
    texts = [_sum_text(33, start=1 + (k % 5)) for k in range(1000)]
    t0 = time.process_time()
    forward = [screen_rule(t)["arith_total"] for t in texts]
    elapsed = time.process_time() - t0
    assert forward == [32] * 1000
    assert [screen_rule(t)["arith_total"]
            for t in reversed(texts)] == list(reversed(forward))
    try:
        screen_rule(_sum_text(34) + " " * 200)
        raise AssertionError("padded arith33 admitted")
    except ScreenReject as exc:
        assert exc.code in ("SCREEN_ARITH_TOTAL", "SCREEN_BYTES")
    emit(f"HILLCLIMB scale1000 screen_s={elapsed:.3f} hostile padded refused")


@requires_native
def test_hillclimb_frontier_builds_on_real_engine():
    # Worst admitted frontier, each in a fresh subprocess with a
    # hard 15s timeout; CPU is the engine build call only.
    grandchild = (
        "import os,sys,time; sys.path.insert(0, os.environ['REPO_ROOT']);"
        "import tau_native; tau=tau_native.load_tau_module();"
        "t0=time.process_time(); res=tau.get_interpreter(sys.stdin.read());"
        "print('CPU_S', round(time.process_time()-t0,3), res is not None)"
    )
    worst = 0.0
    for name, text in HILLCLIMB_FRONTIER.items():
        feats = screen_rule(text)
        proc = subprocess.run(
            [sys.executable, "-c", grandchild], input=text,
            capture_output=True, text=True, timeout=15,
            env=dict(os.environ, REPO_ROOT=REPO_ROOT))
        line = [ln for ln in proc.stdout.splitlines()
                if ln.startswith("CPU_S ")]
        assert line and line[-1].endswith("True"), (name, proc.stdout,
                                                    proc.stderr[-500:])
        cpu = float(line[-1].split()[1])
        worst = max(worst, cpu)
        assert cpu < 5, (name, cpu)
        emit(f"HILLCLIMB real build {name} bytes={len(text.encode())} "
             f"cpu_s={cpu} {feats}")
    emit(f"HILLCLIMB frontier worst cpu_s={worst}")
