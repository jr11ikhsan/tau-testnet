"""B01 exact-budget block apply measurements (design-first, main 569b09d).

Prototype in this test file only, extending the posted revision +
supplement + lifecycle lane. Nothing here is node code and nothing is
claimed to run on main today. Measured: one signed block (real BLS
proposer + per-op signatures, verified with consensus.bls) carrying a
plain transfer, a holding draw and an expiry refund, applied against
ONE counted work budget. Work units are counted operations in this
prototype -- parent rows rebuilt, candidate tuples examined by the
two uniqueness queries (find one complete tuple, then exclude a
second), signature checks, journal/row writes -- not engine units.
At exactly the counted total the block commits once; one unit below,
the follower gets no verdict: the staged copy is discarded and the
parent state hash, journal and balances are byte-identical. A later
retry at the exact budget commits exactly once; replay, tampering,
wrong parent and split budgets never publish a partial result.
"""
from __future__ import annotations

import copy
import hashlib
import json
import time
from dataclasses import asdict

import pytest

from bls_keys import SK_ALICE, SK_BOB, SK_MALLORY, pubkey_hex, sign_message
from consensus.bls import verify as bls_verify
from test_balasan_b01_siklus import FEE, PERIOD, Holding, Node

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


class NoVerdict(Exception):
    pass


class Meter:
    """One budget for the whole block; every stage debits before it may
    publish. Exhaustion is no verdict, never a partial verdict."""

    def __init__(self, budget):
        self.budget = budget
        self.used = 0
        self.stages = []          # (stage name, units) in debit order

    def charge(self, stage, units):
        if units < 0:
            raise ValueError(units)
        if self.used + units > self.budget:
            raise NoVerdict(stage)
        self.used += units
        self.stages.append((stage, units))


def _canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def _sign(sk, payload: dict) -> str:
    digest = hashlib.sha256(_canonical(payload)).digest()
    return sign_message(sk, digest).hex()


def _check_sig(pk_hex, payload: dict, sig_hex) -> bool:
    digest = hashlib.sha256(_canonical(payload)).digest()
    try:
        return bls_verify(bytes.fromhex(pk_hex), digest,
                          bytes.fromhex(sig_hex))
    except Exception:
        return False


# -- two-query uniqueness over the complete transition tuple ---------------
def _draw_candidates(h: Holding, now):
    """Every (amount, next_wake) the handler could publish for this slot."""
    idx = (now - h.start) // PERIOD
    wakes = [h.start + (idx + 1) * PERIOD, h.expiry, None]
    for amount in range(0, h.draw_cap + 2):        # incl. one over cap
        for wake in wakes:
            yield amount, wake


def _draw_ok(h: Holding, amount, wake, now):
    idx = (now - h.start) // PERIOD
    left = h.principal - h.drawn_total
    return (0 < amount <= h.draw_cap and amount <= left
            and idx != h.period_index and now < h.expiry
            and wake == h.start + (idx + 1) * PERIOD)


def two_query_draw(h: Holding, amount, now, reverse=False):
    """Query 1 finds the published tuple; query 2 excludes any second
    tuple with the same amount but different next state/wake, and any
    other amount the same slot could publish instead. Returns
    (tuple, units_examined). The published amount is the beneficiary's
    signed request, so uniqueness is over (amount, wake) given it."""
    cands = list(_draw_candidates(h, now))
    if reverse:
        cands = cands[::-1]
    units = 0
    found = None
    for cand in cands:                              # query 1: find
        units += 1
        if cand[0] == amount and _draw_ok(h, cand[0], cand[1], now):
            found = cand
            break
    assert found is not None
    for cand in cands:                              # query 2: exclude
        units += 1
        if cand != found and cand[0] == amount:
            assert not _draw_ok(h, cand[0], cand[1], now), cand
    return found, units


# -- signed block apply against one budget ----------------------------------
def make_block(parent: Node, ops, height=42):
    """ops: list of dicts, each signed by its actor; block signed by
    proposer alice. Returns the block dict."""
    block = {"height": height, "parent": parent.state_hash(), "ops": ops}
    block["proposer"] = pubkey_hex(SK_ALICE)
    block["sig"] = _sign(SK_ALICE, {k: block[k] for k in
                                    ("height", "parent", "ops", "proposer")})
    return block


def block_hash(block) -> str:
    return hashlib.sha256(_canonical(block)).hexdigest()


def apply_block(parent: Node, block, budget):
    """Returns (result, meter). On NO_VERDICT / REJECT_* the parent is
    untouched: all work happens on a staged copy, published only when
    every stage has been paid for."""
    meter = Meter(budget)
    bh = block_hash(block)
    if any(ev[0] == "block" and ev[1] == bh for ev in parent.journal):
        return "ALREADY_APPLIED", meter
    if block["parent"] != parent.state_hash():
        return "REJECT_PARENT", meter
    staged = copy.deepcopy(parent)
    try:
        # header: proposer signature, then parent rows rebuilt+hashed
        meter.charge("header-sig", 1)
        if not _check_sig(block["proposer"],
                          {k: block[k] for k in
                           ("height", "parent", "ops", "proposer")},
                          block["sig"]):
            return "REJECT_SIG", meter
        rows = len(staged.balances) + len(staged.holdings)
        meter.charge("parent-rebuild", rows)
        assert staged.state_hash() == block["parent"]
        for i, op in enumerate(block["ops"]):
            meter.charge(f"op{i}-sig", 1)
            payload = {k: op[k] for k in op if k not in ("sig", "pk")}
            if not _check_sig(op["pk"], payload, op["sig"]):
                return "REJECT_OP_SIG", meter
            kind = op["kind"]
            if kind == "transfer":
                meter.charge(f"op{i}-eval", 2)      # debit+credit rows
                if staged.balances.get(op["frm"], 0) < op["amount"] \
                        or op["amount"] <= 0:
                    return "REJECT_FUNDS", meter
                staged.balances[op["frm"]] -= op["amount"]
                staged.balances[op["to"]] = \
                    staged.balances.get(op["to"], 0) + op["amount"]
            elif kind == "draw":
                h = staged.holdings[(op["owner"], op["hid"])]
                _tuple, units = two_query_draw(h, op["amount"], op["now"])
                meter.charge(f"op{i}-two-query", units)
                meter.charge(f"op{i}-apply", 3)     # holding+balance+journal
                assert staged.draw(op["sender"], op["owner"], op["hid"],
                                   op["amount"], op["now"]) == "DRAWN"
            elif kind == "expire":
                h = staged.holdings[(op["owner"], op["hid"])]
                # expiry tuple is forced: refund is principal-drawn, wake
                # none; enumerate refund candidates to exclude a second
                left = h.principal - h.drawn_total
                units = 0
                matches = 0
                for cand in range(0, h.principal + 2):
                    units += 1
                    if cand == left:
                        matches += 1
                assert matches == 1
                meter.charge(f"op{i}-two-query", units)
                meter.charge(f"op{i}-apply", 3)
                assert staged.expire(op["owner"], op["hid"],
                                     op["now"]) == "REFUNDED"
            else:                                    # pragma: no cover
                raise AssertionError(kind)
        meter.charge("commit", 1 + len(block["ops"]))  # block row+journal
    except NoVerdict:
        return "NO_VERDICT", meter
    staged.journal.append(["block", bh])
    parent.balances = staged.balances
    parent.holdings = staged.holdings
    parent.journal = staged.journal
    parent.fees_collected = staged.fees_collected
    return "COMMITTED", meter


def _signed_op(sk, **fields):
    op = dict(fields)
    op["pk"] = pubkey_hex(sk)
    op["sig"] = _sign(sk, fields)
    return op


def _parent():
    n = Node(balances={"alice": 30_000, "bob": 0, "carol": 0,
                       "mallory": 5_000})
    h1 = Holding("alice", 1, "bob", principal=6_000, draw_cap=700,
                 start=1_000, expiry=1_000 + 4 * PERIOD, reserve=50)
    h2 = Holding("alice", 2, "carol", principal=3_001, draw_cap=501,
                 start=1_000, expiry=1_000 + 2 * PERIOD, reserve=30)
    assert n.install("alice", h1) == "INSTALLED"
    assert n.install("alice", h2) == "INSTALLED"
    assert n.draw("bob", "alice", 1, 700, 1_000) == "DRAWN"
    return n


def _block(parent, reverse=False):
    ops = [
        _signed_op(SK_MALLORY, kind="transfer", frm="mallory",
                   to="carol", amount=7),
        _signed_op(SK_BOB, kind="draw", sender="bob", owner="alice",
                   hid=1, amount=651, now=1_000 + PERIOD),
        # anyone may trigger expiry; bob signs the trigger, alice is paid
        _signed_op(SK_BOB, kind="expire", owner="alice", hid=2,
                   now=1_000 + 2 * PERIOD),
    ]
    if reverse:
        ops = ops[::-1]
    return make_block(parent, ops)


def test_exact_budget_commits_one_below_no_verdict():
    parent = _parent()
    block = _block(parent)
    parent_hash = parent.state_hash()
    parent_journal = copy.deepcopy(parent.journal)
    parent_balances = dict(parent.balances)

    # dry run on a copy counts the exact total for this block+parent
    probe = copy.deepcopy(parent)
    result, meter = apply_block(probe, block, budget=10 ** 9)
    assert result == "COMMITTED"
    total = meter.used
    stages = list(meter.stages)
    assert total > 0 and len(stages) >= 8

    # one unit below: no verdict, parent byte-identical, nothing partial
    result, m_below = apply_block(parent, block, budget=total - 1)
    assert result == "NO_VERDICT"
    assert parent.state_hash() == parent_hash
    assert parent.journal == parent_journal
    assert parent.balances == parent_balances
    assert parent.holdings[("alice", 2)].refunded == 0

    # split budgets never add up to a verdict across attempts
    result, _ = apply_block(parent, block, budget=total - 1)
    assert result == "NO_VERDICT"
    assert parent.state_hash() == parent_hash

    # budget for only the first op: still nothing publishes
    prefix = sum(u for name, u in stages
                 if not name.startswith(("op1", "op2", "commit")))
    result, _ = apply_block(parent, block, budget=prefix)
    assert result == "NO_VERDICT"
    assert parent.balances == parent_balances     # transfer not visible

    # exact budget: commits once, every leg settles
    t0 = time.perf_counter()
    result, m_exact = apply_block(parent, block, budget=total)
    dt_ms = (time.perf_counter() - t0) * 1000
    assert result == "COMMITTED" and m_exact.used == total
    assert m_exact.stages == stages               # deterministic debit order
    h1, h2 = parent.holdings[("alice", 1)], parent.holdings[("alice", 2)]
    assert (h1.drawn_total, h1.fees_paid) == (700 + 651, 2 * FEE)
    assert h2.refunded == 3_001 and h2.status == "closed"
    assert parent.balances["bob"] == 700 + 651
    assert parent.balances["carol"] == 7
    assert parent.balances["mallory"] == 5_000 - 7

    # replay of the same signed block: no second settlement
    after = parent.state_hash()
    result, _ = apply_block(parent, block, budget=total)
    assert result == "ALREADY_APPLIED"
    assert parent.state_hash() == after
    assert parent.holdings[("alice", 2)].refunded == 3_001

    # one above exact also commits, exactly one unit left over
    parent2 = _parent()
    result, m_over = apply_block(parent2, _block(parent2), budget=total + 1)
    assert result == "COMMITTED" and m_over.used == total
    assert parent2.state_hash() == parent.state_hash()
    emit(f"BUDGET-B01 exact={total} units stages={len(stages)} "
         f"below={total - 1} NO_VERDICT parent-hash/journal/balances "
         f"identical; retry exact commits once draw=651 refund=3001 "
         f"transfer=7; replay ALREADY_APPLIED; wall={dt_ms:.1f}ms "
         f"(prototype host loop, counted units not engine units)")


def test_two_query_uniqueness_both_directions():
    parent = _parent()
    h = parent.holdings[("alice", 1)]
    fwd, units_fwd = two_query_draw(h, 651, 1_000 + PERIOD)
    rev, units_rev = two_query_draw(h, 651, 1_000 + PERIOD, reverse=True)
    assert fwd == rev == (651, 1_000 + 2 * PERIOD)
    # odd amounts and cap edge: same unique wake, counted both ways
    for amount in (1, 249, 699, 700):
        a, _ = two_query_draw(h, amount, 1_000 + PERIOD)
        b, _ = two_query_draw(h, amount, 1_000 + PERIOD, reverse=True)
        assert a == b == (amount, 1_000 + 2 * PERIOD)
    emit(f"BUDGET-B01 two-query tuple=(651,next-period-wake) unique fwd "
         f"units={units_fwd} rev units={units_rev}; amounts 1/249/699/700 "
         f"same unique tuple both enumeration orders")


def test_tamper_wrong_parent_reversed_ops():
    parent = _parent()
    parent_hash = parent.state_hash()
    block = _block(parent)

    tampered = copy.deepcopy(block)
    tampered["ops"][1]["amount"] = 700            # after signing
    result, _ = apply_block(parent, tampered, budget=10 ** 9)
    assert result in ("REJECT_SIG", "REJECT_OP_SIG")
    assert parent.state_hash() == parent_hash

    wrong_parent = _block(_parent())              # same content, then move on
    assert parent.draw("bob", "alice", 1, 651, 1_000 + PERIOD) == "DRAWN"
    result, _ = apply_block(parent, wrong_parent, budget=10 ** 9)
    assert result == "REJECT_PARENT"

    # reversed op order is a different signed block with its own exact
    # total; it settles the same legs and obeys the same boundary
    parent_r = _parent()
    block_r = _block(parent_r, reverse=True)
    probe = copy.deepcopy(parent_r)
    result, meter_r = apply_block(probe, block_r, budget=10 ** 9)
    assert result == "COMMITTED"
    result, _ = apply_block(parent_r, block_r, budget=meter_r.used - 1)
    assert result == "NO_VERDICT"
    assert parent_r.holdings[("alice", 2)].refunded == 0
    result, _ = apply_block(parent_r, block_r, budget=meter_r.used)
    assert result == "COMMITTED"
    assert parent_r.balances["bob"] == 700 + 651
    assert parent_r.holdings[("alice", 2)].refunded == 3_001
    emit(f"BUDGET-B01 tamper rejected no-state-change; wrong-parent "
         f"rejected; reversed-ops exact={meter_r.used} same boundary, "
         f"same settled legs")


def test_budget_boundary_scale():
    # 100 holdings expiring in one signed block: exact commits all,
    # one below commits none
    def build():
        n = Node(balances={f"o{i:03d}": 2_000 for i in range(100)})
        n.balances["bob"] = 0
        for i in range(100):
            h = Holding(f"o{i:03d}", 1, "bob", principal=1_001,
                        draw_cap=400, start=0, expiry=2 * PERIOD, reserve=30)
            assert n.install(f"o{i:03d}", h) == "INSTALLED"
        ops = [_signed_op(SK_BOB, kind="expire", owner=f"o{i:03d}", hid=1,
                          now=2 * PERIOD) for i in range(100)]
        return n, make_block(n, ops, height=7)

    parent, block = build()
    probe = copy.deepcopy(parent)
    result, meter = apply_block(probe, block, budget=10 ** 9)
    assert result == "COMMITTED"
    total = meter.used
    parent_hash = parent.state_hash()
    result, _ = apply_block(parent, block, budget=total - 1)
    assert result == "NO_VERDICT"
    assert parent.state_hash() == parent_hash
    assert all(parent.holdings[(f"o{i:03d}", 1)].refunded == 0
               for i in range(100))
    t0 = time.perf_counter()
    result, m = apply_block(parent, block, budget=total)
    dt = time.perf_counter() - t0
    assert result == "COMMITTED" and m.used == total
    assert all(parent.holdings[(f"o{i:03d}", 1)].refunded == 1_001
               for i in range(100))
    emit(f"BUDGET-B01 scale 100 expiries one block exact={total} units; "
         f"one-below none refunded, exact all 100 refunded 1001 each; "
         f"wall={dt*1000:.0f}ms (prototype host loop)")
