"""Stage C, gap 2 (Bounty 01, design #34): the basis-point
rounding lemma, measured on the real Tau engine.

The 1 Dec counternote named the gap plainly: "rounding in
basis points has no engine lemma here". The design's share
arithmetic is the shipped templates' form -- a proportional leg
((i1 * p) / 100) in bv[24], Tau integer division -- extended to
basis points: ((i1 * B) / 10000) for a share of B basis points.
This file states the claim and measures it.

THE CLAIM. For an amount a >= 0 and a share B in [0, 10000]
basis points, the clause's leg output equals the exact floor

    engine(a, B) == floor(a * B / 10000),

equivalently the error against exact rational arithmetic is
the discarded fraction: 0 <= a*B/10000 - engine(a, B) < 1.
The claim is stated for the domain where the bv[24] product
does not wrap: a * B < 2^24 = 16,777,216. Outside that domain
the product is computed modulo 2^24 before the division, and
the claim is expected to FAIL -- the sweep measures the first
counterexample per B instead of assuming the boundary.

METHOD. One clause per B, its text the template form with B as
the clause constant, registered through the production offer
lifecycle (the Stage A Part 1 screens) and seeded into the real
interpreter exactly as in Stage B; then the registered clause
is stepped directly over the amount grid with the production
evaluation map (payout_values, trigger kind 2), the same direct
stepping Stage B used to read the o37 verdict back. Every leg
output is the interpreter's own.

GRID, per B in {1, 25, 100, 250, 1000, 2500, 5000, 7500, 9999,
10000}: amounts exhaustive 0..2000; strided 2001..10000 (step
499, plus 9999 and 10000); and the overflow edge -- the first
amount whose product reaches 2^24, plus/minus two. The signed
ceilings of the design cap a single execution at 10,000, so the
grid covers the whole admissible amount range, exhaustively
where amounts are small and at every product boundary.

The test asserts the claim on the no-wrap domain (any mismatch
there fails the test and prints the counterexample) and prints
the measured summary per B: evaluations run, mismatches on the
no-wrap domain, the maximum error against exact rational
arithmetic and where it occurs, and the first wrap
counterexample (amount, engine output, exact floor, error).
"""
import hashlib
import itertools
import os
from datetime import datetime, timezone
from fractions import Fraction

import pytest
from py_ecc.bls import G2Basic

import tau_manager
from consensus.payouts import PAYOUT_STREAM_INDEX, PayoutTerms, payout_values
from consensus.rule_offers import (
    RuleOffer,
    RuleOfferDecision,
    RuleOfferLifecycleManager,
    canonicalize_clause_v1,
    normalize_offer_rule_text,
)

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GENESIS_TAU = os.path.join(REPO_ROOT, "genesis.tau")
TRANSFER_RULE = os.path.join(REPO_ROOT, "rules", "04_handle_valid_transfer.tau")

BV24 = 1 << 24
MAX_AMOUNT = 10_000  # the design's signed per-execution ceiling


def _native_available():
    try:
        import tau_native

        tau_native.load_tau_module()
        return True
    except Exception:
        return False


native_only = pytest.mark.skipif(
    not _native_available(), reason="native tau module not built"
)


@pytest.fixture(autouse=True)
def live_tau():
    """Real engine behind tau_manager; identical seeding to
    tests/test_stage_b_composition.py."""
    if not _native_available():
        yield None
        return
    import json

    import chain_state
    import tau_native

    iface = tau_native.TauInterface(GENESIS_TAU)
    old_iface = tau_manager.tau_direct_interface
    old_mode = tau_manager.tau_test_mode
    tau_manager.tau_direct_interface = iface
    tau_manager.tau_test_mode = False
    tau_manager.tau_ready.set()
    prev_rules_state = chain_state.get_application_rules_state()
    chain_state.save_application_rules_state("")
    with open(TRANSFER_RULE) as fh:
        tau_manager.communicate_with_tau(
            rule_text=fh.read(), target_output_stream_index=0,
            apply_rules_update=False, source="seed-transfer-rule",
        )
    with open(os.path.join(REPO_ROOT, "data", "genesis.json")) as fh:
        consensus_rules = json.load(fh)["consensus_rules"]
    tau_manager.communicate_with_tau(
        rule_text=chain_state._preprocess_tau_spec_text(consensus_rules),
        target_output_stream_index=0,
        apply_rules_update=False, source="seed-genesis-consensus",
    )
    yield iface
    tau_manager.tau_direct_interface = old_iface
    tau_manager.tau_test_mode = old_mode
    tau_manager.tau_ready.clear()
    chain_state.save_application_rules_state(prev_rules_state)


def _ts(year, month, day, hour=0):
    return int(datetime(year, month, day, hour, tzinfo=timezone.utc).timestamp())


def _key(seed: int):
    return seed, G2Basic.SkToPk(seed).hex()


SK_ALICE, ALICE = _key(11111)
SK_BOB, BOB = _key(44444)
SK_CAROL, CAROL = _key(55555)

EVAL_TS = _ts(2026, 12, 4, 12)


def _bps_clause(bps: int) -> str:
    return (
        "always ("
        " (i30[t]:bv[16] = { #x0002 }:bv[16]"
        " -> (o20[t]:bv[24] = { #x000001 }:bv[24]"
        f" && o21[t]:bv[24] = ((i1[t]:bv[24] * {{ #x{bps:06x} }}:bv[24])"
        " / { #x002710 }:bv[24])"
        " && o22[t]:bv[24] = { #x000000 }:bv[24]"
        " && o37[t]:bv[24] = { #x000001 }:bv[24]))"
        " && (i30[t]:bv[16] = { #x0001 }:bv[16]"
        " -> (o20[t]:bv[24] = { #x000000 }:bv[24]"
        " && o37[t]:bv[24] = { #x000001 }:bv[24]))"
        " && (i30[t]:bv[16] = { #x0003 }:bv[16]"
        " -> (o20[t]:bv[24] = { #x000000 }:bv[24]"
        " && o37[t]:bv[24] = { #x000001 }:bv[24]))"
        " )."
    )


def _register_and_seed(clause: str):
    """The production screens half of Stage B's registration,
    on a bare lifecycle manager, then the canonical text seeded
    into the interpreter."""
    body, target = normalize_offer_rule_text(clause)
    assert target == PAYOUT_STREAM_INDEX
    manager = RuleOfferLifecycleManager()
    offer = RuleOffer(
        offerer_pubkey=BOB,
        recipient_pubkey=ALICE,
        rule_text=clause,
        expire_at_height=5000,
    )
    ok, reason = manager.can_admit_offer(offer, 20)
    assert ok, reason
    assert manager.submit_offer(offer)
    decision = RuleOfferDecision(
        offer_id=offer.offer_id,
        actor_pubkey=ALICE,
        accept=True,
        rule_text=clause,
    )
    ok, reason = manager.can_admit_decision(decision)
    assert ok, reason
    assert manager.submit_decision(decision) == PAYOUT_STREAM_INDEX
    tau_manager.communicate_with_tau(
        rule_text=canonicalize_clause_v1(clause),
        target_output_stream_index=0,
        apply_rules_update=True, source="stage-c-bps-clause",
    )


def _amount_grid(bps: int):
    amounts = list(range(0, 2001))
    amounts += list(range(2001, MAX_AMOUNT + 1, 499))
    amounts += [9999, MAX_AMOUNT]
    edge = -(-BV24 // bps) if bps else None  # first a with a*bps >= 2^24
    if edge is not None:
        amounts += [a for a in range(edge - 2, edge + 3)
                    if 0 <= a <= MAX_AMOUNT]
    return sorted(set(amounts)), edge


BPS_GRID = [1, 25, 100, 250, 1000, 2500, 5000, 7500, 9999, 10000]


@native_only
@pytest.mark.parametrize("bps", BPS_GRID)
def test_bps_rounding_lemma_native(bps):
    import tau_session

    clause = _bps_clause(bps)
    _register_and_seed(clause)
    terms = PayoutTerms(
        owner=ALICE, max_per_execution=10000, max_per_period=10000,
        recipients=(ALICE, CAROL), period_kind=1,
        anchor_ts=_ts(2026, 11, 25), sequence_number=0,
        due=False, on_arrival=True)
    session = tau_session.InProcessSession(manager=tau_manager)

    amounts, edge = _amount_grid(bps)
    n_eval = 0
    nowrap_checked = 0
    nowrap_mismatch = []
    max_err = Fraction(0)
    max_err_at = None
    first_wrap_counterexample = None
    wrap_checked = 0
    for a in amounts:
        out = session.evaluate(
            payout_values(
                {2: "0", 5: str(EVAL_TS), 26: "0"},
                terms, executor=CAROL, gross=a, trigger_kind=2,
                period_index=0, settled_in_period=0, firings=0,
                total_paid=0),
            multi=True, apply_rules_update=False)
        n_eval += 1
        assert out.get(20) == "1", (bps, a, out)
        engine = int(out[21])
        exact = Fraction(a * bps, 10000)
        floor_exact = (a * bps) // 10000
        if a * bps < BV24:
            nowrap_checked += 1
            if engine != floor_exact:
                nowrap_mismatch.append((a, engine, floor_exact))
            err = exact - engine
            if err > max_err:
                max_err = err
                max_err_at = a
        else:
            wrap_checked += 1
            if engine != floor_exact and first_wrap_counterexample is None:
                first_wrap_counterexample = (
                    a, engine, floor_exact, exact - engine)
    print(
        f"BPS {bps}: evaluations={n_eval} nowrap_checked={nowrap_checked} "
        f"nowrap_mismatches={len(nowrap_mismatch)} "
        f"max_err_nowrap={float(max_err):.6f} at amount={max_err_at} "
        f"wrap_edge_amount={edge} wrap_checked={wrap_checked} "
        f"first_wrap_counterexample={first_wrap_counterexample}")
    assert not nowrap_mismatch, (bps, nowrap_mismatch[:5])
    assert max_err < 1
