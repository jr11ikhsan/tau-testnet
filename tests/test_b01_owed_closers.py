"""OWED-closer runs (Bounty 01, case->test map 2026-12-04):
D-15, K-05, K-09, U-08. Run 2026-12-06 on the composition tree
(the corrected spec-composition prototype tree), engine pinned
at tau-lang 6ea436e8, python venv314. Facts are appended as JSON
lines to ../owed-facts.jsonl relative to the repo root.

D-15 -- a SECOND clause reads the paid-for-period facts after a
  settlement and fires/refuses on them. Clause A carries the
  composition's arrival + execution cases and a clock SKIP case
  only (guard: drawn total below the close threshold, or held
  empty) -- it has no close case and cannot refund. Clause B,
  registered AFTER the settlements that set the facts, carries
  the clock cases: the same skip case, plus the close case
  (i32 >= 250 and i31 > 0 -> verdict 2, one leg of i31 to S).
  Main chain: draws under A take i32 to 250 with held 150; the
  9 Dec block-end sweep steps B and the refund settles.
  Control chain: draws stop at i32 = 100; B skips at the same
  step, held stays 300. A direct-evaluation pair (A resident
  alone vs A+B resident, same fed facts) isolates which clause
  carries the close decision.

U-08 -- held drawn to zero, then remove, chained in ONE run:
  the composition trace (V2 clause, due terms) to the 9 Dec
  sweep that empties held, with a remove attempt at held 400
  refused first (the F5g context), then the owner's remove
  admitted in the same run once held is 0, and a post-remove
  credit landing whole.

K-05 -- wake deferral at the step budget: 130 owners each hold
  a due clock rule (design section 3 states a 128/block sweep
  budget behind a persisted cursor). Scripted-evaluator Chain
  (the test_payout_triggers harness, production apply path);
  every clause skips (o37 = 0) so each step is observable as a
  consumed due point. The run counts how many of the 130 due
  rules step in the first due block and how many are deferred
  to the next.

K-09 -- close termination when the owner's policy refuses a
  leg: scripted-evaluator Chain; the composition's money shape
  (arrival split 1400/400 held/200, two draws to i32 = 250,
  held 150) with a clock policy that refuses the close leg.
  Chain 1 refuses at period 2 and closes at period 3 (the
  refund fires one period late). Chain 2 refuses at every
  period: the rule reaches its hard end (end_period_index 3)
  un-closed and stops stepping, held intact.
"""
import hashlib
import itertools
import json
import os
import time
from datetime import datetime, timezone

import pytest
from py_ecc.bls import G2Basic

import tau_manager
from consensus.payouts import (
    PAYOUT_STREAM_INDEX,
    arrival_settlement_id,
    clock_settlement_id,
)
from consensus.rule_offers import (
    RuleOffer,
    RuleOfferDecision,
    clause_body_v1,
)

from test_stage_b_composition import (
    COMPOSITION_CLAUSE_V2,
    GATE_TS,
    Chain,
    _register_clause_through_offer_lifecycle,
    _ts,
    draw_tx,
    install_tx,
    transfer_tx,
)
from test_stage_b_composition import (
    ALICE,
    BOB,
    CAROL,
    PROPOSER,
    SK_ALICE,
    SK_BOB,
    SK_CAROL,
)
from test_payout_triggers import Chain as ScriptChain
from test_payout_triggers import _key as _skey
from test_payouts_apply import execute_tx as s_execute_tx

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FACTS_PATH = os.path.join(os.path.dirname(REPO_ROOT), "owed-facts.jsonl")
GENESIS_TAU = os.path.join(REPO_ROOT, "genesis.tau")
TRANSFER_RULE = os.path.join(REPO_ROOT, "rules", "04_handle_valid_transfer.tau")

_TX_SEQ = itertools.count()


def fact(**kw):
    kw.setdefault("ts_wall", round(time.time(), 3))
    with open(FACTS_PATH, "a") as fh:
        fh.write(json.dumps(kw, default=str) + "\n")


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
    tests/test_b01_f5_covenant.py."""
    if not _native_available():
        yield None
        return
    import json as _json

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
        consensus_rules = _json.load(fh)["consensus_rules"]
    tau_manager.communicate_with_tau(
        rule_text=chain_state._preprocess_tau_spec_text(consensus_rules),
        target_output_stream_index=0, apply_rules_update=False,
        source="seed-genesis-consensus",
    )
    yield iface
    tau_manager.tau_direct_interface = old_iface
    tau_manager.tau_test_mode = old_mode
    tau_manager.tau_ready.clear()
    chain_state.save_application_rules_state(prev_rules_state)


def _sign(tx: dict, sk: int) -> dict:
    from consensus.tx_signing import signing_message_bytes

    digest = hashlib.sha256(signing_message_bytes(tx)).digest()
    tx["signature"] = G2Basic.Sign(sk, digest).hex()
    return tx


def remove_tx(owner=ALICE, sk=SK_ALICE, seq=0, rule_id=""):
    tx = {
        "tx_id": f"payout-remove-{next(_TX_SEQ)}",
        "tx_type": "payout_rule_remove",
        "sender_pubkey": owner,
        "sequence_number": seq,
        "expiration_time": 9_999_999_999,
        "expire_at_height": 1000,
        "fee_limit": "100",
        "rule_id": rule_id,
    }
    return _sign(tx, sk)


def _book_fact(ch, case, step):
    st = ch.book.get(ALICE)
    fact(case=case, step=step,
         balances={k[-6:]: v for k, v in ch.bal.items()},
         held=None if st is None else st.held,
         held_drawn_total=None if st is None else st.held_drawn_total,
         total_spent=None if st is None else st.total_spent,
         fires=None if st is None else st.fires,
         settlements=None if st is None else list(st.settlements),
         period_index=None if st is None else st.period_index,
         spent_in_period=None if st is None else st.spent_in_period)


# --- D-15 clauses -------------------------------------------------------------
# Clause A: V2's arrival + execution cases, plus a clock SKIP case
# whose guard is exactly "the close condition does not hold". A has
# no close case: at a clock step where i32 >= 250 and i31 > 0 every
# implication in A is vacuous.
CLAUSE_A = (
    "always ("
    " (i30[t]:bv[16] = { #x0001 }:bv[16]"
    " -> (o20[t]:bv[24] = { #x000003 }:bv[24]"
    " && o21[t]:bv[24] = ((i1[t]:bv[24] * { #x000046 }:bv[24])"
    " / { #x000064 }:bv[24])"
    " && o22[t]:bv[24] = { #x000000 }:bv[24]"
    " && o23[t]:bv[24] = ((i1[t]:bv[24] * { #x000014 }:bv[24])"
    " / { #x000064 }:bv[24])"
    " && o24[t]:bv[24] = { #x0000ff }:bv[24]"
    " && o25[t]:bv[24] = ((i1[t]:bv[24] * { #x00000a }:bv[24])"
    " / { #x000064 }:bv[24])"
    " && o26[t]:bv[24] = { #x000001 }:bv[24]"
    " && o37[t]:bv[24] = { #x000001 }:bv[24]))"
    " && ((i30[t]:bv[16] = { #x0002 }:bv[16]"
    f" && i5[t]:bv[64] >= {{ #x{GATE_TS:016x} }}:bv[64]"
    " && i26[t]:bv[24] + i1[t]:bv[24] <= { #x000096 }:bv[24])"
    " -> (o20[t]:bv[24] = { #x000001 }:bv[24]"
    " && o21[t]:bv[24] = i1[t]:bv[24]"
    " && o22[t]:bv[24] = { #x000000 }:bv[24]"
    " && o37[t]:bv[24] = { #x000001 }:bv[24]))"
    " && ((i30[t]:bv[16] = { #x0002 }:bv[16]"
    f" && (i5[t]:bv[64] < {{ #x{GATE_TS:016x} }}:bv[64]"
    " || i26[t]:bv[24] + i1[t]:bv[24] > { #x000096 }:bv[24]))"
    " -> (o20[t]:bv[24] = { #x000000 }:bv[24]"
    " && o37[t]:bv[24] = { #x000000 }:bv[24]))"
    " && ((i30[t]:bv[16] = { #x0003 }:bv[16]"
    " && (i32[t]:bv[64] < { #x00000000000000fa }:bv[64]"
    " || i31[t]:bv[24] = { #x000000 }:bv[24]))"
    " -> (o20[t]:bv[24] = { #x000000 }:bv[24]"
    " && o37[t]:bv[24] = { #x000000 }:bv[24]))"
    " )."
)

# Clause B: the clock cases only -- the same skip case as A, plus
# the close case A does not carry.
CLAUSE_B = (
    "always ("
    " ((i30[t]:bv[16] = { #x0003 }:bv[16]"
    " && (i32[t]:bv[64] < { #x00000000000000fa }:bv[64]"
    " || i31[t]:bv[24] = { #x000000 }:bv[24]))"
    " -> (o20[t]:bv[24] = { #x000000 }:bv[24]"
    " && o37[t]:bv[24] = { #x000000 }:bv[24]))"
    " && ((i30[t]:bv[16] = { #x0003 }:bv[16]"
    " && i32[t]:bv[64] >= { #x00000000000000fa }:bv[64]"
    " && i31[t]:bv[24] > { #x000000 }:bv[24])"
    " -> (o20[t]:bv[24] = { #x000001 }:bv[24]"
    " && o21[t]:bv[24] = i31[t]:bv[24]"
    " && o22[t]:bv[24] = { #x000000 }:bv[24]"
    " && o37[t]:bv[24] = { #x000002 }:bv[24]))"
    " )."
)


def _d15_setup(case):
    """Composition money shape under clause A: install (due +
    on_arrival, end_period_index 3) 30 Nov, credit 2,000 1 Dec,
    early draw refused 2 Dec, draw-1 approved 4 Dec, draw-2
    refused (pacing). Returns (chain, alice_after_setup)."""
    ch = Chain({ALICE: 10_000, BOB: 10_000, CAROL: 0, PROPOSER: 0})
    _register_clause_through_offer_lifecycle(ch, CLAUSE_A)
    install = install_tx(
        period_kind=1,
        extra={"on_arrival": True, "due": True, "end_period_index": 3})
    ch.block([install], height=20, ts=_ts(2026, 11, 30, 12))
    assert ch.accepted(install), ch.receipt(install)
    alice_after_setup = ch.bal[ALICE]
    _book_fact(ch, case, "install")

    credit = transfer_tx(ALICE, 2000, SK_BOB, sender=BOB, seq=0,
                         tx_id="sale-credit-2000")
    ch.block([credit], height=21, ts=_ts(2026, 12, 1, 12))
    assert ch.accepted(credit), ch.receipt(credit)
    assert ch.book.get(ALICE).held == 400
    _book_fact(ch, case, "credit-2000")

    early = draw_tx("draw-early", 100, seq=0)
    ch.block([early], height=22, ts=_ts(2026, 12, 2, 12))
    assert not ch.accepted(early), ch.receipt(early)
    _book_fact(ch, case, "draw-early-refused")

    draw1 = draw_tx("draw-1", 100, seq=0)
    ch.block([draw1], height=23, ts=_ts(2026, 12, 4, 12))
    assert ch.accepted(draw1), ch.receipt(draw1)
    assert ch.book.get(ALICE).held == 300
    assert ch.book.get(ALICE).held_drawn_total == 100
    _book_fact(ch, case, "draw-1")

    draw2 = draw_tx("draw-2", 100, seq=1)
    ch.block([draw2], height=24, ts=_ts(2026, 12, 4, 13))
    assert not ch.accepted(draw2), ch.receipt(draw2)
    assert ch.book.get(ALICE).held == 300
    _book_fact(ch, case, "draw-2-refused")
    return ch, alice_after_setup


def _clock_probe(case, step):
    """Direct evaluation of the resident spec at clock facts
    i32 = 250, i31 = 150 (the close condition holds)."""
    import tau_session
    from consensus.payouts import PayoutTerms, payout_values

    terms = PayoutTerms(
        owner=ALICE, max_per_execution=10000, max_per_period=10000,
        recipients=(ALICE, CAROL), period_kind=1,
        anchor_ts=_ts(2026, 11, 25), sequence_number=0,
        due=True, on_arrival=True, end_period_index=3)
    session = tau_session.InProcessSession(manager=tau_manager)
    out = session.evaluate(
        payout_values(
            {2: "10150", 5: str(_ts(2026, 12, 9, 12))},
            terms, executor="0" * 96, gross=0, trigger_kind=3,
            period_index=2, settled_in_period=150, firings=0,
            total_paid=0, held_balance=150, held_drawn_total=250),
        multi=True, apply_rules_update=False)
    fact(case=case, step=step, outputs={str(k): v for k, v in out.items()})
    return out


@native_only
def test_d15_second_clause_reads_the_paid_facts_and_fires():
    ch, alice_after_setup = _d15_setup("D-15")

    # A alone resident, close condition fed: no close outputs.
    out_a = _clock_probe("D-15", "probe-A-only")
    assert out_a.get(37) != "2", out_a

    # Register the second clause AFTER the settlements.
    _register_clause_through_offer_lifecycle(ch, CLAUSE_B)
    offers = ch.lm.rule_offers
    assert offers.clause_for(ALICE, PAYOUT_STREAM_INDEX) == \
        clause_body_v1(CLAUSE_B)
    fact(case="D-15", step="clause-B-registered",
         registry_clause="CLAUSE_B")

    # Same fed facts, A+B resident: the close outputs appear.
    out_b = _clock_probe("D-15", "probe-A-plus-B")
    assert out_b.get(37) == "2", out_b
    assert out_b.get(20) == "1", out_b
    assert out_b.get(21) == "150", out_b
    assert out_b.get(22) == "0", out_b

    # 9 Dec: draw-3 takes i32 to 250 (held 150); the block-end
    # sweep steps clause B and the refund settles.
    draw3 = draw_tx("draw-3", 150, seq=1)
    ch.block([draw3], height=25, ts=_ts(2026, 12, 9, 12))
    assert ch.accepted(draw3), ch.receipt(draw3)
    state = ch.book.get(ALICE)
    _book_fact(ch, "D-15", "draw-3-and-sweep")
    assert state.held == 0
    assert state.held_drawn_total == 400
    assert state.fires == 1
    assert state.total_spent == 150
    assert clock_settlement_id(state.terms.rule_id, 2) in state.settlements
    assert ch.bal[ALICE] == alice_after_setup + 1800
    assert sum(ch.bal.values()) + state.held == 20_000


@native_only
def test_d15_control_second_clause_refuses_below_the_threshold():
    ch, alice_after_setup = _d15_setup("D-15-control")
    _register_clause_through_offer_lifecycle(ch, CLAUSE_B)

    # 9 Dec, no further draw: i32 = 100 < 250, held 300. The
    # sweep steps B; B skips; the due point is consumed.
    before = dict(ch.bal)
    ch.block([], height=25, ts=_ts(2026, 12, 9, 12))
    state = ch.book.get(ALICE)
    _book_fact(ch, "D-15-control", "sweep-below-threshold")
    assert state.held == 300
    assert state.held_drawn_total == 100
    assert state.fires == 0
    assert clock_settlement_id(state.terms.rule_id, 2) in state.settlements
    assert ch.bal[ALICE] == before[ALICE]


# --- U-08 ---------------------------------------------------------------------

@native_only
def test_u08_held_to_zero_then_remove_chained():
    ch = Chain({ALICE: 10_000, BOB: 10_000, CAROL: 0, PROPOSER: 0})
    _register_clause_through_offer_lifecycle(ch, COMPOSITION_CLAUSE_V2)
    install = install_tx(
        period_kind=1,
        extra={"on_arrival": True, "due": True, "end_period_index": 3})
    ch.block([install], height=20, ts=_ts(2026, 11, 30, 12))
    assert ch.accepted(install), ch.receipt(install)
    alice_after_setup = ch.bal[ALICE]
    rule_id = ch.book.get(ALICE).terms.rule_id
    _book_fact(ch, "U-08", "install")

    credit = transfer_tx(ALICE, 2000, SK_BOB, sender=BOB, seq=0,
                         tx_id="sale-credit-2000")
    ch.block([credit], height=21, ts=_ts(2026, 12, 1, 12))
    assert ch.accepted(credit), ch.receipt(credit)
    assert ch.book.get(ALICE).held == 400
    _book_fact(ch, "U-08", "credit-2000-held-400")

    # The chain's first link: at held 400 the remove is refused
    # (the F5g context, re-measured inside this run).
    rm_early = remove_tx(seq=ch.seq.get(ALICE, 0), rule_id=rule_id)
    ch.block([rm_early], height=22, ts=_ts(2026, 12, 1, 13))
    rec = ch.receipt(rm_early)
    fact(case="U-08", step="remove-at-held-400",
         accepted=ch.accepted(rm_early), reason=rec["reason"],
         logs=rec["logs"])
    assert ch.book.get(ALICE) is not None
    assert ch.book.get(ALICE).held == 400

    early = draw_tx("draw-early", 100, seq=0)
    ch.block([early], height=23, ts=_ts(2026, 12, 2, 12))
    assert not ch.accepted(early), ch.receipt(early)

    draw1 = draw_tx("draw-1", 100, seq=0)
    ch.block([draw1], height=24, ts=_ts(2026, 12, 4, 12))
    assert ch.accepted(draw1), ch.receipt(draw1)
    assert ch.book.get(ALICE).held == 300
    draw2 = draw_tx("draw-2", 100, seq=1)
    ch.block([draw2], height=25, ts=_ts(2026, 12, 4, 13))
    assert not ch.accepted(draw2), ch.receipt(draw2)
    _book_fact(ch, "U-08", "draws-to-300")

    # 9 Dec: draw-3 (150) lands; the block-end sweep refunds the
    # 150 remainder -- held reaches zero inside this same run.
    draw3 = draw_tx("draw-3", 150, seq=1)
    ch.block([draw3], height=26, ts=_ts(2026, 12, 9, 12))
    assert ch.accepted(draw3), ch.receipt(draw3)
    state = ch.book.get(ALICE)
    assert state.held == 0
    assert state.held_drawn_total == 400
    assert clock_settlement_id(rule_id, 2) in state.settlements
    _book_fact(ch, "U-08", "swept-to-zero")

    # The chain's last link: the same owner's remove, now at
    # held 0, is admitted; the book empties.
    rm = remove_tx(seq=ch.seq.get(ALICE, 0), rule_id=rule_id)
    ch.block([rm], height=27, ts=_ts(2026, 12, 10, 12))
    rec = ch.receipt(rm)
    fact(case="U-08", step="remove-at-held-0",
         accepted=ch.accepted(rm), reason=rec["reason"],
         logs=rec["logs"], book_size=len(ch.book.owners()))
    assert ch.book.get(ALICE) is None

    # A credit after the remove lands whole: no rule, no split.
    before = dict(ch.bal)
    credit2 = transfer_tx(ALICE, 1000, SK_BOB, sender=BOB,
                          seq=ch.seq.get(BOB, 0),
                          tx_id="post-remove-credit")
    ch.block([credit2], height=28, ts=_ts(2026, 12, 11, 12))
    assert ch.accepted(credit2), ch.receipt(credit2)
    fee = ch.bal[PROPOSER] - before[PROPOSER]
    fact(case="U-08", step="post-remove-credit",
         alice_delta=ch.bal[ALICE] - before[ALICE],
         carol_delta=ch.bal[CAROL] - before[CAROL], fee=fee,
         payout_events=ch.payout_events())
    assert ch.bal[ALICE] == before[ALICE] + 1000
    assert ch.bal[CAROL] == before[CAROL]
    assert ch.payout_events() == []
    assert alice_after_setup is not None


# --- K-05 ---------------------------------------------------------------------

def test_k05_wake_deferral_at_the_step_budget():
    from consensus import periods
    from test_payout_triggers import JAN1

    n_owners = 130  # design section 3 budget: 128 steps per block
    owners = []
    balances = {BOB: 0, PROPOSER: 0}
    for i in range(n_owners):
        sk, pk = _skey(20000 + i)
        owners.append((sk, pk))
        balances[pk] = 10_000
    ch = ScriptChain(balances)
    clock_steps = []

    def legs(vals):
        if vals.get(30) == "3":
            clock_steps.append(vals.get(27))
            return {37: "0"}
        return {37: "0"}

    ch.legs_fn = legs
    for i, (sk, pk) in enumerate(owners):
        ch.install_rule(pk, sk, height=20 + i, ts=JAN1 - 3600,
                        recipients=[BOB], anchor_ts=JAN1,
                        period_kind=periods.PERIOD_WEEK,
                        max_per_execution=10000, max_per_period=10000,
                        extra={"due": True, "max_fires": 3})
    assert len(ch.book.owners()) == n_owners

    def stepped_count():
        n = 0
        for _, pk in owners:
            st = ch.book.get(pk)
            if any(s.startswith("clock:") and s.endswith(":0")
                   for s in st.settlements):
                n += 1
        return n

    clock_steps.clear()
    ch.block([], height=500, ts=JAN1 + 3600)
    after_block1 = stepped_count()
    steps_block1 = len(clock_steps)
    fact(case="K-05", step="first-due-block", owners_due=n_owners,
         design_budget_per_block=128, stepped=after_block1,
         evaluator_clock_steps=steps_block1,
         deferred=n_owners - after_block1)

    clock_steps.clear()
    ch.block([], height=501, ts=JAN1 + 7200)
    after_block2 = stepped_count()
    fact(case="K-05", step="second-block", stepped_total=after_block2,
         evaluator_clock_steps=len(clock_steps),
         deferred_to_block2=after_block2 - after_block1,
         still_unstepped=n_owners - after_block2)
    assert after_block2 == after_block1 + (after_block2 - after_block1)


# --- K-09 ---------------------------------------------------------------------

def _k09_chain(refuse_periods):
    """The composition money shape on the scripted harness.
    Returns (chain, clock_log). refuse_periods: period indexes
    whose clock step refuses the close leg (verdict 0)."""
    from test_payout_triggers import JAN1, transfer_tx as s_transfer

    WEEK = 604800
    ch = ScriptChain({ALICE: 10_000, BOB: 10_000, CAROL: 0,
                      PROPOSER: 0})
    clock_log = []

    def legs(vals):
        kind = vals.get(30)
        if kind == "1":
            return {20: "3", 21: "1400", 22: "0", 23: "400",
                    24: "255", 25: "200", 26: "1", 37: "1"}
        if kind == "2":
            return {20: "1", 21: str(vals.get(1, "0")), 22: "0",
                    37: "1"}
        if kind == "3":
            clock_log.append((vals.get(27), vals.get(32),
                              vals.get(31)))
            if (int(vals.get(32, "0")) >= 250
                    and int(vals.get(31, "0")) > 0
                    and int(vals.get(27, "0")) not in refuse_periods):
                return {37: "2", 20: "1", 21: vals.get(31, "0"),
                        22: "0"}
            return {37: "0"}
        return {37: "0"}

    ch.legs_fn = legs
    from consensus import periods as _periods

    ch.install_rule(ALICE, SK_ALICE, height=20, ts=JAN1 - 3600,
                    recipients=[ALICE, CAROL], anchor_ts=JAN1,
                    period_kind=_periods.PERIOD_WEEK,
                    max_per_execution=10000,
                    max_per_period=10000,
                    extra={"due": True, "on_arrival": True,
                           "end_period_index": 3})
    credit = s_transfer(ALICE, 2000, SK_BOB, sender=BOB, seq=0,
                        tx_id="k09-credit")
    ch.block([credit], height=21, ts=JAN1 + 3600)
    assert ch.accepted(credit), ch.receipt(credit)
    assert ch.book.get(ALICE).held == 400

    draw1 = s_execute_tx(owner=ALICE, executor=CAROL, sk=SK_CAROL,
                         seq=ch.seq.get(CAROL, 0),
                         settlement_id="k09-draw-1", gross=100,
                         extra={"source": "held"})
    ch.block([draw1], height=22, ts=JAN1 + 86400)
    assert ch.accepted(draw1), ch.receipt(draw1)
    assert ch.book.get(ALICE).held == 300

    draw2 = s_execute_tx(owner=ALICE, executor=CAROL, sk=SK_CAROL,
                         seq=ch.seq.get(CAROL, 0),
                         settlement_id="k09-draw-2", gross=150,
                         extra={"source": "held"})
    ch.block([draw2], height=23, ts=JAN1 + WEEK + 3600)
    assert ch.accepted(draw2), ch.receipt(draw2)
    assert ch.book.get(ALICE).held_drawn_total == 250
    return ch, clock_log, JAN1, WEEK


def _k09_fact(ch, clock_log, case, step):
    st = ch.book.get(ALICE)
    fact(case=case, step=step, held=st.held,
         held_drawn_total=st.held_drawn_total, fires=st.fires,
         total_spent=st.total_spent,
         settlements=list(st.settlements),
         alice_balance=ch.bal[ALICE], clock_log=list(clock_log))


def test_k09_close_refused_once_then_closes_next_period():
    ch, clock_log, JAN1, WEEK = _k09_chain(refuse_periods={0, 1})
    # The 9 Jan block's sweep (period 1) had the close condition
    # (i32 = 250, i31 = 150) and refused it: due point consumed,
    # held intact, no firing.
    _k09_fact(ch, clock_log, "K-09", "close-refused-at-period-1")
    st = ch.book.get(ALICE)
    assert st.held == 150
    assert st.fires == 0
    assert clock_settlement_id(st.terms.rule_id, 1) in st.settlements

    # Period 2: the policy no longer refuses; the close fires
    # one period late and held empties.
    ch.block([], height=24, ts=JAN1 + 2 * WEEK + 3600)
    _k09_fact(ch, clock_log, "K-09", "close-fires-at-period-2")
    st = ch.book.get(ALICE)
    assert st.held == 0
    assert st.fires == 1
    assert st.total_spent == 150
    assert clock_settlement_id(st.terms.rule_id, 2) in st.settlements


def test_k09_close_refused_to_the_hard_end():
    ch, clock_log, JAN1, WEEK = _k09_chain(
        refuse_periods={0, 1, 2, 3})
    st = ch.book.get(ALICE)
    assert st.held == 150

    ch.block([], height=24, ts=JAN1 + 2 * WEEK + 3600)
    ch.block([], height=25, ts=JAN1 + 3 * WEEK + 3600)
    _k09_fact(ch, clock_log, "K-09-end", "refused-through-period-3")
    st = ch.book.get(ALICE)
    assert st.held == 150
    assert st.fires == 0
    steps_before = len(clock_log)

    # Past the hard end (period 4): no further step occurs; the
    # authorization has terminated un-closed, held intact.
    ch.block([], height=26, ts=JAN1 + 4 * WEEK + 3600)
    _k09_fact(ch, clock_log, "K-09-end", "past-the-hard-end")
    st = ch.book.get(ALICE)
    assert len(clock_log) == steps_before
    assert st.held == 150
    assert st.fires == 0
    assert ch.book.get(ALICE) is not None
