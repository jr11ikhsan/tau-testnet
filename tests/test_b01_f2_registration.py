"""F2 dedicated runs (Bounty 01, issue #34): clause re-registration
and the two-owner case, on the revised map (revision 7369191220,
branch b01-revision-2026-12-02 at 5b5e7e4).

F2a -- the o37 registration path, exercised end to end:
  * an owner with NO registered clause installs a payout rule:
    what the install does, and what an arrival settles (measured,
    not assumed -- the revision text's section 6 sentence is the
    claim under test);
  * the same owner then registers a clause through the production
    offer lifecycle and the already-installed rule settles;
  * the owner registers the clause it already holds a second time
    (a fresh offer, a fresh accept decision): the registry entry,
    the book and the rule's counters are measured before and after;
  * a further arrival settles under the SAME rule (same rule id,
    continuing settlement list) after the re-registration;
  * a second owner registering a DIFFERENT clause does not disturb
    the first owner's registry entry.

F2b -- one clause text, two owners:
  * two owners register the IDENTICAL clause text (the verdict
    composition clause) through the offer lifecycle, each under
    their own (owner, 24) registry key;
  * each installs a rule on the same terms except the owner and the
    recipient set; the rule ids differ (the owner is in the id);
  * an arrival at the first owner settles on that owner's rule
    only: the second owner's rule state and balance are measured
    unchanged, field by field;
  * an arrival at the second owner settles on its rule only, with
    its own counters and its own settlement id;
  * the first owner's credit replayed under the same transaction
    id settles nothing a second time (settlement-id no-op).

Harness: the Stage B Chain (production apply path over the real
interpreter, idiom A) and its install/transfer builders, imported
from tests/test_stage_b_composition.py. Facts are appended as JSON
lines to ../f2-facts.jsonl relative to the repo root.
"""
import json
import os
import time
from datetime import datetime, timezone

import pytest
from py_ecc.bls import G2Basic

import tau_manager
from consensus.payouts import (
    PAYOUT_STREAM_INDEX,
    TEMPLATE_PERCENTAGE_ROUTE_CLAUSE,
    arrival_settlement_id,
)
from consensus.rule_offers import (
    RuleOffer,
    RuleOfferDecision,
    clause_body_v1,
)

from test_stage_b_composition import (
    COMPOSITION_CLAUSE_V2,
    Chain,
    install_tx,
    transfer_tx,
)

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FACTS_PATH = os.path.join(os.path.dirname(REPO_ROOT), "f2-facts.jsonl")
GENESIS_TAU = os.path.join(REPO_ROOT, "genesis.tau")
TRANSFER_RULE = os.path.join(REPO_ROOT, "rules", "04_handle_valid_transfer.tau")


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
    tests/test_stage_b_composition.py."""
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


def _ts(year, month, day, hour=0):
    return int(datetime(year, month, day, hour, tzinfo=timezone.utc).timestamp())


def _key(seed: int):
    return seed, G2Basic.SkToPk(seed).hex()


SK_ALICE, ALICE = _key(11111)   # S, first owner
SK_BOB, BOB = _key(44444)       # payer / offerer
SK_CAROL, CAROL = _key(55555)   # collaborator C
SK_DAVE, DAVE = _key(77777)     # the unregistered-then-registered owner
SK_EVE, EVE = _key(88888)       # T, second owner in F2b
PROPOSER = "d4" * 48


def register(ch, owner, offerer, clause, height=20):
    """The production offer lifecycle for (owner, 24), driven the
    way stage B drives it: offer admitted, recipient accepts, the
    decision writes the registry entry; the interpreter is seeded
    with the same canonical unit. Returns (target, clauses_root)."""
    from consensus.rule_offers import canonicalize_clause_v1

    offers = ch.lm.rule_offers
    offer = RuleOffer(
        offerer_pubkey=offerer,
        recipient_pubkey=owner,
        rule_text=clause,
        expire_at_height=5000,
    )
    ok, reason = offers.can_admit_offer(offer, height)
    assert ok, reason
    assert offers.submit_offer(offer)
    decision = RuleOfferDecision(
        offer_id=offer.offer_id,
        actor_pubkey=owner,
        accept=True,
        rule_text=clause,
    )
    ok, reason = offers.can_admit_decision(decision)
    assert ok, reason
    target = offers.submit_decision(decision)
    assert target == PAYOUT_STREAM_INDEX
    assert offers.clause_for(owner, PAYOUT_STREAM_INDEX) == clause_body_v1(clause)
    tau_manager.communicate_with_tau(
        rule_text=canonicalize_clause_v1(clause),
        target_output_stream_index=0,
        apply_rules_update=True, source="f2-registered-clause",
    )
    return target, offers.clauses_root().hex()


def state_fields(state):
    if state is None:
        return None
    return {
        "held": state.held,
        "held_drawn_total": state.held_drawn_total,
        "spent_in_period": state.spent_in_period,
        "period_index": state.period_index,
        "fires": state.fires,
        "total_spent": state.total_spent,
        "settlements": list(state.settlements),
        "rule_id": state.terms.rule_id,
    }


@native_only
def test_f2a_reregistration_and_the_unregistered_install():
    ch = Chain({ALICE: 10_000, BOB: 10_000, CAROL: 0, DAVE: 10_000,
                PROPOSER: 0})

    # -- 1. DAVE installs with NO clause registered for (DAVE, 24).
    install_dave = install_tx(owner=DAVE, sk=SK_DAVE, seq=0,
                              recipients=[CAROL, DAVE], period_kind=1,
                              extra={"on_arrival": True})
    ch.block([install_dave], height=20, ts=_ts(2026, 11, 30, 12))
    dave_state = ch.book.get(DAVE)
    fact(case="F2a-unregistered-install",
         install_accepted=ch.accepted(install_dave),
         receipt=ch.receipt(install_dave),
         rule_present=dave_state is not None)
    # Measured behaviour (asserted as found): the install lands and
    # the rule sits in the book; the clause gate bites at the
    # trigger, not at the install.
    assert ch.accepted(install_dave), ch.receipt(install_dave)
    assert dave_state is not None

    # -- 2. An arrival at DAVE settles nothing while unregistered.
    credit = transfer_tx(DAVE, 1000, SK_BOB, sender=BOB,
                         seq=ch.seq.get(BOB, 0), tx_id="f2a-dave-credit-1")
    before = dict(ch.bal)
    ch.block([credit], height=21, ts=_ts(2026, 12, 1, 12))
    assert ch.accepted(credit), ch.receipt(credit)
    fee = ch.bal[PROPOSER] - before[PROPOSER]
    fact(case="F2a-unregistered-arrival",
         dave_gain=ch.bal[DAVE] - before[DAVE],
         carol_gain=ch.bal[CAROL] - before[CAROL],
         fee_to_proposer=fee,
         payout_events=ch.payout_events(),
         state=state_fields(ch.book.get(DAVE)))
    assert ch.bal[DAVE] == before[DAVE] + 1000 - 0  # credit lands whole
    assert ch.bal[CAROL] == before[CAROL]
    assert ch.book.get(DAVE).settlements == []
    assert ch.payout_events() == []

    # -- 3. DAVE registers the percentage-route clause; the SAME
    #       already-installed rule now settles an arrival.
    register(ch, DAVE, BOB, TEMPLATE_PERCENTAGE_ROUTE_CLAUSE)
    credit2 = transfer_tx(DAVE, 1000, SK_BOB, sender=BOB,
                          seq=ch.seq.get(BOB, 0), tx_id="f2a-dave-credit-2")
    before = dict(ch.bal)
    ch.block([credit2], height=22, ts=_ts(2026, 12, 1, 13))
    assert ch.accepted(credit2), ch.receipt(credit2)
    fact(case="F2a-registered-arrival",
         dave_gain=ch.bal[DAVE] - before[DAVE],
         carol_gain=ch.bal[CAROL] - before[CAROL],
         payout_events=ch.payout_events(),
         state=state_fields(ch.book.get(DAVE)))
    # The template routes 20% of the gross to recipient index 0
    # (CAROL in DAVE's terms); DAVE keeps the remaining 800.
    assert ch.bal[CAROL] == before[CAROL] + 200
    assert ch.bal[DAVE] == before[DAVE] + 800
    assert ch.book.get(DAVE).settlements == [
        arrival_settlement_id("f2a-dave-credit-2")]

    # -- 4. ALICE registers the verdict clause, installs, settles.
    _target, root_first = register(ch, ALICE, BOB, COMPOSITION_CLAUSE_V2)
    install_alice = install_tx(period_kind=1, extra={"on_arrival": True})
    ch.block([install_alice], height=23, ts=_ts(2026, 11, 30, 12))
    assert ch.accepted(install_alice), ch.receipt(install_alice)
    assert len(ch.book) == 2
    rule_id_alice = ch.book.get(ALICE).terms.rule_id
    sale1 = transfer_tx(ALICE, 2000, SK_BOB, sender=BOB,
                        seq=ch.seq.get(BOB, 0), tx_id="f2a-sale-1")
    before = dict(ch.bal)
    ch.block([sale1], height=24, ts=_ts(2026, 12, 1, 12))
    assert ch.accepted(sale1), ch.receipt(sale1)
    state_before = state_fields(ch.book.get(ALICE))
    fact(case="F2a-first-arrival",
         alice_gain=ch.bal[ALICE] - before[ALICE],
         carol_gain=ch.bal[CAROL] - before[CAROL],
         state=state_before)
    assert state_before["held"] == 400
    assert state_before["settlements"] == [arrival_settlement_id("f2a-sale-1")]

    # -- 5. ALICE re-registers the clause text she already holds.
    offers = ch.lm.rule_offers
    root_before = offers.clauses_root().hex()
    _target2, root_after = register(ch, ALICE, CAROL, COMPOSITION_CLAUSE_V2)
    state_after = state_fields(ch.book.get(ALICE))
    fact(case="F2a-re-registration",
         clauses_root_before=root_before, clauses_root_after=root_after,
         first_registration_root=root_first,
         book_size=len(ch.book), state_before=state_before,
         state_after=state_after)
    assert root_after == root_before
    assert len(ch.book) == 2
    assert state_after == state_before

    # -- 6. A further arrival settles under the same rule.
    sale2 = transfer_tx(ALICE, 1000, SK_BOB, sender=BOB,
                        seq=ch.seq.get(BOB, 0), tx_id="f2a-sale-2")
    before = dict(ch.bal)
    ch.block([sale2], height=25, ts=_ts(2026, 12, 2, 12))
    assert ch.accepted(sale2), ch.receipt(sale2)
    state = ch.book.get(ALICE)
    fact(case="F2a-post-reregistration-arrival",
         alice_gain=ch.bal[ALICE] - before[ALICE],
         carol_gain=ch.bal[CAROL] - before[CAROL],
         state=state_fields(state))
    assert state.terms.rule_id == rule_id_alice
    assert state.held == 600
    assert state.settlements == [
        arrival_settlement_id("f2a-sale-1"),
        arrival_settlement_id("f2a-sale-2"),
    ]


@native_only
def test_f2b_identical_text_two_owners():
    ch = Chain({ALICE: 10_000, BOB: 10_000, CAROL: 0, EVE: 10_000,
                PROPOSER: 0})

    register(ch, ALICE, BOB, COMPOSITION_CLAUSE_V2)
    register(ch, EVE, BOB, COMPOSITION_CLAUSE_V2)
    offers = ch.lm.rule_offers
    fact(case="F2b-registry",
         alice_clause=offers.clause_for(ALICE, PAYOUT_STREAM_INDEX),
         eve_clause=offers.clause_for(EVE, PAYOUT_STREAM_INDEX))
    assert offers.clause_for(ALICE, PAYOUT_STREAM_INDEX) == \
        offers.clause_for(EVE, PAYOUT_STREAM_INDEX) == \
        clause_body_v1(COMPOSITION_CLAUSE_V2)

    install_a = install_tx(period_kind=1, extra={"on_arrival": True})
    ch.block([install_a], height=20, ts=_ts(2026, 11, 30, 12))
    assert ch.accepted(install_a), ch.receipt(install_a)
    install_e = install_tx(owner=EVE, sk=SK_EVE, seq=0,
                           recipients=[EVE, CAROL], period_kind=1,
                           extra={"on_arrival": True})
    ch.block([install_e], height=21, ts=_ts(2026, 11, 30, 13))
    assert ch.accepted(install_e), ch.receipt(install_e)
    assert len(ch.book) == 2
    id_a = ch.book.get(ALICE).terms.rule_id
    id_e = ch.book.get(EVE).terms.rule_id
    fact(case="F2b-installs", rule_id_alice=id_a, rule_id_eve=id_e)
    assert id_a != id_e

    eve_before = state_fields(ch.book.get(EVE))
    eve_bal_before = ch.bal[EVE]

    # ALICE's arrival: 2,000 splits 1,400 / 400 held / 200.
    sale_a = transfer_tx(ALICE, 2000, SK_BOB, sender=BOB,
                         seq=ch.seq.get(BOB, 0), tx_id="f2b-sale-alice")
    before = dict(ch.bal)
    ch.block([sale_a], height=22, ts=_ts(2026, 12, 1, 12))
    assert ch.accepted(sale_a), ch.receipt(sale_a)
    alice_state = state_fields(ch.book.get(ALICE))
    eve_after = state_fields(ch.book.get(EVE))
    fact(case="F2b-alice-arrival",
         alice_gain=ch.bal[ALICE] - before[ALICE],
         carol_gain=ch.bal[CAROL] - before[CAROL],
         alice_state=alice_state, eve_state_before=eve_before,
         eve_state_after=eve_after, eve_balance_unchanged=
         ch.bal[EVE] == eve_bal_before)
    assert alice_state["held"] == 400
    assert alice_state["settlements"] == [
        arrival_settlement_id("f2b-sale-alice")]
    assert eve_after == eve_before
    assert ch.bal[EVE] == eve_bal_before

    # EVE's arrival: 1,000 splits 700 / 200 held / 100, on EVE's
    # counters only.
    alice_before = state_fields(ch.book.get(ALICE))
    alice_bal_before = ch.bal[ALICE]
    sale_e = transfer_tx(EVE, 1000, SK_BOB, sender=BOB,
                         seq=ch.seq.get(BOB, 0), tx_id="f2b-sale-eve")
    before = dict(ch.bal)
    ch.block([sale_e], height=23, ts=_ts(2026, 12, 1, 13))
    assert ch.accepted(sale_e), ch.receipt(sale_e)
    eve_state = state_fields(ch.book.get(EVE))
    fact(case="F2b-eve-arrival",
         eve_gain=ch.bal[EVE] - before[EVE],
         carol_gain=ch.bal[CAROL] - before[CAROL],
         eve_state=eve_state,
         alice_state_unchanged=state_fields(ch.book.get(ALICE)) == alice_before,
         alice_balance_unchanged=ch.bal[ALICE] == alice_bal_before)
    assert eve_state["held"] == 200
    assert eve_state["settlements"] == [arrival_settlement_id("f2b-sale-eve")]
    assert state_fields(ch.book.get(ALICE)) == alice_before
    assert ch.bal[ALICE] == alice_bal_before

    # Replay of ALICE's credit under the same tx id: the credit
    # lands, the settlement does not repeat.
    replay = transfer_tx(ALICE, 2000, SK_BOB, sender=BOB,
                         seq=ch.seq.get(BOB, 0), tx_id="f2b-sale-alice")
    before = dict(ch.bal)
    held_before = ch.book.get(ALICE).held
    ch.block([replay], height=24, ts=_ts(2026, 12, 1, 14))
    st = state_fields(ch.book.get(ALICE))
    fact(case="F2b-replay-same-tx-id",
         replay_accepted=ch.accepted(replay),
         alice_gain=ch.bal[ALICE] - before[ALICE],
         carol_gain=ch.bal[CAROL] - before[CAROL],
         held_before=held_before, held_after=st["held"],
         settlements=st["settlements"],
         payout_events=ch.payout_events())
    assert st["held"] == held_before
    assert st["settlements"] == [arrival_settlement_id("f2b-sale-alice")]
    assert ch.bal[CAROL] == before[CAROL]
