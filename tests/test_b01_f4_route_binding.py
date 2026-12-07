"""F4 dedicated runs (Bounty 01, issue #35): route binding on the
revised map (revision 7369191220, branch b01-revision-2026-12-02
at 5b5e7e4).

Issue #35's frame (gmikeyg 2026-10-01, carried in the base
design): a route may be LOCKED; while locked the recipient alone
cannot change or remove it (removal needs the destination's
signature, or the lock runs to its expiry); expiry is mandatory
for locked routes. On the revised map a receive route is a payout
rule with the arrival trigger, so the questions are asked of the
payout book, the offer-lifecycle registry and the install/remove
transactions, and answered by measurement:

F4a -- binding. What binds a route once installed: the signed
  terms (owner, caps, declared recipient set, period kind and
  anchor are inside the install's signing preimage) and the
  registered clause for (owner, 24). Measured: the route fires on
  an arrival; the per-execution cap binds (a leg above it settles
  nothing); the declared recipient set binds (a clause naming an
  undeclared recipient index settles nothing).
F4a2 -- binding, the signature layer. The trigger flags are NOT
  in the install signing preimage (consensus/tx_signing.py's
  allowlist names caps, recipients, period kind and anchor only),
  though they ARE inside the rule_id hash. Measured: an install
  signed as a plain rule, flipped to on_arrival after signing,
  still verifies and the flipped route fires; flipping a cap or
  the recipient set after signing does not verify.
F4b -- change. The owner replaces the route's rule with different
  terms (a new destination): the new rule id, reset counters, and
  arrivals route to the new destination. No destination signature
  is involved anywhere in the test.
F4c -- removal. Removal attempts by the route's destination
  (signing as herself), by a stranger forging the owner's sender
  field, and by the owner with a stale rule id are all refused
  and the route keeps firing; the owner's own remove with the
  installed rule id succeeds, after which arrivals land whole and
  an execution settles nothing.
F4d -- removal with a held balance. A composition rule's held
  balance (400) lives only as a book counter, but the supply
  invariant counts it (engine.py: parent_total and post_total
  both add the payout held total). Removing the rule would drop
  the counter, so the block carrying the owner's remove RAISES
  BlockchainBug (supply not conserved, exactly 400 short) and
  the rule stays installed and keeps routing. With held 0 the
  same remove succeeds (F4c): removal is blocked exactly while
  the rule holds money.
F4e -- expiry. A route carrying an end condition is refused at
  install (an end condition requires the clock trigger), in both
  end forms tried; a route with no end condition does not expire:
  it fires in period 0, period 3 and 26 weeks after its anchor.
  The per-period cap binds inside a period and resets at the
  boundary.
F4f -- expiry contrast. The clock form is where the design's
  mandatory end lives: a clock rule without an end condition is
  refused at install; a clock rule with end_period_index 0 fires
  in period 0, does not fire twice in that period, and is inert
  (still installed) in period 1.

Harness: the Stage B Chain (production apply path over the real
interpreter, idiom A) and its install/transfer builders, imported
from tests/test_stage_b_composition.py. Facts are appended as
JSON lines to ../f4-facts.jsonl relative to the repo root.
"""
import json
import os
import time
from datetime import datetime, timezone

import pytest
from py_ecc.bls import G2Basic

from errors import BlockchainBug

import tau_manager
from consensus.payouts import (
    PAYOUT_STREAM_INDEX,
    TEMPLATE_PERCENTAGE_ROUTE_CLAUSE,
    TEMPLATE_STANDING_PAYMENT_CLAUSE,
    PayoutTerms,
    arrival_settlement_id,
    clock_settlement_id,
)
from consensus.rule_offers import (
    RuleOffer,
    RuleOfferDecision,
    clause_body_v1,
)
from consensus.tx_signing import verify_tx_signature

from test_payouts_apply import execute_tx as _apply_execute_tx
from test_stage_b_composition import (
    COMPOSITION_CLAUSE_V2,
    FAR,
    Chain,
    _sign,
    draw_tx,
    install_tx,
    transfer_tx,
)

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FACTS_PATH = os.path.join(os.path.dirname(REPO_ROOT), "f4-facts.jsonl")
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


SK_ALICE, ALICE = _key(11111)   # the route owner (receiving account)
SK_BOB, BOB = _key(44444)       # payer / offerer
SK_CAROL, CAROL = _key(55555)   # destination C (recipient index 0)
SK_DAVE, DAVE = _key(77777)     # owner of the undeclared-index rule
SK_EVE, EVE = _key(88888)       # second owner / second destination
PROPOSER = "d4" * 48

import itertools

_TX_SEQ = itertools.count()


def remove_tx(owner=ALICE, sk=SK_ALICE, seq=0, rule_id=""):
    """payout_rule_remove, built the way tests/test_payouts_apply.py
    builds it: the rule id is the signed field."""
    tx = {
        "tx_id": f"payout-remove-{next(_TX_SEQ)}",
        "tx_type": "payout_rule_remove",
        "sender_pubkey": owner,
        "sequence_number": seq,
        "expiration_time": FAR,
        "expire_at_height": 1000,
        "fee_limit": "100",
        "rule_id": rule_id,
    }
    return _sign(tx, sk)


def register(ch, owner, offerer, clause, height=20):
    """The production offer lifecycle for (owner, 24), as in the
    F2 harness: offer admitted, recipient accepts, the decision
    writes the registry entry; the interpreter is seeded with the
    same canonical unit. Returns (target, clauses_root)."""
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
        apply_rules_update=True, source="f4-registered-clause",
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
        "on_arrival": state.terms.on_arrival,
        "due": state.terms.due,
        "recipients": list(state.terms.recipients),
    }


def credit(ch, to, amount, tx_id, height, ts):
    tx = transfer_tx(to, amount, SK_BOB, sender=BOB,
                     seq=ch.seq.get(BOB, 0), tx_id=tx_id)
    before = dict(ch.bal)
    ch.block([tx], height=height, ts=ts)
    assert ch.accepted(tx), ch.receipt(tx)
    return before


# A route clause naming recipient index 5, which no rule in this
# file declares: the registry files it (its streams are the payout
# family's), and the book must refuse its legs at apply.
UNDECLARED_INDEX_CLAUSE = (
    "always (o20[t]:bv[24] = { #x000001 }:bv[24]"
    " && o21[t]:bv[24] = ((i1[t]:bv[24] * { #x000014 }:bv[24])"
    " / { #x000064 }:bv[24])"
    " && o22[t]:bv[24] = { #x000005 }:bv[24])."
)


@native_only
def test_f4a_binding_terms_caps_and_recipient_set():
    ch = Chain({ALICE: 10_000, BOB: 100_000, CAROL: 0, DAVE: 10_000,
                EVE: 10_000, PROPOSER: 0})

    # -- ALICE's route: clause registered, rule installed with the
    #    arrival trigger; an arrival settles under the terms.
    register(ch, ALICE, BOB, TEMPLATE_PERCENTAGE_ROUTE_CLAUSE)
    install = install_tx(owner=ALICE, sk=SK_ALICE, seq=0,
                         recipients=[CAROL, ALICE], period_kind=1,
                         extra={"on_arrival": True})
    ch.block([install], height=20, ts=_ts(2026, 11, 30, 12))
    assert ch.accepted(install), ch.receipt(install)
    st = ch.book.get(ALICE)
    fact(case="F4a-route-installed", state=state_fields(st))
    assert st is not None and st.terms.on_arrival

    before = credit(ch, ALICE, 1000, "f4a-credit-1", 21,
                    _ts(2026, 11, 30, 13))
    st = ch.book.get(ALICE)
    fact(case="F4a-arrival-settles",
         alice_gain=ch.bal[ALICE] - before[ALICE],
         carol_gain=ch.bal[CAROL] - before[CAROL],
         payout_events=ch.payout_events(),
         state=state_fields(st))
    # The binding takes effect: 20% of the gross to declared
    # recipient index 0 (CAROL), 800 stays with the owner.
    assert ch.bal[CAROL] == before[CAROL] + 200
    assert ch.bal[ALICE] == before[ALICE] + 800
    assert st.settlements == [arrival_settlement_id("f4a-credit-1")]

    # -- EVE's route: the per-execution cap binds. Cap 150 < the
    #    200 leg a 1,000 credit computes, so that arrival settles
    #    nothing; a 500 credit computes a 100 leg and settles.
    register(ch, EVE, BOB, TEMPLATE_PERCENTAGE_ROUTE_CLAUSE)
    install_e = install_tx(owner=EVE, sk=SK_EVE, seq=0,
                           recipients=[CAROL, EVE], period_kind=1,
                           max_per_execution=150, max_per_period=10000,
                           extra={"on_arrival": True})
    ch.block([install_e], height=22, ts=_ts(2026, 11, 30, 14))
    assert ch.accepted(install_e), ch.receipt(install_e)

    before = credit(ch, EVE, 1000, "f4a-credit-over-cap", 23,
                    _ts(2026, 11, 30, 15))
    st_e = ch.book.get(EVE)
    fact(case="F4a-arrival-over-execution-cap",
         eve_gain=ch.bal[EVE] - before[EVE],
         carol_gain=ch.bal[CAROL] - before[CAROL],
         payout_events=ch.payout_events(),
         state=state_fields(st_e))
    assert ch.bal[EVE] == before[EVE] + 1000  # credit lands whole
    assert ch.bal[CAROL] == before[CAROL]
    assert st_e.settlements == []

    before = credit(ch, EVE, 500, "f4a-credit-under-cap", 24,
                    _ts(2026, 11, 30, 16))
    st_e = ch.book.get(EVE)
    fact(case="F4a-arrival-under-execution-cap",
         eve_gain=ch.bal[EVE] - before[EVE],
         carol_gain=ch.bal[CAROL] - before[CAROL],
         state=state_fields(st_e))
    assert ch.bal[CAROL] == before[CAROL] + 100
    assert ch.bal[EVE] == before[EVE] + 400
    assert st_e.settlements == [
        arrival_settlement_id("f4a-credit-under-cap")]

    # -- DAVE's rule: the clause names recipient index 5, which
    #    the declared set ([CAROL, DAVE]) does not hold. The
    #    arrival settles nothing; the credit lands whole.
    register(ch, DAVE, BOB, UNDECLARED_INDEX_CLAUSE)
    install_d = install_tx(owner=DAVE, sk=SK_DAVE, seq=0,
                           recipients=[CAROL, DAVE], period_kind=1,
                           extra={"on_arrival": True})
    ch.block([install_d], height=25, ts=_ts(2026, 11, 30, 17))
    assert ch.accepted(install_d), ch.receipt(install_d)

    before = credit(ch, DAVE, 1000, "f4a-credit-undeclared", 26,
                    _ts(2026, 11, 30, 18))
    st_d = ch.book.get(DAVE)
    fact(case="F4a-arrival-undeclared-recipient-index",
         dave_gain=ch.bal[DAVE] - before[DAVE],
         carol_gain=ch.bal[CAROL] - before[CAROL],
         payout_events=ch.payout_events(),
         state=state_fields(st_d))
    assert ch.bal[DAVE] == before[DAVE] + 1000
    assert ch.bal[CAROL] == before[CAROL]
    assert st_d.settlements == []


@native_only
def test_f4a2_binding_signature_preimage():
    # Pure signature facts first (no chain needed): which install
    # fields the owner's signature authenticates.
    tx = install_tx(owner=ALICE, sk=SK_ALICE, seq=0,
                    recipients=[CAROL, ALICE], period_kind=1)
    ok_plain, _ = verify_tx_signature(tx)
    tx["on_arrival"] = True  # flipped AFTER signing
    ok_flipped_trigger, _ = verify_tx_signature(tx)

    tx2 = install_tx(owner=ALICE, sk=SK_ALICE, seq=0,
                     recipients=[CAROL, ALICE], period_kind=1)
    tx2["max_per_period"] = 99_999  # flipped AFTER signing
    ok_flipped_cap, _ = verify_tx_signature(tx2)

    tx3 = install_tx(owner=ALICE, sk=SK_ALICE, seq=0,
                     recipients=[CAROL, ALICE], period_kind=1)
    tx3["recipients"] = [EVE, ALICE]  # flipped AFTER signing
    ok_flipped_recipients, _ = verify_tx_signature(tx3)

    anchor = _ts(2026, 11, 25)
    plain_id = PayoutTerms(
        owner=ALICE, max_per_execution=10000, max_per_period=10000,
        recipients=(CAROL, ALICE), period_kind=1, anchor_ts=anchor,
        sequence_number=0).rule_id
    route_id = PayoutTerms(
        owner=ALICE, max_per_execution=10000, max_per_period=10000,
        recipients=(CAROL, ALICE), period_kind=1, anchor_ts=anchor,
        sequence_number=0, on_arrival=True).rule_id
    fact(case="F4a2-signature-preimage",
         plain_verifies=ok_plain,
         trigger_flip_still_verifies=ok_flipped_trigger,
         cap_flip_verifies=ok_flipped_cap,
         recipients_flip_verifies=ok_flipped_recipients,
         plain_rule_id=plain_id, route_rule_id=route_id)
    assert ok_plain
    assert ok_flipped_trigger        # the trigger flag is not signed
    assert not ok_flipped_cap        # the caps are signed
    assert not ok_flipped_recipients  # the recipient set is signed
    assert plain_id != route_id      # but the flag is in the rule id

    # The flipped install applies, and the flipped route fires.
    ch = Chain({ALICE: 10_000, BOB: 100_000, CAROL: 0, PROPOSER: 0})
    register(ch, ALICE, BOB, TEMPLATE_PERCENTAGE_ROUTE_CLAUSE)
    ch.block([tx], height=20, ts=_ts(2026, 11, 30, 12))
    st = ch.book.get(ALICE)
    fact(case="F4a2-flipped-install-applied",
         install_accepted=ch.accepted(tx), receipt=ch.receipt(tx),
         state=state_fields(st))
    assert ch.accepted(tx), ch.receipt(tx)
    assert st is not None and st.terms.on_arrival
    assert st.terms.rule_id == route_id

    before = credit(ch, ALICE, 1000, "f4a2-credit-1", 21,
                    _ts(2026, 11, 30, 13))
    fact(case="F4a2-flipped-route-fires",
         alice_gain=ch.bal[ALICE] - before[ALICE],
         carol_gain=ch.bal[CAROL] - before[CAROL],
         state=state_fields(ch.book.get(ALICE)))
    assert ch.bal[CAROL] == before[CAROL] + 200
    assert ch.bal[ALICE] == before[ALICE] + 800


@native_only
def test_f4b_replacement_changes_the_route_unilaterally():
    ch = Chain({ALICE: 10_000, BOB: 100_000, CAROL: 0, EVE: 0,
                PROPOSER: 0})
    register(ch, ALICE, BOB, TEMPLATE_PERCENTAGE_ROUTE_CLAUSE)

    install_v1 = install_tx(owner=ALICE, sk=SK_ALICE, seq=0,
                            recipients=[CAROL, ALICE], period_kind=1,
                            extra={"on_arrival": True})
    ch.block([install_v1], height=20, ts=_ts(2026, 11, 30, 12))
    assert ch.accepted(install_v1), ch.receipt(install_v1)
    id_v1 = ch.book.get(ALICE).terms.rule_id

    before = credit(ch, ALICE, 1000, "f4b-credit-v1", 21,
                    _ts(2026, 11, 30, 13))
    assert ch.bal[CAROL] == before[CAROL] + 200
    st_v1 = state_fields(ch.book.get(ALICE))
    fact(case="F4b-route-v1", state=st_v1)

    # The owner alone installs different terms: the destination
    # changes from CAROL to EVE. CAROL signs nothing in this test.
    install_v2 = install_tx(owner=ALICE, sk=SK_ALICE,
                            seq=ch.seq.get(ALICE, 0),
                            recipients=[EVE, ALICE], period_kind=1,
                            extra={"on_arrival": True})
    ch.block([install_v2], height=22, ts=_ts(2026, 11, 30, 14))
    assert ch.accepted(install_v2), ch.receipt(install_v2)
    st_v2 = ch.book.get(ALICE)
    fact(case="F4b-route-v2-installed",
         rule_id_v1=id_v1, state=state_fields(st_v2))
    assert st_v2.terms.rule_id != id_v1
    # Replacement is a fresh state: v1's settlement is gone from
    # the book, the counters restart.
    assert st_v2.settlements == []
    assert st_v2.spent_in_period == 0

    before = credit(ch, ALICE, 1000, "f4b-credit-v2", 23,
                    _ts(2026, 11, 30, 15))
    st = ch.book.get(ALICE)
    fact(case="F4b-arrival-after-replacement",
         alice_gain=ch.bal[ALICE] - before[ALICE],
         carol_gain=ch.bal[CAROL] - before[CAROL],
         eve_gain=ch.bal[EVE] - before[EVE],
         state=state_fields(st))
    assert ch.bal[EVE] == before[EVE] + 200
    assert ch.bal[CAROL] == before[CAROL]
    assert ch.bal[ALICE] == before[ALICE] + 800
    assert st.settlements == [arrival_settlement_id("f4b-credit-v2")]


@native_only
def test_f4c_removal_owner_only_and_its_effects():
    ch = Chain({ALICE: 10_000, BOB: 100_000, CAROL: 0, PROPOSER: 0})
    register(ch, ALICE, BOB, TEMPLATE_PERCENTAGE_ROUTE_CLAUSE)
    install = install_tx(owner=ALICE, sk=SK_ALICE, seq=0,
                         recipients=[CAROL, ALICE], period_kind=1,
                         extra={"on_arrival": True})
    ch.block([install], height=20, ts=_ts(2026, 11, 30, 12))
    assert ch.accepted(install), ch.receipt(install)
    rule_id = ch.book.get(ALICE).terms.rule_id

    before = credit(ch, ALICE, 1000, "f4c-credit-baseline", 21,
                    _ts(2026, 11, 30, 13))
    assert ch.bal[CAROL] == before[CAROL] + 200
    fact(case="F4c-baseline", rule_id=rule_id,
         state=state_fields(ch.book.get(ALICE)))

    # 1. The destination herself signs a remove naming herself as
    #    sender and ALICE's rule id: refused -- she has no rule.
    bad1 = remove_tx(owner=CAROL, sk=SK_CAROL,
                     seq=ch.seq.get(CAROL, 0), rule_id=rule_id)
    ch.block([bad1], height=22, ts=_ts(2026, 11, 30, 14))
    fact(case="F4c-remove-by-destination",
         accepted=ch.accepted(bad1), receipt=ch.receipt(bad1),
         rule_present=ch.book.get(ALICE) is not None)
    assert not ch.accepted(bad1)
    assert ch.book.get(ALICE) is not None

    # 2. A remove naming ALICE as sender but signed with CAROL's
    #    key: refused (the signature does not verify for ALICE).
    bad2 = remove_tx(owner=ALICE, sk=SK_CAROL,
                     seq=ch.seq.get(ALICE, 0), rule_id=rule_id)
    ch.block([bad2], height=23, ts=_ts(2026, 11, 30, 15))
    fact(case="F4c-remove-forged-sender",
         accepted=ch.accepted(bad2), receipt=ch.receipt(bad2),
         rule_present=ch.book.get(ALICE) is not None)
    assert not ch.accepted(bad2)
    assert ch.book.get(ALICE) is not None

    # 3. The owner signs a remove with a rule id that is not the
    #    installed rule's: refused, the rule stays.
    bad3 = remove_tx(owner=ALICE, sk=SK_ALICE,
                     seq=ch.seq.get(ALICE, 0), rule_id="00" * 32)
    ch.block([bad3], height=24, ts=_ts(2026, 11, 30, 16))
    fact(case="F4c-remove-wrong-rule-id",
         accepted=ch.accepted(bad3), receipt=ch.receipt(bad3),
         rule_present=ch.book.get(ALICE) is not None)
    assert not ch.accepted(bad3)
    assert ch.book.get(ALICE) is not None

    # The route still fires after all three attempts.
    before = credit(ch, ALICE, 1000, "f4c-credit-after-attempts", 25,
                    _ts(2026, 11, 30, 17))
    fact(case="F4c-route-survives-attempts",
         carol_gain=ch.bal[CAROL] - before[CAROL],
         state=state_fields(ch.book.get(ALICE)))
    assert ch.bal[CAROL] == before[CAROL] + 200

    # 4. The owner's own remove, naming the installed rule id.
    good = remove_tx(owner=ALICE, sk=SK_ALICE,
                     seq=ch.seq.get(ALICE, 0), rule_id=rule_id)
    ch.block([good], height=26, ts=_ts(2026, 11, 30, 18))
    fact(case="F4c-remove-by-owner",
         accepted=ch.accepted(good), receipt=ch.receipt(good),
         book_size=len(ch.book),
         rule_present=ch.book.get(ALICE) is not None)
    assert ch.accepted(good), ch.receipt(good)
    assert ch.book.get(ALICE) is None
    assert len(ch.book) == 0

    # 5. An arrival after removal lands whole: no route, no legs.
    before = credit(ch, ALICE, 1000, "f4c-credit-after-removal", 27,
                    _ts(2026, 11, 30, 19))
    fact(case="F4c-arrival-after-removal",
         alice_gain=ch.bal[ALICE] - before[ALICE],
         carol_gain=ch.bal[CAROL] - before[CAROL],
         payout_events=ch.payout_events())
    assert ch.bal[ALICE] == before[ALICE] + 1000
    assert ch.bal[CAROL] == before[CAROL]
    assert ch.payout_events() == []

    # 6. An execution after removal settles nothing.
    exec_tx = _apply_execute_tx(
        owner=ALICE, executor=CAROL, sk=SK_CAROL,
        seq=ch.seq.get(CAROL, 0),
        settlement_id="f4c-exec-after-removal", gross=101)
    before = dict(ch.bal)
    ch.block([exec_tx], height=28, ts=_ts(2026, 11, 30, 20))
    fact(case="F4c-execute-after-removal",
         accepted=ch.accepted(exec_tx), receipt=ch.receipt(exec_tx),
         alice_gain=ch.bal[ALICE] - before[ALICE],
         carol_gain=ch.bal[CAROL] - before[CAROL],
         payout_events=ch.payout_events())
    assert ch.bal == before
    assert ch.payout_events() == []


@native_only
def test_f4d_removal_with_held_balance():
    ch = Chain({ALICE: 10_000, BOB: 100_000, CAROL: 0, PROPOSER: 0})
    register(ch, ALICE, BOB, COMPOSITION_CLAUSE_V2)
    install = install_tx(period_kind=1, extra={"on_arrival": True})
    ch.block([install], height=20, ts=_ts(2026, 11, 30, 12))
    assert ch.accepted(install), ch.receipt(install)
    rule_id = ch.book.get(ALICE).terms.rule_id

    before = credit(ch, ALICE, 2000, "f4d-credit-1", 21,
                    _ts(2026, 12, 1, 12))
    st = ch.book.get(ALICE)
    accounts_total = sum(v for k, v in ch.bal.items())
    fact(case="F4d-held-before-removal",
         alice_gain=ch.bal[ALICE] - before[ALICE],
         carol_gain=ch.bal[CAROL] - before[CAROL],
         accounts_total=accounts_total,
         state=state_fields(st))
    # The composition split: 1,400 free / 400 held / 200 to CAROL.
    # The 400 is in no account: it is the book counter only, and
    # the accounts alone sum to 400 less than the chain started
    # with (110,000).
    assert accounts_total == 110_000 - 400
    assert st.held == 400
    assert ch.bal[ALICE] == before[ALICE] + 1400
    assert ch.bal[CAROL] == before[CAROL] + 200

    # The owner's remove, correct rule id -- but the rule holds
    # 400. Deleting the row would drop the held counter out of
    # the supply sum, so the apply itself raises BlockchainBug:
    # the block cannot be applied at all (not a graceful refusal;
    # the remove does not take effect).
    rm = remove_tx(owner=ALICE, sk=SK_ALICE,
                   seq=ch.seq.get(ALICE, 0), rule_id=rule_id)
    with pytest.raises(BlockchainBug) as excinfo:
        ch.block([rm], height=22, ts=_ts(2026, 12, 1, 13))
    st_after = ch.book.get(ALICE)
    fact(case="F4d-remove-with-held-raises",
         error=str(excinfo.value),
         accounts_total_before=accounts_total,
         rule_present=st_after is not None,
         state=state_fields(st_after))
    assert "Supply not conserved" in str(excinfo.value)
    assert "post_total=109600" in str(excinfo.value)
    # The failed block changed nothing: the rule is still
    # installed, the held 400 still on its books.
    assert st_after is not None
    assert st_after.held == 400
    assert st_after.settlements == [arrival_settlement_id("f4d-credit-1")]

    # And it still routes: a second 2,000 credit settles the same
    # way, held grows to 800.
    before = credit(ch, ALICE, 2000, "f4d-credit-2", 23,
                    _ts(2026, 12, 1, 14))
    st = ch.book.get(ALICE)
    fact(case="F4d-route-survives-failed-removal",
         alice_gain=ch.bal[ALICE] - before[ALICE],
         carol_gain=ch.bal[CAROL] - before[CAROL],
         state=state_fields(st))
    assert st.held == 800
    assert ch.bal[ALICE] == before[ALICE] + 1400
    assert ch.bal[CAROL] == before[CAROL] + 200


@native_only
def test_f4e_expiry_refusals_and_route_persistence():
    # -- Refusals: a route may not carry an end condition, in
    #    either form; the shape check refuses the install whole.
    ch = Chain({ALICE: 10_000, BOB: 100_000, CAROL: 0, PROPOSER: 0})
    register(ch, ALICE, BOB, TEMPLATE_PERCENTAGE_ROUTE_CLAUSE)

    bad_end_period = install_tx(
        owner=ALICE, sk=SK_ALICE, seq=ch.seq.get(ALICE, 0),
        recipients=[CAROL, ALICE], period_kind=1,
        extra={"on_arrival": True, "end_period_index": 0})
    ch.block([bad_end_period], height=20, ts=_ts(2026, 11, 30, 12))
    fact(case="F4e-route-with-end-period-index",
         accepted=ch.accepted(bad_end_period),
         receipt=ch.receipt(bad_end_period),
         rule_present=ch.book.get(ALICE) is not None)
    assert not ch.accepted(bad_end_period)
    assert ch.book.get(ALICE) is None

    bad_max_fires = install_tx(
        owner=ALICE, sk=SK_ALICE, seq=ch.seq.get(ALICE, 0),
        recipients=[CAROL, ALICE], period_kind=1,
        extra={"on_arrival": True, "max_fires": 3})
    ch.block([bad_max_fires], height=21, ts=_ts(2026, 11, 30, 13))
    fact(case="F4e-route-with-max-fires",
         accepted=ch.accepted(bad_max_fires),
         receipt=ch.receipt(bad_max_fires),
         rule_present=ch.book.get(ALICE) is not None)
    assert not ch.accepted(bad_max_fires)
    assert ch.book.get(ALICE) is None

    # -- Persistence: a route with no end condition fires in
    #    period 0, period 3 and period 26 after its anchor; the
    #    per-period cap binds inside a period and resets at the
    #    boundary (EVE's rule, cap 300 per week).
    ch = Chain({ALICE: 10_000, BOB: 100_000, CAROL: 0, EVE: 10_000,
                PROPOSER: 0})
    register(ch, ALICE, BOB, TEMPLATE_PERCENTAGE_ROUTE_CLAUSE)
    register(ch, EVE, BOB, TEMPLATE_PERCENTAGE_ROUTE_CLAUSE)
    install = install_tx(owner=ALICE, sk=SK_ALICE, seq=0,
                         recipients=[CAROL, ALICE], period_kind=1,
                         extra={"on_arrival": True})
    ch.block([install], height=20, ts=_ts(2026, 11, 30, 12))
    assert ch.accepted(install), ch.receipt(install)
    install_e = install_tx(owner=EVE, sk=SK_EVE, seq=0,
                           recipients=[CAROL, EVE], period_kind=1,
                           max_per_execution=250, max_per_period=300,
                           extra={"on_arrival": True})
    ch.block([install_e], height=21, ts=_ts(2026, 11, 30, 13))
    assert ch.accepted(install_e), ch.receipt(install_e)

    before = credit(ch, ALICE, 1000, "f4e-credit-p0", 22,
                    _ts(2026, 11, 30, 14))
    fact(case="F4e-route-period-0",
         carol_gain=ch.bal[CAROL] - before[CAROL],
         state=state_fields(ch.book.get(ALICE)))
    assert ch.bal[CAROL] == before[CAROL] + 200

    before = credit(ch, EVE, 1000, "f4e-eve-p0-first", 23,
                    _ts(2026, 11, 30, 15))
    st_e = ch.book.get(EVE)
    fact(case="F4e-period-cap-first",
         carol_gain=ch.bal[CAROL] - before[CAROL],
         state=state_fields(st_e))
    assert ch.bal[CAROL] == before[CAROL] + 200
    assert st_e.spent_in_period == 200

    # Second 1,000 credit in the same period: the 200 leg would
    # take period spend to 400 > 300, so nothing settles.
    before = credit(ch, EVE, 1000, "f4e-eve-p0-over-cap", 24,
                    _ts(2026, 11, 30, 16))
    st_e = ch.book.get(EVE)
    fact(case="F4e-period-cap-exceeded",
         eve_gain=ch.bal[EVE] - before[EVE],
         carol_gain=ch.bal[CAROL] - before[CAROL],
         payout_events=ch.payout_events(),
         state=state_fields(st_e))
    assert ch.bal[EVE] == before[EVE] + 1000
    assert ch.bal[CAROL] == before[CAROL]
    assert st_e.spent_in_period == 200
    assert st_e.settlements == [arrival_settlement_id("f4e-eve-p0-first")]

    # Next period: the cap has reset and the route fires again.
    before = credit(ch, EVE, 1000, "f4e-eve-p1", 25,
                    _ts(2026, 12, 3, 12))
    st_e = ch.book.get(EVE)
    fact(case="F4e-period-cap-reset",
         carol_gain=ch.bal[CAROL] - before[CAROL],
         state=state_fields(st_e))
    assert ch.bal[CAROL] == before[CAROL] + 200
    assert st_e.period_index == 1
    assert st_e.spent_in_period == 200

    before = credit(ch, ALICE, 1000, "f4e-credit-p3", 26,
                    _ts(2026, 12, 17, 12))
    st_a = ch.book.get(ALICE)
    fact(case="F4e-route-period-3",
         carol_gain=ch.bal[CAROL] - before[CAROL],
         state=state_fields(st_a))
    assert ch.bal[CAROL] == before[CAROL] + 200
    assert st_a.period_index == 3

    before = credit(ch, ALICE, 1000, "f4e-credit-p26", 27,
                    _ts(2027, 6, 1, 12))
    st_a = ch.book.get(ALICE)
    fact(case="F4e-route-period-26",
         carol_gain=ch.bal[CAROL] - before[CAROL],
         state=state_fields(st_a))
    assert ch.bal[CAROL] == before[CAROL] + 200
    assert st_a.period_index == 26


@native_only
def test_f4f_clock_end_condition_expiry_contrast():
    ch = Chain({ALICE: 10_000, BOB: 100_000, CAROL: 0, EVE: 0,
                PROPOSER: 0})
    register(ch, ALICE, BOB, TEMPLATE_STANDING_PAYMENT_CLAUSE)

    # A clock rule with NO end condition is refused at install:
    # the mandatory end lives on this form.
    bad = install_tx(owner=ALICE, sk=SK_ALICE, seq=ch.seq.get(ALICE, 0),
                     recipients=[CAROL, ALICE], period_kind=1,
                     extra={"due": True})
    ch.block([bad], height=20, ts=_ts(2026, 11, 30, 12))
    fact(case="F4f-clock-without-end-condition",
         accepted=ch.accepted(bad), receipt=ch.receipt(bad),
         rule_present=ch.book.get(ALICE) is not None)
    assert not ch.accepted(bad)
    assert ch.book.get(ALICE) is None

    # With end_period_index 0: the install block itself (period 0)
    # fires once -- 500 to CAROL under clock:<id>:0.
    install = install_tx(owner=ALICE, sk=SK_ALICE,
                         seq=ch.seq.get(ALICE, 0),
                         recipients=[CAROL, ALICE], period_kind=1,
                         extra={"due": True, "end_period_index": 0})
    ch.block([install], height=21, ts=_ts(2026, 11, 30, 13))
    assert ch.accepted(install), ch.receipt(install)
    st = ch.book.get(ALICE)
    rule_id = st.terms.rule_id
    fact(case="F4f-clock-period-0-fires",
         carol_balance=ch.bal[CAROL], state=state_fields(st))
    assert ch.bal[CAROL] == 500
    assert st.fires == 1
    assert st.total_spent == 500
    assert st.settlements == [clock_settlement_id(rule_id, 0)]

    # A second block in period 0 does not fire again (the period's
    # settlement id is already on the books).
    filler = transfer_tx(EVE, 7, SK_BOB, sender=BOB,
                         seq=ch.seq.get(BOB, 0), tx_id="f4f-filler-1")
    ch.block([filler], height=22, ts=_ts(2026, 12, 1, 12))
    st = ch.book.get(ALICE)
    fact(case="F4f-clock-period-0-no-refire",
         carol_balance=ch.bal[CAROL], state=state_fields(st))
    assert ch.bal[CAROL] == 500
    assert st.fires == 1

    # Period 1 is past the end: no firing, and the rule is still
    # installed -- expiry on this form is inertness, not removal.
    filler2 = transfer_tx(EVE, 7, SK_BOB, sender=BOB,
                          seq=ch.seq.get(BOB, 0), tx_id="f4f-filler-2")
    ch.block([filler2], height=23, ts=_ts(2026, 12, 3, 12))
    st = ch.book.get(ALICE)
    fact(case="F4f-clock-past-end-inert",
         carol_balance=ch.bal[CAROL],
         rule_present=st is not None,
         state=state_fields(st))
    assert ch.bal[CAROL] == 500
    assert st is not None
    assert st.fires == 1
    assert st.total_spent == 500
    assert st.settlements == [clock_settlement_id(rule_id, 0)]
