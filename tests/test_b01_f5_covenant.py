"""F5 dedicated runs (Bounty 01, issue #35): the covenant
amendment on the revised map -- locked routes, destination-signed
change/removal, mandatory lock expiry, and the remove-with-held
fix.

The amendment (strategy-drafts/b01-covenant-amendment.md, section
6A of the revision) closes the two OPEN items of the gap audit
(D-17/D-18), which share one root: the F4 run measured that the
revised map has no lock, no destination signature anywhere in the
change/removal path, and no expiry a route can carry. It also
fixes the defect F4d measured: removing a rule with held > 0 was
admitted and the block carrying the remove raised BlockchainBug
(supply not conserved).

F5a -- consent signature facts (pure) + a locked route installs
  and fires. The destination consent is a BLS signature over a
  dedicated preimage naming the owner, the installed rule id,
  the action, and -- for a change -- the replacement's rule id,
  bound to the network. Measured: CAROL's consent verifies; the
  same bytes signed by another key, or naming another action,
  rule or replacement, do not.
F5b -- a locked route without an expiry is refused at install:
  no end condition, a non-period end (max_fires), and two end
  conditions are all refused; no rule is installed.
F5c -- while locked and unexpired, the owner alone can neither
  remove nor re-point the route: an owner remove with no
  consent, an owner remove carrying a stranger's consent, and
  an owner re-point with no consent are all refused, and the
  route keeps firing to the original destination.
F5d -- a destination-signed remove is admitted: the book empties
  and an arrival afterwards lands whole.
F5e -- a destination-signed change is admitted: the consent
  names the replacement's rule id; a consent naming a different
  replacement is refused first, then the correct consent lands
  and arrivals route to the new destination.
F5f -- expiry releases the lock: inside the bound period the
  owner-alone remove is refused; one period past it, the owner
  removes alone, and a second owner's locked route is re-pointed
  alone after expiry.
F5g -- remove with held > 0 now refuses gracefully: the block
  APPLIES (no BlockchainBug), the receipt carries
  payout_not_removed, the rule is intact and keeps routing.
  (This is F4d's scenario under the fix; test_b01_f4_route_
  binding.py's F4d is updated to the same expectation.)
F5h -- consent does not override the held refusal: a locked
  composition rule holding 400, removed with the destination's
  consent, is still refused while held > 0, and the block
  applies.
F5i -- the lock on the clock form: a locked clock rule fires in
  its period, refuses an owner-alone remove inside the bound,
  and is removed by the owner alone past its end.

Harness: the Stage B Chain (production apply path over the real
interpreter, idiom A) and its install/transfer builders, imported
from tests/test_stage_b_composition.py, exactly as in F4. Facts
are appended as JSON lines to ../f5-facts.jsonl relative to the
repo root.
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
from consensus.tx_signing import (
    destination_consent_message,
    verify_destination_consent,
)

from test_stage_b_composition import (
    COMPOSITION_CLAUSE_V2,
    FAR,
    Chain,
    _sign,
    install_tx,
    transfer_tx,
)

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FACTS_PATH = os.path.join(os.path.dirname(REPO_ROOT), "f5-facts.jsonl")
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
    tests/test_b01_f4_route_binding.py."""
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
SK_DAVE, DAVE = _key(77777)     # stranger to the route
SK_EVE, EVE = _key(88888)       # second owner / second destination
PROPOSER = "d4" * 48

_TX_SEQ = itertools.count()


def consent_sig(sk, *, owner, rule_id, action, new_rule_id=None):
    """The destination's consent signature over the dedicated
    preimage (consensus/tx_signing.py)."""
    digest = hashlib.sha256(destination_consent_message(
        owner=owner, rule_id=rule_id, action=action,
        new_rule_id=new_rule_id)).digest()
    return G2Basic.Sign(sk, digest).hex()


def remove_tx(owner=ALICE, sk=SK_ALICE, seq=0, rule_id="",
              destination_signature=None):
    """payout_rule_remove, as in the F4 harness, plus the optional
    destination consent field. The consent is NOT part of the
    owner's signing preimage (its allowlist names rule_id only);
    it is verified separately at apply."""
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
    if destination_signature is not None:
        tx["destination_signature"] = destination_signature
    return _sign(tx, sk)


def register(ch, owner, offerer, clause, height=20):
    """The production offer lifecycle for (owner, 24), as in the
    F2/F4 harnesses. Returns (target, clauses_root)."""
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
        apply_rules_update=True, source="f5-registered-clause",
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
        "locked": state.terms.locked,
        "end_period_index": state.terms.end_period_index,
        "recipients": list(state.terms.recipients),
    }


def credit(ch, to, amount, tx_id, height, ts):
    tx = transfer_tx(to, amount, SK_BOB, sender=BOB,
                     seq=ch.seq.get(BOB, 0), tx_id=tx_id)
    before = dict(ch.bal)
    ch.block([tx], height=height, ts=ts)
    assert ch.accepted(tx), ch.receipt(tx)
    return before


def install_locked_route(ch, *, end_period_index, height, ts,
                         owner=ALICE, sk=SK_ALICE,
                         recipients=(CAROL, ALICE)):
    install = install_tx(owner=owner, sk=sk, seq=ch.seq.get(owner, 0),
                         recipients=list(recipients), period_kind=1,
                         extra={"on_arrival": True, "locked": True,
                                "end_period_index": end_period_index})
    ch.block([install], height=height, ts=ts)
    return install


@native_only
def test_f5a_consent_signature_facts_and_locked_route_fires():
    # Pure signature facts first: what the destination's consent
    # authenticates. A rule id from terms shaped like the route
    # installed below.
    anchor = _ts(2026, 11, 25)
    route_id = PayoutTerms(
        owner=ALICE, max_per_execution=10000, max_per_period=10000,
        recipients=(CAROL, ALICE), period_kind=1, anchor_ts=anchor,
        sequence_number=0, on_arrival=True, locked=True,
        end_period_index=2).rule_id
    unlocked_id = PayoutTerms(
        owner=ALICE, max_per_execution=10000, max_per_period=10000,
        recipients=(CAROL, ALICE), period_kind=1, anchor_ts=anchor,
        sequence_number=0, on_arrival=True,
        end_period_index=2).rule_id

    sig = consent_sig(SK_CAROL, owner=ALICE, rule_id=route_id,
                      action="remove")
    ok_good, _ = verify_destination_consent(
        destination_pubkey=CAROL, owner=ALICE, rule_id=route_id,
        action="remove", signature=sig)
    sig_stranger = consent_sig(SK_EVE, owner=ALICE, rule_id=route_id,
                               action="remove")
    ok_stranger, _ = verify_destination_consent(
        destination_pubkey=CAROL, owner=ALICE, rule_id=route_id,
        action="remove", signature=sig_stranger)
    ok_wrong_action, _ = verify_destination_consent(
        destination_pubkey=CAROL, owner=ALICE, rule_id=route_id,
        action="replace", new_rule_id=unlocked_id, signature=sig)
    ok_wrong_rule, _ = verify_destination_consent(
        destination_pubkey=CAROL, owner=ALICE, rule_id=unlocked_id,
        action="remove", signature=sig)
    ok_missing, _ = verify_destination_consent(
        destination_pubkey=CAROL, owner=ALICE, rule_id=route_id,
        action="remove", signature="")
    fact(case="F5a-consent-signature-facts",
         locked_rule_id=route_id, unlocked_twin_id=unlocked_id,
         destination_verifies=ok_good,
         stranger_verifies=ok_stranger,
         wrong_action_verifies=ok_wrong_action,
         wrong_rule_verifies=ok_wrong_rule,
         missing_verifies=ok_missing)
    assert ok_good
    assert not ok_stranger      # only the destination's key
    assert not ok_wrong_action  # a remove consent is not a replace consent
    assert not ok_wrong_rule    # and it names one installed rule
    assert not ok_missing
    # The lock is inside the rule id: the locked route and its
    # unlocked twin (same money terms) are different rules.
    assert route_id != unlocked_id

    # The locked route installs and fires exactly like an unlocked
    # one: the lock gates change and removal, not settlement.
    ch = Chain({ALICE: 10_000, BOB: 100_000, CAROL: 0, PROPOSER: 0})
    register(ch, ALICE, BOB, TEMPLATE_PERCENTAGE_ROUTE_CLAUSE)
    install = install_locked_route(ch, end_period_index=2, height=20,
                                   ts=_ts(2026, 11, 30, 12))
    assert ch.accepted(install), ch.receipt(install)
    st = ch.book.get(ALICE)
    fact(case="F5a-locked-route-installed", state=state_fields(st))
    assert st is not None and st.terms.locked
    assert st.terms.rule_id == route_id

    before = credit(ch, ALICE, 1000, "f5a-credit-1", 21,
                    _ts(2026, 11, 30, 13))
    st = ch.book.get(ALICE)
    fact(case="F5a-locked-route-fires",
         alice_gain=ch.bal[ALICE] - before[ALICE],
         carol_gain=ch.bal[CAROL] - before[CAROL],
         state=state_fields(st))
    assert ch.bal[CAROL] == before[CAROL] + 200
    assert ch.bal[ALICE] == before[ALICE] + 800
    assert st.settlements == [arrival_settlement_id("f5a-credit-1")]


@native_only
def test_f5b_locked_without_expiry_refused():
    ch = Chain({ALICE: 10_000, BOB: 100_000, CAROL: 0, PROPOSER: 0})
    register(ch, ALICE, BOB, TEMPLATE_PERCENTAGE_ROUTE_CLAUSE)

    attempts = [
        ("no-end-condition", {"on_arrival": True, "locked": True}),
        ("max-fires-end", {"on_arrival": True, "locked": True,
                           "max_fires": 3}),
        ("two-end-conditions", {"on_arrival": True, "locked": True,
                                "end_period_index": 2, "max_total": 5000}),
        ("negative-end", {"on_arrival": True, "locked": True,
                          "end_period_index": -1}),
    ]
    for i, (name, extra) in enumerate(attempts):
        tx = install_tx(owner=ALICE, sk=SK_ALICE,
                        seq=ch.seq.get(ALICE, 0),
                        recipients=[CAROL, ALICE], period_kind=1,
                        extra=extra)
        ch.block([tx], height=20 + i, ts=_ts(2026, 11, 30, 12 + i))
        fact(case=f"F5b-locked-{name}",
             accepted=ch.accepted(tx), receipt=ch.receipt(tx),
             rule_present=ch.book.get(ALICE) is not None)
        assert not ch.accepted(tx)
        assert ch.book.get(ALICE) is None


@native_only
def test_f5c_owner_alone_change_and_remove_refused_while_locked():
    ch = Chain({ALICE: 10_000, BOB: 100_000, CAROL: 0, EVE: 0,
                PROPOSER: 0})
    register(ch, ALICE, BOB, TEMPLATE_PERCENTAGE_ROUTE_CLAUSE)
    install = install_locked_route(ch, end_period_index=2, height=20,
                                   ts=_ts(2026, 11, 30, 12))
    assert ch.accepted(install), ch.receipt(install)
    rule_id = ch.book.get(ALICE).terms.rule_id

    before = credit(ch, ALICE, 1000, "f5c-credit-baseline", 21,
                    _ts(2026, 11, 30, 13))
    assert ch.bal[CAROL] == before[CAROL] + 200

    # 1. Owner-alone remove (correct rule id, no consent): refused.
    rm1 = remove_tx(seq=ch.seq.get(ALICE, 0), rule_id=rule_id)
    ch.block([rm1], height=22, ts=_ts(2026, 11, 30, 14))
    fact(case="F5c-remove-no-consent",
         accepted=ch.accepted(rm1), receipt=ch.receipt(rm1),
         rule_present=ch.book.get(ALICE) is not None)
    assert not ch.accepted(rm1)
    assert ch.receipt(rm1)["reason"] == "payout_not_removed"
    assert ch.book.get(ALICE) is not None

    # 2. Owner remove carrying a consent signed by a stranger
    #    (EVE, not the destination): refused.
    sig_stranger = consent_sig(SK_EVE, owner=ALICE, rule_id=rule_id,
                               action="remove")
    rm2 = remove_tx(seq=ch.seq.get(ALICE, 0), rule_id=rule_id,
                    destination_signature=sig_stranger)
    ch.block([rm2], height=23, ts=_ts(2026, 11, 30, 15))
    fact(case="F5c-remove-stranger-consent",
         accepted=ch.accepted(rm2), receipt=ch.receipt(rm2),
         rule_present=ch.book.get(ALICE) is not None)
    assert not ch.accepted(rm2)
    assert ch.book.get(ALICE) is not None

    # 3. Owner re-point (install naming EVE as destination), no
    #    consent: refused, and the book still holds v1.
    v2 = install_tx(owner=ALICE, sk=SK_ALICE,
                    seq=ch.seq.get(ALICE, 0),
                    recipients=[EVE, ALICE], period_kind=1,
                    extra={"on_arrival": True})
    ch.block([v2], height=24, ts=_ts(2026, 11, 30, 16))
    st = ch.book.get(ALICE)
    fact(case="F5c-repoint-no-consent",
         accepted=ch.accepted(v2), receipt=ch.receipt(v2),
         state=state_fields(st))
    assert not ch.accepted(v2)
    assert ch.receipt(v2)["reason"] == "payout_not_installed"
    assert st is not None and st.terms.rule_id == rule_id

    # The route still fires to the ORIGINAL destination.
    before = credit(ch, ALICE, 1000, "f5c-credit-after-attempts", 25,
                    _ts(2026, 11, 30, 17))
    fact(case="F5c-route-survives",
         carol_gain=ch.bal[CAROL] - before[CAROL],
         eve_gain=ch.bal[EVE] - before[EVE],
         state=state_fields(ch.book.get(ALICE)))
    assert ch.bal[CAROL] == before[CAROL] + 200
    assert ch.bal[EVE] == before[EVE]


@native_only
def test_f5d_destination_signed_remove_admitted():
    ch = Chain({ALICE: 10_000, BOB: 100_000, CAROL: 0, PROPOSER: 0})
    register(ch, ALICE, BOB, TEMPLATE_PERCENTAGE_ROUTE_CLAUSE)
    install = install_locked_route(ch, end_period_index=2, height=20,
                                   ts=_ts(2026, 11, 30, 12))
    assert ch.accepted(install), ch.receipt(install)
    rule_id = ch.book.get(ALICE).terms.rule_id

    sig = consent_sig(SK_CAROL, owner=ALICE, rule_id=rule_id,
                      action="remove")
    rm = remove_tx(seq=ch.seq.get(ALICE, 0), rule_id=rule_id,
                   destination_signature=sig)
    ch.block([rm], height=21, ts=_ts(2026, 11, 30, 13))
    fact(case="F5d-remove-with-destination-consent",
         accepted=ch.accepted(rm), receipt=ch.receipt(rm),
         book_size=len(ch.book),
         rule_present=ch.book.get(ALICE) is not None)
    assert ch.accepted(rm), ch.receipt(rm)
    assert ch.book.get(ALICE) is None
    assert len(ch.book) == 0

    before = credit(ch, ALICE, 1000, "f5d-credit-after-removal", 22,
                    _ts(2026, 11, 30, 14))
    fact(case="F5d-arrival-after-removal",
         alice_gain=ch.bal[ALICE] - before[ALICE],
         carol_gain=ch.bal[CAROL] - before[CAROL],
         payout_events=ch.payout_events())
    assert ch.bal[ALICE] == before[ALICE] + 1000
    assert ch.bal[CAROL] == before[CAROL]
    assert ch.payout_events() == []


@native_only
def test_f5e_destination_signed_replace_admitted():
    ch = Chain({ALICE: 10_000, BOB: 100_000, CAROL: 0, EVE: 0,
                DAVE: 0, PROPOSER: 0})
    register(ch, ALICE, BOB, TEMPLATE_PERCENTAGE_ROUTE_CLAUSE)
    install = install_locked_route(ch, end_period_index=2, height=20,
                                   ts=_ts(2026, 11, 30, 12))
    assert ch.accepted(install), ch.receipt(install)
    rule_id_v1 = ch.book.get(ALICE).terms.rule_id

    seq = ch.seq.get(ALICE, 0)
    anchor = _ts(2026, 11, 25)
    id_v2 = PayoutTerms(
        owner=ALICE, max_per_execution=10000, max_per_period=10000,
        recipients=(EVE, ALICE), period_kind=1, anchor_ts=anchor,
        sequence_number=seq, on_arrival=True).rule_id
    id_other = PayoutTerms(
        owner=ALICE, max_per_execution=10000, max_per_period=10000,
        recipients=(DAVE, ALICE), period_kind=1, anchor_ts=anchor,
        sequence_number=seq, on_arrival=True).rule_id

    # 1. Consent naming a DIFFERENT replacement: refused.
    sig_wrong = consent_sig(SK_CAROL, owner=ALICE, rule_id=rule_id_v1,
                            action="replace", new_rule_id=id_other)
    v2_bad = install_tx(owner=ALICE, sk=SK_ALICE, seq=seq,
                        recipients=[EVE, ALICE], period_kind=1,
                        extra={"on_arrival": True,
                               "destination_signature": sig_wrong})
    ch.block([v2_bad], height=21, ts=_ts(2026, 11, 30, 13))
    st = ch.book.get(ALICE)
    fact(case="F5e-replace-consent-for-other-replacement",
         accepted=ch.accepted(v2_bad), receipt=ch.receipt(v2_bad),
         state=state_fields(st))
    assert not ch.accepted(v2_bad)
    assert st is not None and st.terms.rule_id == rule_id_v1

    # 2. Consent naming THIS replacement: admitted.
    sig = consent_sig(SK_CAROL, owner=ALICE, rule_id=rule_id_v1,
                      action="replace", new_rule_id=id_v2)
    v2 = install_tx(owner=ALICE, sk=SK_ALICE,
                    seq=ch.seq.get(ALICE, 0),
                    recipients=[EVE, ALICE], period_kind=1,
                    extra={"on_arrival": True,
                           "destination_signature": sig})
    ch.block([v2], height=22, ts=_ts(2026, 11, 30, 14))
    st = ch.book.get(ALICE)
    fact(case="F5e-replace-with-destination-consent",
         accepted=ch.accepted(v2), receipt=ch.receipt(v2),
         rule_id_v1=rule_id_v1, state=state_fields(st))
    assert ch.accepted(v2), ch.receipt(v2)
    assert st is not None and st.terms.rule_id == id_v2

    before = credit(ch, ALICE, 1000, "f5e-credit-v2", 23,
                    _ts(2026, 11, 30, 15))
    fact(case="F5e-arrival-after-replacement",
         carol_gain=ch.bal[CAROL] - before[CAROL],
         eve_gain=ch.bal[EVE] - before[EVE],
         state=state_fields(ch.book.get(ALICE)))
    assert ch.bal[EVE] == before[EVE] + 200
    assert ch.bal[CAROL] == before[CAROL]


@native_only
def test_f5f_expiry_releases_the_lock():
    ch = Chain({ALICE: 10_000, BOB: 100_000, CAROL: 0, EVE: 10_000,
                PROPOSER: 0})
    register(ch, ALICE, BOB, TEMPLATE_PERCENTAGE_ROUTE_CLAUSE)
    register(ch, EVE, BOB, TEMPLATE_PERCENTAGE_ROUTE_CLAUSE)

    # ALICE's locked route, expiry = period 0 (weekly, anchor
    # 25 Nov 2026). Inside period 0 the owner-alone remove is
    # refused; in period 1 it is admitted with no consent.
    install = install_locked_route(ch, end_period_index=0, height=20,
                                   ts=_ts(2026, 11, 30, 12))
    assert ch.accepted(install), ch.receipt(install)
    rule_id = ch.book.get(ALICE).terms.rule_id

    before = credit(ch, ALICE, 1000, "f5f-credit-p0", 21,
                    _ts(2026, 11, 30, 13))
    assert ch.bal[CAROL] == before[CAROL] + 200  # lock never stops firing

    rm_early = remove_tx(seq=ch.seq.get(ALICE, 0), rule_id=rule_id)
    ch.block([rm_early], height=22, ts=_ts(2026, 12, 1, 12))
    fact(case="F5f-remove-before-expiry",
         accepted=ch.accepted(rm_early), receipt=ch.receipt(rm_early),
         rule_present=ch.book.get(ALICE) is not None)
    assert not ch.accepted(rm_early)
    assert ch.book.get(ALICE) is not None

    rm_late = remove_tx(seq=ch.seq.get(ALICE, 0), rule_id=rule_id)
    ch.block([rm_late], height=23, ts=_ts(2026, 12, 3, 12))
    fact(case="F5f-remove-after-expiry",
         accepted=ch.accepted(rm_late), receipt=ch.receipt(rm_late),
         book_size=len(ch.book),
         rule_present=ch.book.get(ALICE) is not None)
    assert ch.accepted(rm_late), ch.receipt(rm_late)
    assert ch.book.get(ALICE) is None

    # EVE's locked route, same expiry: after expiry the owner
    # re-points alone, no consent anywhere.
    install_e = install_locked_route(
        ch, end_period_index=0, height=24, ts=_ts(2026, 11, 30, 14),
        owner=EVE, sk=SK_EVE, recipients=(CAROL, EVE))
    assert ch.accepted(install_e), ch.receipt(install_e)
    v2 = install_tx(owner=EVE, sk=SK_EVE, seq=ch.seq.get(EVE, 0),
                    recipients=[ALICE, EVE], period_kind=1,
                    extra={"on_arrival": True})
    ch.block([v2], height=25, ts=_ts(2026, 12, 3, 13))
    st_e = ch.book.get(EVE)
    fact(case="F5f-repoint-after-expiry",
         accepted=ch.accepted(v2), receipt=ch.receipt(v2),
         state=state_fields(st_e))
    assert ch.accepted(v2), ch.receipt(v2)

    before = credit(ch, EVE, 1000, "f5f-eve-credit-v2", 26,
                    _ts(2026, 12, 3, 14))
    fact(case="F5f-arrival-after-expiry-repoint",
         alice_gain=ch.bal[ALICE] - before[ALICE],
         carol_gain=ch.bal[CAROL] - before[CAROL],
         state=state_fields(ch.book.get(EVE)))
    assert ch.bal[ALICE] == before[ALICE] + 200
    assert ch.bal[CAROL] == before[CAROL]


@native_only
def test_f5g_remove_with_held_refuses_gracefully():
    # F4d's scenario under the fix: the same composition rule,
    # the same 2,000 credit, the same owner remove at held 400 --
    # but now the remove is refused in its receipt and the block
    # APPLIES. No exception is raised anywhere in this test.
    ch = Chain({ALICE: 10_000, BOB: 100_000, CAROL: 0, PROPOSER: 0})
    register(ch, ALICE, BOB, COMPOSITION_CLAUSE_V2)
    install = install_tx(period_kind=1, extra={"on_arrival": True})
    ch.block([install], height=20, ts=_ts(2026, 11, 30, 12))
    assert ch.accepted(install), ch.receipt(install)
    rule_id = ch.book.get(ALICE).terms.rule_id

    before = credit(ch, ALICE, 2000, "f5g-credit-1", 21,
                    _ts(2026, 12, 1, 12))
    st = ch.book.get(ALICE)
    accounts_total = sum(v for k, v in ch.bal.items())
    fact(case="F5g-held-before-removal",
         alice_gain=ch.bal[ALICE] - before[ALICE],
         carol_gain=ch.bal[CAROL] - before[CAROL],
         accounts_total=accounts_total,
         state=state_fields(st))
    assert accounts_total == 110_000 - 400
    assert st.held == 400

    rm = remove_tx(seq=ch.seq.get(ALICE, 0), rule_id=rule_id)
    ch.block([rm], height=22, ts=_ts(2026, 12, 1, 13))  # must NOT raise
    st_after = ch.book.get(ALICE)
    fact(case="F5g-remove-with-held-refused",
         accepted=ch.accepted(rm), receipt=ch.receipt(rm),
         rule_present=st_after is not None,
         state=state_fields(st_after))
    assert not ch.accepted(rm)
    assert ch.receipt(rm)["reason"] == "payout_not_removed"
    assert st_after is not None
    assert st_after.held == 400
    assert st_after.settlements == [arrival_settlement_id("f5g-credit-1")]

    # The rule still routes: a second 2,000 credit settles the
    # same way, held grows to 800.
    before = credit(ch, ALICE, 2000, "f5g-credit-2", 23,
                    _ts(2026, 12, 1, 14))
    st = ch.book.get(ALICE)
    fact(case="F5g-route-survives-refused-removal",
         alice_gain=ch.bal[ALICE] - before[ALICE],
         carol_gain=ch.bal[CAROL] - before[CAROL],
         state=state_fields(st))
    assert st.held == 800
    assert ch.bal[ALICE] == before[ALICE] + 1400
    assert ch.bal[CAROL] == before[CAROL] + 200


@native_only
def test_f5h_consent_does_not_override_the_held_refusal():
    # A LOCKED composition rule holding 400. Here the first
    # declared recipient is ALICE herself (the F4d shape:
    # recipients [ALICE, CAROL]), so the destination consent is
    # ALICE's own second signature. Even with it, the remove is
    # refused while held > 0: consent answers the lock, not the
    # supply invariant.
    ch = Chain({ALICE: 10_000, BOB: 100_000, CAROL: 0, PROPOSER: 0})
    register(ch, ALICE, BOB, COMPOSITION_CLAUSE_V2)
    install = install_tx(period_kind=1,
                         extra={"on_arrival": True, "locked": True,
                                "end_period_index": 5})
    ch.block([install], height=20, ts=_ts(2026, 11, 30, 12))
    assert ch.accepted(install), ch.receipt(install)
    rule_id = ch.book.get(ALICE).terms.rule_id

    before = credit(ch, ALICE, 2000, "f5h-credit-1", 21,
                    _ts(2026, 12, 1, 12))
    st = ch.book.get(ALICE)
    fact(case="F5h-locked-held-before-removal",
         state=state_fields(st))
    assert st.held == 400
    assert st.terms.locked

    sig = consent_sig(SK_ALICE, owner=ALICE, rule_id=rule_id,
                      action="remove")
    rm = remove_tx(seq=ch.seq.get(ALICE, 0), rule_id=rule_id,
                   destination_signature=sig)
    ch.block([rm], height=22, ts=_ts(2026, 12, 1, 13))  # must NOT raise
    st_after = ch.book.get(ALICE)
    fact(case="F5h-consented-remove-with-held-refused",
         accepted=ch.accepted(rm), receipt=ch.receipt(rm),
         rule_present=st_after is not None,
         state=state_fields(st_after))
    assert not ch.accepted(rm)
    assert ch.receipt(rm)["reason"] == "payout_not_removed"
    assert st_after is not None
    assert st_after.held == 400


@native_only
def test_f5i_locked_clock_rule():
    ch = Chain({ALICE: 10_000, BOB: 100_000, CAROL: 0, EVE: 0,
                PROPOSER: 0})
    register(ch, ALICE, BOB, TEMPLATE_STANDING_PAYMENT_CLAUSE)

    # A locked clock rule: the clock form already demands exactly
    # one end condition; that end is the lock's expiry too.
    install = install_tx(owner=ALICE, sk=SK_ALICE,
                         seq=ch.seq.get(ALICE, 0),
                         recipients=[CAROL, ALICE], period_kind=1,
                         extra={"due": True, "locked": True,
                                "end_period_index": 0})
    ch.block([install], height=20, ts=_ts(2026, 11, 30, 12))
    assert ch.accepted(install), ch.receipt(install)
    st = ch.book.get(ALICE)
    rule_id = st.terms.rule_id
    fact(case="F5i-locked-clock-fires",
         carol_balance=ch.bal[CAROL], state=state_fields(st))
    assert ch.bal[CAROL] == 500
    assert st.fires == 1
    assert st.settlements == [clock_settlement_id(rule_id, 0)]

    # Inside the bound period, the owner alone cannot remove it.
    rm_early = remove_tx(seq=ch.seq.get(ALICE, 0), rule_id=rule_id)
    ch.block([rm_early], height=21, ts=_ts(2026, 12, 1, 12))
    fact(case="F5i-locked-clock-remove-before-expiry",
         accepted=ch.accepted(rm_early), receipt=ch.receipt(rm_early),
         rule_present=ch.book.get(ALICE) is not None)
    assert not ch.accepted(rm_early)
    assert ch.book.get(ALICE) is not None

    # Past the end, the lock has released (and the rule is inert):
    # the owner removes alone.
    rm_late = remove_tx(seq=ch.seq.get(ALICE, 0), rule_id=rule_id)
    ch.block([rm_late], height=22, ts=_ts(2026, 12, 3, 12))
    fact(case="F5i-locked-clock-remove-after-expiry",
         accepted=ch.accepted(rm_late), receipt=ch.receipt(rm_late),
         rule_present=ch.book.get(ALICE) is not None)
    assert ch.accepted(rm_late), ch.receipt(rm_late)
    assert ch.book.get(ALICE) is None
