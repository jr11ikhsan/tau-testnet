"""Stage A (Bounty 01): payout and grant clauses register through the
production offer lifecycle.

Before Stage A the offer path admitted only single-output clauses (o5), so a
payout clause (o20 leg count + o21.. leg streams, filed under stream 24) and
a grant clause (o29) could only enter the registry by writing
``accepted_clauses`` directly -- the gap the bounty review named. These tests
drive the real path: offer -> admit -> accept decision -> registry lookup,
which is the same lookup payout admission (stream 24) and grant admission
(stream 29) perform.
"""
import pytest

from bls_keys import pubkey_hex
from consensus.grants import CANONICAL_GRANT_CLAUSE
from consensus.payouts import TEMPLATE_PERCENTAGE_ROUTE_CLAUSE
from consensus.rule_offers import (
    RuleOffer,
    RuleOfferDecision,
    RuleOfferLifecycleManager,
    clause_body_v1,
)

OFFERER = pubkey_hex(9101)
OWNER = pubkey_hex(9102)
HEIGHT = 20
EXPIRE = 5000

POLICY_CLAUSE = "always ( (o5[t]:bv[24] = { #x000001 }:bv[24]) )."
LEG_WITHOUT_COUNT = "always (o21[t]:bv[24] = { #x000001 }:bv[24])."
MIXED_CLAUSE = (
    "always (o20[t]:bv[24] = { #x000001 }:bv[24]"
    " && o5[t]:bv[24] = { #x000001 }:bv[24])."
)


def register(manager, rule_text):
    offer = RuleOffer(
        offerer_pubkey=OFFERER,
        recipient_pubkey=OWNER,
        rule_text=rule_text,
        expire_at_height=EXPIRE,
    )
    ok, reason = manager.can_admit_offer(offer, HEIGHT)
    assert ok, reason
    assert manager.submit_offer(offer)
    decision = RuleOfferDecision(
        offer_id=offer.offer_id,
        actor_pubkey=OWNER,
        accept=True,
        rule_text=rule_text,
    )
    ok, reason = manager.can_admit_decision(decision)
    assert ok, reason
    return manager.submit_decision(decision)


def test_payout_clause_registers_through_offer_lifecycle():
    manager = RuleOfferLifecycleManager()
    target = register(manager, TEMPLATE_PERCENTAGE_ROUTE_CLAUSE)
    assert target == 24
    assert manager.clause_for(OWNER, 24) == clause_body_v1(
        TEMPLATE_PERCENTAGE_ROUTE_CLAUSE
    )


def test_grant_clause_registers_through_offer_lifecycle():
    manager = RuleOfferLifecycleManager()
    target = register(manager, CANONICAL_GRANT_CLAUSE)
    assert target == 29
    assert manager.clause_for(OWNER, 29) == clause_body_v1(CANONICAL_GRANT_CLAUSE)


def test_policy_clause_still_registers_on_o5():
    manager = RuleOfferLifecycleManager()
    target = register(manager, POLICY_CLAUSE)
    assert target == 5
    assert manager.clause_for(OWNER, 5) == clause_body_v1(POLICY_CLAUSE)


def test_leg_streams_without_leg_count_are_rejected():
    manager = RuleOfferLifecycleManager()
    offer = RuleOffer(
        offerer_pubkey=OFFERER,
        recipient_pubkey=OWNER,
        rule_text=LEG_WITHOUT_COUNT,
        expire_at_height=EXPIRE,
    )
    ok, reason = manager.can_admit_offer(offer, HEIGHT)
    assert not ok
    assert "not an accepted target stream" in reason


def test_mixed_payout_and_policy_streams_are_rejected():
    manager = RuleOfferLifecycleManager()
    offer = RuleOffer(
        offerer_pubkey=OFFERER,
        recipient_pubkey=OWNER,
        rule_text=MIXED_CLAUSE,
        expire_at_height=EXPIRE,
    )
    ok, reason = manager.can_admit_offer(offer, HEIGHT)
    assert not ok
    assert "exactly one output stream" in reason
