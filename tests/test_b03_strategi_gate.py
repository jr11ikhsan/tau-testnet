"""Bounty 03 empty cells (issue #47), strategy round 2026-12-09:
the combined clause's allowance cap verified and printed, the
allow-list refusal code, the hold+facts joint code, and the gate's
evaluation cost counted deterministically.

Mock evaluator throughout, exactly like test_recipient_controls: the
body below is the combined clause (allow-list, hold cap 600 s / 100
blocks, allowance i28 <= 2_000/30d, refund i29 <= 3_601 encoded,
expiry floor i32), and the verdict function is the semantics that
text declares. The native suite (test_b03_paket_native) pins the same
cells on the real engine through sendtx.
"""
import pytest

from consensus import sender_policy
from consensus.policy_mock import MockPolicyEvaluator

import test_approval_apply as ap

LISTED = ap.ALICE

COMBINED_BODY = (
    "(i16[t]:bv[64] = { #x0000 }:bv[64] || ("
    "i3[t]:bv[384] = { #x" + LISTED + " }:bv[384] && "
    "!((i16[t]:bv[64] = { #x0002 }:bv[64] && i17[t]:bv[64] > { #x0258 }:bv[64]) || "
    "(i16[t]:bv[64] = { #x0003 }:bv[64] && i17[t]:bv[64] > { #x0064 }:bv[64])) && "
    "i28[t]:bv[64] <= { #x07d0 }:bv[64] && "
    "i29[t]:bv[64] <= { #x0e11 }:bv[64] && "
    "!(i32[t]:bv[64] > { #x0000 }:bv[64] && i32[t]:bv[64] < { #x15180 }:bv[64])"
    ")) ? (o5[t]:bv[24] = { #x000001 }:bv[24]) "
    ": (o5[t]:bv[24] = { #x000000 }:bv[24])"
)


def combined_verdict(inputs):
    ctx = int(inputs.get("i16") or 0)
    if ctx == 0:
        return "1"
    hold = int(inputs.get("i17") or 0)
    ok = (
        inputs.get("i3") == "#x" + LISTED
        and not (ctx == 2 and hold > 600)
        and not (ctx == 3 and hold > 100)
        and int(inputs.get("i28") or 0) <= 2000
        and int(inputs.get("i29") or 0) <= 3601
        and not (0 < int(inputs.get("i32") or 0) < 86400)
    )
    return "1" if ok else "0"


GOOD_FACTS = {28: 1285, 29: 1801, 32: 172800}


@pytest.fixture(autouse=True)
def _reset_overrides():
    sender_policy.set_evaluator("apply", None)
    yield
    sender_policy.set_evaluator("apply", None)


def _judge(sender=LISTED, hold=540, context=2, facts=GOOD_FACTS,
           body=COMBINED_BODY, verdict=combined_verdict, amount="100"):
    ev = MockPolicyEvaluator(pool="apply")
    ev.set_verdict(body, verdict)
    sender_policy.set_evaluator("apply", ev)
    values = {1: amount, 3: "{ #x" + sender + " }:bv[384]"}
    blocked, info = sender_policy.recipient_clause_blocks(
        lambda addr, stream: body if addr == ap.BOB else None,
        ap.BOB, values, hold=hold, context=context, pool="apply",
        facts=facts)
    return blocked, info, len(ev.verdict_calls)


# --- paren-scope branch attribution ------------------------------------------

def test_change_points_are_scoped_by_parenthesis_group():
    points = sender_policy._branch_change_points
    # The allowance comparison sits after the hold guards but outside
    # their groups: it applies to every context, so its change point is
    # named in the seconds context too (the old positional attribution
    # swallowed it into the i16=3 branch and named nothing).
    for ctx in (1, 2, 3):
        assert points(COMBINED_BODY, ctx, {}, stream=28) == [2000]
    # The hold comparisons stay inside their own guard groups.
    assert points(COMBINED_BODY, 2, {}, stream=17) == [600]
    assert points(COMBINED_BODY, 3, {}, stream=17) == [100]
    assert points(COMBINED_BODY, 1, {}, stream=17) is None


def test_mention_before_its_guard_in_the_group_is_still_scoped():
    body = (
        "((i17[t]:bv[64] > { #x0258 }:bv[64] && "
        "i16[t]:bv[64] = { #x0002 }:bv[64])) "
        "? (o5[t]:bv[24] = { #x000000 }:bv[24]) "
        ": (o5[t]:bv[24] = { #x000001 }:bv[24])"
    )
    assert sender_policy._branch_change_points(body, 2, {}) == [600]
    assert sender_policy._branch_change_points(body, 3, {}) is None


# --- the combined clause's allowance cap --------------------------------------

def test_combined_allowance_cap_is_verified_and_printed():
    blocked, info, _evals = _judge(facts={**GOOD_FACTS, 28: 2142})
    assert blocked is True
    assert info["code"] == "RECIPIENT_ALLOWANCE_LIMIT"
    assert info["allowance_30d"] == 2142
    assert info["cap_kind"] == "threshold"
    assert info["max_allowance_30d"] == 2000


def test_a_wrong_cap_number_is_never_printed():
    """The text names 2_000 but the rule as judged thresholds at 1_500:
    threshold verification refuses the number, cap_kind stays "rule"."""
    def verdict(inputs):
        if int(inputs.get("i16") or 0) == 0:
            return "1"
        return "1" if int(inputs.get("i28") or 0) <= 1500 else "0"

    blocked, info, _evals = _judge(
        facts={**GOOD_FACTS, 28: 2142}, verdict=verdict)
    assert blocked is True
    assert info["code"] == "RECIPIENT_ALLOWANCE_LIMIT"
    assert info["cap_kind"] == "rule"
    assert "max_allowance_30d" not in info


# --- allow-list attribution ----------------------------------------------------

def test_allowlist_refusal_carries_its_code():
    blocked, info, _evals = _judge(sender=ap.STRANGER)
    assert blocked is True
    assert info["reason"] == "recipient_sender_not_allowed"
    assert info["code"] == "RECIPIENT_SENDER_NOT_ALLOWED"
    assert info["sender"] == ap.STRANGER


def test_allowlist_refusal_on_a_final_payment_carries_its_code():
    blocked, info, _evals = _judge(
        sender=ap.STRANGER, hold=0, context=1, facts=None)
    assert blocked is True
    assert info["code"] == "RECIPIENT_SENDER_NOT_ALLOWED"


def test_unlisted_sender_with_bad_terms_gets_no_code():
    """Replacing the sender with the listed literal still refuses when
    the terms fail, so the block is not proven to be the allow-list
    and no code is attributed."""
    blocked, info, _evals = _judge(
        sender=ap.STRANGER, hold=700,
        facts={28: 2142, 29: 7201, 32: 3600})
    assert blocked is True
    assert info["reason"] == "recipient_policy_block"
    assert "code" not in info


def test_unlisted_sender_under_an_amount_floor_gets_no_code():
    body = (
        "(i16[t]:bv[64] = { #x0000 }:bv[64] || ("
        "i3[t]:bv[384] = { #x" + LISTED + " }:bv[384] && "
        "i1[t]:bv[24] >= { #x03e8 }:bv[24])) "
        "? (o5[t]:bv[24] = { #x000001 }:bv[24]) "
        ": (o5[t]:bv[24] = { #x000000 }:bv[24])"
    )

    def verdict(inputs):
        if int(inputs.get("i16") or 0) == 0:
            return "1"
        ok = inputs.get("i3") == "#x" + LISTED \
            and int(inputs.get("i1") or 0) >= 1000
        return "1" if ok else "0"

    blocked, info, _evals = _judge(
        sender=ap.STRANGER, hold=0, context=1, facts=None,
        body=body, verdict=verdict, amount="100")
    assert blocked is True
    assert info["reason"] == "recipient_policy_block"
    assert "code" not in info


# --- hold + facts jointly -------------------------------------------------------

def test_hold_and_allowance_together_carry_the_joint_code():
    blocked, info, _evals = _judge(
        hold=700, facts={**GOOD_FACTS, 28: 2142})
    assert blocked is True
    assert info["reason"] == "recipient_condition_block"
    assert info["code"] == "RECIPIENT_CONDITION_BLOCK"
    assert info["hold"] == 700 and info["unit"] == "seconds"
    assert info["allowance_30d"] == 2142
    assert info["refund_delay"] == 1801
    assert info["expiry_seconds"] == 172800


# --- gate cost, counted ---------------------------------------------------------
#
# Clause evaluations inside recipient_clause_blocks, deterministic counts
# (not timing), pinned exactly so a probe-order change is a visible
# decision. Breakdown for the combined clause: the fact probes are
# {0, 1, unit max, change points and successors} per fact stream —
# 5 each for i28/i29/i32 here.

def test_gate_evaluation_counts():
    # Admit: the single judging evaluation, nothing else.
    blocked, _info, evals = _judge()
    assert blocked is False and evals == 1

    # Hold refusal: initial + hold-0 probe + 4 threshold-verification
    # evaluations (0, unit max, cap, cap+1).
    blocked, info, evals = _judge(hold=700)
    assert info["code"] == "RECIPIENT_MAX_HOLD" and evals == 6

    # Allowance refusal: initial + hold-0 probe + first admitting fact
    # probe + 4 threshold-verification evaluations.
    blocked, info, evals = _judge(facts={**GOOD_FACTS, 28: 2142})
    assert info["code"] == "RECIPIENT_ALLOWANCE_LIMIT" and evals == 7

    # Allow-list refusal, termed park: initial + hold-0 probe + 15 fact
    # probes + zeroed-facts probe + joint hold/facts probe + the
    # listed-sender probe that admits.
    blocked, info, evals = _judge(sender=ap.STRANGER)
    assert info["code"] == "RECIPIENT_SENDER_NOT_ALLOWED" and evals == 20

    # Allow-list refusal, final payment (no hold, no terms): initial +
    # 12 fact probes + the listed-sender probe.
    blocked, info, evals = _judge(
        sender=ap.STRANGER, hold=0, context=1, facts=None)
    assert info["code"] == "RECIPIENT_SENDER_NOT_ALLOWED" and evals == 14

    # Hold+allowance joint refusal: initial + hold-0 probe + 15 fact
    # probes + zeroed-facts probe + the joint probe that admits.
    blocked, info, evals = _judge(
        hold=700, facts={**GOOD_FACTS, 28: 2142})
    assert info["code"] == "RECIPIENT_CONDITION_BLOCK" and evals == 19
