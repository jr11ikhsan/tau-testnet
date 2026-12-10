"""Bounty 03 architecture revision (issue #47, verdict 7579189756):
which clause, the input map, refusal reasons for clause shapes other
than the guard/literal shape, and the refusal evaluation bound.

Mock evaluator, like test_b03_strategi_gate: each body is the clause
text and the verdict function is the semantics that text declares.
"""
import pytest

import tau_defs
from consensus import sender_policy
from consensus.policy_mock import MockPolicyEvaluator

import test_approval_apply as ap

LISTED = ap.ALICE
OTHER = ap.CAROL if hasattr(ap, "CAROL") else "11" * 48


@pytest.fixture(autouse=True)
def _reset():
    sender_policy.set_evaluator("apply", None)
    yield
    sender_policy.set_evaluator("apply", None)


def _judge(body, verdict, *, sender=LISTED, hold=0, context=1, facts=None):
    ev = MockPolicyEvaluator(pool="apply")
    ev.set_verdict(body, verdict)
    sender_policy.set_evaluator("apply", ev)
    values = {1: "100", 3: "{ #x" + sender + " }:bv[384]"}
    blocked, info = sender_policy.recipient_clause_blocks(
        lambda addr, stream: body if addr == ap.BOB else None,
        ap.BOB, values, hold=hold, context=context, pool="apply",
        facts=facts)
    return blocked, info, len(ev.verdict_calls)


def _ctx(inputs):
    return int(inputs.get("i16") or 0)


# --- which clause: one o5 clause, context discriminates ----------------

SEND_RECEIVE_BODY = (
    "(i16[t]:bv[64] = { #x0000 }:bv[64] || "
    "i17[t]:bv[64] <= { #x0258 }:bv[64]) "
    "? (o5[t]:bv[24] = { #x000001 }:bv[24]) "
    ": (o5[t]:bv[24] = { #x000000 }:bv[24])"
)


def _send_receive(inputs):
    if _ctx(inputs) == 0:
        return "1"
    return "1" if int(inputs.get("i17") or 0) <= 600 else "0"


def test_one_clause_holds_send_and_receive_together():
    # Outgoing pass (context 0, hold 0 overlay): admitted by the same
    # body that refuses an over-cap inbound park. No second clause,
    # no second output: i16 is the discriminator.
    blocked, info, _ = _judge(SEND_RECEIVE_BODY, _send_receive,
                               hold=0, context=0)
    assert not blocked
    blocked, info, _ = _judge(SEND_RECEIVE_BODY, _send_receive,
                               hold=700, context=2)
    assert blocked and info["code"] == "RECIPIENT_MAX_HOLD"
    assert info["max_hold_seconds"] == 600


def test_clause_not_reading_gate_streams_is_never_judged_inbound():
    body = ("i3[t]:bv[384] = { #x" + LISTED + " }:bv[384] "
            "? (o5[t]:bv[24] = { #x000001 }:bv[24]) "
            ": (o5[t]:bv[24] = { #x000000 }:bv[24])")
    blocked, info, calls = _judge(body, lambda i: "0", hold=700,
                                  context=2)
    assert not blocked and info is None and calls == 0


# --- the input map, verified -------------------------------------------

def test_gate_streams_reserved_exactly_when_fed():
    off = tau_defs.reserved_operation_keys(recipient_policy_active=False)
    on = tau_defs.reserved_operation_keys(recipient_policy_active=True)
    for idx in (16, 17, 28, 29, 32):
        assert idx not in off
        assert idx in on
    # Custom-input space on main starts at i26; the fact streams sit
    # inside it, which is why reservation is activation-scoped.
    assert tau_defs.REQUEST_CUSTOM_INPUT_MIN == 26


def test_sender_supplied_gate_values_never_reach_clause():
    forged = {16: "0", "i17": "0", "28": "0", 29: "0", "i32": "0"}
    out = sender_policy.recipient_hold_inputs(
        forged, hold=700, context=2, facts={28: 2142, 29: 1801,
                                            32: 172800})
    assert out[16] == "2" and out[17] == "700"
    assert out[28] == "2142" and out[29] == "1801"
    assert out[32] == "172800"
    for alias in ("16", "i16", "17", "i17", "28", "i28", "29", "i29",
                  "32", "i32"):
        assert alias not in out


def test_i16_double_claim_is_refused_in_code(monkeypatch):
    monkeypatch.setattr(tau_defs, "COOLDOWN_STREAM_ACTIVE", True)
    with pytest.raises(ValueError):
        tau_defs.reserved_operation_keys(recipient_policy_active=True)


def test_fact_encodings():
    class Terms:
        allowance_amount = 300
        allowance_period_seconds = 604800
        refund_delay = 1800
        expiry_seconds = 172800
    facts = sender_policy.condition_facts(Terms())
    assert facts[28] == 300 * 2592000 // 604800
    assert facts[29] == 1801  # encoded 1+N; 0 = never / no term
    assert facts[32] == 172800
    assert sender_policy.condition_facts(None) == {28: 0, 29: 0, 32: 0}


# --- refusal reason for other clause shapes ----------------------------

REFUSE_ALL_BODY = (
    "i16[t]:bv[64] = { #x0000 }:bv[64] "
    "? (o5[t]:bv[24] = { #x000001 }:bv[24]) "
    ": (o5[t]:bv[24] = { #x000000 }:bv[24])"
)


def test_refuse_all_shape_reads_plain_block_no_invented_code():
    blocked, info, calls = _judge(
        REFUSE_ALL_BODY, lambda i: "1" if _ctx(i) == 0 else "0",
        hold=700, context=2, facts={28: 100, 29: 5, 32: 100})
    assert blocked
    assert info["reason"] == "recipient_policy_block"
    assert "code" not in info
    print("refuse-all evaluations:", calls)


STREAM_VS_STREAM_BODY = (
    "(i16[t]:bv[64] = { #x0000 }:bv[64] || "
    "i17[t]:bv[64] <= i28[t]:bv[64]) "
    "? (o5[t]:bv[24] = { #x000001 }:bv[24]) "
    ": (o5[t]:bv[24] = { #x000000 }:bv[24])"
)


def test_stream_vs_stream_shape_attributes_hold_without_cap_number():
    def verdict(inputs):
        if _ctx(inputs) == 0:
            return "1"
        return "1" if int(inputs.get("i17") or 0) <= \
            int(inputs.get("i28") or 0) else "0"
    blocked, info, calls = _judge(
        STREAM_VS_STREAM_BODY, verdict, hold=700, context=2,
        facts={28: 300, 29: 0, 32: 0})
    assert blocked and info["code"] == "RECIPIENT_MAX_HOLD"
    # No literal cap exists in this shape; the printed cap is the
    # fed fact value itself, verified by re-judging at the boundary
    # for THIS payment — a per-payment threshold, not a clause cap.
    assert info["cap_kind"] == "threshold"
    assert info["max_hold_seconds"] == 300
    print("stream-vs-stream evaluations:", calls)


FLIPPED_BODY = (
    "(i16[t]:bv[64] = { #x0000 }:bv[64] || "
    "{ #x0258 }:bv[64] >= i17[t]:bv[64]) "
    "? (o5[t]:bv[24] = { #x000001 }:bv[24]) "
    ": (o5[t]:bv[24] = { #x000000 }:bv[24])"
)


def test_flipped_literal_shape_still_verifies_cap():
    blocked, info, calls = _judge(
        FLIPPED_BODY,
        lambda i: "1" if _ctx(i) == 0 or
        int(i.get("i17") or 0) <= 600 else "0",
        hold=700, context=2)
    assert blocked and info["code"] == "RECIPIENT_MAX_HOLD"
    assert info.get("max_hold_seconds") == 600
    print("flipped evaluations:", calls)


ALLOWLIST_PLUS_TERMS_BODY = (
    "(i16[t]:bv[64] = { #x0000 }:bv[64] || ("
    "i3[t]:bv[384] = { #x" + LISTED + " }:bv[384] && "
    "i28[t]:bv[64] <= { #x07d0 }:bv[64])) "
    "? (o5[t]:bv[24] = { #x000001 }:bv[24]) "
    ": (o5[t]:bv[24] = { #x000000 }:bv[24])"
)


def test_unlisted_and_bad_terms_attributes_no_code_on_a_guess():
    def verdict(inputs):
        if _ctx(inputs) == 0:
            return "1"
        return "1" if inputs.get("i3") == "#x" + LISTED and \
            int(inputs.get("i28") or 0) <= 2000 else "0"
    # Unlisted sender AND over-cap allowance: fixing either alone
    # still refuses, so no single-cause code is attributed.
    blocked, info, calls = _judge(
        ALLOWLIST_PLUS_TERMS_BODY, verdict, sender=OTHER, hold=0,
        context=1, facts={28: 2142, 29: 0, 32: 0})
    assert blocked
    assert info.get("code") != "RECIPIENT_SENDER_NOT_ALLOWED"
    print("allowlist+terms evaluations:", calls,
          "reason:", info["reason"], "code:", info.get("code"))


# --- refusal evaluation bound ------------------------------------------

def test_refusal_evaluation_count_is_bounded_by_construction():
    """Worst shape measured here: every probe family runs and none
    attributes. The count is a function of the clause's own change
    points and listed literals only — never of chain state — so a
    per-transaction ceiling can be stated and enforced at admission.
    """
    counts = {}
    for name, body, verdict, kw in [
        ("refuse-all", REFUSE_ALL_BODY,
         lambda i: "1" if _ctx(i) == 0 else "0",
         dict(hold=700, context=2, facts={28: 100, 29: 5, 32: 100})),
        ("allowlist+terms", ALLOWLIST_PLUS_TERMS_BODY,
         lambda i: "1" if _ctx(i) == 0 else "0",
         dict(sender=OTHER, hold=0, context=1,
              facts={28: 2142, 29: 0, 32: 0})),
    ]:
        _, _, calls = _judge(body, verdict, **kw)
        counts[name] = calls
    print("refusal evaluation counts:", counts)
    assert all(c <= 40 for c in counts.values())
