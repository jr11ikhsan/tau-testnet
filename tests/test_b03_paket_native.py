"""Bounty 03 five-point package (issues #47 + #76) on the native engine,
pin eb29225: one recipient evaluator judging every condition, the
deterministic refusal codes, and hold/release exactly-once.

Lane package (8 Dec 2026), from the B03 specification, not from any
rival's test. The recipient's combined clause is ONE body evaluated by
the one gate (`recipient_clause_blocks`, the same helper admission and
apply share): allow-list (i3, inbound contexts), hold cap (i16/i17:
600 s / 100 blocks), allowance cap (i28 <= 2_000 per 30 days), refund
bound (i29 <= 3_601 encoded), expiry floor (no expiry inside a day,
i32). What each scenario pins, through the real sendtx/createblock
paths on the real Tau engine:

- all conditions satisfied: a final payment settles and a termed park
  escrows;
- each condition failing alone refuses with its own code
  (RECIPIENT_SENDER_NOT_ALLOWED / RECIPIENT_MAX_HOLD /
  RECIPIENT_ALLOWANCE_LIMIT with the verified 2_000 cap printed under
  the combined clause / RECIPIENT_REFUND_DELAY / RECIPIENT_EXPIRY),
  the allow-list refusal moving no balance, sequence, mempool entry
  or escrow, and the same refusal repeated returns the same code
  (determinism);
- combined violations: two facts failing together report
  RECIPIENT_CONDITION_BLOCK with every measured fact; a hold+fact
  failure reports the same joint code with hold and unit;
- a clause that requires refundability refuses refund-never terms
  with RECIPIENT_REFUND_DELAY / timing "never";
- the approval route under the combined clause: release settles when
  the clause admits, and a clause requiring refundability refuses the
  release — an approval request carries no condition terms, so its
  facts judge as zero (measured, stated plainly);
- hold + release exactly once: escrow holds the full amount, the
  recipient is credited once at the release height and never again,
  a retract after release moves nothing, and a retract before
  release refunds the sender exactly once;
- a refusing payee refuses the whole batch: neither leg settles.

Harness: the expanded recipient suite's boot, imported not copied.
Skips exactly like the sibling native suites when the native module
is absent.
"""
import json
import os
import sys
import time
import unittest

import pytest
from py_ecc.bls import G2Basic

project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

try:
    import tau_native
    tau_native.load_tau_module()
    _NATIVE_TAU = True
except Exception:
    _NATIVE_TAU = False

import chain_state
import db
from bls_keys import SK_ALICE, SK_BOB, SK_MALLORY, sign_payload
from commands import sendtx
from consensus.approvals import STATUS_EXECUTED, STATUS_FAILED, ApprovalRequest
from consensus.retractable import parse_retractable_transfer
from tau_testnet_cli import tx as cli_tx
from test_recipient_controls_native_expand import (
    RECIPIENT,
    SENDER,
    STRANGER,
    _RecipientNativeHarness,
)

SK_AUTH, AUTH = 22222, G2Basic.SkToPk(22222).hex()

# One evaluator body: admit iff outgoing, or (listed sender AND hold
# within cap AND allowance within cap AND refund delay within bound
# AND expiry not inside a day). Ternary on both branches.
COMBINED_BODY = (
    "(i16[t]:bv[64] = { #x0000 }:bv[64] || ("
    "i3[t]:bv[384] = { #x" + SENDER + " }:bv[384] && "
    "!((i16[t]:bv[64] = { #x0002 }:bv[64] && i17[t]:bv[64] > { #x0258 }:bv[64]) || "
    "(i16[t]:bv[64] = { #x0003 }:bv[64] && i17[t]:bv[64] > { #x0064 }:bv[64])) && "
    "i28[t]:bv[64] <= { #x07d0 }:bv[64] && "
    "i29[t]:bv[64] <= { #x0e11 }:bv[64] && "
    "!(i32[t]:bv[64] > { #x0000 }:bv[64] && i32[t]:bv[64] < { #x15180 }:bv[64])"
    ")) ? (o5[t]:bv[24] = { #x000001 }:bv[24]) "
    ": (o5[t]:bv[24] = { #x000000 }:bv[24])"
)

# Requires refundability within the hour: never (0) and too-late both
# refuse. The parts 3-4 suite's canonical body.
REFUND_REQUIRED_BODY = (
    "((i29[t]:bv[64] = { #x0000 }:bv[64]) || "
    "(i29[t]:bv[64] > { #xe11 }:bv[64])) "
    "? (o5[t]:bv[24] = { #x000000 }:bv[24]) "
    ": (o5[t]:bv[24] = { #x000001 }:bv[24])"
)

# Sender tier: amounts over 1_000 need the approver's slot i18.
TIER_BODY = (
    "( (i1[t]:bv[24] > { #x0003e8 }:bv[24] && "
    "!(i18[t]:bv[384] = { #x" + AUTH + " }:bv[384])) "
    "? (o5[t]:bv[24] = { #x000000 }:bv[24]) "
    ": (o5[t]:bv[24] = { #x000001 }:bv[24]) )"
)

GOOD_TERMS = dict(
    allowance_amount=300, allowance_period_seconds=604800,
    refund_delay=1800, expiry_seconds=172800,
)


class _PaketHarness(_RecipientNativeHarness):
    def _park_terms(self, sender=SENDER, sk=SK_ALICE, amount=100,
                    hold_seconds=540, **terms):
        return self._park_full(
            sender, RECIPIENT, amount, sk,
            release_at_time=int(time.time()) + hold_seconds, **terms)[0]

    def _policy(self, res):
        return res.get("details", {}).get("recipient_policy", {})


@pytest.mark.skipif(not _NATIVE_TAU, reason="native tau module not available")
class TestCombinedEvaluatorNative(_PaketHarness, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self._install_clause(RECIPIENT, COMBINED_BODY)
        self._warm()

    def test_all_conditions_satisfied_settle_and_escrow(self):
        recip_before = chain_state._balances.get(RECIPIENT, 0)
        self._transfer(SENDER, RECIPIENT, 100, SK_ALICE)
        self.assertEqual(
            chain_state._balances.get(RECIPIENT, 0) - recip_before, 100)
        escrow_before = self._escrow_total()
        res = self._park_terms(**GOOD_TERMS)
        self.assertTrue(res["ok"], f"fully-termed park refused: {res}")
        self._mine(expected_txs=1)
        self.assertEqual(self._escrow_total() - escrow_before, 100)

    def test_each_condition_refuses_with_its_code(self):
        escrow_before = self._escrow_total()

        # Allow-list: unlisted sender, every term good. The gate proves
        # the cause by re-judging with the listed literal as sender
        # (everything else unchanged) and emits
        # RECIPIENT_SENDER_NOT_ALLOWED. End to end the refusal moves
        # nothing: balances, sequence, mempool and escrow are exactly
        # as before — the refused park pays no fee.
        state_before = (
            chain_state._balances.get(STRANGER, 0),
            chain_state._balances.get(RECIPIENT, 0),
            chain_state.get_sequence_number(STRANGER),
            db.get_mempool_txs(),
            self._escrow_total(),
        )
        res = self._park_terms(sender=STRANGER, sk=SK_MALLORY, **GOOD_TERMS)
        self.assertFalse(res["ok"], res)
        self.assertEqual(res.get("code"), "RECIPIENT_SENDER_NOT_ALLOWED", res)
        self.assertEqual(
            self._policy(res)["code"], "RECIPIENT_SENDER_NOT_ALLOWED", res)
        self.assertEqual(self._policy(res)["sender"], STRANGER, res)
        self.assertEqual(state_before, (
            chain_state._balances.get(STRANGER, 0),
            chain_state._balances.get(RECIPIENT, 0),
            chain_state.get_sequence_number(STRANGER),
            db.get_mempool_txs(),
            self._escrow_total(),
        ))

        # Hold cap: 700 s against the 600 s cap, terms good.
        res = self._park_terms(hold_seconds=700, **GOOD_TERMS)
        self.assertFalse(res["ok"], res)
        self.assertIn("RECIPIENT_MAX_HOLD", json.dumps(res), res)
        self.assertEqual(self._policy(res)["max_hold_seconds"], 600, res)

        # Allowance: 500/week = 2_142/30d against the 2_000 cap.
        bad = dict(GOOD_TERMS, allowance_amount=500)
        res = self._park_terms(**bad)
        self.assertFalse(res["ok"], res)
        self.assertIn("RECIPIENT_ALLOWANCE_LIMIT", json.dumps(res), res)
        self.assertEqual(self._policy(res)["allowance_30d"], 2142, res)
        # Under the COMBINED clause the allowance cap is verified and
        # printed too: paren-scope branch attribution names the i28
        # change point in the seconds context (it sits outside the
        # hold guards' groups), and threshold verification against
        # this payer's actual evaluation confirms 2_000.
        self.assertEqual(self._policy(res)["cap_kind"], "threshold", res)
        self.assertEqual(self._policy(res)["max_allowance_30d"], 2000, res)
        # Determinism: the identical refusal repeats identically.
        res2 = self._park_terms(**bad)
        self.assertEqual(
            self._policy(res2), self._policy(res), (res, res2))

        # Refund delay: encoded 7_201 (after 7_200 s) past the bound.
        res = self._park_terms(**dict(GOOD_TERMS, refund_delay=7200))
        self.assertFalse(res["ok"], res)
        self.assertIn("RECIPIENT_REFUND_DELAY", json.dumps(res), res)
        self.assertEqual(self._policy(res)["refund_delay"], 7201, res)

        # Expiry: inside a day.
        res = self._park_terms(**dict(GOOD_TERMS, expiry_seconds=3600))
        self.assertFalse(res["ok"], res)
        self.assertIn("RECIPIENT_EXPIRY", json.dumps(res), res)
        self.assertEqual(self._policy(res)["expiry_seconds"], 3600, res)

        # Nothing queued, nothing escrowed, in any refusal.
        self.assertEqual(db.get_mempool_txs(), [])
        self.assertEqual(self._escrow_total(), escrow_before)

    def test_combined_violations_attribution(self):
        # Allowance + refund failing together: neither fact alone
        # explains the block, zeroing both admits — the combined code
        # with every measured fact.
        res = self._park_terms(**dict(
            GOOD_TERMS, allowance_amount=500, refund_delay=7200))
        self.assertFalse(res["ok"], res)
        self.assertIn("RECIPIENT_CONDITION_BLOCK", json.dumps(res), res)
        policy = self._policy(res)
        self.assertEqual(policy["allowance_30d"], 2142, res)
        self.assertEqual(policy["refund_delay"], 7201, res)

        # Hold + allowance failing together: hold-0 alone still
        # refuses, zeroed facts at the full hold still refuse, hold-0
        # with zeroed facts admits — the joint code with the measured
        # hold, unit and facts.
        res = self._park_terms(
            hold_seconds=700, **dict(GOOD_TERMS, allowance_amount=500))
        self.assertFalse(res["ok"], res)
        self.assertIn("RECIPIENT_CONDITION_BLOCK", json.dumps(res), res)
        policy = self._policy(res)
        self.assertEqual(policy["hold"], 700, res)
        self.assertEqual(policy["unit"], "seconds", res)
        self.assertEqual(policy["allowance_30d"], 2142, res)

    def test_refund_never_refused_when_clause_requires_it(self):
        self._install_clause(RECIPIENT, REFUND_REQUIRED_BODY)
        res = self._park_terms()  # no refund term: never refundable
        self.assertFalse(res["ok"], res)
        self.assertIn("RECIPIENT_REFUND_DELAY", json.dumps(res), res)
        self.assertEqual(self._policy(res)["refund_timing"], "never", res)
        res = self._park_terms(refund_delay=1800)
        self.assertTrue(res["ok"], res)

    def test_refusing_payee_refuses_the_whole_batch(self):
        bal_sender = chain_state._balances.get(SENDER, 0)
        bal_stranger = chain_state._balances.get(STRANGER, 0)
        bal_recip = chain_state._balances.get(RECIPIENT, 0)
        tx = json.dumps(sign_payload({
            "sender_pubkey": STRANGER,
            "sequence_number": chain_state.get_sequence_number(STRANGER),
            "expiration_time": int(time.time()) + 3600,
            "expire_at_height": 5000,
            "operations": {"1": [[STRANGER, SENDER, "100"],
                                 [STRANGER, RECIPIENT, "100"]]},
            "fee_limit": "50",
        }, SK_MALLORY))
        res = sendtx.queue_transaction(tx, propagate=False)
        self.assertFalse(res["ok"], f"mixed batch admitted: {res}")
        self.assertEqual(db.get_mempool_txs(), [])
        self._seal_empty(1)
        self.assertEqual(chain_state._balances.get(SENDER, 0), bal_sender)
        self.assertEqual(chain_state._balances.get(STRANGER, 0), bal_stranger)
        self.assertEqual(chain_state._balances.get(RECIPIENT, 0), bal_recip)


@pytest.mark.skipif(not _NATIVE_TAU, reason="native tau module not available")
class TestApprovalUnderCombinedClauseNative(_PaketHarness, unittest.TestCase):
    def setUp(self):
        super().setUp()
        chain_state._lifecycle_manager.activate_approval_slots()
        self._install_clause(SENDER, TIER_BODY)
        self._warm()

    def _request_and_vote(self, amount=5000):
        seq = chain_state.get_sequence_number(SENDER)
        expire = self._head() + 500
        payload = cli_tx.build_approval_request_tx(
            sender_pubkey=SENDER, sequence_number=seq,
            expiration_time=int(time.time()) + 3600,
            recipient_pubkey=RECIPIENT, amount=amount,
            expire_at_height=expire, approvers={18: AUTH},
            fee_limit="1000")
        res = sendtx.queue_transaction(
            json.dumps(sign_payload(payload, SK_ALICE)), propagate=False)
        self.assertTrue(res["ok"], f"approval request refused: {res}")
        self._mine(expected_txs=1)
        req_id = ApprovalRequest(
            sender_pubkey=SENDER, recipient_pubkey=RECIPIENT, amount=amount,
            sequence_number=seq, expire_at_height=expire,
            approvers={18: AUTH}, custom_inputs={}).request_id_hex
        vote = cli_tx.build_transfer_vote_tx(
            sender_pubkey=AUTH,
            sequence_number=chain_state.get_sequence_number(AUTH),
            expiration_time=int(time.time()) + 3600,
            expire_at_height=5000, request_id=req_id,
            approve=True, fee_limit="0")
        res = sendtx.queue_transaction(
            json.dumps(sign_payload(vote, SK_AUTH)), propagate=False)
        self.assertTrue(res["ok"], f"approving vote refused: {res}")
        self._mine(expected_txs=1)
        book = chain_state._lifecycle_manager.approval_requests
        return book.terminal_status.get(bytes.fromhex(req_id))

    def test_approval_release_settles_under_combined_clause(self):
        self._install_clause(RECIPIENT, COMBINED_BODY)
        recip_before = chain_state._balances.get(RECIPIENT, 0)
        status = self._request_and_vote()
        self.assertEqual(status, STATUS_EXECUTED)
        self.assertEqual(
            chain_state._balances.get(RECIPIENT, 0) - recip_before, 5000)

    def test_approval_carries_no_terms_refund_clause_refuses(self):
        # An approval request has no condition-terms fields, so the
        # release judges every fact as zero. A recipient whose clause
        # requires refundability therefore refuses the release even
        # though the approver voted — approval cannot manufacture
        # terms the payment does not carry.
        self._install_clause(RECIPIENT, REFUND_REQUIRED_BODY)
        recip_before = chain_state._balances.get(RECIPIENT, 0)
        status = self._request_and_vote()
        self.assertEqual(status, STATUS_FAILED)
        self.assertEqual(chain_state._balances.get(RECIPIENT, 0), recip_before)


@pytest.mark.skipif(not _NATIVE_TAU, reason="native tau module not available")
class TestHoldReleaseExactlyOnceNative(_PaketHarness, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self._install_clause(RECIPIENT, COMBINED_BODY)
        self._warm()

    def test_hold_release_exactly_once(self):
        release_height = self._head() + 5
        res, payload = self._park_full(
            SENDER, RECIPIENT, 250, SK_ALICE,
            release_at_height=release_height, **GOOD_TERMS)
        self.assertTrue(res["ok"], f"termed park refused: {res}")
        self._mine(expected_txs=1)
        rid = parse_retractable_transfer(payload).retractable_id.hex()
        recip_before = chain_state._balances.get(RECIPIENT, 0)
        escrow_before = self._escrow_total()
        self.assertEqual(escrow_before, 250)

        while self._head() + 1 < release_height:
            self._seal_empty(1)
            self.assertEqual(
                chain_state._balances.get(RECIPIENT, 0), recip_before)
            self.assertEqual(self._escrow_total(), 250)
        while self._head() < release_height:
            self._seal_empty(1)
        self.assertEqual(
            chain_state._balances.get(RECIPIENT, 0) - recip_before, 250)
        self.assertEqual(self._escrow_total(), 0)

        # Further blocks credit nothing more.
        self._seal_empty(3)
        self.assertEqual(
            chain_state._balances.get(RECIPIENT, 0) - recip_before, 250)

        # A retract after release moves nothing, however it surfaces.
        sender_before = chain_state._balances.get(SENDER, 0)
        retract = cli_tx.build_retract_transfer_tx(
            sender_pubkey=SENDER,
            sequence_number=chain_state.get_sequence_number(SENDER),
            expiration_time=int(time.time()) + 3600,
            expire_at_height=self._head() + 50,
            retractable_id=rid, fee_limit="0")
        res = sendtx.queue_transaction(
            json.dumps(sign_payload(retract, SK_ALICE)), propagate=False)
        if res["ok"]:
            self._mine(expected_txs=1)
        self.assertEqual(chain_state._balances.get(SENDER, 0), sender_before)
        self.assertEqual(
            chain_state._balances.get(RECIPIENT, 0) - recip_before, 250)
        self.assertEqual(self._escrow_total(), 0)

    def test_retract_before_release_refunds_exactly_once(self):
        res, payload = self._park_full(
            SENDER, RECIPIENT, 250, SK_ALICE,
            release_at_height=self._head() + 10, **GOOD_TERMS)
        self.assertTrue(res["ok"], f"termed park refused: {res}")
        self._mine(expected_txs=1)
        rid = parse_retractable_transfer(payload).retractable_id.hex()
        recip_before = chain_state._balances.get(RECIPIENT, 0)
        sender_before = chain_state._balances.get(SENDER, 0)

        for _ in range(2):
            retract = cli_tx.build_retract_transfer_tx(
                sender_pubkey=SENDER,
                sequence_number=chain_state.get_sequence_number(SENDER),
                expiration_time=int(time.time()) + 3600,
                expire_at_height=self._head() + 50,
                retractable_id=rid, fee_limit="0")
            res = sendtx.queue_transaction(
                json.dumps(sign_payload(retract, SK_ALICE)), propagate=False)
            if res["ok"]:
                self._mine(expected_txs=1)
        self.assertEqual(
            chain_state._balances.get(SENDER, 0) - sender_before, 250)
        self.assertEqual(chain_state._balances.get(RECIPIENT, 0), recip_before)
        self.assertEqual(self._escrow_total(), 0)


if __name__ == "__main__":
    unittest.main()
