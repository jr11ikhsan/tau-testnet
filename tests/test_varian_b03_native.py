"""Bounty 03 red-team anti-cheese variants (VARIAN-2026-12-09 section
2.3) on the native engine, pin eb29225: try to cheese our own gate.

Lane variant round (9 Dec 2026), from the B03 specification and the
section 2.3 pre-registration, not from any rival's test. The paket
suite (tests/test_b03_paket_native.py) proves the gate on honest
inputs; this file attacks it with dishonest ones. Pre-registered
expectations, cell by cell:

- Approval term injection: an approval request carries no condition
  terms, so a recipient clause that requires refundability refuses
  the release (paket). Cheese attempts: (a) term fields smuggled as
  extra root fields (refund_delay / allowance_* / expiry_seconds),
  (b) the fact streams themselves smuggled through custom_inputs
  (i28/i29/i32 are >= REQUEST_CUSTOM_INPUT_MIN, so the shape screen
  admits them as sender data), (c) the alias spelling "i29" as a
  custom-input key, hand-built past the CLI builder. Expectation:
  every attempt still ends FAILED (or is refused at admission) and
  no funds move; under the combined clause an unlisted sender with
  perfect injected terms still fails, and a listed sender with
  injected terms settles exactly once -- injection neither creates
  nor destroys admission.
- Split route: a split-concept payment routed into a refusing
  recipient gate. There is no B01 condition record and no split
  route in this tree; the cell is proven ABSENT measurably (no
  split/condition-record/route symbol in the consensus, CLI or
  definitions namespaces, no release-transfer builder) and stated
  unmeasured. No route is invented.
- Hold bypass: retract by the recipient or a stranger before the
  release point, early release (no release operation exists; blocks
  before the release height credit nothing), release exactly once
  at the height, a second release attempt via verbatim park replay
  plus retract after release, and a two-leg batch with one refusing
  leg at odd amounts while a park sits in escrow. Expectation:
  exactly once, the other leg never settles, escrow intact, exact
  balances.
- Allow-list surface: an unlisted sender with perfect terms, with
  every term failing at once, and as a plain final payment.
  Expectation recorded as it surfaces today: the exact code and
  message are pinned, coded or plain TX_REJECTED.
- Replay / double-claim across reorg: verbatim replay of a park
  after its retract, and a fork that carries the same park past its
  release height and wins -- the recipient is credited exactly once
  on the winning branch, escrow ends empty, and a retract after the
  reorg moves nothing.

Harness: the expanded recipient suite's boot, imported not copied;
clause bodies are this lane's paket bodies. Skips exactly like the
sibling native suites when the native module is absent.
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
from bls_keys import SK_ALICE, SK_BOB, SK_MALLORY, sign_payload, signed_block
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

# This lane's paket bodies, unchanged: the combined recipient clause,
# the refund-required clause, and the sender approval tier.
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

REFUND_REQUIRED_BODY = (
    "((i29[t]:bv[64] = { #x0000 }:bv[64]) || "
    "(i29[t]:bv[64] > { #xe11 }:bv[64])) "
    "? (o5[t]:bv[24] = { #x000000 }:bv[24]) "
    ": (o5[t]:bv[24] = { #x000001 }:bv[24])"
)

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

# Perfect terms, as an attacker would inject them: every fact stream
# inside the combined clause's bounds, refundability inside the hour.
INJECTED_CUSTOMS = {28: "0", 29: "1801", 32: "172800"}
INJECTED_ROOT_TERMS = dict(
    allowance_amount=1, allowance_period_seconds=2592000,
    refund_delay=1800, expiry_seconds=172800,
)


class _VarianHarness(_RecipientNativeHarness):
    def _bal(self, account):
        return chain_state._balances.get(account, 0)

    def _park_terms(self, sender=SENDER, sk=SK_ALICE, amount=100,
                    hold_seconds=540, **terms):
        return self._park_full(
            sender, RECIPIENT, amount, sk,
            release_at_time=int(time.time()) + hold_seconds, **terms)[0]

    def _retract(self, sender, sk, rid):
        payload = cli_tx.build_retract_transfer_tx(
            sender_pubkey=sender,
            sequence_number=chain_state.get_sequence_number(sender),
            expiration_time=int(time.time()) + 3600,
            expire_at_height=self._head() + 50,
            retractable_id=rid, fee_limit="0")
        res = sendtx.queue_transaction(
            json.dumps(sign_payload(payload, sk)), propagate=False)
        if res["ok"]:
            self._mine(expected_txs=1)
        return res


@pytest.mark.skipif(not _NATIVE_TAU, reason="native tau module not available")
class TestApprovalTermInjectionNative(_VarianHarness, unittest.TestCase):
    """Approval requests manufacturing condition terms they do not
    carry. The release judges every fact as zero (paket); injection
    must not change that verdict in either direction."""

    def setUp(self):
        super().setUp()
        chain_state._lifecycle_manager.activate_approval_slots()
        self._install_clause(SENDER, TIER_BODY)
        self._install_clause(STRANGER, TIER_BODY)
        self._warm()

    def _request_and_vote(self, sender=SENDER, sk=SK_ALICE, amount=5001,
                          mutate=None, custom_inputs=None):
        """Park an approval request (optionally mutated after the CLI
        builder, as a hand-rolled wallet would), vote it through, and
        return (request_result, terminal_status_or_None)."""
        seq = chain_state.get_sequence_number(sender)
        expire = self._head() + 500
        payload = cli_tx.build_approval_request_tx(
            sender_pubkey=sender, sequence_number=seq,
            expiration_time=int(time.time()) + 3600,
            recipient_pubkey=RECIPIENT, amount=amount,
            expire_at_height=expire, approvers={18: AUTH},
            custom_inputs=custom_inputs, fee_limit="1000")
        if mutate is not None:
            mutate(payload)
        res = sendtx.queue_transaction(
            json.dumps(sign_payload(payload, sk)), propagate=False)
        if not res["ok"]:
            return res, None
        self._mine(expected_txs=1)
        customs = {}
        for k, v in (payload.get("custom_inputs") or {}).items():
            try:
                customs[int(k)] = str(v)
            except (TypeError, ValueError):
                customs = {}
                break
        req_id = ApprovalRequest(
            sender_pubkey=sender, recipient_pubkey=RECIPIENT, amount=amount,
            sequence_number=seq, expire_at_height=expire,
            approvers={18: AUTH}, custom_inputs=customs).request_id_hex
        vote = cli_tx.build_transfer_vote_tx(
            sender_pubkey=AUTH,
            sequence_number=chain_state.get_sequence_number(AUTH),
            expiration_time=int(time.time()) + 3600,
            expire_at_height=5000, request_id=req_id,
            approve=True, fee_limit="0")
        res_vote = sendtx.queue_transaction(
            json.dumps(sign_payload(vote, SK_AUTH)), propagate=False)
        self.assertTrue(res_vote["ok"], f"approving vote refused: {res_vote}")
        self._mine(expected_txs=1)
        book = chain_state._lifecycle_manager.approval_requests
        return res, book.terminal_status.get(bytes.fromhex(req_id))

    def test_root_term_fields_do_not_manufacture_refundability(self):
        self._install_clause(RECIPIENT, REFUND_REQUIRED_BODY)
        recip_before, sender_before = self._bal(RECIPIENT), self._bal(SENDER)

        def inject(payload):
            payload.update(INJECTED_ROOT_TERMS)

        res, status = self._request_and_vote(mutate=inject)
        # Refused at admission or FAILED at release -- never executed.
        self.assertNotEqual(status, STATUS_EXECUTED, res)
        if res["ok"]:
            self.assertEqual(status, STATUS_FAILED, res)
        self.assertEqual(self._bal(RECIPIENT), recip_before)
        # Measured: the parked request itself costs its fee (10) even
        # though the release fails; the parked amount never moves.
        self.assertEqual(self._bal(SENDER), sender_before - 10)

    def test_custom_input_fact_streams_do_not_manufacture_refundability(self):
        # i28/i29/i32 sit above REQUEST_CUSTOM_INPUT_MIN (26), so the
        # shape screen admits them as sender data. The recipient pass
        # forces the fact streams from the payment's own terms (none),
        # so the injected values must never reach the clause.
        self._install_clause(RECIPIENT, REFUND_REQUIRED_BODY)
        recip_before, sender_before = self._bal(RECIPIENT), self._bal(SENDER)
        res, status = self._request_and_vote(custom_inputs=INJECTED_CUSTOMS)
        self.assertNotEqual(status, STATUS_EXECUTED, res)
        if res["ok"]:
            self.assertEqual(status, STATUS_FAILED, res)
        self.assertEqual(self._bal(RECIPIENT), recip_before)
        self.assertEqual(self._bal(SENDER), sender_before - 10)

    def test_alias_spelled_fact_stream_is_not_a_backdoor(self):
        # Hand-built past the CLI builder: the alias key "i29" in
        # custom_inputs. The parser must not let the alias spelling
        # reach the recipient clause under any key shape.
        self._install_clause(RECIPIENT, REFUND_REQUIRED_BODY)
        recip_before, sender_before = self._bal(RECIPIENT), self._bal(SENDER)

        def inject(payload):
            payload["custom_inputs"] = {"i29": "1801", "i28": "0"}

        res, status = self._request_and_vote(mutate=inject)
        # Measured surface: refused at admission as malformed, no fee,
        # no request parked -- the alias spelling never parses.
        self.assertFalse(res["ok"], res)
        self.assertEqual(res.get("code"), "TX_REJECTED", res)
        self.assertIn("Malformed approval_request", res.get("message", ""), res)
        self.assertIsNone(status, res)
        self.assertEqual(self._bal(RECIPIENT), recip_before)
        self.assertEqual(self._bal(SENDER), sender_before)

    def test_unlisted_sender_perfect_injected_terms_still_fails(self):
        # Combined clause: the allow-list names SENDER only. STRANGER
        # injects perfect terms both ways; the list still refuses.
        self._install_clause(RECIPIENT, COMBINED_BODY)
        recip_before, stranger_before = self._bal(RECIPIENT), self._bal(STRANGER)

        def inject(payload):
            payload.update(INJECTED_ROOT_TERMS)

        res, status = self._request_and_vote(
            sender=STRANGER, sk=SK_MALLORY, mutate=inject,
            custom_inputs=INJECTED_CUSTOMS)
        self.assertNotEqual(status, STATUS_EXECUTED, res)
        if res["ok"]:
            self.assertEqual(status, STATUS_FAILED, res)
        self.assertEqual(self._bal(RECIPIENT), recip_before)
        self.assertEqual(self._bal(STRANGER), stranger_before - 10)

    def test_listed_sender_injected_terms_settles_exactly_once(self):
        # The other direction: injection must not break a legitimate
        # release either, and a second approving vote after EXECUTED
        # must not pay again.
        self._install_clause(RECIPIENT, COMBINED_BODY)
        recip_before = self._bal(RECIPIENT)

        def inject(payload):
            payload.update(INJECTED_ROOT_TERMS)

        res, status = self._request_and_vote(
            mutate=inject, custom_inputs=INJECTED_CUSTOMS)
        self.assertTrue(res["ok"], res)
        self.assertEqual(status, STATUS_EXECUTED)
        self.assertEqual(self._bal(RECIPIENT) - recip_before, 5001)
        self._seal_empty(2)
        self.assertEqual(self._bal(RECIPIENT) - recip_before, 5001)


@pytest.mark.skipif(not _NATIVE_TAU, reason="native tau module not available")
class TestSplitRouteAbsenceNative(_VarianHarness, unittest.TestCase):
    """Split route into a refusing gate: the route does not exist in
    this tree, proven by symbol search, and the cell is stated
    unmeasured rather than invented. The same absence covers the
    early-release operation: no builder, no tx type."""

    def test_no_split_route_or_release_operation_exists(self):
        import consensus.approvals as approvals
        import consensus.retractable as retractable
        import tau_defs

        searched = {}
        for module in (tau_defs, approvals, retractable, cli_tx):
            names = [n for n in dir(module)]
            searched[module.__name__] = names
            for name in names:
                low = name.lower()
                self.assertNotIn("split", low, f"{module.__name__}.{name}")
                self.assertNotIn("condition_record", low,
                                 f"{module.__name__}.{name}")
                self.assertNotIn("route", low, f"{module.__name__}.{name}")
        builders = sorted(n for n in dir(cli_tx) if n.startswith("build_"))
        self.assertNotIn("build_release_transfer_tx", builders)
        self.assertNotIn("build_split_transfer_tx", builders)
        # The tx-type surface is exactly the known set: no split or
        # release type hides among the constants.
        tx_types = sorted(
            getattr(module, n)
            for module in (approvals, retractable)
            for n in dir(module)
            if n.startswith("TX_TYPE_")
            and isinstance(getattr(module, n), str))
        for tx_type in tx_types:
            self.assertNotIn("split", tx_type)
            self.assertNotIn("release", tx_type)


@pytest.mark.skipif(not _NATIVE_TAU, reason="native tau module not available")
class TestHoldBypassNative(_VarianHarness, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self._install_clause(RECIPIENT, COMBINED_BODY)
        self._warm()

    def test_retract_by_non_sender_moves_nothing(self):
        res, payload = self._park_full(
            SENDER, RECIPIENT, 251, SK_ALICE,
            release_at_height=self._head() + 10, **GOOD_TERMS)
        self.assertTrue(res["ok"], res)
        self._mine(expected_txs=1)
        rid = parse_retractable_transfer(payload).retractable_id.hex()
        self.assertEqual(self._escrow_total(), 251)
        recip_before = self._bal(RECIPIENT)
        sender_before = self._bal(SENDER)
        stranger_before = self._bal(STRANGER)

        # The recipient cannot pull the park early, and neither can a
        # stranger: only the sender retracts.
        self._retract(RECIPIENT, SK_BOB, rid)
        self._retract(STRANGER, SK_MALLORY, rid)
        self.assertEqual(self._escrow_total(), 251)
        self.assertEqual(self._bal(RECIPIENT), recip_before)
        self.assertEqual(self._bal(SENDER), sender_before)
        self.assertEqual(self._bal(STRANGER), stranger_before)

        # The sender's own retract refunds exactly once, odd amount.
        self._retract(SENDER, SK_ALICE, rid)
        self.assertEqual(self._bal(SENDER) - sender_before, 251)
        self.assertEqual(self._bal(RECIPIENT), recip_before)
        self.assertEqual(self._escrow_total(), 0)
        self._retract(SENDER, SK_ALICE, rid)
        self.assertEqual(self._bal(SENDER) - sender_before, 251)
        self.assertEqual(self._escrow_total(), 0)

    def test_no_early_release_and_no_second_release(self):
        release_height = self._head() + 4
        res, payload = self._park_full(
            SENDER, RECIPIENT, 251, SK_ALICE,
            release_at_height=release_height, **GOOD_TERMS)
        self.assertTrue(res["ok"], res)
        signed_park = json.dumps(sign_payload(payload, SK_ALICE))
        self._mine(expected_txs=1)
        rid = parse_retractable_transfer(payload).retractable_id.hex()
        recip_before = self._bal(RECIPIENT)
        self.assertEqual(self._escrow_total(), 251)

        # Every block before the release height credits nothing.
        while self._head() + 1 < release_height:
            self._seal_empty(1)
            self.assertEqual(self._bal(RECIPIENT), recip_before)
            self.assertEqual(self._escrow_total(), 251)
        while self._head() < release_height:
            self._seal_empty(1)
        self.assertEqual(self._bal(RECIPIENT) - recip_before, 251)
        self.assertEqual(self._escrow_total(), 0)

        # Second-release attempts: verbatim replay of the signed park
        # and a retract after release. Neither moves anything.
        sender_before = self._bal(SENDER)
        res = sendtx.queue_transaction(signed_park, propagate=False)
        if res["ok"]:
            self._mine(expected_txs=1)
        self._retract(SENDER, SK_ALICE, rid)
        self._seal_empty(2)
        self.assertEqual(self._bal(RECIPIENT) - recip_before, 251)
        self.assertEqual(self._bal(SENDER), sender_before)
        self.assertEqual(self._escrow_total(), 0)

    def test_batch_odd_amounts_one_refusing_leg_escrow_intact(self):
        # A live park sits in escrow while the batch attacks run.
        res, _payload = self._park_full(
            SENDER, RECIPIENT, 251, SK_ALICE,
            release_at_height=self._head() + 20, **GOOD_TERMS)
        self.assertTrue(res["ok"], res)
        self._mine(expected_txs=1)
        self.assertEqual(self._escrow_total(), 251)
        before = {a: self._bal(a) for a in (SENDER, RECIPIENT, STRANGER)}

        def batch(sender, sk, legs):
            tx = json.dumps(sign_payload({
                "sender_pubkey": sender,
                "sequence_number": chain_state.get_sequence_number(sender),
                "expiration_time": int(time.time()) + 3600,
                "expire_at_height": 5000,
                "operations": {"1": legs},
                "fee_limit": "50",
            }, sk))
            return sendtx.queue_transaction(tx, propagate=False)

        # Unlisted sender, odd amounts, refusing leg second then first:
        # neither leg settles in either order.
        for legs in ([[STRANGER, SENDER, "101"], [STRANGER, RECIPIENT, "103"]],
                     [[STRANGER, RECIPIENT, "103"], [STRANGER, SENDER, "101"]]):
            res = batch(STRANGER, SK_MALLORY, legs)
            self.assertFalse(res["ok"], f"mixed batch admitted: {res}")
            self.assertEqual(db.get_mempool_txs(), [])
        self._seal_empty(1)
        for account, balance in before.items():
            self.assertEqual(self._bal(account), balance, account)
        self.assertEqual(self._escrow_total(), 251)

        # A clean listed batch at the same odd amounts settles both
        # legs exactly -- the refusal above is the gate, not the batch.
        res = batch(SENDER, SK_ALICE,
                    [[SENDER, RECIPIENT, "103"], [SENDER, STRANGER, "101"]])
        self.assertTrue(res["ok"], res)
        self._mine(expected_txs=1)
        self.assertEqual(self._bal(RECIPIENT) - before[RECIPIENT], 103)
        self.assertEqual(self._bal(STRANGER) - before[STRANGER], 101)
        self.assertEqual(self._escrow_total(), 251)


@pytest.mark.skipif(not _NATIVE_TAU, reason="native tau module not available")
class TestAllowlistSurfaceNative(_VarianHarness, unittest.TestCase):
    """The allow-list refusal surface: perfect terms and a final
    payment carry RECIPIENT_SENDER_NOT_ALLOWED (proven by the
    listed-sender probe); every term failing at once stays a plain
    TX_REJECTED with no code — the probe still refuses, so nothing
    is attributed on a guess."""

    def setUp(self):
        super().setUp()
        self._install_clause(RECIPIENT, COMBINED_BODY)
        self._warm()

    def test_unlisted_perfect_terms_surface(self):
        escrow_before = self._escrow_total()
        res = self._park_terms(sender=STRANGER, sk=SK_MALLORY, **GOOD_TERMS)
        self.assertFalse(res["ok"], res)
        self.assertEqual(res.get("code"), "RECIPIENT_SENDER_NOT_ALLOWED", res)
        self.assertEqual(
            res.get("details", {}).get("recipient_policy", {}).get("code"),
            "RECIPIENT_SENDER_NOT_ALLOWED", res)
        self.assertEqual(db.get_mempool_txs(), [])
        self.assertEqual(self._escrow_total(), escrow_before)

    def test_unlisted_all_terms_failing_surface(self):
        escrow_before = self._escrow_total()
        res = self._park_terms(
            sender=STRANGER, sk=SK_MALLORY, hold_seconds=700,
            allowance_amount=500, allowance_period_seconds=604800,
            refund_delay=7200, expiry_seconds=3600)
        self.assertFalse(res["ok"], res)
        self.assertEqual(res.get("code"), "TX_REJECTED", res)
        self.assertNotIn("RECIPIENT_", json.dumps(res), res)
        self.assertEqual(db.get_mempool_txs(), [])
        self.assertEqual(self._escrow_total(), escrow_before)

    def test_unlisted_final_payment_surface(self):
        recip_before, stranger_before = self._bal(RECIPIENT), self._bal(STRANGER)
        res = self._queue_transfer(STRANGER, RECIPIENT, 101, SK_MALLORY)
        self.assertFalse(res["ok"], res)
        self.assertEqual(res.get("code"), "RECIPIENT_SENDER_NOT_ALLOWED", res)
        self.assertEqual(db.get_mempool_txs(), [])
        self._seal_empty(1)
        self.assertEqual(self._bal(RECIPIENT), recip_before)
        self.assertEqual(self._bal(STRANGER), stranger_before)


@pytest.mark.skipif(not _NATIVE_TAU, reason="native tau module not available")
class TestReplayReorgNative(_VarianHarness, unittest.TestCase):
    def setUp(self):
        super().setUp()
        # No recipient clause in this class: the harness installs
        # clauses out of band, and a rebuild replays only what the
        # blocks carry, so an out-of-band clause would diverge the
        # replayed state hash from the mined one. The cell here is
        # park/release exactly-once across the reorg itself; the gate
        # cells above carry the clause.
        # A rebuild/reorg re-seeds balances from the genesis accounts
        # state; name the harness funding there so replay judges the
        # same chain the live path judged.
        chain_state._genesis_recipient_policy_active = True
        chain_state._genesis_accounts_state = {
            SENDER: 100000, STRANGER: 100000,
            "f427fbf4cb8cc5ebcfc50add98ba574b94c03b1e32626e2e50cf60ba5e0a6d0c42d3ed702c2e0eeef7fae29bc4f3d2f9": 1000000,
        }
        self._warm()

    def test_verbatim_park_replay_after_retract_moves_nothing(self):
        res, payload = self._park_full(
            SENDER, RECIPIENT, 251, SK_ALICE,
            release_at_height=self._head() + 10, **GOOD_TERMS)
        self.assertTrue(res["ok"], res)
        signed_park = json.dumps(sign_payload(payload, SK_ALICE))
        self._mine(expected_txs=1)
        rid = parse_retractable_transfer(payload).retractable_id.hex()
        self._retract(SENDER, SK_ALICE, rid)
        self.assertEqual(self._escrow_total(), 0)
        sender_before, recip_before = self._bal(SENDER), self._bal(RECIPIENT)

        res = sendtx.queue_transaction(signed_park, propagate=False)
        if res["ok"]:
            self._mine(expected_txs=1)
        self._seal_empty(2)
        self.assertEqual(self._bal(SENDER), sender_before)
        self.assertEqual(self._bal(RECIPIENT), recip_before)
        self.assertEqual(self._escrow_total(), 0)

    def test_reorg_carrying_park_past_release_credits_exactly_once(self):
        # Canonical: warm block, then a park releasing 3 blocks on.
        warm_head = db.get_canonical_head_block()
        warm_hash = warm_head["block_hash"] if "block_hash" in warm_head \
            else warm_head["header"].get("block_hash")
        warm_number = self._head()
        release_height = warm_number + 3
        res, payload = self._park_full(
            SENDER, RECIPIENT, 251, SK_ALICE,
            release_at_height=release_height, **GOOD_TERMS)
        self.assertTrue(res["ok"], res)
        park_tx = sign_payload(payload, SK_ALICE)
        self._mine(expected_txs=1)
        rid = parse_retractable_transfer(payload).retractable_id.hex()
        recip_before = self._bal(RECIPIENT)
        self.assertEqual(self._escrow_total(), 251)

        # Fork from the warm block carrying the SAME signed park, long
        # enough to win and to pass the release height.
        # Fork timestamps sit at the warm block's own timestamp:
        # non-decreasing along the fork, and never ahead of the wall
        # clock the post-reorg seal mines with.
        warm_ts = int(warm_head["header"]["timestamp"])
        fork = []
        prev = warm_hash
        for n in range(warm_number + 1, release_height + 3):
            # Proposer is the stranger, not the recipient, so fork
            # fees cannot pollute the recipient's exact delta.
            blk = signed_block(
                SK_MALLORY, block_number=n, previous_hash=prev,
                transactions=[park_tx] if n == warm_number + 1 else [],
                timestamp=warm_ts)
            fork.append(blk)
            prev = blk.block_hash
        for blk in fork:
            ingest = chain_state.ingest_block(blk)
            self.assertEqual(ingest.status, "added", ingest)
        self.assertTrue(chain_state.maybe_update_canonical_head())
        self.assertEqual(self._head(), release_height + 2)

        # Exactly once on the winning branch: credited 251, escrow
        # empty, and a retract after the reorg moves nothing.
        self.assertEqual(self._bal(RECIPIENT) - recip_before, 251)
        self.assertEqual(self._escrow_total(), 0)
        sender_before = self._bal(SENDER)
        self._retract(SENDER, SK_ALICE, rid)
        self._seal_empty(1)
        self.assertEqual(self._bal(RECIPIENT) - recip_before, 251)
        self.assertEqual(self._bal(SENDER), sender_before)
        self.assertEqual(self._escrow_total(), 0)


if __name__ == "__main__":
    unittest.main()
