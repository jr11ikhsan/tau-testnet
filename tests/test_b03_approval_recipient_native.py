"""Bounty 03, issues #47 + #76: the approval-request path cannot bypass the
recipient's rule — native proof on the real Tau engine.

Lane 3 (7 Des 2026), from the B03 specification, not from any rival's test:
the approval request parks a transfer whose release is executed by the
engine itself when the declared approvers vote. The claim under test is
that the release goes through the recipient gate in exactly the same way
an ordinary transfer does, so no approval — however obtained — can pay a
recipient whose own rule refuses the sender.

What each scenario pins, on the real engine (admission via the real
``sendtx`` path, apply via the real ``createblock`` path):

- (a) a legitimate approval releases and settles in full;
- (a2) a release is judged as a FINAL payment (hold 0, context 1), not as
  a park, so a hold-cap rule does not misjudge it;
- (b1) a sender the recipient's allow-list does not name can park the
  request (admission prices the parked transfer on the sender's policy
  only — mapped behaviour, not a bypass) but the release FAILS at the
  recipient gate and no funds move;
- (b2) the recipient's rule as it stands AT RELEASE governs: tightening
  it after the request was parked still blocks the release;
- (b3) a rule-change approval cannot rewrite another account's rule: a
  SET_POLICY request filed by the sender lands on the sender's own
  clause only, and the recipient's clause is byte-identical afterwards.

Harness: the same in-process native pattern as
``tests/test_recipient_controls_native.py`` (live ``TauInterface``,
temporary db, real miner identity, real ``sendtx``/``createblock``).
The clause bodies are our own team's canonical forms from the B03
design (allow-list, hold cap, approval tier) — no rival test body is
copied. Skips exactly like the other native suites when the native
module is absent.
"""
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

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

import tau_defs
import chain_state
import config
import db
import tau_manager
from errors import TauEngineCrash
from bls_keys import SK_ALICE, SK_BOB, SK_MALLORY, pubkey_hex, sign_payload
from commands import createblock, sendtx
from consensus.approvals import (
    STATUS_EXECUTED,
    STATUS_FAILED,
    STATUS_OPEN,
    ApprovalRequest,
)
from tau_testnet_cli import tx as cli_tx

GENESIS_TAU = os.path.join(project_root, "genesis.tau")
TRANSFER_RULE_PATH = os.path.join(project_root, "rules", "04_handle_valid_transfer.tau")

SENDER = pubkey_hex(SK_ALICE)
RECIPIENT = pubkey_hex(SK_BOB)
STRANGER = pubkey_hex(SK_MALLORY)
SK_AUTH, AUTH = 22222, G2Basic.SkToPk(22222).hex()

TIER_LIMIT = 1000
PARKED_AMOUNT = 5000


def _tier_body(approver):
    """Sender clause: amounts over the tier need this approver's slot.

    Ternary on both branches (the B03FIX4 template discipline): block
    exactly when the amount is over the tier and slot i18 does not carry
    the approver; allow otherwise.
    """
    return (
        "( (i1[t]:bv[24] > { #x0003e8 }:bv[24] && "
        "!(i18[t]:bv[384] = { #x" + approver + " }:bv[384])) "
        "? (o5[t]:bv[24] = { #x000000 }:bv[24]) "
        ": (o5[t]:bv[24] = { #x000001 }:bv[24]) )"
    )


def _allowlist_body(admitted):
    """Recipient clause: admit only `admitted` inbound (context != 0);
    the outgoing branch (context 0) is untouched."""
    return (
        "(i16[t]:bv[64] = { #x0000 }:bv[64] || "
        "i3[t]:bv[384] = { #x" + admitted + " }:bv[384]) "
        "? (o5[t]:bv[24] = { #x000001 }:bv[24]) "
        ": (o5[t]:bv[24] = { #x000000 }:bv[24])"
    )


# Hold cap in the park's own unit: 600 seconds for a time park, 100 blocks
# for a height park. A final payment (hold 0, context 1) is untouched.
CAP_BODY = (
    "((i16[t]:bv[64] = { #x0002 }:bv[64] && i17[t]:bv[64] > { #x0258 }:bv[64]) || "
    "(i16[t]:bv[64] = { #x0003 }:bv[64] && i17[t]:bv[64] > { #x0064 }:bv[64])) "
    "? (o5[t]:bv[24] = { #x000000 }:bv[24]) : (o5[t]:bv[24] = { #x000001 }:bv[24])"
)


@pytest.mark.skipif(not _NATIVE_TAU, reason="native tau module not available")
class TestB03ApprovalRecipientNative(unittest.TestCase):
    """Approval release vs the recipient gate, on the real engine."""

    def setUp(self):
        try:
            iface = tau_native.TauInterface(GENESIS_TAU)
        except TauEngineCrash:
            self.skipTest(
                "native interpreter unavailable in this process (polluted by an "
                "earlier in-process interpreter); run this file on its own"
            )
        self._tmpdir = tempfile.mkdtemp()
        self.test_db = os.path.join(self._tmpdir, "test_b03_appr_recip_db.sqlite")
        self.original_db = config.STRING_DB_PATH
        config.set_database_path(self.test_db)
        if not config.MINER_PRIVKEY:
            _priv = config._load_miner_privkey_from_path(
                os.path.join(config.DATA_LOCAL_DIR, "test_miner.key"))
            _pub = config._load_miner_pubkey_from_path(
                os.path.join(config.DATA_LOCAL_DIR, "test_miner.pub"))
            if not _priv or not _pub:
                self.skipTest(
                    "data_local/test_miner.key absent; local miner identity required "
                    "for real PoA mining (see config.DATA_LOCAL_DIR)"
                )
            config.MINER_PRIVKEY = _priv
            config.MINER_PUBKEY = _pub
        if db._db_conn:
            db._db_conn.close()
        db._db_conn = None

        chain_state._balances.clear()
        chain_state._sequence_numbers.clear()
        db.init_db()
        chain_state.load_genesis("data/genesis.json")
        db.clear_mempool()

        chain_state._balances[SENDER] = 100000
        chain_state._balances[STRANGER] = 100000
        chain_state._lifecycle_manager.active_validators = {config.MINER_PUBKEY.lower()}
        chain_state._lifecycle_manager.recompute_approval_threshold()
        # Both switches on, through the manager's own one-way switches —
        # the state both the admission view and the apply seam read.
        chain_state._lifecycle_manager.activate_recipient_policy()
        chain_state._lifecycle_manager.activate_approval_slots()

        tau_manager.tau_direct_interface = iface
        tau_manager.tau_ready.set()
        self._seed_rule(open(TRANSFER_RULE_PATH).read(), "transfer-rule")
        self._seed_rule(
            chain_state._preprocess_tau_spec_text(
                json.load(open("data/genesis.json"))["consensus_rules"]
            ),
            "genesis-consensus",
        )
        patch.dict("os.environ", {"TAU_FORCE_TEST": "0"}).start()
        patch("commands.createblock._BLS_AVAILABLE", True).start()
        patch("block.bls_signing_available", return_value=True).start()
        patch("consensus.engine.TauConsensusEngine.verify_block_header", return_value=True).start()
        patch("consensus.engine.TauConsensusEngine.query_eligibility", return_value=True).start()

    def tearDown(self):
        patch.stopall()
        tau_manager.tau_ready.clear()
        tau_manager.tau_direct_interface = None
        if db._db_conn:
            db._db_conn.close()
            db._db_conn = None
        shutil.rmtree(self._tmpdir, ignore_errors=True)
        config.set_database_path(self.original_db)

    def _seed_rule(self, rule_text, label):
        out = tau_manager.communicate_with_tau(
            rule_text=rule_text,
            target_output_stream_index=0,
            apply_rules_update=False,
            source=f"seed-{label}",
        )
        self.assertNotIn("error", str(out).lower(), f"seeding {label} failed: {out}")

    def _lm(self):
        # Re-fetched per read: a block commit replaces the manager object,
        # so a handle taken before mining goes stale.
        return chain_state._lifecycle_manager

    def _install_clause(self, account, body):
        """Register `body` as `account`'s o5 clause: the lifecycle
        manager's accepted clauses (the apply seam's source) and the
        persisted registry rows (the admission view's source)."""
        lm = self._lm()
        lm.rule_offers.accepted_clauses[(account.lower(), 5)] = body
        with db._db_lock:
            db._insert_clause_rows([{
                "acceptor_pubkey": account.lower(),
                "target_stream": 5,
                "clause_body": body,
            }])
            db._db_conn.commit()

    def _head(self):
        head = db.get_canonical_head_block()
        return int(head["header"]["block_number"]) if head else 0

    def _queue_transfer(self, sender, to, amount, sk):
        tx = json.dumps(sign_payload({
            "sender_pubkey": sender,
            "sequence_number": chain_state.get_sequence_number(sender),
            "expiration_time": int(time.time()) + 3600,
            "expire_at_height": 5000,
            "operations": {"1": [[sender, to, str(amount)]]},
            "fee_limit": "50",
        }, sk))
        return sendtx.queue_transaction(tx, propagate=False)

    def _transfer(self, sender, to, amount, sk):
        res = self._queue_transfer(sender, to, amount, sk)
        self.assertTrue(res["ok"], f"transfer rejected: {res}")
        block_res = createblock.create_block_from_mempool()
        self.assertEqual(len(block_res.get("transactions", [])), 1, block_res)

    def _request_id(self, sender, to, amount, seq, expire, approver=AUTH):
        return ApprovalRequest(
            sender_pubkey=sender, recipient_pubkey=to, amount=amount,
            sequence_number=seq, expire_at_height=expire,
            approvers={18: approver}, custom_inputs={},
        ).request_id_hex

    def _queue_request(self, sender, to, amount, sk, expire, approver=AUTH):
        seq = chain_state.get_sequence_number(sender)
        payload = cli_tx.build_approval_request_tx(
            sender_pubkey=sender, sequence_number=seq,
            expiration_time=int(time.time()) + 3600,
            recipient_pubkey=to, amount=amount, expire_at_height=expire,
            approvers={18: approver}, fee_limit="1000")
        res = sendtx.queue_transaction(
            json.dumps(sign_payload(payload, sk)), propagate=False)
        return res, seq, self._request_id(sender, to, amount, seq, expire, approver)

    def _queue_vote(self, request_id_hex, approve=True, voter=AUTH, sk=SK_AUTH):
        payload = cli_tx.build_transfer_vote_tx(
            sender_pubkey=voter,
            sequence_number=chain_state.get_sequence_number(voter),
            expiration_time=int(time.time()) + 3600,
            expire_at_height=5000, request_id=request_id_hex,
            approve=approve, fee_limit="0")
        return sendtx.queue_transaction(
            json.dumps(sign_payload(payload, sk)), propagate=False)

    def _mine_one(self):
        block_res = createblock.create_block_from_mempool()
        self.assertEqual(len(block_res.get("transactions", [])), 1, block_res)
        return block_res

    def _request_status(self, request_id_hex):
        book = self._lm().approval_requests
        rid = bytes.fromhex(request_id_hex)
        if rid in book.open_requests:
            return STATUS_OPEN
        status = book.terminal_status.get(rid)
        self.assertIsNotNone(
            status, f"request {request_id_hex} neither open nor resolved")
        return status

    def _balances(self):
        return dict(chain_state._balances)

    # --- (a) legitimate approval releases and settles -----------------------

    def test_legit_approval_release_settles_on_the_native_engine(self):
        """#47: the recipient's allow-list admits the sender, the declared
        approver votes, and the parked transfer settles in full — the
        release moves exactly the parked amount, no fee on release."""
        self._install_clause(SENDER, _tier_body(AUTH))
        self._install_clause(RECIPIENT, _allowlist_body(SENDER))
        # Warm the recipient so any creation-time grant lands before the
        # measurement, then read the baseline.
        self._transfer(SENDER, RECIPIENT, 1, SK_ALICE)
        recip_before = self._balances().get(RECIPIENT, 0)

        res, _seq, req_id = self._queue_request(
            SENDER, RECIPIENT, PARKED_AMOUNT, SK_ALICE, self._head() + 500)
        self.assertTrue(res["ok"], f"approval request refused: {res}")
        self._mine_one()
        self.assertEqual(self._request_status(req_id), STATUS_OPEN)

        sender_before_vote = self._balances().get(SENDER, 0)
        res = self._queue_vote(req_id, approve=True)
        self.assertTrue(res["ok"], f"approving vote refused: {res}")
        self._mine_one()

        self.assertEqual(self._request_status(req_id), STATUS_EXECUTED)
        self.assertEqual(
            self._balances().get(RECIPIENT, 0) - recip_before, PARKED_AMOUNT)
        self.assertEqual(
            sender_before_vote - self._balances().get(SENDER, 0), PARKED_AMOUNT)

    def test_approval_release_is_judged_as_a_final_payment(self):
        """#76: the recipient carries a hold CAP, not an allow-list. The
        release is a final payment (hold 0, context 1), so the cap does
        not misjudge it as a park — it settles."""
        self._install_clause(SENDER, _tier_body(AUTH))
        self._install_clause(RECIPIENT, CAP_BODY)
        self._transfer(SENDER, RECIPIENT, 1, SK_ALICE)
        recip_before = self._balances().get(RECIPIENT, 0)

        res, _seq, req_id = self._queue_request(
            SENDER, RECIPIENT, PARKED_AMOUNT, SK_ALICE, self._head() + 500)
        self.assertTrue(res["ok"], f"approval request refused: {res}")
        self._mine_one()
        res = self._queue_vote(req_id, approve=True)
        self.assertTrue(res["ok"], f"approving vote refused: {res}")
        self._mine_one()

        self.assertEqual(self._request_status(req_id), STATUS_EXECUTED)
        self.assertEqual(
            self._balances().get(RECIPIENT, 0) - recip_before, PARKED_AMOUNT)

    # --- (b1) allow-list bypass attempt: park ok, release fails --------------

    def test_approval_release_blocked_by_recipient_allowlist(self):
        """#47: the sender is NOT on the recipient's allow-list, but the
        sender's own tier policy needs the approver — so the request
        parks (admission prices the parked transfer on the sender's
        policy only), the approver votes, the sender's policy allows,
        and the release still FAILS at the recipient gate: the request
        ends FAILED and neither balance moves."""
        self._install_clause(STRANGER, _tier_body(AUTH))
        self._install_clause(RECIPIENT, _allowlist_body(SENDER))
        self._transfer(SENDER, RECIPIENT, 1, SK_ALICE)
        recip_before = self._balances().get(RECIPIENT, 0)

        # Admission does NOT run the recipient gate for an approval
        # request: the park succeeds. That is the mapped behaviour —
        # parking moves no funds; the gate governs the release.
        res, _seq, req_id = self._queue_request(
            STRANGER, RECIPIENT, PARKED_AMOUNT, SK_MALLORY, self._head() + 500)
        self.assertTrue(res["ok"], f"approval request refused: {res}")
        self._mine_one()
        self.assertEqual(self._request_status(req_id), STATUS_OPEN)

        sender_before_vote = self._balances().get(STRANGER, 0)
        res = self._queue_vote(req_id, approve=True)
        self.assertTrue(res["ok"], f"approving vote refused: {res}")
        self._mine_one()

        self.assertEqual(self._request_status(req_id), STATUS_FAILED)
        self.assertEqual(self._balances().get(RECIPIENT, 0), recip_before)
        self.assertEqual(self._balances().get(STRANGER, 0), sender_before_vote)

    # --- (b2) recipient tightens the rule after parking ----------------------

    def test_recipient_rule_change_after_parking_governs_release(self):
        """#47: the request is parked while the sender is admitted; the
        recipient then replaces their rule with one admitting only the
        stranger. The approver votes — and the release is judged by the
        rule in force AT RELEASE, so it fails and no funds move."""
        self._install_clause(SENDER, _tier_body(AUTH))
        self._install_clause(RECIPIENT, _allowlist_body(SENDER))
        self._transfer(SENDER, RECIPIENT, 1, SK_ALICE)
        recip_before = self._balances().get(RECIPIENT, 0)

        res, _seq, req_id = self._queue_request(
            SENDER, RECIPIENT, PARKED_AMOUNT, SK_ALICE, self._head() + 500)
        self.assertTrue(res["ok"], f"approval request refused: {res}")
        self._mine_one()
        self.assertEqual(self._request_status(req_id), STATUS_OPEN)

        # The recipient replaces their rule; open entries keep no
        # snapshot of it — the release re-reads the current clause.
        self._install_clause(RECIPIENT, _allowlist_body(STRANGER))
        self.assertEqual(
            self._lm().rule_offers.clause_for(RECIPIENT, 5),
            _allowlist_body(STRANGER))

        sender_before_vote = self._balances().get(SENDER, 0)
        res = self._queue_vote(req_id, approve=True)
        self.assertTrue(res["ok"], f"approving vote refused: {res}")
        self._mine_one()

        self.assertEqual(self._request_status(req_id), STATUS_FAILED)
        self.assertEqual(self._balances().get(RECIPIENT, 0), recip_before)
        self.assertEqual(self._balances().get(SENDER, 0), sender_before_vote)

    # --- (b4) the recipient's own approving vote does not override the rule -

    def test_recipient_approver_vote_does_not_override_recipient_rule(self):
        """#47, #174 autopsy: the RECIPIENT is the named approver and votes
        approve for a payment their own allow-list refuses (the sender is
        not listed). The release gate evaluates the recipient's CLAUSE,
        not the vote — so the release still FAILS and no funds move. The
        rule stands above individual consent expressed through a vote."""
        self._install_clause(STRANGER, _tier_body(RECIPIENT))
        self._install_clause(RECIPIENT, _allowlist_body(SENDER))
        self._transfer(SENDER, RECIPIENT, 1, SK_ALICE)
        recip_before = self._balances().get(RECIPIENT, 0)

        res, _seq, req_id = self._queue_request(
            STRANGER, RECIPIENT, PARKED_AMOUNT, SK_MALLORY,
            self._head() + 500, approver=RECIPIENT)
        self.assertTrue(res["ok"], f"approval request refused: {res}")
        self._mine_one()
        self.assertEqual(self._request_status(req_id), STATUS_OPEN)

        sender_before_vote = self._balances().get(STRANGER, 0)
        res = self._queue_vote(req_id, approve=True, voter=RECIPIENT, sk=SK_BOB)
        self.assertTrue(res["ok"], f"recipient's approving vote refused: {res}")
        self._mine_one()

        self.assertEqual(self._request_status(req_id), STATUS_FAILED)
        self.assertEqual(self._balances().get(RECIPIENT, 0), recip_before)
        self.assertEqual(self._balances().get(STRANGER, 0), sender_before_vote)

    # --- (b5) no second release after a FAILED request ------------------------

    def test_no_second_release_after_failed_request(self):
        """#47, #174 autopsy: after the release fails at the recipient gate
        and the request is terminal FAILED, a second approving vote cannot
        release it again — the vote is refused at admission or ignored at
        apply, and in either case no funds move and the request stays
        FAILED."""
        self._install_clause(STRANGER, _tier_body(AUTH))
        self._install_clause(RECIPIENT, _allowlist_body(SENDER))
        self._transfer(SENDER, RECIPIENT, 1, SK_ALICE)
        recip_before = self._balances().get(RECIPIENT, 0)

        res, _seq, req_id = self._queue_request(
            STRANGER, RECIPIENT, PARKED_AMOUNT, SK_MALLORY, self._head() + 500)
        self.assertTrue(res["ok"], f"approval request refused: {res}")
        self._mine_one()
        res = self._queue_vote(req_id, approve=True)
        self.assertTrue(res["ok"], f"approving vote refused: {res}")
        self._mine_one()
        self.assertEqual(self._request_status(req_id), STATUS_FAILED)
        sender_after_fail = self._balances().get(STRANGER, 0)

        res = self._queue_vote(req_id, approve=True)
        if res["ok"]:
            # Admitted but the request is terminal: apply must ignore it.
            self._mine_one()
        self.assertEqual(self._request_status(req_id), STATUS_FAILED)
        self.assertEqual(self._balances().get(RECIPIENT, 0), recip_before)
        self.assertEqual(self._balances().get(STRANGER, 0), sender_after_fail)

    # --- (b3) rule-change approval cannot rewrite the recipient's rule ------

    def test_rule_change_request_cannot_rewrite_recipient_clause(self):
        """#47/#76: a rule-change approval filed by the sender carries a
        clause that would admit the stranger — but SET_POLICY writes the
        REQUESTER's own o5 clause only. After the change executes, the
        recipient's clause is byte-identical and the stranger is still
        refused at admission."""
        self._install_clause(RECIPIENT, _allowlist_body(SENDER))
        self._install_clause(SENDER, _tier_body(AUTH))
        before = self._lm().rule_offers.clause_for(RECIPIENT, 5)
        self.assertEqual(before, _allowlist_body(SENDER))

        new_body = _allowlist_body(STRANGER)
        payload = cli_tx.build_rule_change_request_tx(
            sender_pubkey=SENDER,
            sequence_number=chain_state.get_sequence_number(SENDER),
            expiration_time=int(time.time()) + 3600,
            expire_at_height=self._head() + 500,
            kind=tau_defs.RULE_CHANGE_KIND_SET_POLICY,
            # SET_POLICY carries one full `always ( ... ).` unit; the
            # stored clause is the bare body inside it.
            rule_text="always ( " + new_body + " ).", fee_limit="1000")
        res = sendtx.queue_transaction(
            json.dumps(sign_payload(payload, SK_ALICE)), propagate=False)
        self.assertTrue(res["ok"], f"rule-change request refused: {res}")
        self._mine_one()

        # The change executed (ready requests release after the tx loop
        # of the same block) — on the SENDER, not the recipient.
        self.assertEqual(
            self._lm().rule_offers.clause_for(SENDER, 5), new_body)
        self.assertEqual(
            self._lm().rule_offers.clause_for(RECIPIENT, 5), before,
            "recipient clause changed by another account's rule-change request")

        # And the recipient's rule still governs: the stranger is refused.
        res = self._queue_transfer(STRANGER, RECIPIENT, 100, SK_MALLORY)
        self.assertFalse(res["ok"], f"stranger admitted after rule change: {res}")
        self.assertIn("recipient", str(res).lower())


if __name__ == "__main__":
    unittest.main()
