"""Bounty 01, G4 (errnex): the funder's CURRENT o5 judges every grant draw,
and the grant shared cap is a rule change (kind 16) — on the native Tau engine.

Kept in its own file so the real-Tau CI job can register exactly this file:
the seam proof needs the native bindings, which the mock test job does not
have. The skip is environment-driven — in the real-Tau job's image the
bindings are present (its preflight imports them) and the job preamble
generates the miner identity and genesis this harness needs, so the skip
lifts and the proof runs for real. Everywhere else it skips, exactly as
the issue-#42 native probe does. Add this file to the Bounty 01 native
suite list in .github/workflows/ci.yml (the native job runs an explicit
file list, not the whole directory).

Covered, on real Tau: D1 — a block-all o5 installed after creation refuses
a draw at admission AND at inclusion (admission bypassed by force-queue),
while the same draw settles once the funder replaces the o5 with an
allow-all (the ask consults the CURRENT o5); a whitelist o5 allows only
its named beneficiary. D2 — with the block-all o5 in place the deadline
refund of an expired grant still settles in full in the same window. D3 —
a kind-16-selective guard installed by a kind-4 request refuses the direct
cap change at admission and inclusion, leaves a plain transfer alone, and
the cap change goes through as a kind-16 request released by a co-signer
vote. The time-escape release is mock-covered only (it needs 1000 blocks,
which no native test mines).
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

project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

try:
    import tau_native
    tau_native.load_tau_module()
    _NATIVE_TAU = True
except Exception:
    _NATIVE_TAU = False

import config
import chain_state
import db
import tau_defs
import tau_manager
from errors import TauEngineCrash
from bls_keys import SK_ALICE, SK_BOB, SK_CAROL, pubkey_hex, sign_payload
from commands import sendtx, createblock
from consensus.approvals import (
    STATUS_EXECUTED,
    STATUS_OPEN,
    grant_shared_cap_payload_text,
    parse_rule_change_request,
)
from consensus.grants import GrantEntry, parse_set_grant_shared_cap
from consensus.standing_payments import SCHEDULE_WEEKLY
from tau_testnet_cli.tx import (
    build_rule_change_request_tx,
    build_transfer_vote_tx,
)

GENESIS_TAU = os.path.join(project_root, "genesis.tau")
TRANSFER_RULE_PATH = os.path.join(project_root, "rules", "04_handle_valid_transfer.tau")

FUNDER = pubkey_hex(SK_ALICE)
BENEFICIARY = pubkey_hex(SK_BOB)
CAROL_BENEFICIARY = pubkey_hex(SK_CAROL)
SUBMITTER = pubkey_hex(SK_CAROL)
WEEK = 604_800
DAY = 86_400
KIND_SET_GUARD = tau_defs.RULE_CHANGE_KIND_SET_GUARD
KIND_SET_GRANT_SHARED_CAP = tau_defs.RULE_CHANGE_KIND_SET_GRANT_SHARED_CAP

# The real node rejects a clause that reads no input stream ("clause
# cannot be evaluated: it reads no input stream"), so a constant o5 is
# written as a conditional on i1, the draw amount — the exact "all" /
# "none" shapes test_rule_change_guard_native.py proves natively. Every
# draw that reaches the ask carries i1 > 0 (the book refuses a 0 draw
# first), so the verdict is constant for draws: block-all always 0,
# allow-all always 1.
O5_BLOCK_ALL_RULE = (
    "always ( ((i1[t]:bv[24] > { #x000000 }:bv[24]) ? "
    "(o5[t]:bv[24] = { #x000000 }:bv[24]) : "
    "(o5[t]:bv[24] = { #x000001 }:bv[24])) )."
)
O5_ALLOW_ALL_RULE = (
    "always ( ((i1[t]:bv[24] > { #x000000 }:bv[24]) ? "
    "(o5[t]:bv[24] = { #x000001 }:bv[24]) : "
    "(o5[t]:bv[24] = { #x000000 }:bv[24])) )."
)
O5_WHITELIST_BOB_RULE = (
    "always ( ((i4[t]:bv[384] = { #x" + BENEFICIARY + " }:bv[384]) ? "
    "(o5[t]:bv[24] = { #x000001 }:bv[24]) : "
    "(o5[t]:bv[24] = { #x000000 }:bv[24])) )."
)


def _kind16_guard_rule():
    """Block exactly kind 16, unless slot 18 holds the co-signer (Bob):
    the direct cap change is refused, a vote from Bob releases it, and
    every other kind passes untouched."""
    kind16 = "(i1[t]:bv[24] = { #x000010 }:bv[24])"
    slot18_bob = "(i18[t]:bv[384] = { #x" + BENEFICIARY + " }:bv[384])"
    return (
        "always ( ((%s && (!(%s))) ? "
        "(o5[t]:bv[24] = { #x000000 }:bv[24]) : "
        "(o5[t]:bv[24] = { #x000001 }:bv[24])) )." % (kind16, slot18_bob)
    )


class _NativeBase(unittest.TestCase):
    """Full pipeline with a live Tau interpreter (the fee-native pattern)."""

    def setUp(self):
        try:
            iface = tau_native.TauInterface(GENESIS_TAU)
        except TauEngineCrash:
            self.skipTest(
                "native interpreter unavailable in this process (polluted by an "
                "earlier in-process interpreter); run this file on its own"
            )
        self._tmpdir = tempfile.mkdtemp()
        self.test_db = os.path.join(self._tmpdir, "test_grants_holding_o5_native_db.sqlite")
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

        chain_state._balances[FUNDER] = 100000
        chain_state._balances[SUBMITTER] = 1000
        chain_state._lifecycle_manager.active_validators = {config.MINER_PUBKEY.lower()}
        chain_state._lifecycle_manager.recompute_approval_threshold()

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

    def _seed_grants(self):
        now = int(time.time())
        book = chain_state._lifecycle_manager.grants
        live = GrantEntry(
            funder_pubkey=FUNDER, beneficiary_pubkey=BENEFICIARY,
            total_amount=5000, release_per_period=500,
            schedule_kind=SCHEDULE_WEEKLY, signed_day=0,
            start_ts=now - 100, deadline_ts=now + 30 * DAY,
            locked_until_ts=0, window_start_ts=0, window_end_ts=0,
            inactivity_seconds=0, version=1,
        )
        book.create(live, now - 100)
        expired = GrantEntry(
            funder_pubkey=FUNDER, beneficiary_pubkey=BENEFICIARY,
            total_amount=2000, release_per_period=500,
            schedule_kind=SCHEDULE_WEEKLY, signed_day=0,
            start_ts=now - 40 * DAY, deadline_ts=now - 3600,
            locked_until_ts=0, window_start_ts=0, window_end_ts=0,
            inactivity_seconds=0, version=1,
        )
        book.create(expired, now - 40 * DAY)
        drawn = book.draw(expired.grant_id, 500, expired.start_ts + 10)
        assert drawn.drawn, drawn.reason
        return live, expired

    def _seed_carol_grant(self):
        now = int(time.time())
        book = chain_state._lifecycle_manager.grants
        live = GrantEntry(
            funder_pubkey=FUNDER, beneficiary_pubkey=CAROL_BENEFICIARY,
            total_amount=5000, release_per_period=500,
            schedule_kind=SCHEDULE_WEEKLY, signed_day=0,
            start_ts=now - 100, deadline_ts=now + 30 * DAY,
            locked_until_ts=0, window_start_ts=0, window_end_ts=0,
            inactivity_seconds=0, version=1,
        )
        book.create(live, now - 100)
        return live

    def _draw_tx(self, grant_id, amount=500):
        return json.dumps(sign_payload({
            "sender_pubkey": SUBMITTER,
            "tx_type": "draw_grant",
            "sequence_number": chain_state.get_sequence_number(SUBMITTER),
            "expiration_time": int(time.time()) + 3600,
            "expire_at_height": 5000,
            "grant_id": grant_id.hex(),
            "grant_draw_amount": amount,
            "fee_limit": "50",
        }, SK_CAROL))

    def _user_tx(self, sk, sender, operations, fee_limit="1000"):
        return json.dumps(sign_payload({
            "sender_pubkey": sender,
            "tx_type": "user_tx",
            "sequence_number": chain_state.get_sequence_number(sender),
            "expiration_time": int(time.time()) + 3600,
            "expire_at_height": 5000,
            "operations": operations,
            "fee_limit": fee_limit,
        }, sk))

    def _mine(self, allow_empty=False):
        out = createblock.create_block_from_mempool(allow_empty=allow_empty)
        self.assertNotIn("error", out, out)
        return out

    def _force_queue(self, blob):
        """Put a signed tx in the mempool WITHOUT admission, to ask what
        inclusion does with it on its own (the isolation-suite pattern)."""
        payload = json.loads(blob)
        tx_hash, raw = sendtx._compute_transaction_message_id(payload)
        db.add_mempool_tx(raw, tx_hash, int(time.time() * 1000))
        return tx_hash

    def _included(self, tx_hash):
        head = db.get_canonical_head_block() or {}
        return tx_hash in (head.get("tx_ids") or [])

    def _install_o5(self, rule_text):
        res = sendtx.queue_transaction(
            self._user_tx(SK_ALICE, FUNDER, {"0": rule_text}), propagate=False)
        self.assertTrue(res["ok"], f"o5 registration rejected: {res}")
        self._mine()
        clause = chain_state._lifecycle_manager.rule_offers.clause_for(
            FUNDER, tau_defs.USER_POLICY_STREAM_INDEX)
        self.assertIsNotNone(clause, "the o5 clause did not register")
        return clause


@pytest.mark.skipif(not _NATIVE_TAU, reason="native tau module not available")
class TestGrantsHoldingO5Native(_NativeBase):
    """D1/D2 on the native engine."""

    def test_block_all_o5_refuses_the_draw_at_admission_and_inclusion(self):
        live, _expired = self._seed_grants()
        self._install_o5(O5_BLOCK_ALL_RULE)

        before = chain_state._balances.get(BENEFICIARY, 0)
        res = sendtx.queue_transaction(self._draw_tx(live.grant_id), propagate=False)
        self.assertFalse(res["ok"], f"blocked draw admitted: {res}")
        self.assertIn("o5", str(res), res)
        self.assertEqual(chain_state._balances.get(BENEFICIARY, 0), before)

        # Inclusion refuses it too, with the admission gate bypassed.
        forced = self._force_queue(self._draw_tx(live.grant_id))
        self._mine()
        self.assertFalse(self._included(forced),
                         "inclusion let through a draw the o5 blocks")
        self.assertEqual(chain_state._balances.get(BENEFICIARY, 0), before)
        book = chain_state._lifecycle_manager.grants
        self.assertEqual(book.accounting(live.grant_id)["drawn"], 0)

    def test_current_o5_is_consulted_allow_all_after_block_all_settles(self):
        live, _expired = self._seed_grants()
        self._install_o5(O5_BLOCK_ALL_RULE)
        res = sendtx.queue_transaction(self._draw_tx(live.grant_id), propagate=False)
        self.assertFalse(res["ok"], f"blocked draw admitted: {res}")

        # The funder replaces the o5: the ask consults the CURRENT clause.
        self._install_o5(O5_ALLOW_ALL_RULE)
        before = chain_state._balances.get(BENEFICIARY, 0)
        res = sendtx.queue_transaction(self._draw_tx(live.grant_id), propagate=False)
        self.assertTrue(res["ok"], f"allowed draw rejected: {res}")
        self._mine()
        self.assertEqual(chain_state._balances.get(BENEFICIARY, 0) - before, 500)
        book = chain_state._lifecycle_manager.grants
        self.assertEqual(book.accounting(live.grant_id)["drawn"], 500)

    def test_whitelist_o5_allows_only_the_named_beneficiary(self):
        live_bob, _expired = self._seed_grants()
        live_carol = self._seed_carol_grant()
        self._install_o5(O5_WHITELIST_BOB_RULE)

        # Carol's draw is refused at admission and at inclusion.
        # (Carol is also the draw submitter, seeded with 1000 in setUp,
        # so "refused" means her balance is UNCHANGED, not 0.)
        carol_before = chain_state._balances.get(CAROL_BENEFICIARY, 0)
        res = sendtx.queue_transaction(
            self._draw_tx(live_carol.grant_id), propagate=False)
        self.assertFalse(res["ok"], f"non-whitelisted draw admitted: {res}")
        forced = self._force_queue(self._draw_tx(live_carol.grant_id))
        self._mine()
        self.assertFalse(self._included(forced),
                         "inclusion let through a non-whitelisted draw")
        self.assertEqual(
            chain_state._balances.get(CAROL_BENEFICIARY, 0), carol_before)

        # Bob's draw settles under the same whitelist.
        before = chain_state._balances.get(BENEFICIARY, 0)
        res = sendtx.queue_transaction(self._draw_tx(live_bob.grant_id), propagate=False)
        self.assertTrue(res["ok"], f"whitelisted draw rejected: {res}")
        self._mine()
        self.assertEqual(chain_state._balances.get(BENEFICIARY, 0) - before, 500)

    def test_freeze_emergent_refund_still_settles(self):
        live, expired = self._seed_grants()
        # The install block itself carries the sweep: the expired grant's
        # remainder refunds in full in the same block that installs the
        # block-all o5 — the refund never asks the o5 that blocks draws.
        self._install_o5(O5_BLOCK_ALL_RULE)
        book = chain_state._lifecycle_manager.grants
        self.assertEqual(book.accounting(expired.grant_id)["refunded"], 1500)
        self.assertEqual(book.accounting(expired.grant_id)["held"], 0)
        # The live grant's draw is refused under the freeze...
        res = sendtx.queue_transaction(self._draw_tx(live.grant_id), propagate=False)
        self.assertFalse(res["ok"], f"blocked draw admitted: {res}")
        self.assertEqual(book.accounting(live.grant_id)["drawn"], 0)
        self.assertEqual(book.accounting(live.grant_id)["held"], 5000)
        # ...and a later empty block changes nothing for either grant.
        funder_before = chain_state._balances.get(FUNDER, 0)
        bob_before = chain_state._balances.get(BENEFICIARY, 0)
        self._mine(allow_empty=True)
        self.assertEqual(chain_state._balances.get(FUNDER, 0), funder_before)
        self.assertEqual(chain_state._balances.get(BENEFICIARY, 0), bob_before)


@pytest.mark.skipif(not _NATIVE_TAU, reason="native tau module not available")
class TestGrantSharedCapKind16Native(_NativeBase):
    """D3 on the native engine: kind 16 through the real request/vote flow."""

    def setUp(self):
        super().setUp()
        # The standard CI genesis is built without --approval-slots, and
        # the vote path needs slots: activate them on the canonical
        # manager, exactly as the mock harness does on its own manager.
        # The snapshot carries the flag from the manager, so block apply
        # sees the same activation admission does.
        chain_state._lifecycle_manager.activate_approval_slots()

    def _cap_tx(self, amount=500, version=1):
        return json.dumps(sign_payload({
            "sender_pubkey": FUNDER,
            "tx_type": "set_grant_shared_cap",
            "sequence_number": chain_state.get_sequence_number(FUNDER),
            "expiration_time": int(time.time()) + 3600,
            "expire_at_height": 5000,
            "grant_shared_cap_amount": amount,
            "grant_shared_cap_period_seconds": WEEK,
            "grant_shared_cap_anchor_ts": int(time.time()) - 100,
            "grant_shared_cap_version": version,
            "fee_limit": "50",
        }, SK_ALICE))

    def _cap_body(self, **over):
        tx = json.loads(self._cap_tx(**over))
        return grant_shared_cap_payload_text(parse_set_grant_shared_cap(tx))

    def _request_tx(self, kind, rule_text="", approvers=None):
        tx = build_rule_change_request_tx(
            sender_pubkey=FUNDER,
            sequence_number=chain_state.get_sequence_number(FUNDER),
            expiration_time=int(time.time()) + 3600,
            expire_at_height=5000,
            kind=kind, rule_text=rule_text,
            approvers=approvers or {}, fee_limit="100")
        return json.dumps(sign_payload(tx, SK_ALICE)), parse_rule_change_request(tx)

    def _vote_tx(self, request_id):
        tx = build_transfer_vote_tx(
            sender_pubkey=BENEFICIARY,
            sequence_number=chain_state.get_sequence_number(BENEFICIARY),
            expiration_time=int(time.time()) + 3600,
            expire_at_height=5000,
            request_id=request_id, approve=True)
        return json.dumps(sign_payload(tx, SK_BOB))

    def _request_status(self, request_id):
        entry = chain_state._lifecycle_manager.approval_requests.get_rule_change(
            bytes.fromhex(request_id))
        return None if entry is None else entry.status

    def test_kind16_guard_blocks_direct_cap_and_request_releases_by_vote(self):
        # Install the kind-16-selective guard by a kind-4 request. No
        # guard exists yet, so it is ready at once and executes in its
        # own block.
        guard_blob, guard_req = self._request_tx(
            KIND_SET_GUARD, rule_text=_kind16_guard_rule())
        res = sendtx.queue_transaction(guard_blob, propagate=False)
        self.assertTrue(res["ok"], f"guard request rejected: {res}")
        self._mine()
        self.assertEqual(self._request_status(guard_req.request_id.hex()),
                         STATUS_EXECUTED)
        self.assertIsNotNone(
            chain_state._lifecycle_manager.rule_offers.clause_for(
                FUNDER, tau_defs.RULE_CHANGE_GUARD_INDEX))

        # The direct cap change is refused at admission...
        res = sendtx.queue_transaction(self._cap_tx(), propagate=False)
        self.assertFalse(res["ok"], f"guarded cap change admitted: {res}")
        self.assertIn("guard", str(res), res)
        # ...and at inclusion, with the admission gate bypassed.
        forced = self._force_queue(self._cap_tx())
        self._mine()
        self.assertFalse(self._included(forced),
                         "inclusion let through a guarded cap change")
        self.assertIsNone(
            chain_state._lifecycle_manager.grants.shared_cap_for(FUNDER))

        # A plain transfer still settles: the guard judges rule changes,
        # not the account's ordinary activity.
        before = chain_state._balances.get(BENEFICIARY, 0)
        res = sendtx.queue_transaction(
            self._user_tx(SK_ALICE, FUNDER,
                          {"1": [[FUNDER, BENEFICIARY, "10"]]}),
            propagate=False)
        self.assertTrue(res["ok"], f"plain transfer rejected: {res}")
        self._mine()
        self.assertEqual(chain_state._balances.get(BENEFICIARY, 0) - before, 10)

        # The cap change goes through as a kind-16 request: it parks
        # under the blocking guard...
        cap_blob, cap_req = self._request_tx(
            KIND_SET_GRANT_SHARED_CAP, rule_text=self._cap_body(),
            approvers={18: BENEFICIARY})
        res = sendtx.queue_transaction(cap_blob, propagate=False)
        self.assertTrue(res["ok"], f"kind-16 request rejected: {res}")
        self._mine()
        self.assertEqual(self._request_status(cap_req.request_id.hex()),
                         STATUS_OPEN)
        self.assertIsNone(
            chain_state._lifecycle_manager.grants.shared_cap_for(FUNDER))

        # ...and Bob's vote releases it in the vote's block.
        res = sendtx.queue_transaction(
            self._vote_tx(cap_req.request_id.hex()), propagate=False)
        self.assertTrue(res["ok"], f"vote rejected: {res}")
        self._mine()
        self.assertEqual(self._request_status(cap_req.request_id.hex()),
                         STATUS_EXECUTED)
        cap = chain_state._lifecycle_manager.grants.shared_cap_for(FUNDER)
        self.assertIsNotNone(cap)
        self.assertEqual(cap.cap_amount, 500)
        self.assertEqual(cap.version, 1)
        # The guard itself was never touched by the cap change.
        self.assertIsNotNone(
            chain_state._lifecycle_manager.rule_offers.clause_for(
                FUNDER, tau_defs.RULE_CHANGE_GUARD_INDEX))


if __name__ == "__main__":
    unittest.main()
