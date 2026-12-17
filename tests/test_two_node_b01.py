"""B01 two-node harness: generic rules-form settlement, synchronised.

Node A settles recurring/split/royalty authorizations through main's
own sendtx -> createblock -> apply path (one generic evaluator, no
per-type handler; see test_node_slice_b01.py). The canonical blocks
are then handed to Node B -- a separate database with the same
genesis -- through main's own sync path (chain_state.ingest_block
per block, then maybe_update_canonical_head, exactly what
network/service.py _ingest_blocks does). Head, balances and sequence
must match Node A exactly. Node B is then restarted from its own
database (load_state_from_db) and must come back identical, and a
longer competing branch carrying a different settlement must win
fork choice on B, moving balances to the branch outcome.

Honest limits: the two nodes are two databases driven in turn inside
one test process, not two libp2p peers; the Tau engine is mocked as
main's own e2e tests mock it; the authorization book is a prototype
SQLite table beside each node, not consensus state under the state
hash; settlement txs are owner-signed because main has no
authorization/execution tx types yet. No RPC or wallet claim.
"""
import contextlib
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_node_slice_b01 import (  # noqa: E402
    ANCHOR, MINER, MINER_PRIVKEY_HEX, OWNER, PAYEE_A, PAYEE_B, PAYEE_C,
    PAYEES, PERIOD, SK_OWNER, Book, evaluate, leg_amounts,
)

from py_ecc.bls import G2Basic as bls  # noqa: E402

import chain_state  # noqa: E402
import config  # noqa: E402
import db  # noqa: E402
import tau_defs  # noqa: E402
import tau_manager  # noqa: E402
from block import Block  # noqa: E402
from commands import createblock, sendtx  # noqa: E402
from commands.sendtx import _get_signing_message_bytes  # noqa: E402

FUNDED = {a: 10_000 for a in [OWNER] + PAYEES}


def _genesis_miner_key():
    # Rebuild re-seeds the genesis validator set, so blocks must be
    # mined by the genesis validator for state hashes to match on B.
    for path in ("data/test_miner.key", "data_local/test_miner.key"):
        if os.path.exists(path):
            return open(path).read().strip()
    return MINER_PRIVKEY_HEX


MINER_KEY = _genesis_miner_key()
MINER_PUB = bls.SkToPk(int(MINER_KEY, 16)).hex()


def emit(msg):
    print("TWO-NODE", msg, flush=True)


@contextlib.contextmanager
def quiet():
    with contextlib.redirect_stdout(io.StringIO()):
        yield


class Node:
    """One logical node: own DB file, own authorization book."""

    def __init__(self, root, name):
        self.name = name
        self.db_path = os.path.join(root, f"{name}.sqlite")
        self.book_path = os.path.join(root, f"{name}-book.sqlite")
        self.book = None

    def activate(self, fresh=True):
        config.set_database_path(self.db_path)
        # set_database_path reloads config; restore the miner key.
        config.MINER_PRIVKEY = MINER_KEY
        config.MINER_PUBKEY = MINER_PUB
        if db._db_conn:
            db._db_conn.close()
            db._db_conn = None
        chain_state._balances = {}
        chain_state._sequence_numbers = {}
        db.init_db()
        if fresh:
            db.clear_mempool()
            chain_state.load_genesis("data/genesis.json")
            # Seed = genesis accounts + funded test accounts, identical
            # on both nodes so rebuild state hashes match block hashes.
            seed = dict(chain_state._genesis_accounts_state)
            seed.update(FUNDED)
            chain_state._genesis_accounts_state = dict(seed)
            chain_state._balances = dict(seed)
            chain_state._sequence_numbers = {a: 0 for a in seed}
        if self.book is None:
            self.book = Book(self.book_path)
        return self

    def balances(self):
        return {a: chain_state.get_balance(a) for a in [OWNER] + PAYEES}

    def head(self):
        head = db.get_canonical_head()
        return head["block_hash"] if head else None

    def export_blocks(self):
        blocks = [b for b in db.get_all_blocks()
                  if b.get("header", {}).get("block_number", 0) > 0]
        return sorted(blocks,
                      key=lambda b: b["header"]["block_number"])

    def ingest(self, block_dicts):
        statuses = []
        for data in block_dicts:
            blk = Block.from_dict(data)
            statuses.append(chain_state.ingest_block(blk).status)
        with quiet():
            moved = chain_state.maybe_update_canonical_head()
        return statuses, moved

    def settle(self, auth_id, now=ANCHOR):
        verdict, legs = evaluate(self.book, {"owner": OWNER, "id": auth_id},
                                 now, chain_state.get_balance(OWNER))
        if verdict != "PAID":
            return verdict
        payload = {
            "tx_type": "user_tx",
            "sender_pubkey": OWNER,
            "operations": {"1": [[OWNER, payee, amount]
                                 for payee, amount in legs]},
            "expiration_time": 9999999999,
            "expire_at_height": 5000,
            "fee_limit": "10",
            "sequence_number": chain_state.get_sequence_number(OWNER),
        }
        digest = hashlib.sha256(_get_signing_message_bytes(payload)).digest()
        payload["signature"] = bls.Sign(SK_OWNER, digest).hex()
        result = sendtx.queue_transaction(json.dumps(payload))
        assert result.get("ok"), result
        mined = createblock.create_block_from_mempool(allow_empty=False)
        assert "error" not in mined, mined
        self.book.mark_paid(OWNER, auth_id, (now - ANCHOR) // PERIOD)
        return verdict


class TwoNodeB01(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.mkdtemp()
        self._saved_privkey = config.MINER_PRIVKEY
        self._saved_pubkey = getattr(config, "MINER_PUBKEY", None)
        config.MINER_PRIVKEY = MINER_KEY
        config.MINER_PUBKEY = MINER_PUB

        def mock_tau(rule_text=None, target_output_stream_index=1,
                     input_stream_values=None, **kwargs):
            if target_output_stream_index == 0:
                return tau_defs.ACK_RULE_PROCESSED
            return tau_defs.TAU_VALUE_ONE

        def mock_tau_multi(input_stream_values=None, **kwargs):
            return {1: tau_defs.TAU_VALUE_ONE, 8: "0", 9: "0"}

        patch("tau_manager.communicate_with_tau", side_effect=mock_tau).start()
        patch("tau_manager.communicate_with_tau_multi",
              side_effect=mock_tau_multi).start()
        patch("tau_manager.is_force_test_enabled", return_value=True).start()
        ready = patch("tau_manager.tau_ready").start()
        ready.is_set.return_value = True
        ready.wait.return_value = True
        patch("consensus.engine.TauConsensusEngine.verify_block_header",
              return_value=True).start()

        self.a = Node(self._tmpdir, "node-a")
        self.b = Node(self._tmpdir, "node-b")

    def tearDown(self):
        patch.stopall()
        config.MINER_PRIVKEY = self._saved_privkey
        if self._saved_pubkey is not None:
            config.MINER_PUBKEY = self._saved_pubkey
        for node in (self.a, self.b):
            if node.book:
                node.book.close()
        if db._db_conn:
            db._db_conn.close()
            db._db_conn = None
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _install_all(self, node):
        node.book.install(OWNER, "rec", "recurring", 651, [(PAYEE_A, None)])
        node.book.install(OWNER, "spl", "split", 101,
                          [(PAYEE_A, 2000), (PAYEE_B, None)])
        node.book.install(OWNER, "roy", "royalty", 1000,
                          [(PAYEE_A, 500), (PAYEE_B, 1900), (PAYEE_C, None)])

    def _settle_all_on_a(self):
        self.a.activate()
        self._install_all(self.a)
        for auth_id in ("rec", "spl", "roy"):
            self.assertEqual(self.a.settle(auth_id), "PAID")
        return self.a.export_blocks(), self.a.balances(), self.a.head()

    def test_b_syncs_to_a_head_and_balances(self):
        blocks, a_balances, a_head = self._settle_all_on_a()
        self.assertEqual(len(blocks), 3)
        emit(f"A head={a_head[:12]} balances={a_balances}")
        self.b.activate()
        self._install_all(self.b)
        statuses, moved = self.b.ingest(blocks)
        emit(f"B ingest={statuses} moved={moved} head={self.b.head()[:12]}")
        self.assertEqual(self.b.head(), a_head)
        self.assertEqual(self.b.balances(), a_balances)
        self.assertEqual(chain_state.get_sequence_number(OWNER), 3)

    def test_b_replay_after_sync_rejected(self):
        blocks, a_balances, _ = self._settle_all_on_a()
        self.b.activate()
        self._install_all(self.b)
        self.b.ingest(blocks)
        for auth_id in ("rec", "spl", "roy"):
            self.b.book.mark_paid(OWNER, auth_id, 0)
            self.assertEqual(self.b.settle(auth_id), "ALREADY_PAID")
        self.assertEqual(self.b.balances(), a_balances)

    def test_b_restart_from_own_db(self):
        blocks, a_balances, a_head = self._settle_all_on_a()
        self.b.activate()
        self._install_all(self.b)
        self.b.ingest(blocks)
        # Restart: drop in-memory state, reload from B's database only.
        self.b.activate(fresh=False)
        with quiet():
            loaded = chain_state.load_state_from_db()
        emit(f"B restart loaded={loaded} head={self.b.head()[:12]}")
        self.assertEqual(self.b.head(), a_head)
        self.assertEqual(self.b.balances(), a_balances)

    def test_incremental_sync_block_by_block(self):
        blocks, a_balances, a_head = self._settle_all_on_a()
        self.b.activate()
        self._install_all(self.b)
        for i, block in enumerate(blocks):
            self.b.ingest([block])
            emit(f"B after block {i + 1} head={self.b.head()[:12]}")
        self.assertEqual(self.b.head(), a_head)
        self.assertEqual(self.b.balances(), a_balances)

    def test_reorg_longer_branch_wins_on_b(self):
        blocks, a_balances, a_head = self._settle_all_on_a()
        self.b.activate()
        self._install_all(self.b)
        self.b.ingest(blocks)
        self.assertEqual(self.b.balances(), a_balances)
        # Competing branch from genesis on a third logical node:
        # different settlement (recurring 651 to B instead of A),
        # then empty blocks to outrun A's height.
        c = Node(self._tmpdir, "node-c")
        try:
            c.activate()
            c.book.install(OWNER, "rec", "recurring", 651, [(PAYEE_B, None)])
            self.assertEqual(c.settle("rec"), "PAID")
            for _ in range(3):
                mined = createblock.create_block_from_mempool(
                    allow_empty=True)
                assert "error" not in mined, mined
            branch = c.export_blocks()
            c_balances, c_head = c.balances(), c.head()
        finally:
            if c.book:
                c.book.close()
        emit(f"branch blocks={len(branch)} head={c_head[:12]}")
        self.b.activate(fresh=False)
        with quiet():
            chain_state.load_state_from_db()
        statuses, moved = self.b.ingest(branch)
        emit(f"B reorg ingest={statuses} moved={moved} "
             f"head={self.b.head()[:12]} balances={self.b.balances()}")
        self.assertEqual(self.b.head(), c_head)
        self.assertEqual(self.b.balances(), c_balances)
        self.assertNotEqual(self.b.balances(), a_balances)

    def test_odd_totals_identical_on_both_nodes(self):
        self.a.activate()
        cases = [("recurring", 7, [(PAYEE_A, None)]),
                 ("split", 99, [(PAYEE_A, 2000), (PAYEE_B, None)]),
                 ("royalty", 651, [(PAYEE_A, 500), (PAYEE_B, 1900),
                                   (PAYEE_C, None)])]
        for i, (kind, total, legs) in enumerate(cases):
            self.a.book.install(OWNER, f"a{i}", kind, total, legs)
            self.assertEqual(self.a.settle(f"a{i}"), "PAID")
            amounts = leg_amounts(total, legs)
            self.assertEqual(sum(amounts), total)
        blocks, a_balances, a_head = (self.a.export_blocks(),
                                      self.a.balances(), self.a.head())
        self.b.activate()
        self.b.ingest(blocks)
        self.assertEqual(self.b.head(), a_head)
        self.assertEqual(self.b.balances(), a_balances)
        emit(f"odd totals synced balances={a_balances}")

    def test_duplicate_ingest_is_idempotent(self):
        blocks, a_balances, a_head = self._settle_all_on_a()
        self.b.activate()
        self._install_all(self.b)
        self.b.ingest(blocks)
        statuses, _ = self.b.ingest(blocks)
        emit(f"B duplicate ingest={statuses}")
        self.assertEqual(self.b.head(), a_head)
        self.assertEqual(self.b.balances(), a_balances)

    def test_out_of_order_ingest_converges(self):
        blocks, a_balances, a_head = self._settle_all_on_a()
        self.b.activate()
        self._install_all(self.b)
        statuses, _ = self.b.ingest(list(reversed(blocks)))
        emit(f"B reversed ingest={statuses} head={self.b.head()[:12]}")
        self.assertEqual(self.b.head(), a_head)
        self.assertEqual(self.b.balances(), a_balances)

    def test_b_settles_next_period_and_a_syncs_back(self):
        blocks, _, _ = self._settle_all_on_a()
        self.b.activate()
        self._install_all(self.b)
        self.b.ingest(blocks)
        for auth_id in ("rec", "spl", "roy"):
            self.b.book.mark_paid(OWNER, auth_id, 0)
        self.assertEqual(self.b.settle("rec", now=ANCHOR + PERIOD), "PAID")
        b_blocks, b_balances, b_head = (self.b.export_blocks(),
                                        self.b.balances(), self.b.head())
        self.a.activate(fresh=False)
        with quiet():
            chain_state.load_state_from_db()
        new = [b for b in b_blocks
               if b["header"]["block_number"] > len(blocks)]
        self.a.ingest(new)
        emit(f"A sync-back head={self.a.head()[:12]}")
        self.assertEqual(self.a.head(), b_head)
        self.assertEqual(self.a.balances(), b_balances)


if __name__ == "__main__":
    unittest.main()
