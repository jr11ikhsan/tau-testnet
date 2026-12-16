"""B01 node-path slice: ONE generic rules-form evaluator whose
settlement legs run through main's own node path.

Design context (Bounty 01, issue #34): recurring, split and royalty
payments are one mechanism -- a parameter row per kind, one
evaluate(), no per-type handler (the handler-per-type approach was
rejected by the maintainer; this slice abandons it explicitly).
A trigger names only (owner, authorization id); kind, total, legs,
schedule and policy are read from the authorization record at
settlement time, and a fact-carrying trigger is rejected.

What runs on the node path here, on main 920e551: the settlement
itself. evaluate() produces the leg list; the legs are submitted as
ONE BLS-signed user_tx (operations stream 1, all legs in a single
transaction, so the group settles atomically in one apply step)
through commands.sendtx.queue_transaction (admission), then
commands.createblock.create_block_from_mempool (mempool, block
production, apply), and balances are read back from chain_state.
The Tau engine is mocked exactly as main's own
tests/test_rule_sharing_e2e.py mocks it (o1 accepts, o8/o9 charge
nothing); this is not a native-engine run.

Honest limits, stated up front: the authorization book is a
prototype SQLite table beside the node, NOT consensus state and NOT
under the state hash; main has no authorization/execution tx types,
so the settlement tx is signed by the owner (a third-party executor
naming only (owner, id) needs the tx types this design proposes);
no two-node, RPC or wallet claim. What is measured: generic
evaluation + atomic multi-leg settlement + replay/insufficient/
policy rejection + book persistence across restart + balance
rebuild from stored blocks + branch restore (reorg) semantics, all
through sendtx/createblock/apply on unmodified main code paths.
"""
import hashlib
import inspect
import json
import os
import shutil
import sqlite3
import tempfile
import types
import unittest
from unittest.mock import patch

from py_ecc.bls import G2Basic as bls

import chain_state
import config
import db
import tau_defs
from commands import createblock, sendtx
from commands.sendtx import _get_signing_message_bytes

SK_OWNER = bls.KeyGen(b"node_slice_owner")
SK_A = bls.KeyGen(b"node_slice_a")
SK_B = bls.KeyGen(b"node_slice_b")
SK_C = bls.KeyGen(b"node_slice_c")
OWNER = bls.SkToPk(SK_OWNER).hex()
PAYEE_A = bls.SkToPk(SK_A).hex()
PAYEE_B = bls.SkToPk(SK_B).hex()
PAYEE_C = bls.SkToPk(SK_C).hex()
PAYEES = [PAYEE_A, PAYEE_B, PAYEE_C]

MINER_PRIVKEY_HEX = "11cebd90117355080b392cb7ef2fbdeff1150a124d29058ae48b19bebecd4f09"
MINER = bls.SkToPk(int(MINER_PRIVKEY_HEX, 16)).hex()

# One row per payment kind. Parameters only -- no behaviour.
KIND_TABLE = {
    "recurring": {"min_legs": 1, "max_legs": 1, "first_leg_bps_max": None},
    "split": {"min_legs": 2, "max_legs": 16, "first_leg_bps_max": None},
    "royalty": {"min_legs": 2, "max_legs": 16, "first_leg_bps_max": 1000},
}
ANCHOR = 1_700_000_000
PERIOD = 30 * 86400


def emit(msg):
    print("NODE-SLICE", msg, flush=True)


class Book:
    """Prototype authorization book in SQLite beside the node."""

    def __init__(self, path):
        self.path = path
        self.conn = sqlite3.connect(path)
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS authorizations ("
            "owner TEXT, auth_id TEXT, kind TEXT, total INTEGER,"
            " legs TEXT, anchor INTEGER, period INTEGER,"
            " last_period INTEGER, status TEXT, denied TEXT,"
            " PRIMARY KEY (owner, auth_id))")
        self.conn.commit()

    def install(self, owner, auth_id, kind, total, legs, denied=()):
        self.conn.execute(
            "INSERT OR REPLACE INTO authorizations VALUES (?,?,?,?,?,?,?,?,?,?)",
            (owner, auth_id, kind, total, json.dumps(legs), ANCHOR,
             PERIOD, -1, "active", json.dumps(list(denied))))
        self.conn.commit()

    def get(self, owner, auth_id):
        row = self.conn.execute(
            "SELECT kind,total,legs,anchor,period,last_period,status,denied"
            " FROM authorizations WHERE owner=? AND auth_id=?",
            (owner, auth_id)).fetchone()
        if row is None:
            return None
        return {"kind": row[0], "total": row[1],
                "legs": [tuple(x) for x in json.loads(row[2])],
                "anchor": row[3], "period": row[4],
                "last_period": row[5], "status": row[6],
                "denied": set(json.loads(row[7]))}

    def mark_paid(self, owner, auth_id, period_index):
        self.conn.execute(
            "UPDATE authorizations SET last_period=? WHERE owner=? AND auth_id=?",
            (period_index, owner, auth_id))
        self.conn.commit()

    def snapshot(self):
        return self.conn.execute(
            "SELECT * FROM authorizations ORDER BY owner,auth_id").fetchall()

    def restore(self, rows):
        self.conn.execute("DELETE FROM authorizations")
        self.conn.executemany(
            "INSERT INTO authorizations VALUES (?,?,?,?,?,?,?,?,?,?)", rows)
        self.conn.commit()

    def close(self):
        self.conn.close()


def leg_amounts(total, legs):
    amounts, assigned = [], 0
    for _payee, bps in legs[:-1]:
        amount = total * bps // 10000
        amounts.append(amount)
        assigned += amount
    amounts.append(total - assigned)
    return amounts


def evaluate(book, trigger, now, balance):
    """The single generic evaluator for every payment kind.

    trigger must name exactly (owner, id). Returns (verdict, legs)
    where legs is [(payee, amount), ...] summing to the total.
    """
    if set(trigger) != {"owner", "id"}:
        return "FACT_CARRYING_TRIGGER", []
    owner, auth_id = trigger["owner"], trigger["id"]
    rec = book.get(owner, auth_id)
    if rec is None:
        return "UNKNOWN_AUTHORIZATION", []
    row = KIND_TABLE.get(rec["kind"])
    if row is None:
        return "UNKNOWN_KIND", []
    legs = rec["legs"]
    if not row["min_legs"] <= len(legs) <= row["max_legs"]:
        return "LEG_COUNT", []
    if legs[-1][1] is not None:
        return "RESIDUAL_NOT_LAST", []
    if (row["first_leg_bps_max"] is not None and len(legs) > 1
            and legs[0][1] is not None
            and legs[0][1] > row["first_leg_bps_max"]):
        return "FIRST_LEG_CAP", []
    if rec["status"] != "active":
        return "NOT_ACTIVE", []
    period_index = (now - rec["anchor"]) // rec["period"]
    if period_index < 0:
        return "NOT_DUE", []
    if period_index <= rec["last_period"]:
        return "ALREADY_PAID", []
    amounts = leg_amounts(rec["total"], legs)
    if any(payee in rec["denied"] for payee, _bps in legs):
        return "POLICY_DENIED", []
    if balance < rec["total"]:
        return "INSUFFICIENT", []
    return "PAID", [(legs[i][0], amounts[i]) for i in range(len(legs))]


class NodeSliceB01(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.mkdtemp()
        self.test_db = os.path.join(self._tmpdir, "node_slice.sqlite")
        config.set_database_path(self.test_db)
        if db._db_conn:
            db._db_conn.close()
            db._db_conn = None
        chain_state._balances = {}
        chain_state._sequence_numbers = {}
        db.init_db()
        chain_state.load_genesis("data/genesis.json")
        db.clear_mempool()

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

        for addr in [OWNER] + PAYEES:
            chain_state._balances[addr] = 10_000

        self._saved_privkey = config.MINER_PRIVKEY
        self._saved_pubkey = getattr(config, "MINER_PUBKEY", None)
        config.MINER_PRIVKEY = MINER_PRIVKEY_HEX
        config.MINER_PUBKEY = MINER
        chain_state._lifecycle_manager.active_validators = {MINER}
        chain_state._lifecycle_manager.recompute_approval_threshold()

        self.book_path = os.path.join(self._tmpdir, "book.sqlite")
        self.book = Book(self.book_path)
        self.container = types.SimpleNamespace(db=db, chain_state=chain_state)

    def tearDown(self):
        patch.stopall()
        config.MINER_PRIVKEY = self._saved_privkey
        if self._saved_pubkey is not None:
            config.MINER_PUBKEY = self._saved_pubkey
        self.book.close()
        if db._db_conn:
            db._db_conn.close()
            db._db_conn = None
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    # -- node path helpers ---------------------------------------------

    def _submit_settlement(self, legs):
        """All legs in ONE signed user_tx through sendtx admission."""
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
        return sendtx.queue_transaction(json.dumps(payload))

    def _mine(self):
        result = createblock.create_block_from_mempool(allow_empty=False)
        self.assertNotIn("error", result, result)
        return result

    def settle(self, auth_id, now=ANCHOR):
        """Trigger -> evaluate -> node path -> mark paid. Returns verdict."""
        verdict, legs = evaluate(
            self.book, {"owner": OWNER, "id": auth_id}, now,
            chain_state.get_balance(OWNER))
        if verdict != "PAID":
            return verdict
        result = self._submit_settlement(legs)
        self.assertTrue(result.get("ok"), result)
        self._mine()
        period_index = (now - ANCHOR) // PERIOD
        self.book.mark_paid(OWNER, auth_id, period_index)
        return verdict

    def balances(self):
        return {a: chain_state.get_balance(a) for a in [OWNER] + PAYEES}

    # -- generic settlement per kind ------------------------------------

    def _kind_case(self, kind, total, legs):
        self.book.install(OWNER, "a1", kind, total, legs)
        before = self.balances()
        self.assertEqual(self.settle("a1"), "PAID")
        amounts = leg_amounts(total, legs)
        after = self.balances()
        self.assertEqual(after[OWNER], before[OWNER] - total)
        for (payee, _bps), amount in zip(legs, amounts):
            self.assertEqual(after[payee], before[payee] + amount)
        emit(f"{kind} total={total} legs={amounts} settled via node path")

    def test_recurring_settles_via_node(self):
        self._kind_case("recurring", 651, [(PAYEE_A, None)])

    def test_split_settles_via_node(self):
        self._kind_case("split", 101, [(PAYEE_A, 2000), (PAYEE_B, None)])

    def test_royalty_settles_via_node(self):
        self._kind_case("royalty", 1000,
                        [(PAYEE_A, 500), (PAYEE_B, 1900), (PAYEE_C, None)])

    def test_fourth_kind_is_one_table_row(self):
        KIND_TABLE["grant"] = {"min_legs": 1, "max_legs": 4,
                               "first_leg_bps_max": None}
        try:
            self._kind_case("grant", 333, [(PAYEE_A, 3333), (PAYEE_B, None)])
        finally:
            del KIND_TABLE["grant"]

    def test_evaluator_has_no_kind_branch(self):
        src = inspect.getsource(evaluate)
        for kind in KIND_TABLE:
            self.assertNotIn(f'"{kind}"', src)

    def test_sixteen_leg_split_one_tx(self):
        legs = [(PAYEES[i % 3], 100) for i in range(15)] + [(PAYEE_C, None)]
        self.book.install(OWNER, "a1", "split", 9999, legs)
        before = self.balances()
        self.assertEqual(self.settle("a1"), "PAID")
        after = self.balances()
        self.assertEqual(after[OWNER], before[OWNER] - 9999)
        gained = sum(after[p] - before[p] for p in PAYEES)
        self.assertEqual(gained, 9999)

    # -- rejection matrix (nothing settles, balances untouched) ---------

    def _reject_case(self, setup, expected, now=ANCHOR):
        setup()
        before = self.balances()
        verdict, legs = evaluate(
            self.book, {"owner": OWNER, "id": "a1"}, now,
            chain_state.get_balance(OWNER))
        self.assertEqual(verdict, expected)
        self.assertEqual(legs, [])
        self.assertEqual(self.balances(), before)

    def test_replay_same_period_rejected(self):
        self.book.install(OWNER, "a1", "recurring", 100, [(PAYEE_A, None)])
        self.assertEqual(self.settle("a1"), "PAID")
        before = self.balances()
        self.assertEqual(self.settle("a1"), "ALREADY_PAID")
        self.assertEqual(self.balances(), before)

    def test_next_period_pays_again(self):
        self.book.install(OWNER, "a1", "recurring", 100, [(PAYEE_A, None)])
        self.assertEqual(self.settle("a1"), "PAID")
        self.assertEqual(self.settle("a1", now=ANCHOR + PERIOD), "PAID")
        self.assertEqual(chain_state.get_balance(PAYEE_A), 10_200)

    def test_missed_periods_pay_once(self):
        self.book.install(OWNER, "a1", "recurring", 100, [(PAYEE_A, None)])
        self.assertEqual(self.settle("a1", now=ANCHOR + 5 * PERIOD), "PAID")
        self.assertEqual(chain_state.get_balance(PAYEE_A), 10_100)
        self.assertEqual(self.settle("a1", now=ANCHOR + 5 * PERIOD),
                         "ALREADY_PAID")

    def test_not_due_rejected(self):
        self._reject_case(
            lambda: self.book.install(OWNER, "a1", "recurring", 100,
                                      [(PAYEE_A, None)]),
            "NOT_DUE", now=ANCHOR - 1)

    def test_unknown_authorization_rejected(self):
        verdict, _ = evaluate(self.book, {"owner": OWNER, "id": "nope"},
                              ANCHOR, 10_000)
        self.assertEqual(verdict, "UNKNOWN_AUTHORIZATION")

    def test_fact_carrying_trigger_rejected(self):
        self.book.install(OWNER, "a1", "recurring", 100, [(PAYEE_A, None)])
        for extra in ({"amount": 1}, {"payee": PAYEE_B}, {"kind": "split"}):
            trigger = {"owner": OWNER, "id": "a1", **extra}
            verdict, _ = evaluate(self.book, trigger, ANCHOR, 10_000)
            self.assertEqual(verdict, "FACT_CARRYING_TRIGGER")

    def test_policy_denied_leg_rejected(self):
        self._reject_case(
            lambda: self.book.install(
                OWNER, "a1", "split", 100,
                [(PAYEE_A, 5000), (PAYEE_B, None)], denied=[PAYEE_B]),
            "POLICY_DENIED")

    def test_insufficient_balance_rejected_then_retry_pays(self):
        chain_state._balances[OWNER] = 99
        self.book.install(OWNER, "a1", "recurring", 100, [(PAYEE_A, None)])
        self.assertEqual(self.settle("a1"), "INSUFFICIENT")
        chain_state._balances[OWNER] = 100
        self.assertEqual(self.settle("a1"), "PAID")
        self.assertEqual(chain_state.get_balance(PAYEE_A), 10_100)

    def test_royalty_first_leg_cap(self):
        self._reject_case(
            lambda: self.book.install(
                OWNER, "a1", "royalty", 100,
                [(PAYEE_A, 1001), (PAYEE_B, None)]),
            "FIRST_LEG_CAP")

    def test_leg_count_bounds(self):
        self._reject_case(
            lambda: self.book.install(
                OWNER, "a1", "recurring", 100,
                [(PAYEE_A, 5000), (PAYEE_B, None)]),
            "LEG_COUNT")

    def test_residual_must_be_last(self):
        self._reject_case(
            lambda: self.book.install(
                OWNER, "a1", "split", 100,
                [(PAYEE_A, None), (PAYEE_B, 5000)]),
            "RESIDUAL_NOT_LAST")

    # -- persistence / rebuild / reorg ----------------------------------

    def test_book_survives_restart(self):
        self.book.install(OWNER, "a1", "split", 101,
                          [(PAYEE_A, 2000), (PAYEE_B, None)])
        self.assertEqual(self.settle("a1"), "PAID")
        self.book.close()
        self.book = Book(self.book_path)
        rec = self.book.get(OWNER, "a1")
        self.assertEqual(rec["last_period"], 0)
        self.assertEqual(self.settle("a1"), "ALREADY_PAID")

    def test_rebuild_balances_from_stored_blocks(self):
        self.book.install(OWNER, "a1", "royalty", 1000,
                          [(PAYEE_A, 500), (PAYEE_B, 1900), (PAYEE_C, None)])
        self.assertEqual(self.settle("a1"), "PAID")
        self.assertEqual(self.settle("a1", now=ANCHOR + PERIOD), "PAID")
        rebuilt = {a: 10_000 for a in [OWNER] + PAYEES}
        seen = 0
        for block in db.get_all_blocks():
            for tx in block.get("transactions", []):
                if isinstance(tx, str):
                    tx = json.loads(tx)
                ops = (tx.get("operations") or {}).get("1") or []
                for sender, recipient, amount in ops:
                    if sender in rebuilt and recipient in rebuilt:
                        rebuilt[sender] -= amount
                        rebuilt[recipient] += amount
                        seen += 1
        emit(f"rebuild legs seen={seen}")
        self.assertGreater(seen, 0)
        self.assertEqual(rebuilt, self.balances())

    def test_reorg_branch_restore(self):
        self.book.install(OWNER, "a1", "recurring", 100, [(PAYEE_A, None)])
        snap_balances = dict(chain_state._balances)
        snap_book = self.book.snapshot()
        self.assertEqual(self.settle("a1"), "PAID")
        self.assertEqual(chain_state.get_balance(PAYEE_A), 10_100)
        # Competing branch wins: restore parent state, settle to B instead.
        chain_state._balances = dict(snap_balances)
        self.book.restore(snap_book)
        self.book.install(OWNER, "a1", "recurring", 100, [(PAYEE_B, None)])
        self.assertEqual(self.settle("a1"), "PAID")
        self.assertEqual(chain_state.get_balance(PAYEE_A), 10_000)
        self.assertEqual(chain_state.get_balance(PAYEE_B), 10_100)
        self.assertEqual(self.settle("a1"), "ALREADY_PAID")

    def test_zero_amount_leg_refused_by_admission(self):
        # split of 1 at 2000 bps floors the first leg to 0; main's
        # admission refuses the settlement tx, nothing moves.
        self.book.install(OWNER, "a1", "split", 1,
                          [(PAYEE_A, 2000), (PAYEE_B, None)])
        verdict, legs = evaluate(self.book, {"owner": OWNER, "id": "a1"},
                                 ANCHOR, chain_state.get_balance(OWNER))
        self.assertEqual(verdict, "PAID")
        self.assertEqual(legs[0][1], 0)
        before = self.balances()
        result = self._submit_settlement(legs)
        self.assertFalse(result.get("ok"), result)
        self.assertEqual(self.balances(), before)
        emit(f"zero leg refused code={result.get('code')}")

    def test_exact_balance_settles_to_zero(self):
        chain_state._balances[OWNER] = 651
        self.book.install(OWNER, "a1", "recurring", 651, [(PAYEE_A, None)])
        self.assertEqual(self.settle("a1"), "PAID")
        self.assertEqual(chain_state.get_balance(OWNER), 0)

    def test_sequence_advances_per_settlement(self):
        self.book.install(OWNER, "a1", "recurring", 10, [(PAYEE_A, None)])
        seq0 = chain_state.get_sequence_number(OWNER)
        self.assertEqual(self.settle("a1"), "PAID")
        self.assertEqual(self.settle("a1", now=ANCHOR + PERIOD), "PAID")
        self.assertGreater(chain_state.get_sequence_number(OWNER), seq0)


# Odd-total exactness across kinds, one method per case.
def _make_odd_case(kind, total, legs):
    def case(self):
        self._kind_case(kind, total, legs)
    return case


_ODD = []
for _total in (1, 3, 7, 99, 101, 651, 9999):
    _ODD.append((f"recurring_{_total}", "recurring", _total,
                 [(PAYEE_A, None)]))
for _total in (7, 99, 101, 651, 9999):
    _ODD.append((f"split_{_total}", "split", _total,
                 [(PAYEE_A, 2000), (PAYEE_B, None)]))
for _total in (99, 101, 651, 9999):
    _ODD.append((f"royalty_{_total}", "royalty", _total,
                 [(PAYEE_A, 500), (PAYEE_B, 1900), (PAYEE_C, None)]))
for _name, _kind, _total, _legs in _ODD:
    setattr(NodeSliceB01, f"test_odd_total_{_name}",
            _make_odd_case(_kind, _total, _legs))


if __name__ == "__main__":
    unittest.main()
