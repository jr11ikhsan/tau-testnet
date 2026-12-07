"""Restart persistence for triggered and locked payout rules
(Bounty 01, the live-node fix run).

The first live-node run (B01-LIVENODE-RUN-2026-12-04) proved that
a node which had applied a payout_rule_install with due /
on-arrival / end terms could never restart: payout_rules_v1
persisted only the plain-rule projection, so PayoutBook.restore
rebuilt the terms with defaults, the recomputed rule id differed,
and chain_state raised DatabaseError("corrupt payout rule state").
For rules whose ids did recompute, restore also silently zeroed
held / held_drawn_total / fires / total_spent.

The fix persists the book's full snapshot payload (all terms,
including the section 6A lock, plus every counter) in
payout_rules_v1, with an additive migration for databases written
by the old projection. These tests pin the round trip at the db
layer -- the same _restore_payouts path a booting node takes --
for a composition-shaped rule with live state and for a locked
rule; the live-node run itself is the end-to-end form.
"""

import sqlite3

import pytest

import chain_state
import config
import db
from consensus.governance import ConsensusLifecycleManager
from consensus.payouts import PayoutBook, PayoutTerms

pytestmark = pytest.mark.usefixtures("isolated_chain_state")

A = "aa" * 48
B = "bb" * 48
C = "cc" * 48
ANCHOR = 1795564800  # 2026-11-25 00:00 UTC
DEC1 = 1796126400    # 2026-12-01 12:00 UTC


def _composition_book():
    """The section 4 composition rule (due + on-arrival, end
    period 3) with the trace's state at the 4 Dec point: the
    period-0 skip consumed, the arrival settled (held 400), one
    draw out of held (held 300, drawn 100)."""
    book = PayoutBook()
    state = book.install(PayoutTerms(
        owner=A, max_per_execution=10000, max_per_period=10000,
        recipients=(A, C), period_kind=1, anchor_ts=ANCHOR,
        sequence_number=1, due=True, on_arrival=True,
        end_period_index=3))
    book.settle_clock_skip(A, f"clock:{state.terms.rule_id}:0",
                           ts=1796040120)
    book.settle(A, "arrival:sale-credit-2000", 2000, ts=DEC1,
                held_delta=400)
    book.settle(A, "draw-1", 100, ts=1796424000, held_delta=-100)
    return book


def _locked_book():
    """A section 6A locked arrival rule with one settlement on
    the books."""
    book = PayoutBook()
    state = book.install(PayoutTerms(
        owner=C, max_per_execution=10000, max_per_period=10000,
        recipients=(A, C), period_kind=1, anchor_ts=ANCHOR,
        sequence_number=0, on_arrival=True, locked=True,
        end_period_index=5))
    book.settle(C, "arrival:locked-credit-1000", 200, ts=1797034200)
    return book


def _write(book):
    db.init_db()
    with db._db_lock:
        db._write_payout_rows({"rows": book.snapshot_rows()})
        db._db_conn.commit()


def _assert_same_rule(restored_state, state):
    assert restored_state.terms == state.terms
    assert restored_state.terms.rule_id == state.terms.rule_id
    assert restored_state.period_index == state.period_index
    assert restored_state.spent_in_period == state.spent_in_period
    assert restored_state.settlements == state.settlements
    assert restored_state.total_spent == state.total_spent
    assert restored_state.fires == state.fires
    assert restored_state.held == state.held
    assert restored_state.held_drawn_total == state.held_drawn_total


def test_triggered_rule_with_state_round_trips_through_db():
    book = _composition_book()
    _write(book)
    restored = PayoutBook.restore(db.load_payout_state())
    assert restored.root() == book.root()
    _assert_same_rule(restored.get(A), book.get(A))
    st = restored.get(A)
    assert st.terms.due and st.terms.on_arrival
    assert st.terms.end_period_index == 3
    assert st.held == 300 and st.held_drawn_total == 100


def test_locked_rule_round_trips_through_db():
    book = _locked_book()
    _write(book)
    restored = PayoutBook.restore(db.load_payout_state())
    assert restored.root() == book.root()
    _assert_same_rule(restored.get(C), book.get(C))
    assert restored.get(C).terms.locked
    assert restored.get(C).terms.end_period_index == 5


def test_restore_into_lifecycle_manager_boot_path():
    """The exact call a booting node makes (chain_state.
    _restore_payouts) on a database holding both books' rules."""
    book = _composition_book()
    for row in _locked_book().snapshot_rows():
        state = book.install(PayoutTerms(
            owner=C, max_per_execution=10000, max_per_period=10000,
            recipients=(A, C), period_kind=1, anchor_ts=ANCHOR,
            sequence_number=0, on_arrival=True, locked=True,
            end_period_index=5))
        book.settle(C, "arrival:locked-credit-1000", 200,
                    ts=1797034200)
    _write(book)
    lm = ConsensusLifecycleManager(active_validators=[A])
    chain_state._restore_payouts(lm)  # raised DatabaseError before
    assert lm.payout_rules.root() == book.root()
    assert lm.payout_rules.get(A).held == 300
    assert lm.payout_rules.get(C).terms.locked


def test_old_projection_database_migrates(monkeypatch, tmp_path):
    """A database written by the old 11-column projection gains
    the new columns additively at init_db; its plain rule loads
    with the defaults the old projection could represent."""
    old_db = tmp_path / "old.db"
    conn = sqlite3.connect(old_db)
    conn.execute('''
        CREATE TABLE payout_rules_v1 (
            rule_id           TEXT PRIMARY KEY,
            owner_pubkey      TEXT NOT NULL UNIQUE,
            max_per_execution INTEGER NOT NULL,
            max_per_period    INTEGER NOT NULL,
            recipients_json   TEXT NOT NULL,
            period_kind       INTEGER NOT NULL,
            anchor_ts         INTEGER NOT NULL,
            sequence_number   INTEGER NOT NULL,
            period_index      INTEGER NOT NULL,
            spent_in_period   INTEGER NOT NULL,
            settlements_json  TEXT NOT NULL
        );
    ''')
    plain = PayoutTerms(
        owner=A, max_per_execution=1000, max_per_period=1500,
        recipients=(B, C), anchor_ts=ANCHOR, sequence_number=1)
    import json as _json
    conn.execute(
        'INSERT INTO payout_rules_v1 VALUES (?,?,?,?,?,?,?,?,?,?,?)',
        (plain.rule_id, A, 1000, 1500, _json.dumps([B, C]),
         plain.period_kind, ANCHOR, 1, -1, 0, _json.dumps([])))
    conn.commit()
    conn.close()

    monkeypatch.setattr(config, "STRING_DB_PATH", str(old_db))
    if db._db_conn is not None:
        db._db_conn.close()
    db._db_conn = None
    db.init_db()
    cols = {r[1] for r in db._db_conn.execute(
        "PRAGMA table_info(payout_rules_v1)")}
    assert {"due", "on_arrival", "locked", "end_period_index",
            "max_fires", "max_total", "held", "held_drawn_total",
            "fires", "total_spent"} <= cols
    restored = PayoutBook.restore(db.load_payout_state())
    assert restored.get(A).terms.rule_id == plain.rule_id
    assert restored.get(A).held == 0
