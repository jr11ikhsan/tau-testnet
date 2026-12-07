"""Lane C independent verification of the K-05 amendment (forkproven, #34 cmt 7462550588).

Written from the amendment text + repo primitives ONLY. No test body copied from
the forkproven lane. Harness: the scripted-evaluator Chain of
tests/test_payout_triggers.py (production TauConsensusEngine.apply_block path,
mocked Tau evaluator) -- the same production apply path the K-05 baseline run used.

Amendment under test: MAX_CLOCK_STEPS_PER_BLOCK = 128 + a persisted sweep cursor
held in PayoutBook.root() and snapshot_rows()/restore().

What this file measures that the baseline K-05 test does not: the PER-OWNER step
ORDER (logged from vals[12], the owner pubkey fed to the evaluator), the firing
variant's exact balances, restart-by-restore, re-apply determinism, and the
deferred-vs-skipped distinction from state alone.

Facts are appended to lane-c-k05-facts.jsonl (own file, NOT owed-facts.jsonl).

NOT RUN YET: execution of the composition-tree substrate awaits explicit approval
(see JARAK-C-K05-2026-12-07.md §10). Do not cite numbers from this file until a
run (local or CI) has produced them.
"""

import json
import os
import time

from consensus import periods
from consensus.payouts import (
    MAX_CLOCK_STEPS_PER_BLOCK,
    PayoutBook,
    clock_settlement_id,
)
from test_payout_triggers import BOB, JAN1, PROPOSER, WEEK
from test_payout_triggers import Chain as ScriptChain
from test_payout_triggers import _key as _skey

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FACTS_PATH = os.path.join(os.path.dirname(REPO_ROOT), "lane-c-k05-facts.jsonl")

BUDGET = 128  # amendment value; asserted against the constant below


def fact(**kw):
    kw.setdefault("ts_wall", round(time.time(), 3))
    with open(FACTS_PATH, "a") as fh:
        fh.write(json.dumps(kw, default=str) + "\n")


def _owners(n, start_seed=20000):
    """(sk, pk) pairs; pubkeys are effectively random, so sorted order
    is NOT install order -- every order assertion uses sorted() on the
    actual keys."""
    owners = []
    for i in range(n):
        sk, pk = _skey(start_seed + i)
        owners.append((sk, pk))
    return owners


def _owner_of(vals):
    """Owner pubkey fed to the evaluator (payout_values sets i12)."""
    raw = vals.get(12, "")
    if "#x" in raw:
        return raw.split("#x", 1)[1].split(" ", 1)[0].split("}", 1)[0]
    return None


def _install_due_rules(ch, owners, *, height0=20):
    for i, (sk, pk) in enumerate(owners):
        ch.install_rule(pk, sk, height=height0 + i, ts=JAN1 - 3600,
                        recipients=[BOB],
                        anchor_ts=JAN1,
                        period_kind=periods.PERIOD_WEEK,
                        max_per_execution=10000, max_per_period=10000,
                        extra={"due": True, "max_fires": 3})
    assert len(ch.book.owners()) == len(owners)


def _make_chain(n, *, firing=False, start_seed=20000):
    """Scripted-evaluator chain with n due weekly clock rules.

    Skip variant: every clock step returns verdict 0 (skip), so each
    step is observable as a consumed due point with no money moving.
    Firing variant: every clock step fires one 100 leg to BOB.
    Returns (chain, owners, step_log) where step_log is a list of
    (owner_pk, period_str) in evaluation order, per block cleared by
    the caller via step_log.clear()."""
    owners = _owners(n, start_seed=start_seed)
    balances = {BOB: 0, PROPOSER: 0}
    for _, pk in owners:
        balances[pk] = 10_000
    ch = ScriptChain(balances)
    step_log = []

    def legs(vals):
        if vals.get(30) == "3":
            step_log.append((_owner_of(vals), vals.get(27)))
            if firing:
                return {37: "1", 20: "1", 21: "100", 22: "0"}
            return {37: "0"}
        return {37: "0"}

    ch.legs_fn = legs
    _install_due_rules(ch, owners)
    return ch, owners, step_log


def _sorted_pks(owners):
    return sorted(pk for _, pk in owners)


def _settled(ch, pk, period):
    st = ch.book.get(pk)
    return any(s.startswith("clock:") and s.endswith(f":{period}")
               for s in st.settlements)


def _stepped_count(ch, owners, period=0):
    return sum(1 for _, pk in owners if _settled(ch, pk, period))


# --- T1: budget boundary, 130 due -> 128 + 2 (skip variant) -------------------


def test_lane_c_t1_budget_boundary_130_split_128_and_2():
    ch, owners, step_log = _make_chain(130)
    ordered = _sorted_pks(owners)

    step_log.clear()
    ch.block([], height=500, ts=JAN1 + 3600)
    stepped1 = _stepped_count(ch, owners, 0)
    deferred1 = [pk for pk in ordered if not _settled(ch, pk, 0)]
    fact(case="K-05-LaneC", step="T1-block1", due=130, budget=BUDGET,
         stepped=stepped1, deferred=len(deferred1),
         cursor=ch.book.cursor, root=ch.book.root()[:16])
    assert stepped1 == 128, step_log
    assert len(deferred1) == 2
    assert deferred1 == ordered[128:130]
    assert [pk for pk, _ in step_log] == ordered[0:128]
    assert ch.book.cursor == ordered[127]

    step_log.clear()
    ch.block([], height=501, ts=JAN1 + 7200)
    stepped_total = _stepped_count(ch, owners, 0)
    fact(case="K-05-LaneC", step="T1-block2", stepped_total=stepped_total,
         cursor=ch.book.cursor, root=ch.book.root()[:16])
    assert stepped_total == 130
    assert [pk for pk, _ in step_log] == ordered[128:130]
    assert ch.book.cursor is None
    # Skip variant moves no money.
    assert sum(ch.bal.values()) == 130 * 10_000


def test_lane_c_t1_firing_final_balances_match_unbounded_total():
    ch, owners, step_log = _make_chain(130, firing=True)
    ordered = _sorted_pks(owners)

    ch.block([], height=500, ts=JAN1 + 3600)
    assert _stepped_count(ch, owners, 0) == 128
    assert ch.bal[BOB] == 128 * 100
    for pk in ordered[0:128]:
        assert ch.bal[pk] == 10_000 - 100, pk
    for pk in ordered[128:130]:
        assert ch.bal[pk] == 10_000, pk

    ch.block([], height=501, ts=JAN1 + 7200)
    assert _stepped_count(ch, owners, 0) == 130
    assert ch.bal[BOB] == 130 * 100
    for pk in ordered:
        assert ch.bal[pk] == 10_000 - 100, pk
    assert sum(ch.bal.values()) == 130 * 10_000
    assert ch.book.cursor is None
    fact(case="K-05-LaneC", step="T1-firing-final", bob=ch.bal[BOB],
         cursor=ch.book.cursor)


# --- T2: exact boundary, 128 due ----------------------------------------------


def test_lane_c_t2_exact_boundary_128_clears_cursor():
    ch, owners, step_log = _make_chain(128)
    ordered = _sorted_pks(owners)

    ch.block([], height=500, ts=JAN1 + 3600)
    assert _stepped_count(ch, owners, 0) == 128
    assert [pk for pk, _ in step_log] == ordered
    # Full pass with budget exactly spent and no backlog: cleared.
    assert ch.book.cursor is None

    step_log.clear()
    ch.block([], height=501, ts=JAN1 + 7200)
    assert len(step_log) == 0
    assert _stepped_count(ch, owners, 0) == 128
    fact(case="K-05-LaneC", step="T2-exact-128", stepped=128,
         cursor=ch.book.cursor)


# --- T3: resume order ----------------------------------------------------------


def test_lane_c_t3_resume_order_deferred_last_then_first():
    ch, owners, step_log = _make_chain(130)
    ordered = _sorted_pks(owners)

    ch.block([], height=500, ts=JAN1 + 3600)
    assert [pk for pk, _ in step_log] == ordered[0:128]

    step_log.clear()
    ch.block([], height=501, ts=JAN1 + 7200)
    assert [pk for pk, _ in step_log] == ordered[128:130]
    fact(case="K-05-LaneC", step="T3-resume-order",
         block1_first=ordered[0], block1_last=ordered[127],
         block2_first=ordered[128], block2_last=ordered[129])


# --- T4: no starvation, 300 due -> 128, 128, 44 --------------------------------


def test_lane_c_t4_no_starvation_300_in_128_128_44():
    ch, owners, step_log = _make_chain(300)
    ordered = _sorted_pks(owners)
    counts = []

    for h, ts in ((500, JAN1 + 3600), (501, JAN1 + 7200),
                  (502, JAN1 + 10800)):
        step_log.clear()
        ch.block([], height=h, ts=ts)
        counts.append(len(step_log))
    fact(case="K-05-LaneC", step="T4-300", per_block=counts,
         settled=_stepped_count(ch, owners, 0), cursor=ch.book.cursor)
    assert counts == [128, 128, 44], counts
    assert _stepped_count(ch, owners, 0) == 300
    assert ch.book.cursor is None


# --- T6: restart mid-backlog (snapshot/restore) ---------------------------------


def test_lane_c_t6_restart_mid_backlog_resumes_after_cursor():
    ch, owners, step_log = _make_chain(130)
    ordered = _sorted_pks(owners)

    ch.block([], height=500, ts=JAN1 + 3600)
    assert _stepped_count(ch, owners, 0) == 128
    assert ch.book.cursor == ordered[127]
    root_before = ch.book.root()

    # Restart: fresh chain object, book rebuilt from snapshot rows.
    rows = ch.book.snapshot_rows()
    restored = PayoutBook.restore(rows)
    assert restored.root() == root_before
    assert restored.cursor == ordered[127]
    assert len(restored.owners()) == 130

    ch2 = ScriptChain(dict(ch.bal))
    ch2.lm = ch.lm
    ch2.lm.payout_rules = restored
    ch2.seq = dict(ch.seq)
    ch2.lts = dict(ch.lts)
    ch2.legs_fn = ch.legs_fn
    step_log.clear()
    ch2.block([], height=501, ts=JAN1 + 7200)
    assert [pk for pk, _ in step_log] == ordered[128:130]
    assert _stepped_count(ch2, owners, 0) == 130
    assert ch2.book.cursor is None
    # No double-fire: each rule carries exactly one period-0 settlement.
    for _, pk in owners:
        st = ch2.book.get(pk)
        assert len([s for s in st.settlements if s.endswith(":0")]) == 1
    fact(case="K-05-LaneC", step="T6-restart", root_match=True,
         resumed=ordered[128:130])


# --- T7 analogue: re-apply determinism (harness-level, NOT a live reorg) --------


def test_lane_c_t7_reapply_determinism():
    def run():
        ch, owners, step_log = _make_chain(130)
        ch.block([], height=500, ts=JAN1 + 3600)
        ch.block([], height=501, ts=JAN1 + 7200)
        return ch, owners

    ch_a, owners_a = run()
    ch_b, owners_b = run()
    assert ch_a.book.root() == ch_b.book.root()
    assert ch_a.book.cursor == ch_b.book.cursor
    assert ch_a.bal == ch_b.bal
    for (_, pk_a), (_, pk_b) in zip(owners_a, owners_b):
        assert pk_a == pk_b
        assert ch_a.book.get(pk_a).settlements == \
            ch_b.book.get(pk_b).settlements
    fact(case="K-05-LaneC", step="T7-reapply",
         root=ch_a.book.root()[:16], cursor=ch_a.book.cursor)


# --- T8: period rollover during deferral ---------------------------------------


def test_lane_c_t8_period_rollover_deferred_loses_missed_period():
    ch, owners, step_log = _make_chain(130)
    ordered = _sorted_pks(owners)

    ch.block([], height=500, ts=JAN1 + 3600)  # period 0
    assert _stepped_count(ch, owners, 0) == 128
    assert ch.book.cursor == ordered[127]

    # Block 2 lands in period 1. The two deferred rules fire for
    # period 1 only -- their missed period 0 is never caught up.
    step_log.clear()
    ch.block([], height=501, ts=JAN1 + WEEK + 3600)  # period 1
    assert len(step_log) == 128
    assert [pk for pk, _ in step_log] == \
        [ordered[128], ordered[129]] + ordered[0:126]
    for pk in ordered[128:130]:
        st = ch.book.get(pk)
        assert not any(s.endswith(":0") for s in st.settlements), pk
        assert any(s.endswith(":1") for s in st.settlements), pk
    # The 128 already-settled-for-period-0 rules stepped for period 1
    # in rotation order; none re-fired for period 0.
    assert _stepped_count(ch, owners, 0) == 128
    assert _stepped_count(ch, owners, 1) == 128
    fact(case="K-05-LaneC", step="T8-rollover",
         deferred_first_settlement_period=1, block2_steps=len(step_log))


# --- T9: deferred is not skipped ----------------------------------------------


def test_lane_c_t9_deferred_is_not_skipped():
    ch, owners, step_log = _make_chain(130)
    ordered = _sorted_pks(owners)

    ch.block([], height=500, ts=JAN1 + 3600)
    for pk in ordered[128:130]:
        st = ch.book.get(pk)
        assert st.settlements == [], pk
        assert st.fires == 0
    for pk in ordered[0:128]:
        st = ch.book.get(pk)
        assert len(st.settlements) == 1, pk
        assert st.settlements[0] == clock_settlement_id(
            st.terms.rule_id, 0), pk
        assert st.fires == 0  # verdict-0 skip: consumed, not fired

    # The cursor is in the root: clearing it on a copy changes the root.
    copy = PayoutBook.restore(ch.book.snapshot_rows())
    assert copy.root() == ch.book.root()
    copy.set_cursor(None)
    assert copy.root() != ch.book.root()
    copy.set_cursor(ordered[127])
    assert copy.root() == ch.book.root()
    fact(case="K-05-LaneC", step="T9-deferred-not-skipped",
         deferred_settlements=0, stepped_skip_records=128,
         cursor_in_root=True)


# --- Book-level units ----------------------------------------------------------


def test_lane_c_book_budget_constant_is_128():
    assert MAX_CLOCK_STEPS_PER_BLOCK == 128
    assert MAX_CLOCK_STEPS_PER_BLOCK == BUDGET


def test_lane_c_book_cursor_in_root():
    from test_payout_triggers import _terms

    book = PayoutBook()
    book.install(_terms(due=True, max_fires=4))
    root_none = book.root()
    book.set_cursor("ff" * 48)
    assert book.root() != root_none
    book.set_cursor(None)
    assert book.root() == root_none


def test_lane_c_book_snapshot_restore_preserves_cursor():
    from test_payout_triggers import ALICE, _terms

    book = PayoutBook()
    book.install(_terms(due=True, max_fires=4))
    book.set_cursor(ALICE)
    restored = PayoutBook.restore(book.snapshot_rows())
    assert restored.cursor == ALICE
    assert restored.root() == book.root()

    # Cursor whose owner has left the book still restores and still
    # orders the next sweep.
    book.remove(ALICE)
    assert book.cursor == ALICE
    restored2 = PayoutBook.restore(book.snapshot_rows())
    assert restored2.cursor == ALICE
    assert restored2.root() == book.root()


def test_lane_c_book_owners_from_rotation():
    from test_payout_triggers import ALICE, BOB, CAROL, _terms

    book = PayoutBook()
    for owner in (CAROL, ALICE, BOB):
        book.install(_terms(owner=owner, due=True, max_fires=4))
    ordered = sorted([ALICE, BOB, CAROL])
    assert book.owners_from(None) == ordered
    assert book.owners_from(ordered[0]) == ordered[1:] + ordered[:1]
    assert book.owners_from(ordered[2]) == ordered
    # Cursor key whose owner left: start at first owner strictly after it.
    gone = "7f" * 48
    assert book.owners_from(gone) == \
        [o for o in ordered if o > gone] + [o for o in ordered if o <= gone]
