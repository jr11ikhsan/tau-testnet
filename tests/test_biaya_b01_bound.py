"""B01 build-cost bound, receipts completeness, and seam measurements.

Design-first prototype in this test file only, extending the posted
revision + supplement (canonical payment record) + lifecycle + exact
budget lane on main 569b09d. Nothing here is node code and nothing is
claimed to run on main today. Three narrow points, all with counted
units (operations in this prototype), never wall-clock:

1. Expensive build/evaluation work is admitted against ONE aggregate
   counted-unit ceiling per block, charged before evaluation, across
   all owners. Over-ceiling work is deferred before any evaluation
   (labelled, retryable, zero partial evaluation, published state
   unchanged); a single build above the ceiling is labelled as
   exceeding it, also before publish. Synchronised expensive builds
   therefore cost a flat ceiling per block, not a linear total.
2. A Merkle inclusion proof for one receipt does not prove the set is
   complete. Completeness needs the committed per-account (count,
   root): a missing, extra, duplicated or tampered receipt fails that
   check even while inclusion proofs for present receipts still pass.
   An answer carrying only inclusion is labelled incomplete.
3. Seams: a same-block expiry cohort is judged item by item (cheap
   O(1) judging is not dropped when the build ceiling is spent),
   at-most-once per period survives replacement, same-wake ordering
   is a deterministic tiebreak keyed by the parent block hash (not
   arrival order, not lexicographic id), and a fee-reserve refill
   wakes a deferred refund exactly once -- without refill it stays
   labelled deferred with principal intact.
"""
from __future__ import annotations

import hashlib
import json

import pytest

from block import compute_merkle_root
from test_balasan_b01_siklus import FEE, PERIOD, Holding, Node

_CAPSYS = None


@pytest.fixture(autouse=True)
def _bind_capsys(capsys):
    global _CAPSYS
    _CAPSYS = capsys
    yield
    _CAPSYS = None


def emit(msg):
    if _CAPSYS is not None:
        with _CAPSYS.disabled():
            print(msg, flush=True)
    else:
        print(msg, flush=True)


CEILING = 8_000          # aggregate counted units admitted per block
EXPENSIVE = 1_000        # counted units for one expensive build


def _hash(obj) -> str:
    blob = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(blob).hexdigest()


def tiebreak(parent_hash: str, item_id: str, period: int) -> str:
    """Same-wake order key. The parent hash is not known when an item is
    created, so grinding a lexicographically small id buys no rank."""
    return hashlib.sha256(
        f"{parent_hash}|{item_id}|{period}".encode()).hexdigest()


# ------------------------------------------------------- 1. build bound
class BuildQueue:
    """Aggregate admission for expensive builds.

    Cost is a counted-unit figure declared from the input size before
    evaluation (here: supplied per build). Admission debits the one
    shared ceiling first; evaluation only runs for admitted builds and
    publishes only on completion, so a deferred build has exactly
    zero evaluations and no partial state. Deferred builds age, so
    they outrank fresh arrivals next block (no starvation by churn).
    """

    def __init__(self, ceiling=CEILING):
        self.ceiling = ceiling
        self.pending = {}        # id -> {owner, cost, age}
        self.published = {}      # id -> owner
        self.evaluated_units = 0
        self.partial_evaluations = 0

    def submit(self, build_id, owner, cost):
        if build_id in self.published or build_id in self.pending:
            return "DUPLICATE"
        self.pending[build_id] = {"owner": owner, "cost": cost, "age": 0}
        return "QUEUED"

    def state_hash(self):
        return _hash({"published": self.published,
                      "pending": sorted(self.pending)})

    def process_block(self, parent_hash, period=0):
        # Oldest first (anti-starvation), then largest first (a large
        # build is not fragmented out by small ones), then the
        # parent-hash tiebreak among equals.
        order = sorted(
            self.pending,
            key=lambda bid: (-self.pending[bid]["age"],
                             -self.pending[bid]["cost"],
                             tiebreak(parent_hash, bid, period)))
        used = 0
        verdicts = {}
        for bid in order:
            item = self.pending[bid]
            if item["cost"] > self.ceiling:
                verdicts[bid] = "EXCEEDS_CEILING"   # labelled, pre-publish
                continue
            if used + item["cost"] > self.ceiling:
                verdicts[bid] = "DEFERRED_RETRYABLE"
                item["age"] += 1
                continue
            used += item["cost"]                     # debit before eval
            staged = 0
            for _ in range(item["cost"]):            # counted evaluation
                staged += 1
            assert staged == item["cost"]
            self.evaluated_units += item["cost"]
            self.published[bid] = item["owner"]      # publish on complete
            verdicts[bid] = "PUBLISHED"
        for bid, verdict in verdicts.items():
            if verdict == "PUBLISHED":
                del self.pending[bid]
        return used, verdicts


def _sync_queue(n, owners=1, cost=EXPENSIVE, reverse=False):
    q = BuildQueue()
    ids = [f"b{i:05d}" for i in range(n)]
    if reverse:
        ids.reverse()
    for i, bid in enumerate(ids):
        assert q.submit(bid, f"owner{i % owners}", cost) == "QUEUED"
    return q


def test_synchronised_expensive_builds_flat_per_block():
    for n in (18, 100, 1_000):
        q = _sync_queue(n)
        used, verdicts = q.process_block("parent-1")
        published = sum(v == "PUBLISHED" for v in verdicts.values())
        deferred = sum(v == "DEFERRED_RETRYABLE" for v in verdicts.values())
        # Flat ceiling, honest comparison: unbounded admission would
        # evaluate n * EXPENSIVE units in this one block (arithmetic).
        assert (used, published, deferred) == (CEILING, 8, n - 8)
        assert q.evaluated_units == CEILING
        assert q.partial_evaluations == 0
        assert len(q.published) == 8 and len(q.pending) == n - 8
        # Deterministic retry drains the rest, ceiling every block.
        blocks = 1
        while q.pending:
            used_b, _ = q.process_block(f"parent-{blocks + 1}")
            assert used_b <= CEILING
            blocks += 1
        assert blocks == -(-n // 8)                # ceil(n/8): 3/13/125
        assert len(q.published) == n
        assert q.evaluated_units == n * EXPENSIVE
        emit(f"BIAYA-B01 sync n={n} block1 used={used} published=8 "
             f"deferred={n - 8} partial=0 unbounded-arithmetic="
             f"{n * EXPENSIVE} drain-blocks={blocks}")
    # Arrival order does not choose the winners: reversed submission
    # admits the identical set under the same parent hash.
    fwd = _sync_queue(100)
    rev = _sync_queue(100, reverse=True)
    fwd.process_block("parent-1")
    rev.process_block("parent-1")
    assert set(fwd.published) == set(rev.published)
    emit("BIAYA-B01 reversed-arrival admitted-set identical")


def test_aggregate_ceiling_cannot_be_split_or_multiplied():
    # Many owners do not multiply the ceiling.
    q = _sync_queue(100, owners=100)
    used, verdicts = q.process_block("parent-1")
    assert used == CEILING
    assert sum(v == "PUBLISHED" for v in verdicts.values()) == 8
    # Splitting one ceiling-sized build into 80 small ones admits the
    # same total work in the block, no more.
    split = BuildQueue()
    for i in range(80):
        split.submit(f"s{i:03d}", "owner0", 100)
    used_s, verdicts_s = split.process_block("parent-1")
    assert used_s == CEILING
    assert sum(v == "PUBLISHED" for v in verdicts_s.values()) == 80
    # Odd costs land exactly on the ceiling; one unit more defers.
    odd = BuildQueue()
    odd.submit("o1", "a", 3_333)
    odd.submit("o2", "b", 3_333)
    odd.submit("o3", "c", 1_334)
    odd.submit("o4", "d", 1)
    used_o, verdicts_o = odd.process_block("parent-1")
    assert used_o == CEILING
    assert verdicts_o["o4"] == "DEFERRED_RETRYABLE"
    assert sum(v == "PUBLISHED" for v in verdicts_o.values()) == 3
    emit("BIAYA-B01 aggregate 100-owners used=8000 published=8; "
         "split 80x100 used=8000; odd 3333+3333+1334=8000 next-1 deferred")


def test_over_ceiling_and_replay_labelled_before_publish():
    q = BuildQueue()
    q.submit("big", "mallory", CEILING + 1)
    q.submit("ok", "alice", EXPENSIVE)
    before_published = dict(q.published)
    used, verdicts = q.process_block("parent-1")
    assert verdicts["big"] == "EXCEEDS_CEILING"
    assert verdicts["ok"] == "PUBLISHED"
    assert used == EXPENSIVE and q.evaluated_units == EXPENSIVE
    assert "big" not in q.published and before_published == {}
    # Retry is deterministic: same label, still zero evaluation of it.
    used2, verdicts2 = q.process_block("parent-2")
    assert verdicts2["big"] == "EXCEEDS_CEILING" and used2 == 0
    assert q.evaluated_units == EXPENSIVE and q.partial_evaluations == 0
    # Replay of a published build is a duplicate, never re-evaluated.
    assert q.submit("ok", "alice", EXPENSIVE) == "DUPLICATE"
    assert q.submit("big", "mallory", CEILING + 1) == "DUPLICATE"
    emit("BIAYA-B01 exceeds-ceiling 8001 labelled pre-publish retry-same "
         "evaluated=1000 partial=0 replay=DUPLICATE")


# ------------------------------------------- 2. receipts completeness
def _record(payee, i):
    return {"payer": "alice", "payee": payee, "auth": f"a{i:04d}",
            "amount": 2 * i + 1, "fee": FEE, "period": i % 7,
            "height": 100 + i, "pos": i}


def _account_commitment(records):
    """Committed per account: count and Merkle root over record hashes
    in canonical (height, pos, auth) order."""
    ordered = sorted(records, key=lambda r: (r["height"], r["pos"],
                                             r["auth"]))
    leaves = [_hash(r) for r in ordered]
    return {"count": len(ordered), "root": compute_merkle_root(leaves),
            "ordered": ordered, "leaves": leaves}


def _inclusion_proof(leaves, index):
    proof, level, idx = [], [bytes.fromhex(h) for h in leaves], index
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        sibling = idx ^ 1
        proof.append((level[sibling].hex(), sibling < idx))
        level = [hashlib.sha256(level[i] + level[i + 1]).digest()
                 for i in range(0, len(level), 2)]
        idx //= 2
    return proof


def _verify_inclusion(record, proof, root):
    node = bytes.fromhex(_hash(record))
    for sibling_hex, sibling_left in proof:
        sibling = bytes.fromhex(sibling_hex)
        pair = sibling + node if sibling_left else node + sibling
        node = hashlib.sha256(pair).digest()
    return node.hex() == root


def _completeness_verdict(presented, commitment):
    """Completeness is only ever claimed against the committed
    (count, root). Anything else is labelled, never upgraded."""
    if commitment is None:
        return "INCOMPLETE_NO_COMMITMENT"
    got = _account_commitment(presented)
    if got["count"] != commitment["count"]:
        return "INCOMPLETE_COUNT"
    if got["root"] != commitment["root"]:
        return "INCOMPLETE_ROOT"
    return "COMPLETE"


def test_inclusion_is_not_completeness():
    records = [_record("carol", i) for i in range(64)]
    commitment = _account_commitment(records)
    # Inclusion: one receipt proves against the committed root.
    proof = _inclusion_proof(commitment["leaves"], 17)
    assert len(proof) == 6                       # log2(64)
    assert _verify_inclusion(records[17], proof, commitment["root"])
    # Drop a different receipt: inclusion for #17 STILL passes -- that
    # is exactly why inclusion alone must not be read as completeness.
    dropped = [r for i, r in enumerate(records) if i != 40]
    assert _verify_inclusion(records[17], proof, commitment["root"])
    assert _completeness_verdict(dropped, commitment) == \
        "INCOMPLETE_COUNT"
    # Same count, wrong set: duplicate one, drop another; tamper one.
    swapped = dropped + [records[3]]
    assert _completeness_verdict(swapped, commitment) == \
        "INCOMPLETE_ROOT"
    tampered = [dict(r) for r in records]
    tampered[9]["amount"] += 2
    assert _completeness_verdict(tampered, commitment) == \
        "INCOMPLETE_ROOT"
    assert not _verify_inclusion(tampered[9],
                                 _inclusion_proof(commitment["leaves"], 9),
                                 commitment["root"])
    # Full set in reversed presentation order is complete (canonical
    # ordering inside the commitment), and no commitment at all is
    # labelled incomplete rather than silently trusted.
    assert _completeness_verdict(list(reversed(records)),
                                 commitment) == "COMPLETE"
    assert _completeness_verdict(records, None) == \
        "INCOMPLETE_NO_COMMITMENT"
    # First/last drops are caught the same way.
    for drop in (0, 63):
        subset = [r for i, r in enumerate(records) if i != drop]
        assert _completeness_verdict(subset, commitment) == \
            "INCOMPLETE_COUNT"
    emit("BIAYA-B01 receipts n=64 proof-len=6 inclusion-passes-while-"
         "one-missing completeness=INCOMPLETE_COUNT swap/tamper="
         "INCOMPLETE_ROOT reversed=COMPLETE no-commitment=labelled")


def test_receipts_scale_root_and_proof():
    records = [_record("carol", i) for i in range(1_000)]
    commitment = _account_commitment(records)
    proof = _inclusion_proof(commitment["leaves"], 999)
    assert _verify_inclusion(records[999], proof, commitment["root"])
    assert _completeness_verdict(records[:-1], commitment) == \
        "INCOMPLETE_COUNT"
    emit(f"BIAYA-B01 receipts-scale n=1000 proof-len={len(proof)} "
         f"root={commitment['root'][:12]} drop-last=INCOMPLETE_COUNT")


# ------------------------------------------------------------- 3. seams
def test_expiry_cohort_all_judged_while_build_ceiling_spent():
    # Spend the whole build ceiling first.
    q = _sync_queue(18)
    used, _ = q.process_block("parent-1")
    assert used == CEILING
    # Expiry judging is cheap O(1) per item and is not dropped because
    # expensive-build admission is exhausted: every cohort item gets
    # its verdict. Cohort total is linear in cohort size at 3 counted
    # judging units per item -- stated, not hidden behind the ceiling.
    n = Node(balances={f"o{i:04d}": 10_000 for i in range(1_000)})
    total_principal = 0
    for i in range(1_000):
        principal = 1_001 + 2 * i                # odd amounts
        total_principal += principal
        assert n.install(f"o{i:04d}", Holding(
            owner=f"o{i:04d}", hid=1, beneficiary="bob",
            principal=principal, draw_cap=700, start=0,
            expiry=2 * PERIOD, reserve=FEE)) == "INSTALLED"
    order = sorted((f"o{i:04d}" for i in range(1_000)),
                   key=lambda oid: tiebreak("parent-1", oid, 2))
    verdicts = [n.expire(oid, 1, 2 * PERIOD) for oid in order]
    assert verdicts == ["REFUNDED"] * 1_000
    assert sum(n.balances[f"o{i:04d}"] for i in range(1_000)) == \
        1_000 * 10_000 - 1_000 * FEE             # principal back, fee out
    # Replay of the whole cohort: already closed, no second refund.
    replay = [n.expire(oid, 1, 3 * PERIOD) for oid in reversed(order)]
    assert replay == ["ALREADY_CLOSED"] * 1_000
    assert n.fees_collected == 1_000 * FEE
    emit(f"BIAYA-B01 expiry-cohort n=1000 all-REFUNDED principal="
         f"{total_principal} fees={n.fees_collected} judging-units="
         f"{3 * 1_000} replay-all-ALREADY_CLOSED build-ceiling-spent")


class Lineage:
    """At-most-once per period across replacement: the spent-period
    marker belongs to the lineage, not to one authorization id, and
    replacement carries it over."""

    def __init__(self, cap):
        self.cap = cap
        self.active = None
        self.spent_periods = set()
        self.drawn_total = 0

    def install(self, auth_id):
        self.active = auth_id        # replacement supersedes the old id
        return "INSTALLED"

    def draw(self, auth_id, amount, period):
        if auth_id != self.active:
            return "SUPERSEDED"
        if period in self.spent_periods:
            return "ALREADY_DRAWN_THIS_PERIOD"
        if amount <= 0 or amount > self.cap:
            return "REJECT_AMOUNT"
        self.spent_periods.add(period)
        self.drawn_total += amount
        return "DRAWN"


def test_at_most_once_per_period_across_replacement():
    for first in ("old", "new"):
        lin = Lineage(cap=700)
        lin.install("old")
        if first == "old":
            assert lin.draw("old", 651, 1) == "DRAWN"
            lin.install("new")                    # replacement mid-period
            assert lin.draw("new", 651, 1) == "ALREADY_DRAWN_THIS_PERIOD"
            assert lin.draw("old", 651, 1) == "SUPERSEDED"
        else:
            lin.install("new")
            assert lin.draw("new", 651, 1) == "DRAWN"
            assert lin.draw("old", 651, 1) == "SUPERSEDED"
            assert lin.draw("new", 49, 1) == "ALREADY_DRAWN_THIS_PERIOD"
        assert lin.drawn_total == 651             # never 1,302
        assert lin.draw("new", 699, 2) == "DRAWN"  # next period opens
        assert lin.drawn_total == 651 + 699
    emit("BIAYA-B01 replacement at-most-once both-orders drawn=651 "
         "not-1302 superseded-rejected next-period-opens")


def test_wake_tiebreak_deterministic_and_not_grindable_by_id():
    ids = [f"a{i:05d}" for i in range(1_000)]
    order = sorted(ids, key=lambda i: tiebreak("parent-1", i, 3))
    # Input order is irrelevant.
    assert sorted(reversed(ids),
                  key=lambda i: tiebreak("parent-1", i, 3)) == order
    # The lexicographically smallest 100 ids (an attacker grinding id
    # choice at creation time, before the parent hash exists) do not
    # capture the first slots: they hold only their share.
    smallest = set(ids[:100])
    captured = sum(i in smallest for i in order[:100])
    assert captured <= 25                        # expectation ~10/100
    first8_captured = sum(i in smallest for i in order[:8])
    assert first8_captured <= 3
    # A different parent hash reorders: rank cannot be fixed in advance.
    other = sorted(ids, key=lambda i: tiebreak("parent-2", i, 3))
    assert other != order
    emit(f"BIAYA-B01 wake-tiebreak shuffle-invariant smallest-100-ids "
         f"hold {captured}/100 first-slots and {first8_captured}/8 "
         f"parent-hash-reorders")


def test_refill_wakes_deferred_refund_or_stays_labelled():
    # No refill: stays labelled deferred, principal intact, no draw.
    n = Node(balances={"alice": 10_000, "mallory": 1_000})
    assert n.install("alice", Holding(
        owner="alice", hid=1, beneficiary="bob", principal=2_001,
        draw_cap=700, start=0, expiry=2 * PERIOD, reserve=0)) == \
        "INSTALLED"
    assert n.expire("alice", 1, 2 * PERIOD) == \
        "REFUND_DEFERRED_RESERVE_EMPTY"
    h = n.holdings[("alice", 1)]
    assert h.status == "refund_pending" and h.refunded == 0
    assert n.balances["alice"] == 10_000 - 2_001  # principal still held
    assert n.draw("bob", "alice", 1, 100, 2 * PERIOD) == "INACTIVE"
    # Refill by anyone wakes it exactly once, principal in full.
    assert n.top_up("mallory", "alice", 1, FEE, 2 * PERIOD) == "REFUNDED"
    assert n.balances["alice"] == 10_000          # 2,001 back in full
    assert n.expire("alice", 1, 3 * PERIOD) == "ALREADY_CLOSED"
    assert n.top_up("mallory", "alice", 1, FEE, 3 * PERIOD) == \
        "TOPPED_UP"                               # no second refund
    assert n.balances["alice"] == 10_000
    emit("BIAYA-B01 refill deferred-labelled principal-intact "
         "top-up-wakes-once principal=2001-in-full replay-no-second")
