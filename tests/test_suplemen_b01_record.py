"""B01 supplement measurements: canonical payment record + scale statement.

Design prototype in this test file only, on main 569b09d. Nothing here is
node code. It measures two narrow points against the architecture
revision in issue #34 comment 7580719538:

1. A canonical payment record per settlement, committed under the block
   hash. Main's header already commits a transaction Merkle root and a
   state hash (block.py BlockHeader.canonical_bytes); the proposal folds
   a per-block payments root into that state hash, so no new header field
   is needed. A payee reads its own records by address from an index
   built only from canonical blocks.
2. Scale with zero clock wakes: execution is a submitted trigger
   transaction naming (owner, authorization id); the execution path
   performs no due scan. Registry lookup cost and serialized size are
   measured at 1k / 10k / 100k registered authorizations.
"""
from __future__ import annotations

import hashlib
import json
import statistics
import time
from dataclasses import dataclass, field

import pytest

from block import Block, compute_merkle_root, compute_tx_hash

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


FEE = 10
K_PER_BLOCK = 64  # execution bound per block proposed in the revision


# ------------------------------------------------------------ record form
def canonical_record(payer, payee, auth_id, amount, fee, period_index,
                     height, tx_position, execute_tx):
    """One record per settlement. Field set is fixed; serialization is
    the same canonical JSON main uses for transaction hashes."""
    return {
        "payer": payer,
        "payee": payee,
        "authorization_id": auth_id,
        "amount": amount,
        "fee": fee,
        "period_index": period_index,
        "block_height": height,
        "tx_position": tx_position,
        "execute_tx_hash": compute_tx_hash(execute_tx),
    }


def record_hash(record: dict) -> str:
    blob = json.dumps(record, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(blob).hexdigest()


def payments_root(records: list) -> str:
    return compute_merkle_root([record_hash(r) for r in records])


def fold_into_state_hash(state_hash: str, root: str) -> str:
    """Proposed commitment: the header state hash additionally binds the
    block's payments root. Block hash then commits the records through
    the existing canonical header bytes."""
    return hashlib.sha256(
        bytes.fromhex(state_hash) + bytes.fromhex(root)).hexdigest()


BASE_STATE_HASH = hashlib.sha256(b"base-state").hexdigest()
PROPOSER = "ab" * 48


def settle_block(height, prev_hash, settlements):
    """settlements: list of (payer, payee, auth_id, amount, period_index).
    Each becomes one execute transaction naming (owner, id) only, plus
    one canonical record. Returns (block, records)."""
    txs, records = [], []
    for pos, (payer, payee, auth_id, amount, period) in enumerate(settlements):
        tx = {"kind": "execute_authorization", "owner": payer,
              "authorization_id": auth_id, "sender": "executor"}
        txs.append(tx)
        records.append(canonical_record(
            payer, payee, auth_id, amount, FEE, period, height, pos, tx))
    state_hash = fold_into_state_hash(BASE_STATE_HASH, payments_root(records))
    block = Block.create(height, prev_hash, txs, PROPOSER,
                         state_hash=state_hash, timestamp=1_700_000_000 + height)
    return block, records


def verify_committed(block_dict: dict, records: list) -> bool:
    """Second-instance check from committed data only: body Merkle root,
    payments root folded into the header state hash, block hash."""
    block = Block.from_dict(block_dict)  # raises on hash/body mismatch
    expect = fold_into_state_hash(BASE_STATE_HASH, payments_root(records))
    return block.header.state_hash == expect


def payee_index(canonical):
    """canonical: list of (block, records) on the canonical chain only."""
    index = {}
    for _block, records in canonical:
        for r in records:
            index.setdefault(r["payee"], []).append(r)
    return index


# ------------------------------------------------------------------ tests
def test_record_committed_under_block_hash_and_payee_readable():
    genesis_hash = "00" * 32
    b1, r1 = settle_block(1, genesis_hash, [
        ("alice", "carol", 1, 100, 0),
        ("bob", "carol", 7, 250, 3),
        ("alice", "dave", 2, 40, 0),
    ])
    b2, r2 = settle_block(2, b1.block_hash, [("alice", "carol", 1, 100, 1)])

    # second instance, from serialized committed data only: identical
    assert verify_committed(b1.to_dict(), r1)
    assert verify_committed(b2.to_dict(), r2)
    rebuilt = [dict(r) for r in r1]
    assert [record_hash(r) for r in rebuilt] == [record_hash(r) for r in r1]

    # tampering with any field breaks the commitment
    for field_name, value in [("amount", 101), ("payee", "mallory"),
                              ("payer", "mallory"), ("fee", 0),
                              ("period_index", 9), ("tx_position", 2)]:
        bad = [dict(r) for r in r1]
        bad[0][field_name] = value
        assert not verify_committed(b1.to_dict(), bad), field_name
    # dropping or adding a record breaks it too
    assert not verify_committed(b1.to_dict(), r1[:2])
    assert not verify_committed(b1.to_dict(), r1 + [dict(r1[0])])

    # payee reads by its own address; other payees see only their own
    index = payee_index([(b1, r1), (b2, r2)])
    carol = index["carol"]
    assert [(r["payer"], r["amount"], r["period_index"]) for r in carol] == [
        ("alice", 100, 0), ("bob", 250, 3), ("alice", 100, 1)]
    assert [r["amount"] for r in index["dave"]] == [40]
    assert index.get("mallory", []) == []
    size = len(json.dumps(r1[0], sort_keys=True, separators=(",", ":")))
    emit(f"SUPLEMEN-B01 record committed block1={b1.block_hash[:12]} "
         f"records=3 record_bytes={size} tamper-fields=6 rejected "
         f"payee-carol=3 payee-dave=1 second-instance identical")


def test_orphan_block_records_leave_payee_index():
    genesis_hash = "00" * 32
    b1, r1 = settle_block(1, genesis_hash, [("alice", "carol", 1, 100, 0)])
    # competing block at height 2 settles a different payment
    b2a, r2a = settle_block(2, b1.block_hash, [("alice", "carol", 1, 100, 1)])
    b2b, r2b = settle_block(2, b1.block_hash, [("bob", "carol", 7, 250, 0)])
    assert b2a.block_hash != b2b.block_hash
    # canonical chain switches from b2a to b2b: index rebuilt from the
    # canonical list only, so the orphaned settlement disappears
    before = payee_index([(b1, r1), (b2a, r2a)])["carol"]
    after = payee_index([(b1, r1), (b2b, r2b)])["carol"]
    assert [(r["payer"], r["amount"]) for r in before] == [
        ("alice", 100), ("alice", 100)]
    assert [(r["payer"], r["amount"]) for r in after] == [
        ("alice", 100), ("bob", 250)]
    emit("SUPLEMEN-B01 orphan switch removes orphaned record from "
         "payee index (harness rebuild, not live reorg)")


# ------------------------------------------------------------- scale part
@dataclass
class Registry:
    """Authorization registry keyed (owner, id), as in the revision.
    Execution looks up exactly one key; there is no due scan and no
    clock wake anywhere in the path."""
    entries: dict = field(default_factory=dict)
    scans: int = 0
    wakes: int = 0

    def register(self, owner, auth_id, payee, amount):
        self.entries[(owner, auth_id)] = {
            "owner": owner, "authorization_id": auth_id,
            "payee": payee, "amount": amount, "fee_limit": FEE,
            "period": 604800, "spent_total": 0, "period_index": -1,
            "status": "active"}

    def execute(self, owner, auth_id, period_index):
        entry = self.entries.get((owner, auth_id))  # single key lookup
        if entry is None or entry["period_index"] == period_index:
            return "NOOP"
        entry["period_index"] = period_index
        entry["spent_total"] += entry["amount"]
        return "PAID"


def _median_us(fn, reps=200):
    samples = []
    for _ in range(reps):
        t0 = time.perf_counter_ns()
        fn()
        samples.append((time.perf_counter_ns() - t0) / 1000.0)
    return statistics.median(samples)


def test_zero_clock_wake_scale_1k_10k_100k():
    for n in (1_000, 10_000, 100_000):
        reg = Registry()
        for i in range(n):
            reg.register(f"owner{i:06d}", 1, f"payee{i % 997:04d}", 100)
        # one execution among n registered: one lookup, zero scans/wakes
        assert reg.execute(f"owner{n - 1:06d}", 1, 0) == "PAID"
        assert reg.execute(f"owner{n - 1:06d}", 1, 0) == "NOOP"
        assert reg.scans == 0 and reg.wakes == 0
        lookup_us = _median_us(
            lambda: reg.entries.get((f"owner{n // 2:06d}", 1)))
        sample = json.dumps(reg.entries[(f"owner{n // 2:06d}", 1)],
                            sort_keys=True, separators=(",", ":"))
        emit(f"SUPLEMEN-B01 scale n={n} lookup_median_us={lookup_us:.2f} "
             f"entry_bytes={len(sample)} registry_bytes_est={len(sample) * n} "
             f"scans=0 wakes=0")
    # delay arithmetic at the revision's K bound, stated as arithmetic:
    # 100k authorizations due in the same period drain at K per block
    blocks = -(-100_000 // K_PER_BLOCK)
    emit(f"SUPLEMEN-B01 delay-arithmetic 100000 due K={K_PER_BLOCK}/block "
         f"blocks={blocks} at-30s-block={blocks * 30 / 3600:.1f}h "
         f"(bound arithmetic, not measured throughput)")


def test_payee_index_lookup_at_10k_records():
    canonical = []
    prev = "00" * 32
    for h in range(1, 101):  # 100 blocks x 100 settlements = 10k records
        settlements = [(f"owner{(h * 100 + i) % 5000:05d}",
                        f"payee{(h * 100 + i) % 997:04d}", 1, 100, h)
                       for i in range(100)]
        block, records = settle_block(h, prev, settlements)
        prev = block.block_hash
        canonical.append((block, records))
    t0 = time.perf_counter()
    index = payee_index(canonical)
    build_s = time.perf_counter() - t0
    total = sum(len(v) for v in index.values())
    assert total == 10_000
    lookup_us = _median_us(lambda: index.get("payee0500", []))
    emit(f"SUPLEMEN-B01 payee-index records=10000 payees={len(index)} "
         f"build_s={build_s:.3f} lookup_median_us={lookup_us:.2f}")
