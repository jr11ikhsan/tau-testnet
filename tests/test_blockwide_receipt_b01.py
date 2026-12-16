"""Bounty 01 block-wide receipts: N settlements = N receipts.

Prototype test code, not node code. The seal lane proved
per-address range completeness against one trusted tip, and the
companion seal-linkage lane measures NamedReceiptSet(B) =
AllPayments(B). This lane measures the producer leg in front of
both: every settlement block apply produces emits exactly one
receipt, no receipt exists without a settlement, and the
payments root covers every receipt of the block. A verifier
given the producer's settlement list and the committed record
rejects omission, duplication, reassignment, orphan receipts
and subset roots with labels instead of passing silently.

A settlement is one successful execution: (seq, payer, payee,
auth, amount, period). Failed, deferred and refused executions
produce no settlement and no receipt. A canonical receipt binds
(height, seq, payer, payee, auth, amount, period) with a domain
tag and length-prefixed fields; receipt_id is its sha256, so two
payments with identical fields but distinct seq/auth are two
distinct receipts (a multiset, not a set). AllPayments(B) is the
receipt ids sorted ascending; payments_root is main's
compute_merkle_root over that order; a seal binds height, count,
payments root and the previous seal, and seals chain.
"""

import hashlib
import time

try:
    from block import compute_merkle_root as _main_merkle_root
except ModuleNotFoundError:  # standalone local run only; CI imports main
    _main_merkle_root = None


def _local_merkle_root(tx_hashes):
    # Identical to main's block.compute_merkle_root as read at
    # 920e551: sha256 of pairs, odd leaf duplicated, empty is
    # sha256(b""). Cross-checked against main's function in CI.
    if not tx_hashes:
        return hashlib.sha256(b"").hexdigest()
    level = [bytes.fromhex(h) for h in tx_hashes]
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        level = [
            hashlib.sha256(level[i] + level[i + 1]).digest()
            for i in range(0, len(level), 2)
        ]
    return level[0].hex()


def compute_merkle_root(tx_hashes):
    if _main_merkle_root is not None:
        return _main_merkle_root(tx_hashes)
    return _local_merkle_root(tx_hashes)


RECEIPT_DOMAIN = b"tau-b01-blockwide-receipt-v1"
SEAL_DOMAIN = b"tau-b01-blockwide-seal-v1"
EMPTY_ROOT = hashlib.sha256(b"").hexdigest()
GENESIS_SEAL = "0" * 64
K_EXECUTIONS = 64


def _lp(text):
    raw = text.encode()
    return len(raw).to_bytes(4, "big") + raw


def _u64(value):
    return int(value).to_bytes(8, "big")


# Settlement: (seq, payer, payee, auth, amount, period)
# Receipt:    (height, seq, payer, payee, auth, amount, period)


def receipt_id(receipt):
    height, seq, payer, payee, auth, amount, period = receipt
    raw = (
        RECEIPT_DOMAIN
        + _u64(height)
        + _u64(seq)
        + _lp(payer)
        + _lp(payee)
        + _lp(auth)
        + _u64(amount)
        + _u64(period)
    )
    return hashlib.sha256(raw).hexdigest()


def emit_receipts(height, settlements):
    """Producer leg: one receipt per settlement, in seq order."""
    return [
        (height, seq, payer, payee, auth, amount, period)
        for (seq, payer, payee, auth, amount, period) in sorted(settlements)
    ]


def seal_for(height, count, payments_root, prev_seal):
    raw = (
        SEAL_DOMAIN
        + _u64(height)
        + _u64(count)
        + bytes.fromhex(payments_root)
        + bytes.fromhex(prev_seal)
    )
    return hashlib.sha256(raw).hexdigest()


def build_block(height, settlements, prev_seal=GENESIS_SEAL):
    receipts = emit_receipts(height, settlements)
    record = sorted(receipts, key=receipt_id)
    all_payments = [receipt_id(r) for r in record]
    root = compute_merkle_root(all_payments)
    return {
        "height": height,
        "receipts": record,
        "all_payments": all_payments,
        "payments_root": root,
        "count": len(record),
        "seal": seal_for(height, len(record), root, prev_seal),
        "prev_seal": prev_seal,
    }


def verify_block(height, settlements, receipts, payments_root, seal, prev_seal):
    """Return COMPLETE or a rejection label.

    Bijection is checked before root and seal, so a break in the
    producer-to-record leg is named for what it is even when the
    original root and seal are presented unchanged.
    """
    seqs = [s[0] for s in settlements]
    if len(set(seqs)) != len(seqs):
        return "DUPLICATION"
    ids = [receipt_id(r) for r in receipts]
    if len(set(ids)) != len(ids):
        return "DUPLICATION"
    receipt_seqs = [r[1] for r in receipts]
    if len(set(receipt_seqs)) != len(receipt_seqs):
        return "DUPLICATION"
    by_seq = {r[1]: r for r in receipts}
    for (seq, payer, payee, auth, amount, period) in settlements:
        receipt = by_seq.get(seq)
        if receipt is None:
            return "OMISSION"
        if receipt[0] != height:
            return "REASSIGNMENT"
        if receipt[2] != payer or receipt[3] != payee:
            return "REASSIGNMENT"
        if receipt[4] != auth or receipt[5] != amount or receipt[6] != period:
            return "FIELD_MISMATCH"
    settled = set(seqs)
    for receipt in receipts:
        if receipt[1] not in settled:
            return "ORPHAN_RECEIPT"
    if len(receipts) != len(settlements):
        return "COUNT_MISMATCH"
    if ids != sorted(ids):
        return "ORDER"
    if compute_merkle_root(ids) != payments_root:
        return "ROOT_MISMATCH"
    if seal_for(height, len(receipts), payments_root, prev_seal) != seal:
        return "SEAL_MISMATCH"
    return "COMPLETE"


def merkle_levels(ids):
    levels = [[bytes.fromhex(h) for h in ids]]
    while len(levels[-1]) > 1:
        level = levels[-1]
        if len(level) % 2 == 1:
            level = level + [level[-1]]
        levels.append(
            [
                hashlib.sha256(level[i] + level[i + 1]).digest()
                for i in range(0, len(level), 2)
            ]
        )
    return levels


def inclusion_proof(ids, index):
    """Sibling path for ids[index]; odd last leaf pairs with itself,
    matching main's compute_merkle_root duplication rule."""
    proof = []
    levels = merkle_levels(ids)
    idx = index
    for level in levels[:-1]:
        padded = level + [level[-1]] if len(level) % 2 == 1 else level
        sibling = idx + 1 if idx % 2 == 0 else idx - 1
        proof.append((padded[sibling].hex(), idx % 2 == 1))
        idx //= 2
    return proof


def verify_inclusion(leaf_id, proof, root):
    node = bytes.fromhex(leaf_id)
    for sibling_hex, sibling_is_left in proof:
        sibling = bytes.fromhex(sibling_hex)
        pair = sibling + node if sibling_is_left else node + sibling
        node = hashlib.sha256(pair).digest()
    return node.hex() == root


class StagedBlock:
    """Atomic producer staging: settlement and receipt enter
    together, abort discards both, commit publishes both."""

    def __init__(self, height, prev_seal=GENESIS_SEAL):
        self.height = height
        self.prev_seal = prev_seal
        self.settlements = []
        self.receipts = []

    def apply_paid(self, settlement):
        self.settlements.append(settlement)
        self.receipts.extend(emit_receipts(self.height, [settlement]))
        assert len(self.settlements) == len(self.receipts)

    def abort(self):
        self.settlements = []
        self.receipts = []

    def commit(self):
        block = build_block(self.height, self.settlements, self.prev_seal)
        assert block["count"] == len(self.settlements) == len(self.receipts)
        return block


def _settlements(n, payer="alice", payee="bob", amount=651, period=7):
    return [
        (i, payer, payee, "auth-%d" % i, amount + i, period)
        for i in range(n)
    ]


def test_merkle_matches_main_and_empty_root():
    vectors = [
        [],
        ["ab" * 32],
        ["ab" * 32, "cd" * 32],
        ["ab" * 32, "cd" * 32, "ef" * 32],
        [hashlib.sha256(b"leaf-%d" % i).hexdigest() for i in range(64)],
        [hashlib.sha256(b"leaf-%d" % i).hexdigest() for i in range(65)],
    ]
    for vector in vectors:
        assert _local_merkle_root(vector) == compute_merkle_root(vector)
    assert compute_merkle_root([]) == EMPTY_ROOT
    assert EMPTY_ROOT == (
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )


def test_bijection_complete_and_canonical(capsys):
    blocks = []
    # Empty block: 0 settlements = 0 receipts.
    blocks.append((10, []))
    # Single settlement.
    blocks.append((11, _settlements(1)))
    # Full K = 64 block, varied payers/payees/amounts/periods.
    full = [
        (
            i,
            "payer-%d" % (i % 8),
            "payee-%d" % (i % 5),
            "auth-%d" % i,
            100 + 37 * i,
            i % 12,
        )
        for i in range(K_EXECUTIONS)
    ]
    blocks.append((12, full))
    # Self-payment plus an identical-field pair distinguished
    # only by seq/auth: three settlements, three receipts.
    blocks.append(
        (
            13,
            [
                (0, "carol", "carol", "auth-self", 500, 3),
                (1, "alice", "bob", "auth-a", 651, 7),
                (2, "alice", "bob", "auth-b", 651, 7),
            ],
        )
    )
    total_settlements = 0
    total_receipts = 0
    for height, settlements in blocks:
        block = build_block(height, settlements)
        assert block["count"] == len(settlements)
        assert len(block["all_payments"]) == len(settlements)
        assert len(set(block["all_payments"])) == len(settlements)
        assert verify_block(
            height,
            settlements,
            block["receipts"],
            block["payments_root"],
            block["seal"],
            GENESIS_SEAL,
        ) == "COMPLETE"
        # Producer presentation order is irrelevant: shuffled and
        # reversed settlement lists canonicalise to the same
        # record, root and seal.
        for permuted in (list(reversed(settlements)), settlements[::2] + settlements[1::2]):
            again = build_block(height, permuted)
            assert again["all_payments"] == block["all_payments"]
            assert again["payments_root"] == block["payments_root"]
            assert again["seal"] == block["seal"]
        # Every receipt is covered by the payments root: an
        # inclusion proof verifies for each leaf.
        for index, leaf in enumerate(block["all_payments"]):
            proof = inclusion_proof(block["all_payments"], index)
            assert verify_inclusion(leaf, proof, block["payments_root"])
        total_settlements += len(settlements)
        total_receipts += block["count"]
    assert total_settlements == total_receipts == 68
    # Identical fields, distinct seq/auth: distinct receipt ids.
    pair = build_block(13, blocks[3][1])
    assert len(set(pair["all_payments"])) == 3
    with capsys.disabled():
        print(
            "BLOCKWIDE bijection blocks=4 settlements=%d receipts=%d "
            "k_block_proof_len=%d"
            % (
                total_settlements,
                total_receipts,
                len(inclusion_proof(build_block(12, full)["all_payments"], 0)),
            )
        )


def test_only_paid_executions_settle():
    outcomes = [
        ("PAID", (0, "alice", "bob", "auth-0", 651, 7)),
        ("FAILED_BALANCE", (1, "alice", "bob", "auth-1", 651, 7)),
        ("DEFERRED_CEILING", (2, "alice", "carol", "auth-2", 651, 7)),
        ("REFUSED_POLICY", (3, "alice", "dave", "auth-3", 651, 7)),
        ("ALREADY_PAID_THIS_PERIOD", (4, "alice", "bob", "auth-0", 651, 8)),
        ("PAID", (5, "carol", "dave", "auth-5", 300, 7)),
        ("PAID", (6, "dave", "alice", "auth-6", 125, 7)),
    ]
    settlements = [s for (kind, s) in outcomes if kind == "PAID"]
    assert len(settlements) == 3
    block = build_block(20, settlements)
    assert block["count"] == 3
    assert verify_block(
        20, settlements, block["receipts"], block["payments_root"],
        block["seal"], GENESIS_SEAL,
    ) == "COMPLETE"
    # A receipt fabricated for a failed execution is an orphan:
    # the record may not claim a payment apply never settled.
    for kind, candidate in outcomes:
        if kind == "PAID":
            continue
        forged = sorted(
            block["receipts"] + emit_receipts(20, [candidate]),
            key=receipt_id,
        )
        assert verify_block(
            20, settlements, forged, block["payments_root"],
            block["seal"], GENESIS_SEAL,
        ) == "ORPHAN_RECEIPT", kind


def test_hostile_cells_labelled(capsys):
    settlements = _settlements(8)
    block = build_block(30, settlements)
    receipts = block["receipts"]
    root, seal = block["payments_root"], block["seal"]

    def verdict(rcpts, rt=root, sl=seal, stl=settlements, height=30):
        return verify_block(height, stl, rcpts, rt, sl, GENESIS_SEAL)

    assert verdict(receipts) == "COMPLETE"
    cells = {}
    # Omission: one receipt dropped, root and seal untouched.
    cells["omission_middle"] = verdict(receipts[:3] + receipts[4:])
    cells["omission_first"] = verdict(receipts[1:])
    cells["omission_last"] = verdict(receipts[:-1])
    cells["omission_all"] = verdict([])
    # Duplication: a receipt or a settlement presented twice.
    cells["duplication_receipt"] = verdict(
        sorted(receipts + [receipts[2]], key=receipt_id)
    )
    cells["duplication_settlement"] = verdict(
        receipts, stl=settlements + [settlements[2]]
    )
    # Orphan: fabricated receipt with no settlement behind it.
    orphan = emit_receipts(30, [(99, "mallory", "mallory", "auth-x", 9999, 7)])
    cells["orphan_fabricated"] = verdict(
        sorted(receipts + orphan, key=receipt_id)
    )
    # Reassignment: same seq, different payer or payee; and a
    # receipt copied into the next block's height.
    def mutated(index, changes):
        out = list(receipts)
        r = list(out[index])
        for field, value in changes.items():
            r[field] = value
        out[index] = tuple(r)
        return sorted(out, key=receipt_id)

    cells["reassignment_payee"] = verdict(mutated(1, {3: "mallory"}))
    cells["reassignment_payer"] = verdict(mutated(1, {2: "mallory"}))
    cells["reassignment_height"] = verdict(mutated(1, {0: 31}))
    # Field tampering under the same seq and parties.
    cells["field_amount"] = verdict(mutated(1, {5: 652}))
    cells["field_period"] = verdict(mutated(1, {6: 8}))
    cells["field_auth"] = verdict(mutated(1, {4: "auth-other"}))
    # Committed record out of canonical order.
    cells["order_reversed"] = verdict(list(reversed(receipts)))
    # Root over a subset, or with an extra leaf, receipts intact.
    cells["root_subset"] = verdict(
        receipts, rt=compute_merkle_root(block["all_payments"][:-1])
    )
    cells["root_extra_leaf"] = verdict(
        receipts,
        rt=compute_merkle_root(
            sorted(block["all_payments"] + [receipt_id(orphan[0])])
        ),
    )
    # Omission with root recomputed over the remainder but the
    # seal kept: the bijection leg names it before the seal leg.
    subset = receipts[:-1]
    cells["omission_root_recomputed"] = verdict(
        subset, rt=compute_merkle_root([receipt_id(r) for r in subset])
    )
    # Forged seal over an otherwise complete block.
    cells["seal_forged"] = verdict(receipts, sl="f" * 64)
    # Empty block with a fabricated receipt.
    empty = build_block(31, [])
    cells["empty_block_fabricated"] = verify_block(
        31, [], orphan, empty["payments_root"], empty["seal"], GENESIS_SEAL
    )

    expected = {
        "omission_middle": "OMISSION",
        "omission_first": "OMISSION",
        "omission_last": "OMISSION",
        "omission_all": "OMISSION",
        "duplication_receipt": "DUPLICATION",
        "duplication_settlement": "DUPLICATION",
        "orphan_fabricated": "ORPHAN_RECEIPT",
        "reassignment_payee": "REASSIGNMENT",
        "reassignment_payer": "REASSIGNMENT",
        "reassignment_height": "REASSIGNMENT",
        "field_amount": "FIELD_MISMATCH",
        "field_period": "FIELD_MISMATCH",
        "field_auth": "FIELD_MISMATCH",
        "order_reversed": "ORDER",
        "root_subset": "ROOT_MISMATCH",
        "root_extra_leaf": "ROOT_MISMATCH",
        "omission_root_recomputed": "OMISSION",
        "seal_forged": "SEAL_MISMATCH",
        "empty_block_fabricated": "ORPHAN_RECEIPT",
    }
    assert cells == expected, cells

    # Identical-field pair: dropping one of two receipts whose
    # payer/payee/amount/period all match is still an omission,
    # because seq/auth keep the multiset honest.
    pair_settlements = [
        (0, "alice", "bob", "auth-a", 651, 7),
        (1, "alice", "bob", "auth-b", 651, 7),
    ]
    pair = build_block(32, pair_settlements)
    assert verify_block(
        32, pair_settlements, pair["receipts"][:1],
        pair["payments_root"], pair["seal"], GENESIS_SEAL,
    ) == "OMISSION"

    # Inclusion proofs: forged sibling and cross-block proof fail.
    proof = inclusion_proof(block["all_payments"], 3)
    assert verify_inclusion(block["all_payments"][3], proof, root)
    forged_proof = [("0" * 64, proof[0][1])] + proof[1:]
    assert not verify_inclusion(block["all_payments"][3], forged_proof, root)
    other = build_block(33, _settlements(8, payer="erin"))
    assert not verify_inclusion(
        block["all_payments"][3], proof, other["payments_root"]
    )
    with capsys.disabled():
        print(
            "BLOCKWIDE hostile cells=%d labels=%s"
            % (len(cells) + 3, ",".join(sorted(set(cells.values()))))
        )


def test_atomic_stage_abort_and_retry():
    staged = StagedBlock(40)
    for settlement in _settlements(5):
        staged.apply_paid(settlement)
    assert len(staged.settlements) == len(staged.receipts) == 5
    # Abort discards settlements and receipts together: nothing
    # half-recorded survives to be sealed.
    staged.abort()
    assert staged.settlements == [] and staged.receipts == []
    empty = staged.commit()
    assert empty["count"] == 0 and empty["payments_root"] == EMPTY_ROOT
    # Retry after abort commits exactly once.
    for settlement in _settlements(5):
        staged.apply_paid(settlement)
    block = staged.commit()
    assert block["count"] == 5
    assert verify_block(
        40, staged.settlements, block["receipts"],
        block["payments_root"], block["seal"], GENESIS_SEAL,
    ) == "COMPLETE"
    # Replaying the same settlements into the record duplicates
    # seqs and is refused, so a retry cannot double-record.
    assert verify_block(
        40, staged.settlements + staged.settlements, block["receipts"],
        block["payments_root"], block["seal"], GENESIS_SEAL,
    ) == "DUPLICATION"


def test_named_union_bridge():
    # One bridge cell only: buckets derived from the same
    # receipts union to AllPayments. Pagination and absence
    # proofs are the companion seal-linkage lane, not repeated.
    settlements = [
        (0, "alice", "bob", "auth-0", 651, 7),
        (1, "bob", "carol", "auth-1", 300, 7),
        (2, "carol", "carol", "auth-2", 500, 7),
        (3, "alice", "carol", "auth-3", 125, 7),
    ]
    block = build_block(50, settlements)
    buckets = {}
    for receipt in block["receipts"]:
        for address in {receipt[2], receipt[3]}:
            buckets.setdefault(address, []).append(receipt_id(receipt))
    union = sorted({rid for ids in buckets.values() for rid in ids})
    assert union == block["all_payments"]
    # Counts sum to 2n - n_self (one self-payment here).
    assert sum(len(ids) for ids in buckets.values()) == 2 * 4 - 1


def test_multiblock_chain_totals(capsys):
    prev_seal = GENESIS_SEAL
    total_settlements = 0
    total_receipts = 0
    heights = list(range(100))
    blocks = []
    for height in heights:
        n = (height * 37) % (K_EXECUTIONS + 1)
        settlements = [
            (
                i,
                "payer-%d" % (i % 7),
                "payee-%d" % (i % 11),
                "auth-%d-%d" % (height, i),
                50 + i,
                height % 12,
            )
            for i in range(n)
        ]
        block = build_block(height, settlements, prev_seal)
        assert verify_block(
            height, settlements, block["receipts"],
            block["payments_root"], block["seal"], prev_seal,
        ) == "COMPLETE"
        blocks.append((settlements, block))
        total_settlements += n
        total_receipts += block["count"]
        prev_seal = block["seal"]
    assert total_settlements == total_receipts
    assert total_settlements > 3000
    # A receipt moved from its block into the next is a
    # reassignment there (height binding), and its home block
    # then shows the omission.
    donor_height = next(h for h in heights if blocks[h][1]["count"] >= 2)
    donor_settlements, donor = blocks[donor_height]
    moved = donor["receipts"][0]
    assert verify_block(
        donor_height, donor_settlements, donor["receipts"][1:],
        donor["payments_root"], donor["seal"], donor["prev_seal"],
    ) == "OMISSION"
    host_settlements, host = blocks[donor_height + 1]
    assert verify_block(
        donor_height + 1,
        host_settlements + [(moved[1], moved[2], moved[3], moved[4],
                             moved[5], moved[6])],
        sorted(host["receipts"] + [moved], key=receipt_id),
        host["payments_root"], host["seal"], host["prev_seal"],
    ) in ("REASSIGNMENT", "DUPLICATION")
    # Breaking one seal breaks the chain at that height.
    mid_settlements, mid = blocks[50]
    assert verify_block(
        50, mid_settlements, mid["receipts"], mid["payments_root"],
        mid["seal"], "e" * 64,
    ) == "SEAL_MISMATCH"
    with capsys.disabled():
        print(
            "BLOCKWIDE chain blocks=100 settlements=%d receipts=%d "
            "tip_seal=%s" % (total_settlements, total_receipts, prev_seal[:16])
        )


def test_scale_blockwide(capsys):
    # Synthetic record-layer stress beyond the K = 64 execution
    # cap, labelled as such: the record invariant itself is
    # measured at 10,000 settlements in one block.
    n = 10000
    settlements = [
        (
            i,
            "payer-%d" % (i % 300),
            "payee-%d" % (i % 700),
            "auth-%d" % i,
            1 + (i * 13) % 100000,
            i % 24,
        )
        for i in range(n)
    ]
    start = time.perf_counter()
    block = build_block(60, settlements)
    build_s = time.perf_counter() - start
    start = time.perf_counter()
    verdict = verify_block(
        60, settlements, block["receipts"], block["payments_root"],
        block["seal"], GENESIS_SEAL,
    )
    verify_s = time.perf_counter() - start
    assert verdict == "COMPLETE"
    assert block["count"] == n
    assert len(set(block["all_payments"])) == n
    # Inclusion proofs sampled across the block, edges included.
    sampled = [0, 1, 2, n // 2, n - 2, n - 1] + list(range(0, n, 100))
    proof_len = None
    for index in sampled:
        proof = inclusion_proof(block["all_payments"], index)
        proof_len = len(proof)
        assert verify_inclusion(
            block["all_payments"][index], proof, block["payments_root"]
        )
    # One omission and one duplication among 10,000 are caught.
    assert verify_block(
        60, settlements, block["receipts"][:5000] + block["receipts"][5001:],
        block["payments_root"], block["seal"], GENESIS_SEAL,
    ) == "OMISSION"
    assert verify_block(
        60, settlements,
        sorted(block["receipts"] + [block["receipts"][123]], key=receipt_id),
        block["payments_root"], block["seal"], GENESIS_SEAL,
    ) == "DUPLICATION"
    with capsys.disabled():
        print(
            "BLOCKWIDE scale n=%d build_s=%.3f verify_s=%.3f "
            "proof_len=%d sampled=%d"
            % (n, build_s, verify_s, proof_len, len(sampled))
        )
