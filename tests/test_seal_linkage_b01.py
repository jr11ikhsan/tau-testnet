"""Bounty 01 seal linkage: NamedReceiptSet(B) == AllPayments(B).

Prototype test code, not node code. The earlier seal lane proved
per-address range completeness against one trusted tip, and stated
plainly that it did not prove the payments root covers every
receipt of a block. This lane measures that missing linkage: the
named set and the payments root are both derived from one canonical
receipt set, and a verifier recomputes both from the same list, so
omission, duplication or reassignment on either side is rejected
with a label instead of passing silently.

Canonical receipt: domain tag + length-prefixed payer/payee/auth +
amount/period as u64 big-endian; receipt_id is its sha256.
AllPayments(B) is the receipt ids sorted ascending; payments_root
is main's compute_merkle_root over that order. NamedReceiptSet(B)
maps each named address (payer or payee; a self-payment names its
address once) to its sorted receipt ids; a named leaf binds
(address, count, subroot of that address's ids) and named_root is
the Merkle root of leaves sorted by address. A seal binds height,
payments root, named root and both counts; seals chain.
"""

import hashlib
import json
import time

from block import compute_merkle_root

RECEIPT_DOMAIN = b"tau-b01-receipt-v1"
NAMED_DOMAIN = b"tau-b01-named-v1"
SEAL_DOMAIN = b"tau-b01-seal-linkage-v1"
CHAIN_DOMAIN = b"tau-b01-seal-chain-v1"
EMPTY_ROOT = hashlib.sha256(b"").hexdigest()


def _lp(text):
    raw = text.encode()
    return len(raw).to_bytes(4, "big") + raw


def _u64(value):
    return int(value).to_bytes(8, "big")


def receipt_bytes(receipt):
    payer, payee, amount, auth, period = receipt
    return (
        RECEIPT_DOMAIN
        + _lp(payer)
        + _lp(payee)
        + _u64(amount)
        + _lp(auth)
        + _u64(period)
    )


def receipt_id(receipt):
    return hashlib.sha256(receipt_bytes(receipt)).hexdigest()


def named_leaf(address, ids):
    subroot = compute_merkle_root(ids)
    digest = hashlib.sha256(
        NAMED_DOMAIN + _lp(address) + _u64(len(ids)) + bytes.fromhex(subroot)
    ).hexdigest()
    return {"address": address, "count": len(ids), "subroot": subroot,
            "leaf": digest}


def build_block(height, receipts):
    """Derive AllPayments, NamedReceiptSet and the seal from one set."""
    by_id = {}
    for receipt in receipts:
        rid = receipt_id(receipt)
        assert rid not in by_id, "DUPLICATION: duplicate receipt in block"
        by_id[rid] = receipt
    all_ids = sorted(by_id)
    named = {}
    for rid in all_ids:
        payer, payee = by_id[rid][0], by_id[rid][1]
        for address in {payer, payee}:  # self-payment names once
            named.setdefault(address, []).append(rid)
    for ids in named.values():
        ids.sort()
    leaves = [named_leaf(addr, named[addr]) for addr in sorted(named)]
    payments_root = compute_merkle_root(all_ids)
    named_root = compute_merkle_root([leaf["leaf"] for leaf in leaves])
    seal = hashlib.sha256(
        SEAL_DOMAIN + _u64(height) + bytes.fromhex(payments_root)
        + bytes.fromhex(named_root) + _u64(len(all_ids))
        + _u64(len(leaves))
    ).hexdigest()
    return {
        "height": height, "receipts": by_id, "all_ids": all_ids,
        "named": named, "leaves": leaves,
        "payments_root": payments_root, "named_root": named_root,
        "seal": seal,
    }


def verify_linkage(block, all_ids, named):
    """Recompute both roots from the same list; label every break.

    Returns "COMPLETE" or a rejection label. This is the block-wide
    check the earlier seal answer did not claim: the named set must
    cover exactly AllPayments, each receipt under exactly its payer
    and payee (once for a self-payment).
    """
    if list(all_ids) != sorted(all_ids):
        return "ORDER"
    if len(set(all_ids)) != len(all_ids):
        return "DUPLICATION"
    receipts = block["receipts"]
    for rid in all_ids:
        if rid not in receipts:
            return "ENCODING"  # id does not decode to a known receipt
        if receipt_id(receipts[rid]) != rid:
            return "ENCODING"
    seen = {}
    for address, ids in named.items():
        if list(ids) != sorted(ids):
            return "ORDER"
        if len(set(ids)) != len(ids):
            return "DUPLICATION"
        for rid in ids:
            seen.setdefault(rid, []).append(address)
    if set(seen) != set(all_ids):
        return "OMISSION" if set(all_ids) - set(seen) else "DUPLICATION"
    n_self = 0
    for rid in all_ids:
        payer, payee = receipts[rid][0], receipts[rid][1]
        expected = sorted({payer, payee})
        if payer == payee:
            n_self += 1
        if sorted(seen[rid]) != expected:
            if set(seen[rid]) < set(expected):
                return "OMISSION"  # a named side was dropped
            return "REASSIGNMENT"
    if sum(len(ids) for ids in named.values()) != 2 * len(all_ids) - n_self:
        return "OMISSION"
    leaves = [named_leaf(addr, named[addr]) for addr in sorted(named)]
    if compute_merkle_root(list(all_ids)) != block["payments_root"]:
        return "SEAL_MISMATCH"
    if compute_merkle_root([l["leaf"] for l in leaves]) != block["named_root"]:
        return "SEAL_MISMATCH"
    seal = hashlib.sha256(
        SEAL_DOMAIN + _u64(block["height"])
        + bytes.fromhex(block["payments_root"])
        + bytes.fromhex(block["named_root"]) + _u64(len(all_ids))
        + _u64(len(leaves))
    ).hexdigest()
    if seal != block["seal"]:
        return "SEAL_MISMATCH"
    return "COMPLETE"


def merkle_proof(leaves, index):
    proof, level, idx = [], [bytes.fromhex(h) for h in leaves], index
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        sibling = idx ^ 1
        proof.append({"hash": level[sibling].hex(),
                      "side": "left" if sibling < idx else "right"})
        level = [hashlib.sha256(level[i] + level[i + 1]).digest()
                 for i in range(0, len(level), 2)]
        idx //= 2
    return proof


def verify_proof(leaf, proof, root):
    node = bytes.fromhex(leaf)
    for step in proof:
        sib = bytes.fromhex(step["hash"])
        pair = sib + node if step["side"] == "left" else node + sib
        node = hashlib.sha256(pair).digest()
    return node.hex() == root


def chain_tip(blocks):
    tip = EMPTY_ROOT
    for block in blocks:
        tip = hashlib.sha256(
            CHAIN_DOMAIN + bytes.fromhex(tip) + bytes.fromhex(block["seal"])
        ).hexdigest()
    return tip


def absence_evidence(block, address):
    """Neighbour leaves (adjacent in sorted order) proving absence."""
    leaves = block["leaves"]
    addrs = [leaf["address"] for leaf in leaves]
    assert address not in addrs
    pos = 0
    while pos < len(addrs) and addrs[pos] < address:
        pos += 1
    out = []
    for idx in (pos - 1, pos):
        if 0 <= idx < len(leaves):
            out.append({"index": idx, "leaf": leaves[idx],
                        "proof": merkle_proof(
                            [l["leaf"] for l in leaves], idx)})
    return out


def verify_absence(block, address, evidence):
    leaves = block["leaves"]
    if not leaves:
        return "COMPLETE" if block["named_root"] == EMPTY_ROOT else "ABSENCE_PROOF"
    idxs = [e["index"] for e in evidence]
    if idxs != list(range(idxs[0], idxs[0] + len(idxs))):
        return "ABSENCE_PROOF"  # non-adjacent neighbours prove nothing
    for entry in evidence:
        leaf = entry["leaf"]
        if leaf != leaves[entry["index"]]:
            return "ABSENCE_PROOF"
        if not verify_proof(leaf["leaf"], entry["proof"], block["named_root"]):
            return "ABSENCE_PROOF"
    before = [e for e in evidence if e["leaf"]["address"] < address]
    after = [e for e in evidence if e["leaf"]["address"] > address]
    if len(before) + len(after) != len(evidence):
        return "ABSENCE_PROOF"  # address is in fact named
    if before and before[-1]["index"] != idxs[-1] and not after:
        return "ABSENCE_PROOF"
    if after and after[0]["index"] != 0 and not before:
        return "ABSENCE_PROOF"
    return "COMPLETE"


def paginate(blocks, address, page_receipts=3):
    """Range answer in pages; cursor = (height, last receipt id).

    Each page carries its block's seal fields, the address's named
    leaf with proof (or absence neighbours) on the first page of a
    block, and a slice of the address's receipts in canonical order.
    """
    pages = []
    for block in blocks:
        ids = block["named"].get(address, [])
        slices = [ids[i:i + page_receipts]
                  for i in range(0, len(ids), page_receipts)] or [[]]
        for n, chunk in enumerate(slices):
            page = {
                "height": block["height"], "seal": block["seal"],
                "payments_root": block["payments_root"],
                "named_root": block["named_root"],
                "n_receipts": len(block["all_ids"]),
                "n_named": len(block["leaves"]),
                "cursor_before": chunk[0] if chunk else None,
                "cursor_after": chunk[-1] if chunk else None,
                "receipts": [list(block["receipts"][rid]) for rid in chunk],
                "final_page_of_block": n == len(slices) - 1,
            }
            if n == 0:
                if address in block["named"]:
                    idx = [l["address"] for l in block["leaves"]].index(address)
                    page["named_leaf"] = block["leaves"][idx]
                    page["named_proof"] = merkle_proof(
                        [l["leaf"] for l in block["leaves"]], idx)
                else:
                    page["absence"] = absence_evidence(block, address)
            pages.append(page)
    for i, page in enumerate(pages):
        page["page_index"] = i
        page["prev_cursor"] = pages[i - 1]["cursor_after"] if i else None
    return pages


def page_bytes(page):
    return len(json.dumps(page, sort_keys=True,
                          separators=(",", ":")).encode())


def verify_pages(blocks, address, pages, tip):
    """Reassemble a paginated answer against the trusted chain tip."""
    if chain_tip(blocks) != tip:
        return "SEAL_TIP_MISMATCH"
    heights = [b["height"] for b in blocks]
    seen_heights, collected, last_cursor = [], {}, None
    for position, page in enumerate(pages):
        if page["page_index"] != position:
            # Index jumps forward: a page is missing. Index repeats:
            # duplicate. Index goes backwards without repeating the
            # previous page: reordered.
            if page["page_index"] > position:
                if any(p["page_index"] == position
                       for p in pages[position + 1:]):
                    return "PAGE_ORDER"  # missing page arrives later
                return "PAGE_GAP"
            if any(p["page_index"] == page["page_index"]
                   for p in pages[:position]):
                return "PAGE_DUPLICATE"
            return "PAGE_ORDER"
        if page["height"] not in heights:
            return "PAGE_ORDER"
        if seen_heights and page["height"] < seen_heights[-1]:
            return "PAGE_ORDER"
        if page["height"] not in seen_heights:
            seen_heights.append(page["height"])
            collected[page["height"]] = []
            last_cursor = None
        ids = [receipt_id(tuple(r)) for r in page["receipts"]]
        if ids != sorted(ids):
            return "ORDER"
        if ids and last_cursor is not None and ids[0] <= last_cursor:
            return "PAGE_DUPLICATE"
        if ids:
            last_cursor = ids[-1]
        collected[page["height"]].extend(ids)
    if seen_heights != heights:
        return "PAGE_GAP"
    for block in blocks:
        got = collected[block["height"]]
        want = block["named"].get(address, [])
        if got != want:
            return "PAGE_TRUNCATED" if len(got) < len(want) else "DUPLICATION"
        first = next(p for p in pages if p["height"] == block["height"])
        if address in block["named"]:
            leaf = first["named_leaf"]
            if leaf["count"] != len(want):
                return "OMISSION"
            if leaf["subroot"] != compute_merkle_root(want):
                return "REASSIGNMENT"
            if not verify_proof(leaf["leaf"], first["named_proof"],
                                block["named_root"]):
                return "NAMED_PROOF"
        elif verify_absence(block, address, first["absence"]) != "COMPLETE":
            return "ABSENCE_PROOF"
    return "COMPLETE"


def sample_blocks():
    return [
        build_block(1, [("alice", "carol", 10, "auth-1", 1),
                        ("bob", "carol", 7, "auth-2", 1),
                        ("carol", "dave", 3, "auth-3", 1)]),
        build_block(2, []),
        build_block(3, [("carol", "carol", 5, "auth-4", 2),
                        ("erin", "carol", 9, "auth-5", 2),
                        ("alice", "dave", 1, "auth-6", 2),
                        ("frank", "grace", 2, "auth-7", 2)]),
        build_block(4, [("heidi", "carol", 13, "auth-8", 3)]),
    ]


def test_linkage_complete_and_canonical():
    blocks = sample_blocks()
    for block in blocks:
        assert verify_linkage(block, block["all_ids"],
                              block["named"]) == "COMPLETE"
    # Shuffled / reversed presentation canonicalises identically.
    receipts = [("bob", "carol", 7, "auth-2", 1),
                ("carol", "dave", 3, "auth-3", 1),
                ("alice", "carol", 10, "auth-1", 1)]
    again = build_block(1, list(reversed(receipts)))
    assert again["seal"] == blocks[0]["seal"]
    assert again["all_ids"] == sorted(again["all_ids"])
    # Self-payment: named once, count arithmetic 2n - n_self.
    block3 = blocks[2]
    self_id = receipt_id(("carol", "carol", 5, "auth-4", 2))
    assert block3["named"]["carol"].count(self_id) == 1
    total = sum(len(v) for v in block3["named"].values())
    assert total == 2 * len(block3["all_ids"]) - 1
    # Empty block: both roots are the empty root, linkage complete.
    assert blocks[1]["payments_root"] == EMPTY_ROOT
    assert blocks[1]["named_root"] == EMPTY_ROOT
    print("LINKAGE blocks=4 receipts=8 self_payment_once=1 "
          "empty_block=COMPLETE shuffled_seal_identical=1")


def test_encoding_unambiguous():
    a = receipt_id(("ab", "c", 1, "auth", 1))
    b = receipt_id(("a", "bc", 1, "auth", 1))
    assert a != b  # length prefixes separate field boundaries
    c = receipt_id(("ab", "c", 256, "auth", 1))
    d = receipt_id(("ab", "c", 1, "auth", 256))
    assert len({a, c, d}) == 3  # amount/period fixed-width, no bleed
    block = build_block(1, [("ab", "c", 1, "auth", 1),
                            ("a", "bc", 1, "auth", 1)])
    assert verify_linkage(block, block["all_ids"],
                          block["named"]) == "COMPLETE"
    print("ENCODING boundary_pair_distinct=1 amount_period_distinct=1")


def test_hostile_cells_labelled():
    block = sample_blocks()[2]  # 4 receipts incl. self-payment
    all_ids, named = block["all_ids"], {k: list(v)
                                        for k, v in block["named"].items()}
    cells = {}

    omitted_named = {k: list(v) for k, v in named.items()}
    dropped = omitted_named["carol"].pop()  # payments root untouched
    cells["omit_from_named_only"] = verify_linkage(
        block, all_ids, omitted_named)

    omitted_both = [r for r in all_ids if r != dropped]
    named_both = {k: [r for r in v if r != dropped]
                  for k, v in named.items()}
    named_both = {k: v for k, v in named_both.items() if v}
    cells["omit_from_both_seal_kept"] = verify_linkage(
        block, omitted_both, named_both)

    dup_all = sorted(all_ids + [all_ids[0]])
    cells["duplicate_in_all"] = verify_linkage(block, dup_all, named)

    dup_named = {k: list(v) for k, v in named.items()}
    dup_named["carol"] = sorted(dup_named["carol"] + [dup_named["carol"][0]])
    cells["duplicate_in_named"] = verify_linkage(block, all_ids, dup_named)

    reassigned = {k: list(v) for k, v in named.items()}
    moved = reassigned["dave"].pop() if reassigned.get("dave") else None
    if moved is None:  # block 3 has no dave; move a grace receipt
        moved = reassigned["grace"].pop()
        del reassigned["grace"]
    reassigned.setdefault("mallory", []).append(moved)
    reassigned["mallory"].sort()
    cells["reassign_to_mallory"] = verify_linkage(
        block, all_ids, reassigned)

    swapped = {k: list(v) for k, v in named.items()}
    a_id, b_id = swapped["erin"][0], swapped["frank"][0]
    swapped["erin"], swapped["frank"] = [b_id], [a_id]
    cells["swap_buckets_same_counts"] = verify_linkage(
        block, all_ids, swapped)

    cells["unsorted_all"] = verify_linkage(
        block, list(reversed(all_ids)), named)
    unsorted_named = {k: list(reversed(v)) for k, v in named.items()}
    cells["unsorted_named"] = verify_linkage(
        block, all_ids, unsorted_named)

    forged = dict(block, seal="0" * 64)
    cells["forged_seal"] = verify_linkage(forged, all_ids, named)

    assert cells == {
        "omit_from_named_only": "OMISSION",
        "omit_from_both_seal_kept": "SEAL_MISMATCH",
        "duplicate_in_all": "DUPLICATION",
        "duplicate_in_named": "DUPLICATION",
        "reassign_to_mallory": "REASSIGNMENT",
        "swap_buckets_same_counts": "REASSIGNMENT",
        "unsorted_all": "ORDER",
        "unsorted_named": "ORDER",
        "forged_seal": "SEAL_MISMATCH",
    }, cells
    print("HOSTILE cells=9 labels=" + ",".join(
        f"{k}:{v}" for k, v in sorted(cells.items())))


def test_absence_three_positions_and_forgery():
    block = sample_blocks()[2]
    for address in ("aaron", "caroline", "zoe"):  # before/between/after
        evidence = absence_evidence(block, address)
        assert verify_absence(block, address, evidence) == "COMPLETE"
    empty = sample_blocks()[1]
    assert verify_absence(empty, "carol", []) == "COMPLETE"
    # Forged absence: non-adjacent neighbours for a gap address.
    leaves = block["leaves"]
    forged = [{"index": 0, "leaf": leaves[0],
               "proof": merkle_proof([l["leaf"] for l in leaves], 0)},
              {"index": len(leaves) - 1, "leaf": leaves[-1],
               "proof": merkle_proof([l["leaf"] for l in leaves],
                                     len(leaves) - 1)}]
    assert verify_absence(block, "caroline", forged) == "ABSENCE_PROOF"
    print("ABSENCE positions=3 empty=COMPLETE forged=ABSENCE_PROOF")


def test_pagination_range_answer():
    blocks = sample_blocks()
    tip = chain_tip(blocks)
    pages = paginate(blocks, "carol", page_receipts=2)
    assert verify_pages(blocks, "carol", pages, tip) == "COMPLETE"
    sizes = [page_bytes(p) for p in pages]
    absent_pages = paginate(blocks, "mallory", page_receipts=2)
    assert verify_pages(blocks, "mallory", absent_pages, tip) == "COMPLETE"
    absent_sizes = [page_bytes(p) for p in absent_pages]

    dropped = [p for i, p in enumerate(pages) if i != 2]
    repeated = pages[:2] + [pages[1]] + pages[2:]
    reordered = [pages[1], pages[0]] + pages[2:]
    truncated = pages[:-1]
    labels = {
        "dropped_page": verify_pages(blocks, "carol", dropped, tip),
        "repeated_page": verify_pages(blocks, "carol", repeated, tip),
        "reordered_pages": verify_pages(blocks, "carol", reordered, tip),
        "truncated_last": verify_pages(blocks, "carol", truncated, tip),
        "wrong_tip": verify_pages(blocks, "carol", pages, "0" * 64),
    }
    assert labels["dropped_page"] in ("PAGE_GAP", "PAGE_TRUNCATED"), labels
    assert labels["repeated_page"] == "PAGE_DUPLICATE", labels
    assert labels["reordered_pages"] == "PAGE_ORDER", labels
    assert labels["truncated_last"] in ("PAGE_GAP", "PAGE_TRUNCATED"), labels
    assert labels["wrong_tip"] == "SEAL_TIP_MISMATCH", labels
    print(f"PAGINATION carol_pages={len(pages)} bytes_per_page={sizes} "
          f"total={sum(sizes)} absent_pages={len(absent_pages)} "
          f"absent_bytes_per_page={absent_sizes} "
          f"absent_total={sum(absent_sizes)} labels={labels}")


def test_scale_linkage():
    receipts = [(f"payer-{i % 500}", f"payee-{i % 700}", i % 97 + 1,
                 f"auth-{i}", 1) for i in range(10000)]
    start = time.perf_counter()
    block = build_block(100, receipts)
    build_s = time.perf_counter() - start
    start = time.perf_counter()
    verdict = verify_linkage(block, block["all_ids"], block["named"])
    verify_s = time.perf_counter() - start
    assert verdict == "COMPLETE"
    pages = paginate([block], "payee-0", page_receipts=5)
    sizes = [page_bytes(p) for p in pages]
    assert verify_pages([block], "payee-0", pages,
                        chain_tip([block])) == "COMPLETE"
    print(f"SCALE receipts=10000 named={len(block['leaves'])} "
          f"build_s={build_s:.3f} verify_linkage_s={verify_s:.3f} "
          f"payee0_receipts={len(block['named']['payee-0'])} "
          f"pages={len(pages)} bytes_per_page={sizes}")
