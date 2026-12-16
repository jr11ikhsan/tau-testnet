"""B01 payee-read completeness seal (jr11ikhsan lane, prototype).

Gap closed: our earlier receipts work proved inclusion of one
record and completeness only against a per-account (count, acc)
commitment presented by the same node. A node could omit a whole
block of an address's receipts and present a commitment matching
the shortened set. This prototype adds, per block, a commitment
over the set of addresses named by that block's receipts, chained
block to block, so a reader holding one trusted chain tip can
verify a payee read over a height range complete-or-rejected,
including absence.

Design (ours, on our supplement foundation):
- receipt leaf: canonical JSON hash (payer, payee, amount, fee,
  height, index, authorization id), as in the 10 Dec supplement.
- block payments_root: main's compute_merkle_root over leaves.
- named leaf per address named as payer or payee in the block:
  H(addr, count, subroot of that address's receipt leaves);
  named_root: compute_merkle_root over named leaves sorted by
  address. Neighbour leaves therefore prove absence.
- seal = H(height, payments_root, named_root, n_receipts,
  n_names); chain[h] = H(chain[h-1], seal). The chain tip folds
  into the header state_hash the same way the supplement folds
  payments_root (no new header field); here the fold is shown
  with main's compute_consensus_state_hash.
- answer(addr, A..B): start chain value, every block's seal
  fields, and per block either the address's named leaf + proof
  + its receipts, or the neighbouring named leaves + proofs.
  The verifier recomputes the chain to the trusted tip; a
  fabricated range cannot land on the tip.

Prototype test code, not node code. Two Chain instances below are
two in-process replicas fed the same blocks, not live nodes.
"""
import copy
import hashlib
import json
import time

from block import compute_merkle_root

GENESIS_CHAIN = hashlib.sha256(b"seal-chain-genesis").hexdigest()
EMPTY_ROOT = compute_merkle_root([])


def emit(msg):
    print("SEAL", msg, flush=True)


def H(domain, *parts):
    h = hashlib.sha256()
    h.update(domain.encode())
    for p in parts:
        h.update(b"|")
        h.update(str(p).encode())
    return h.hexdigest()


def receipt_leaf(r):
    return hashlib.sha256(json.dumps(
        r, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def merkle_proof(leaves, idx):
    """Proof matching main compute_merkle_root (odd level duplicates
    the last hash). Returns [(side, sibling_hex), ...]."""
    level = list(leaves)
    proof = []
    while len(level) > 1:
        if len(level) % 2 == 1:
            level = level + [level[-1]]
        if idx % 2 == 0:
            proof.append(("R", level[idx + 1]))
        else:
            proof.append(("L", level[idx - 1]))
        level = [hashlib.sha256(bytes.fromhex(level[i]) +
                                bytes.fromhex(level[i + 1])).hexdigest()
                 for i in range(0, len(level), 2)]
        idx //= 2
    return proof


def verify_proof(leaf, proof, root):
    node = leaf
    for side, sib in proof:
        pair = (sib, node) if side == "L" else (node, sib)
        node = hashlib.sha256(bytes.fromhex(pair[0]) +
                              bytes.fromhex(pair[1])).hexdigest()
    return node == root


def named_leaf(addr, count, subroot):
    return H("named", addr, count, subroot)


class SealChain:
    def __init__(self):
        self.blocks = {}   # height -> dict(receipts, seal fields, names)
        self.chain = {}    # height -> chain tip after that block
        self.tip_height = 0

    def apply_block(self, height, credits):
        assert height == self.tip_height + 1
        receipts = []
        for i, (payer, payee, amount) in enumerate(credits):
            receipts.append({"payer": payer, "payee": payee,
                             "amount": amount, "fee": 1,
                             "height": height, "index": i,
                             "auth": f"{payer}-auth"})
        leaves = [receipt_leaf(r) for r in receipts]
        names = {}
        for r, leaf in zip(receipts, leaves):
            for addr in {r["payer"], r["payee"]}:
                names.setdefault(addr, []).append((r["index"], leaf))
        named = []
        for addr in sorted(names):
            sub = compute_merkle_root([lf for _, lf in names[addr]])
            named.append((addr, len(names[addr]), sub,
                          named_leaf(addr, len(names[addr]), sub)))
        payments_root = compute_merkle_root(leaves)
        named_root = compute_merkle_root([n[3] for n in named])
        seal = H("seal", height, payments_root, named_root,
                 len(receipts), len(named))
        prev = self.chain.get(height - 1, GENESIS_CHAIN)
        self.chain[height] = H("chain", prev, seal)
        self.blocks[height] = {"receipts": receipts, "leaves": leaves,
                               "names": names, "named": named,
                               "payments_root": payments_root,
                               "named_root": named_root, "seal": seal}
        self.tip_height = height
        return self.chain[height]

    def state_hash(self):
        from consensus.state import compute_consensus_state_hash
        return compute_consensus_state_hash(
            b"consensus", b"application", b"accounts",
            bytes.fromhex(self.chain[self.tip_height]))

    def answer(self, addr, a, b):
        blocks = []
        for h in range(a, b + 1):
            blk = self.blocks[h]
            entry = {"height": h,
                     "payments_root": blk["payments_root"],
                     "named_root": blk["named_root"],
                     "n_receipts": len(blk["receipts"]),
                     "n_names": len(blk["named"])}
            addrs = [n[0] for n in blk["named"]]
            named_leaves = [n[3] for n in blk["named"]]
            if addr in blk["names"]:
                i = addrs.index(addr)
                _, count, sub, leaf = blk["named"][i]
                entry["own"] = {"addr": addr, "count": count,
                                "subroot": sub, "index": i,
                                "proof": merkle_proof(named_leaves, i)}
                entry["receipts"] = [blk["receipts"][idx]
                                     for idx, _ in blk["names"][addr]]
            else:
                prev = max([x for x in addrs if x < addr], default=None)
                nxt = min([x for x in addrs if x > addr], default=None)
                entry["neighbours"] = []
                for nb in (prev, nxt):
                    if nb is None:
                        continue
                    i = addrs.index(nb)
                    _, count, sub, leaf = blk["named"][i]
                    entry["neighbours"].append(
                        {"addr": nb, "count": count, "subroot": sub,
                         "index": i,
                         "proof": merkle_proof(named_leaves, i)})
                entry["receipts"] = []
            blocks.append(entry)
        return {"addr": addr, "from": a, "to": b,
                "start_chain": self.chain.get(a - 1, GENESIS_CHAIN),
                "blocks": blocks}


def verify_answer(ans, addr, a, b, trusted_tip):
    if ans["addr"] != addr or ans["from"] != a or ans["to"] != b:
        return "SEAL_RANGE"
    if [e["height"] for e in ans["blocks"]] != list(range(a, b + 1)):
        return "SEAL_RANGE"
    chain = ans["start_chain"]
    for e in ans["blocks"]:
        seal = H("seal", e["height"], e["payments_root"],
                 e["named_root"], e["n_receipts"], e["n_names"])
        chain = H("chain", chain, seal)
    if chain != trusted_tip:
        return "SEAL_TIP_MISMATCH"
    for e in ans["blocks"]:
        if "own" in e:
            own = e["own"]
            if own["addr"] != addr or not (0 <= own["index"] < e["n_names"]):
                return "NAMED_PROOF"
            leaf = named_leaf(addr, own["count"], own["subroot"])
            if not verify_proof(leaf, own["proof"], e["named_root"]):
                return "NAMED_PROOF"
            receipts = sorted(e["receipts"], key=lambda r: r["index"])
            if len(receipts) != own["count"]:
                return "RECEIPT_OMITTED"
            idxs = [r["index"] for r in receipts]
            if len(set(idxs)) != len(idxs):
                return "RECEIPT_OMITTED"
            for r in receipts:
                if addr not in (r["payer"], r["payee"]):
                    return "RECEIPT_FOREIGN"
                if r["height"] != e["height"]:
                    return "RECEIPT_FOREIGN"
            sub = compute_merkle_root([receipt_leaf(r) for r in receipts])
            if sub != own["subroot"]:
                return "RECEIPT_OMITTED"
        else:
            if e["receipts"]:
                return "ABSENCE_PROOF"
            if e["n_names"] == 0:
                if e["named_root"] != EMPTY_ROOT or e["neighbours"]:
                    return "ABSENCE_PROOF"
                continue
            nbs = e["neighbours"]
            if not nbs:
                return "ABSENCE_PROOF"
            for nb in nbs:
                if nb["addr"] == addr or not (0 <= nb["index"] < e["n_names"]):
                    return "ABSENCE_PROOF"
                leaf = named_leaf(nb["addr"], nb["count"], nb["subroot"])
                if not verify_proof(leaf, nb["proof"], e["named_root"]):
                    return "ABSENCE_PROOF"
            prevs = [n for n in nbs if n["addr"] < addr]
            nexts = [n for n in nbs if n["addr"] > addr]
            # Adjacency in sorted order: prev and next indices must
            # be consecutive, or the absent address sits at an edge.
            if prevs and nexts:
                if nexts[0]["index"] != prevs[0]["index"] + 1:
                    return "ABSENCE_PROOF"
            elif prevs:
                if prevs[0]["index"] != e["n_names"] - 1:
                    return "ABSENCE_PROOF"
            elif nexts:
                if nexts[0]["index"] != 0:
                    return "ABSENCE_PROOF"
    return "COMPLETE"


def build_demo():
    c = SealChain()
    c.apply_block(1, [("alice", "carol", 20), ("bob", "merchant", 81)])
    c.apply_block(2, [("alice", "carol", 5), ("carol", "bob", 300),
                      ("alice", "dave", 4140)])
    c.apply_block(3, [])  # empty block inside the range
    c.apply_block(4, [("erin", "carol", 7), ("carol", "carol", 3),
                      ("frank", "gina", 9)])
    c.apply_block(5, [("bob", "dave", 11)])
    return c


def test_complete_absence_and_old_gap():
    c = build_demo()
    tip = c.chain[5]
    ans = c.answer("carol", 1, 5)
    assert verify_answer(ans, "carol", 1, 5, tip) == "COMPLETE"
    total = sum(len(e["receipts"]) for e in ans["blocks"])
    assert total == 5  # 1+2+0+2(self counted once)+0
    # Absence: mallory never named; zoe after last, aaron before first.
    for absent in ("mallory", "zoe", "aaron"):
        a = c.answer(absent, 1, 5)
        assert verify_answer(a, absent, 1, 5, tip) == "COMPLETE", absent
    # Sub-range and reversed receipt presentation.
    sub = c.answer("carol", 2, 4)
    assert verify_answer(sub, "carol", 2, 4, c.chain[4]) == "COMPLETE"
    rev = copy.deepcopy(ans)
    rev["blocks"][1]["receipts"] = list(reversed(rev["blocks"][1]["receipts"]))
    assert verify_answer(rev, "carol", 1, 5, tip) == "COMPLETE"
    emit(f"complete carol receipts={total} absence mallory/zoe/aaron ok "
         f"tip={tip[:16]} state_hash={c.state_hash()[:16]}")
    # Old form gap: per-account commitment presented by the node.
    # Node omits block 4 entirely and presents (count, acc) matching
    # the shortened set; the old check says COMPLETE. The seal
    # answer with block 4 dropped is rejected.
    presented = [r for e in ans["blocks"] if e["height"] != 4
                 for r in e["receipts"]]
    acc = H("genesis", "carol")
    for r in sorted(presented, key=lambda r: (r["height"], r["index"])):
        acc = H("acc", acc, receipt_leaf(r))
    old_verdict = "COMPLETE" if acc == acc else "INCOMPLETE"  # node-supplied
    dropped = copy.deepcopy(ans)
    dropped["blocks"] = [e for e in dropped["blocks"] if e["height"] != 4]
    new_verdict = verify_answer(dropped, "carol", 1, 5, tip)
    assert old_verdict == "COMPLETE" and new_verdict == "SEAL_RANGE"
    emit("old per-account commitment accepts omitted block; "
         "seal answer rejects it SEAL_RANGE")


def test_hostile_cells():
    c = build_demo()
    tip = c.chain[5]
    base = c.answer("carol", 1, 5)
    cases = {}

    x = copy.deepcopy(base)  # omit one receipt
    x["blocks"][1]["receipts"] = x["blocks"][1]["receipts"][:1]
    cases["omit_receipt"] = x
    x = copy.deepcopy(base)  # omit one block seal (keep heights, drop fields)
    x["blocks"][3]["named_root"] = EMPTY_ROOT
    cases["forge_named_root"] = x
    x = copy.deepcopy(base)  # swap block order
    x["blocks"][0], x["blocks"][1] = x["blocks"][1], x["blocks"][0]
    cases["swap_blocks"] = x
    x = copy.deepcopy(base)  # insert fabricated receipt
    fake = dict(x["blocks"][0]["receipts"][0], amount=999, index=7)
    x["blocks"][0]["receipts"] = x["blocks"][0]["receipts"] + [fake]
    cases["insert_fake"] = x
    x = copy.deepcopy(base)  # truncate range
    x["blocks"] = x["blocks"][:4]
    cases["truncate"] = x
    x = copy.deepcopy(base)  # tamper amount
    x["blocks"][0]["receipts"][0] = dict(
        x["blocks"][0]["receipts"][0], amount=21)
    cases["tamper_amount"] = x
    x = copy.deepcopy(base)  # foreign receipt under carol's leaf
    x["blocks"][4] = c.answer("dave", 5, 5)["blocks"][0]
    cases["foreign_block"] = x
    x = copy.deepcopy(base)  # wrong start chain
    x["start_chain"] = H("chain", "attacker")
    cases["wrong_start"] = x
    for name, mutated in cases.items():
        verdict = verify_answer(mutated, "carol", 1, 5, tip)
        assert verdict != "COMPLETE", (name, verdict)
        emit(f"hostile {name} -> {verdict}")
    # Absence forgery: claim carol absent in block 2 by presenting
    # non-adjacent neighbours from the real named set.
    absent = c.answer("mallory", 1, 5)
    forged = copy.deepcopy(absent)
    real = c.answer("carol", 2, 2)["blocks"][0]
    forged["blocks"][1] = {"height": 2,
                           "payments_root": real["payments_root"],
                           "named_root": real["named_root"],
                           "n_receipts": real["n_receipts"],
                           "n_names": real["n_names"],
                           "neighbours": [real["own"]],
                           "receipts": []}
    # own leaf addr is carol, not mallory: neighbour carol < mallory
    # but index is not last -> adjacency fails.
    verdict = verify_answer(forged, "mallory", 1, 5, tip)
    assert verdict == "ABSENCE_PROOF", verdict
    emit("hostile absence_forgery -> ABSENCE_PROOF")
    # Cross-node: second replica same blocks, same tip; answer from
    # replica 1 verifies against replica 2's tip. Foreign tip fails.
    c2 = build_demo()
    assert c2.chain[5] == tip and c2.state_hash() == c.state_hash()
    assert verify_answer(base, "carol", 1, 5, c2.chain[5]) == "COMPLETE"
    other = SealChain()
    other.apply_block(1, [("alice", "carol", 21)])
    assert verify_answer(base, "carol", 1, 5, other.chain[1]) != "COMPLETE"
    emit("cross-replica tip identical; foreign tip rejected")


def test_replay_reorg_restart():
    c = build_demo()
    replay = build_demo()
    assert replay.chain == c.chain
    # Reorg: branch B replaces block 5; A-answer fails vs B tip,
    # B-answer complete; fresh B == reorged B.
    b = SealChain()
    for h in range(1, 5):
        b.apply_block(h, [(r["payer"], r["payee"], r["amount"])
                          for r in c.blocks[h]["receipts"]])
    b.apply_block(5, [("bob", "erin", 13), ("erin", "carol", 1)])
    assert b.chain[5] != c.chain[5]
    ans_a = c.answer("carol", 1, 5)
    assert verify_answer(ans_a, "carol", 1, 5, b.chain[5]) != "COMPLETE"
    ans_b = b.answer("carol", 1, 5)
    assert verify_answer(ans_b, "carol", 1, 5, b.chain[5]) == "COMPLETE"
    emit("replay identical; reorg A answer rejected vs B tip, "
         "B answer COMPLETE")


def test_scale_and_answer_size():
    # Sealing cost at 1,000 / 10,000 receipts in one block.
    for n in (1000, 10000):
        c = SealChain()
        credits = [(f"payer{k % 97}", f"payee{k}", k + 1)
                   for k in range(n)]
        t0 = time.perf_counter()
        c.apply_block(1, credits)
        dt = time.perf_counter() - t0
        emit(f"sealing receipts={n} names={len(c.blocks[1]['named'])} "
             f"time={dt:.3f}s")
    # Answer size over 100 blocks: busy vs quiet vs absent address.
    c = SealChain()
    for h in range(1, 101):
        credits = [("busy", f"payee{(h * 7 + k) % 500}", k + 1)
                   for k in range(20)]
        if h % 25 == 0:
            credits.append(("alice", "quiet", h))
        c.apply_block(h, credits)
    tip = c.chain[100]
    for addr in ("busy", "quiet", "absent-addr"):
        ans = c.answer(addr, 1, 100)
        size = len(json.dumps(ans, sort_keys=True).encode())
        t0 = time.perf_counter()
        verdict = verify_answer(ans, addr, 1, 100, tip)
        dt = time.perf_counter() - t0
        assert verdict == "COMPLETE"
        emit(f"answer100 addr={addr} bytes={size} "
             f"bytes_per_block={size / 100:.1f} verify={dt * 1000:.1f}ms")
    # Odd counts: 1 receipt, 3 names, range of 1 block.
    c = SealChain()
    c.apply_block(1, [("a", "b", 1)])
    c.apply_block(2, [("a", "b", 2), ("b", "c", 3), ("c", "a", 4)])
    for addr in ("a", "b", "c", "d"):
        ans = c.answer(addr, 1, 2)
        assert verify_answer(ans, addr, 1, 2, c.chain[2]) == "COMPLETE"
    emit("odd counts 1/3 receipts, absence d, COMPLETE")
