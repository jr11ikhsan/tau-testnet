"""B01 validator memory + retention/pruning (jr11ikhsan lane).

Closes two measured gaps in our own design text: no validator-side
memory figure, and retention/pruning open with no growth numbers
(design decision 6). Everything here is our prototype on our seal
foundation (tests/test_seal_b01.py) and our screen
(tests/test_engine_screen_b01.py); nothing is node code on main.

Measured vs arithmetic is labelled in every emitted line:
- MEASURED: tracemalloc peak of the Python prototype structures in
  this process (CI), plus process max RSS. Python object overhead
  is included, so these are upper-ish prototype figures, not a
  native node's footprint.
- ARITHMETIC: byte counts derived from the stated constants
  (registry entry 160 B serialised, record 211 B, name leaf 88 B,
  seal record 120 B). A native implementation storing the packed
  forms would sit near the arithmetic line, not the Python line.
The compiled form the engine keeps per cached text is inside the
opaque native build and is NOT measured here; the cache figures
cover the hash/text side this design controls.
"""
import copy
import hashlib
import json
import resource
import tracemalloc

from test_engine_screen_b01 import ADMITTED, REFUSED, ScreenReject, screen_rule
from test_seal_b01 import SealChain, verify_answer

ENTRY_BYTES = 160       # serialised registry entry (supplement)
RECORD_BYTES = 211      # serialised settlement record (design s5)
NAME_LEAF_BYTES = 88    # address 48 + count 8 + subroot 32, packed
SEAL_BYTES = 120        # height 8 + payments_root 32 + named_root 32
                        # + n_receipts 8 + n_names 8 + chain 32, packed
K_PER_BLOCK = 64
CACHE_CAP = 4096        # prototype cache bound; maintainer constant
TEXT_MAX = 1024         # screen byte cap


def emit(msg):
    print("MEMRET", msg, flush=True)


def peak_mb(build):
    """Run build(), return (result, tracemalloc peak MB)."""
    tracemalloc.start()
    try:
        result = build()
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return result, peak / 1e6


def registry(n):
    entries = {}
    for i in range(n):
        entries[(f"owner{i:06d}", 1)] = {
            "owner": f"owner{i:06d}", "authorization_id": 1,
            "payee": f"payee{i % 997:04d}", "amount": 100,
            "fee_limit": 10, "period": 604800, "spent_total": 0,
            "period_index": -1, "status": "active"}
    return entries


def test_registry_cache_screen_sweep_memory():
    for n in (1_000, 10_000, 100_000):
        entries, mb = peak_mb(lambda n=n: registry(n))
        sample = json.dumps(entries[(f"owner{n // 2:06d}", 1)],
                            sort_keys=True, separators=(",", ":"))
        assert len(entries) == n
        emit(f"registry n={n} MEASURED peak={mb:.2f}MB "
             f"entry_serialised={len(sample)}B "
             f"ARITHMETIC packed={ENTRY_BYTES * n / 1e6:.2f}MB")
        del entries
    # Text cache full at the prototype cap: hash-only form (as in
    # the build gate) and text-retaining worst case at the screen
    # byte cap. Compiled engine form not measured (opaque build).
    def hash_cache():
        return {hashlib.sha256(f"text{k}".encode()).hexdigest(): True
                for k in range(CACHE_CAP)}
    cache, mb = peak_mb(hash_cache)
    emit(f"text-cache hash-only entries={len(cache)} MEASURED "
         f"peak={mb:.2f}MB ARITHMETIC packed="
         f"{CACHE_CAP * 32 / 1e6:.2f}MB")
    del cache

    def text_cache():
        return {hashlib.sha256(f"text{k}".encode()).hexdigest():
                (ADMITTED["rent_like"] + " " * TEXT_MAX)[:TEXT_MAX]
                for k in range(CACHE_CAP)}
    cache, mb = peak_mb(text_cache)
    emit(f"text-cache text-retaining entries={len(cache)} MEASURED "
         f"peak={mb:.2f}MB ARITHMETIC packed="
         f"{CACHE_CAP * (32 + TEXT_MAX) / 1e6:.2f}MB "
         f"(compiled engine form not measured)")
    del cache
    # Screen over an adversarial corpus, streamed (nothing retained):
    # every refused class, padded oversize texts, admitted frontier.
    corpus = list(REFUSED.values()) + list(ADMITTED.values())

    def screen_corpus():
        admitted = refused = 0
        for k in range(10_000):
            text = corpus[k % len(corpus)]
            if k % 7 == 0:
                text = text + " " * (TEXT_MAX + 1)
            try:
                screen_rule(text)
                admitted += 1
            except ScreenReject:
                refused += 1
        return admitted, refused
    (admitted, refused), mb = peak_mb(screen_corpus)
    assert admitted + refused == 10_000 and refused > admitted
    emit(f"screen adversarial corpus=10000 admitted={admitted} "
         f"refused={refused} MEASURED peak={mb:.2f}MB "
         f"(streamed, per-text cap {TEXT_MAX}B)")
    # Execution sweep at K=64: 100,000 due drained in batches; the
    # queue is the retained structure, one batch is the work set.
    def sweep():
        queue = [(f"owner{i:06d}", 1) for i in range(100_000)]
        blocks = done = 0
        while queue:
            batch, queue = queue[:K_PER_BLOCK], queue[K_PER_BLOCK:]
            done += len(batch)
            blocks += 1
        return done, blocks
    (done, blocks), mb = peak_mb(sweep)
    assert done == 100_000 and blocks == 1563
    emit(f"sweep due=100000 K={K_PER_BLOCK} blocks={blocks} "
         f"MEASURED peak={mb:.2f}MB (queue retained, batch=64)")


def test_combined_peak_and_seal_memory():
    def combined():
        entries = registry(100_000)
        cache = {hashlib.sha256(f"text{k}".encode()).hexdigest():
                 (ADMITTED["rent_like"] + " " * TEXT_MAX)[:TEXT_MAX]
                 for k in range(CACHE_CAP)}
        chain = SealChain()
        chain.apply_block(1, [(f"payer{k % 97}", f"payee{k}", k + 1)
                              for k in range(10_000)])
        batch = [(f"owner{i:06d}", 1) for i in range(K_PER_BLOCK)]
        return entries, cache, chain, batch
    (entries, cache, chain, batch), mb = peak_mb(combined)
    assert len(entries) == 100_000 and len(cache) == CACHE_CAP
    assert len(chain.blocks[1]["receipts"]) == 10_000
    assert len(batch) == K_PER_BLOCK
    rss_mb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024
    packed = (ENTRY_BYTES * 100_000 + CACHE_CAP * (32 + TEXT_MAX)
              + 10_000 * RECORD_BYTES
              + len(chain.blocks[1]["named"]) * NAME_LEAF_BYTES
              + SEAL_BYTES) / 1e6
    emit(f"combined registry100k+cache4096full+seal10k+sweep64 "
         f"MEASURED peak={mb:.2f}MB process_max_rss_incl_harness={rss_mb:.1f}MB "
         f"ARITHMETIC packed={packed:.2f}MB "
         f"names10k={len(chain.blocks[1]['named'])}")


def block_storage(n_settlements):
    """Packed storage of one block, worst-case distinct names.
    Returns (total, names) with names verified on the seal chain."""
    chain = SealChain()
    chain.apply_block(1, [(f"payer{k}", f"payee{k}", k + 1)
                          for k in range(n_settlements)])
    names = len(chain.blocks[1]["named"])
    total = (n_settlements * RECORD_BYTES + names * NAME_LEAF_BYTES
             + SEAL_BYTES)
    return total, names


def test_storage_growth_per_block():
    for n in (0, 1, 10, 100):
        total, names = block_storage(n)
        assert names == 2 * n  # distinct payer+payee per settlement
        emit(f"storage settlements={n} names={names} "
             f"records={n * RECORD_BYTES}B "
             f"name_leaves={names * NAME_LEAF_BYTES}B "
             f"seal_incl_roots_chain={SEAL_BYTES}B total={total}B/block "
             f"ARITHMETIC 86400blocks={total * 86400 / 1e6:.1f}MB"
             + (" (above K=64 execution bound: stress arithmetic)"
                if n > K_PER_BLOCK else ""))
    # Shared names shrink the leaf term: 100 settlements, one payer
    # and one payee -> 2 name leaves, not 200.
    chain = SealChain()
    chain.apply_block(1, [("alice", "carol", k + 1) for k in range(100)])
    names = len(chain.blocks[1]["named"])
    assert names == 2
    total = 100 * RECORD_BYTES + names * NAME_LEAF_BYTES + SEAL_BYTES
    emit(f"storage settlements=100 shared-names names={names} "
         f"total={total}B/block (leaf term follows distinct names)")


class PruningStore:
    """Seal chain with a retention floor. Pruning deletes block
    bodies below the floor and keeps one checkpoint: the chain
    value at floor-1. The tip (and its state_hash fold) is
    untouched. Answers touching pruned heights fail labelled."""

    def __init__(self, chain):
        self.chain = chain
        self.floor = 1            # first retained height
        self.checkpoint = None    # chain value at floor-1

    def stored_bytes(self):
        total = 0
        for h, blk in self.chain.blocks.items():
            if h >= self.floor:
                total += (len(blk["receipts"]) * RECORD_BYTES
                          + len(blk["named"]) * NAME_LEAF_BYTES
                          + SEAL_BYTES)
        return total

    def prune_before(self, floor):
        assert 1 <= floor <= self.chain.tip_height + 1
        self.checkpoint = self.chain.chain.get(floor - 1)
        for h in [h for h in self.chain.blocks if h < floor]:
            del self.chain.blocks[h]
        self.floor = floor

    def answer(self, addr, a, b):
        if a < self.floor:
            return "PRUNED_RANGE"
        if any(h not in self.chain.blocks for h in range(a, b + 1)):
            return "MISSING_BLOCK"
        ans = self.chain.answer(addr, a, b)
        if a == self.floor and self.checkpoint is not None:
            ans["start_chain"] = self.checkpoint
        return ans


def build_chain(blocks=20):
    chain = SealChain()
    for h in range(1, blocks + 1):
        credits = [("alice", "carol", h), ("bob", "dave", h + 1)]
        if h % 5 == 0:
            credits.append(("erin", "carol", 7))
        chain.apply_block(h, credits)
    return chain


def test_pruning_retention():
    chain = build_chain(20)
    tip = chain.chain[20]
    state_before = chain.state_hash()
    store = PruningStore(chain)
    bytes_before = store.stored_bytes()
    # Full range complete before pruning.
    ans = store.answer("carol", 1, 20)
    assert verify_answer(ans, "carol", 1, 20, tip) == "COMPLETE"
    store.prune_before(11)
    bytes_after = store.stored_bytes()
    assert bytes_after < bytes_before
    # Tip and state_hash binding unchanged by pruning.
    assert chain.chain[20] == tip and chain.state_hash() == state_before
    # Retained range still COMPLETE from the checkpoint, including
    # absence; pruned range fails labelled, never silently.
    ans = store.answer("carol", 11, 20)
    assert verify_answer(ans, "carol", 11, 20, tip) == "COMPLETE"
    receipts = sum(len(e["receipts"]) for e in ans["blocks"])
    absent = store.answer("mallory", 11, 20)
    assert verify_answer(absent, "mallory", 11, 20, tip) == "COMPLETE"
    assert store.answer("carol", 1, 20) == "PRUNED_RANGE"
    assert store.answer("carol", 10, 20) == "PRUNED_RANGE"
    assert store.answer("mallory", 1, 10) == "PRUNED_RANGE"
    emit(f"prune floor=11 stored {bytes_before}B->{bytes_after}B "
         f"retained carol receipts={receipts} COMPLETE absence "
         f"COMPLETE pruned-range PRUNED_RANGE tip/state_hash "
         f"unchanged")
    # Hostile: forged checkpoint cannot land on the trusted tip.
    forged = copy.deepcopy(ans)
    forged["start_chain"] = hashlib.sha256(b"attacker").hexdigest()
    assert verify_answer(forged, "carol", 11, 20, tip) == \
        "SEAL_TIP_MISMATCH"
    # Hostile: fake tip rejected for the honest retained answer.
    fake_tip = hashlib.sha256(b"fake-tip").hexdigest()
    assert verify_answer(ans, "carol", 11, 20, fake_tip) == \
        "SEAL_TIP_MISMATCH"
    # Hostile: prune in the middle of the retained range (delete
    # one interior block body) -> labelled, not a shortened answer.
    del chain.blocks[15]
    assert store.answer("carol", 11, 20) == "MISSING_BLOCK"
    emit("hostile forged-checkpoint SEAL_TIP_MISMATCH fake-tip "
         "SEAL_TIP_MISMATCH middle-prune MISSING_BLOCK")
    # Prune everything except the tip block: tip range still
    # verifies; anything older is PRUNED_RANGE.
    chain2 = build_chain(20)
    store2 = PruningStore(chain2)
    store2.prune_before(20)
    ans2 = store2.answer("carol", 20, 20)
    assert verify_answer(ans2, "carol", 20, 20,
                         chain2.chain[20]) == "COMPLETE"
    assert store2.answer("carol", 19, 20) == "PRUNED_RANGE"
    emit(f"prune-to-tip stored={store2.stored_bytes()}B "
         f"tip-block COMPLETE older PRUNED_RANGE")
