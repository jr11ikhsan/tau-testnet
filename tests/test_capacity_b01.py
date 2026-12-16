"""B01 intermediate capacity case: six ordinary texts, 15 due wakes.

Case credited to SuperSourApple, IDNI/tau-testnet#34 comment
7761883848: six ordinary rule texts, 15 wakes due in instance order
ABCDEFABCDEFABC, one step per wake; under a five-text clock limit
the two F wakes carry over and only 13 finish. Question: does the
delay clear or persist when per-text totals are held fixed and only
timing changes?

This harness measures the same case against this lane's three
already-posted bounds, combined in one scheduler for the first
time (each bound was measured in its own lane before):

- K = 64 executions per block (revision/supplement lane; this
  design has no node clock wake -- execution is transaction
  triggered, so a "due wake" here is a submitted execution).
- At most 6 distinct rule texts compile per block, text-keyed
  cache (engine-screen lane, BlockBuildGate semantics: a deferred
  distinct text does not head-of-line block cached texts behind it).
- Combined build+eval ceiling 8,000 meter ticks per block
  (build-meter lane; compile ticks are the prototype normaliser's
  measured build cost for a paired ordinary formula, one eval tick
  per wake step as the case stipulates; mid-build abort waste was
  measured in the build-meter lane and is not re-claimed here).

Queue discipline: aged (carried) wakes keep priority over fresh
arrivals, in instance order within each age class -- the same
anti-overtake property measured in the build-meter queue lane.
A deferred wake is labelled (DISTINCT_TEXT_CAP / EXECUTION_CAP /
CEILING) and spends zero ticks.

Design-first prototype in this test file only. Nothing here is
node code; the constants (64 / 6 / 8,000) are maintainer decisions.
"""
from __future__ import annotations

import hashlib

import pytest

from test_buildmeter_b01 import Meter, build, choice_and
from test_engine_screen_b01 import ADMITTED, screen_rule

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


K_PER_BLOCK = 64        # execution bound per block (maintainer sets K)
DISTINCT_CAP = 6        # distinct texts compiling per block
CEILING = 8_000         # combined build+eval ticks per block

# Six ordinary admitted texts from the engine-screen lane, A..F.
LABELS = "ABCDEF"
TEXTS = dict(zip(LABELS, ADMITTED.values()))
# A seventh ordinary text for the hostile variant.
TEXTS["G"] = ADMITTED["rent_like"].replace("{ 500 }", "{ 501 }")


def _formula(label, heavy=False):
    if heavy:
        return choice_and(9, prefix=label.lower())
    return ("and", (("var", f"{label.lower()}1"),
                    ("var", f"{label.lower()}2")))


def _compile_cost(label, heavy=False):
    meter = Meter(ceiling=10 ** 9)
    build(_formula(label, heavy), meter)
    return meter.build_used


class CapacityScheduler:
    """One block at a time: aged first, then fresh, instance order.

    A wake executes iff the block still has execution slots, its
    text is cached or a distinct-compile slot remains, and the
    combined ceiling covers compile (if any) + one eval tick.
    Otherwise it carries, labelled, at zero ticks, and later wakes
    behind it are still considered (no head-of-line blocking).
    """

    def __init__(self, heavy=()):
        self.cache = set()
        self.compiles = 0
        self.heavy = set(heavy)
        self.cost = {label: _compile_cost(label, label in self.heavy)
                     for label in TEXTS}
        self.queue = []          # (label, instance, due_block, aged)
        self.done = []           # (label, instance, due, done_block)
        self.block = 0
        self._seq = 0
        self._labels = {}

    def submit(self, labels, due_block=None):
        due = self.block if due_block is None else due_block
        for label in labels:
            self.queue.append((label, f"{label}{self._seq}", due, False))
            self._seq += 1

    def run_block(self):
        meter_used = 0
        executed, carried = [], []
        distinct_compiled = set()
        # Aged wakes first (stable), then fresh; instance order kept.
        ordered = sorted(self.queue, key=lambda w: 0 if w[3] else 1)
        self.queue = []
        for label, inst, due, aged in ordered:
            if due > self.block:
                carried.append((label, inst, due, aged))
                continue
            compile_cost = (0 if label in self.cache
                            or label in distinct_compiled
                            else self.cost[label])
            if len(executed) >= K_PER_BLOCK:
                carried.append((label, inst, due, True))
                self._label(inst, "EXECUTION_CAP")
                continue
            if (label not in self.cache
                    and label not in distinct_compiled
                    and len(distinct_compiled) >= DISTINCT_CAP):
                carried.append((label, inst, due, True))
                self._label(inst, "DISTINCT_TEXT_CAP")
                continue
            if meter_used + compile_cost + 1 > CEILING:
                carried.append((label, inst, due, True))
                self._label(inst, "CEILING")
                continue
            if label not in self.cache and label not in distinct_compiled:
                distinct_compiled.add(label)
                self.compiles += 1
            meter_used += compile_cost + 1
            executed.append((label, inst))
            self.done.append((label, inst, due, self.block))
        for label in distinct_compiled:
            self.cache.add(label)
        # Carried wakes keep their relative order, aged priority next.
        self.queue = carried
        result = {
            "block": self.block,
            "executed": [e for e in executed if e],
            "carried": [(c[0], c[1]) for c in carried if c[2] <= self.block],
            "meter_used": meter_used,
            "compiles_total": self.compiles,
            "labels": dict(self._labels),
        }
        self._labels = {}
        self.block += 1
        return result

    def _label(self, inst, code):
        self._labels[inst] = code

    def run_until_clear(self, max_blocks=100):
        results = []
        while self.queue and len(results) < max_blocks:
            results.append(self.run_block())
        return results


CASE = "ABCDEFABCDEFABC"     # A3 B3 C3 D2 E2 F2 = 15


def test_six_texts_fifteen_wakes_cold_and_warm():
    for label in LABELS:
        screen_rule(TEXTS[label])       # ordinary admitted texts
    cold = CapacityScheduler()
    cold.submit(CASE)
    r = cold.run_block()
    assert len(r["executed"]) == 15 and r["carried"] == []
    assert r["compiles_total"] == 6
    emit(f"CAPACITY case cold executed=15/15 carried=0 compiles=6 "
         f"meter={r['meter_used']}/{CEILING}")
    # Warm: same case again next block, cache serves every text.
    cold.submit(CASE)
    r2 = cold.run_block()
    assert len(r2["executed"]) == 15 and r2["carried"] == []
    assert r2["compiles_total"] == 6
    assert r2["meter_used"] == 15       # one eval tick per wake only
    emit(f"CAPACITY case warm executed=15/15 carried=0 compiles=6 "
         f"meter={r2['meter_used']}/{CEILING}")
    # Reversed instance order, fresh scheduler: identical outcome.
    rev = CapacityScheduler()
    rev.submit(CASE[::-1])
    rr = rev.run_block()
    assert len(rr["executed"]) == 15 and rr["carried"] == []
    assert rr["meter_used"] == r["meter_used"]
    emit("CAPACITY case reversed executed=15/15 carried=0 "
         f"meter={rr['meter_used']} identical")


def test_timing_only_totals_fixed_delay_clears():
    # Same per-text totals (A3 B3 C3 D2 E2 F2), three timings.
    # (i) Burst: all 15 due block 0 (the case) -> max delay 0.
    burst = CapacityScheduler()
    burst.submit(CASE)
    burst.run_until_clear()
    assert max(d - due for _, _, due, d in burst.done) == 0
    # (ii) Spread: 5 due per block over 3 blocks -> max delay 0.
    spread = CapacityScheduler()
    for b in range(3):
        spread.submit(CASE[b * 5:(b + 1) * 5], due_block=b)
    spread.run_until_clear()
    assert len(spread.done) == 15
    assert max(d - due for _, _, due, d in spread.done) == 0
    # (iii) Monthly repeat: the same 15 every block for 12 blocks.
    monthly = CapacityScheduler()
    on_time = 0
    for b in range(12):
        monthly.submit(CASE, due_block=b)
        r = monthly.run_block()
        on_time += len(r["executed"])
        assert r["carried"] == []
    assert on_time == 180 and monthly.compiles == 6
    emit("CAPACITY timing burst max_delay=0 spread max_delay=0 "
         "monthly 12x15=180/180 on-time compiles=6 total")


def test_seventh_text_and_dominance_carry_clears():
    # Seventh distinct text G joins the case in one block: the six
    # case texts compile, G's wakes carry labelled, nothing behind
    # them blocks; next block G compiles first (aged priority) and
    # the carry clears even with a fresh copy of the case arriving.
    s = CapacityScheduler()
    s.submit(CASE + "GGG")
    r = s.run_block()
    assert len(r["executed"]) == 15
    assert [c[0] for c in r["carried"]] == ["G", "G", "G"]
    assert set(r["labels"].values()) == {"DISTINCT_TEXT_CAP"}
    s.submit(CASE)
    r2 = s.run_block()
    assert len(r2["executed"]) == 18 and r2["carried"] == []
    assert [e[0] for e in r2["executed"][:3]] == ["G", "G", "G"]
    emit("CAPACITY seventh-text block1 executed=15 carried=3xG "
         "DISTINCT_TEXT_CAP; block2 executed=18/18 aged-first clear")
    # Dominance: A submits 64 first, then the case. Block 1 is all
    # A; the case carries. A resubmits 64 fresh in block 2, but aged
    # wakes go first, so the case clears in block 2 regardless.
    d = CapacityScheduler()
    d.submit("A" * 64 + CASE)
    r = d.run_block()
    assert len(r["executed"]) == 64
    assert all(e[0] == "A" for e in r["executed"])
    assert len(r["carried"]) == 15
    assert set(r["labels"].values()) == {"EXECUTION_CAP"}
    d.submit("A" * 64)
    r2 = d.run_block()
    assert len(r2["executed"]) == 64
    assert "".join(e[0] for e in r2["executed"][:15]) == CASE
    case_done = [x for x in d.done
                 if x[2] == 0 and int(x[1][1:]) >= 64]
    assert len(case_done) == 15 and all(x[3] == 1 for x in case_done)
    emit("CAPACITY dominance block1 A=64 case carried=15 "
         "EXECUTION_CAP; block2 aged case first 15/15 clear "
         "despite 64 fresh A")


def test_scale_at_and_above_execution_cap():
    # Exactly K wakes over six texts: all in one block.
    labels64 = (CASE * 5)[:64]
    s = CapacityScheduler()
    s.submit(labels64)
    r = s.run_block()
    assert len(r["executed"]) == 64 and r["carried"] == []
    # K+1: 64 + 1 carried, clears next block.
    s2 = CapacityScheduler()
    s2.submit(labels64 + "F")
    r = s2.run_block()
    assert len(r["executed"]) == 64 and len(r["carried"]) == 1
    r2 = s2.run_block()
    assert len(r2["executed"]) == 1 and r2["carried"] == []
    # 1,000 due over six texts: ceil(1000/64) = 16 blocks, last 40,
    # compiles stay 6 (cache), delay bounded and clearing.
    s3 = CapacityScheduler()
    s3.submit((CASE * 67)[:1000])
    blocks = s3.run_until_clear()
    assert len(blocks) == 16
    assert len(blocks[-1]["executed"]) == 40
    assert s3.compiles == 6 and len(s3.done) == 1000
    assert max(d - due for _, _, due, d in s3.done) == 15
    emit("CAPACITY scale K=64 all-in-one; K+1 carry=1 clears next; "
         "1000 due 16 blocks last=40 compiles=6 max_delay=15")


def test_sustained_overload_persists_and_ceiling_binds():
    # Honest persistence: arrivals above service capacity grow the
    # backlog linearly; no bound here creates capacity. 70 due per
    # block for 10 blocks at K=64 -> backlog 6,12,...,60.
    s = CapacityScheduler()
    backlogs = []
    for b in range(10):
        s.submit((CASE * 5)[:70], due_block=b)
        r = s.run_block()
        assert len(r["executed"]) == 64
        backlogs.append(len(r["carried"]))
    assert backlogs == [6 * (b + 1) for b in range(10)]
    emit(f"CAPACITY overload 70/block backlog={backlogs} "
         "persists above capacity, stated")
    # Combined ceiling binds before K when texts are build-heavy:
    # six heavy texts (choice_and k=9) -- measured compile cost
    # each; the case's wakes execute until the ceiling, the rest
    # carry labelled CEILING and clear next block from cache.
    h = CapacityScheduler(heavy=LABELS)
    cost = h.cost["A"]
    h.submit(CASE)
    r = h.run_block()
    assert r["meter_used"] <= CEILING
    assert set(r["labels"].values()) == {"CEILING"}
    carried = len(r["carried"])
    assert carried > 0
    r2 = h.run_block()
    assert r2["carried"] == []
    assert len(r["executed"]) + len(r2["executed"]) == 15
    emit(f"CAPACITY heavy compile_cost={cost} block1 "
         f"executed={len(r['executed'])} carried={carried} CEILING "
         f"meter={r['meter_used']}/{CEILING}; block2 clear "
         f"executed={len(r2['executed'])}")


def test_fresh_rerun_deterministic():
    def run():
        s = CapacityScheduler()
        s.submit(CASE + "GGG")
        out = []
        for _ in range(3):
            r = s.run_block()
            out.append((r["executed"], r["carried"], r["meter_used"]))
            s.submit(CASE)
        digest = hashlib.sha256(repr(out).encode()).hexdigest()
        return digest, s.compiles
    d1, c1 = run()
    d2, c2 = run()
    assert d1 == d2 and c1 == c2 == 7
    emit(f"CAPACITY fresh-rerun deterministic digest={d1[:16]} "
         f"compiles={c1}")


# ------------------------------------------------------- long horizon
# Edited case (SuperSourApple, same comment): two schedules, both
# 1,296,000 wakes over 86,400 blocks (30 days at 30 s/block),
# 216,000 per text, exactly 15 due per block, ending pending
# 86,401 vs 0 under a five-text clock limit that attempts the 16
# oldest due wakes once per block. Cycling order grows pending
# 7 after 6 blocks, 2,881 after 2,880, 86,401 after 86,400;
# 14/block holds pending at 2; a paired schedule ends at 0.
# Below is the same pair of schedules (own construction, same
# totals) run through this lane's scheduler. This is a
# deterministic simulation of the lane's stated bounds
# (K=64, distinct-cap 6 + cache, ceiling 8,000), not a node run:
# 86,400 real node blocks are not claimed.
def _cycling_block(b, n=15):
    return "".join(LABELS[(b + i) % 6] for i in range(n))


def _paired_block(b):
    base = [0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 0, 1, 2]
    return "".join(LABELS[(x + b) % 6] for x in base)


def _run_schedule(block_fn, blocks, checkpoints):
    s = CapacityScheduler()
    pending = {}
    max_meter = 0
    for b in range(blocks):
        s.submit(block_fn(b), due_block=b)
        r = s.run_block()
        max_meter = max(max_meter, r["meter_used"])
        if b + 1 in checkpoints:
            pending[b + 1] = len(r["carried"])
    from collections import Counter
    totals = Counter(label for label, _, _, _ in s.done)
    return s, pending, totals, max_meter


def test_long_horizon_cycling_vs_paired():
    checkpoints = {6, 2_880, 86_400}
    for name, fn in (("cycling", _cycling_block),
                     ("paired", _paired_block)):
        s, pending, totals, max_meter = _run_schedule(
            fn, 86_400, checkpoints)
        assert pending == {6: 0, 2_880: 0, 86_400: 0}, (name, pending)
        assert len(s.done) == 1_296_000
        assert all(totals[label] == 216_000 for label in LABELS)
        assert s.compiles == 6
        emit(f"CAPACITY horizon {name} 15/block pending@6=0 "
             f"@2880=0 @86400=0 done=1296000 per-text=216000 "
             f"compiles=6 max_meter={max_meter}/{CEILING}")
    # 14/block cycling, same checkpoints to 2,880 blocks.
    s, pending, totals, max_meter = _run_schedule(
        lambda b: _cycling_block(b, 14), 2_880, {6, 2_880})
    assert pending == {6: 0, 2_880: 0}
    assert len(s.done) == 14 * 2_880
    emit(f"CAPACITY horizon cycling 14/block pending@6=0 @2880=0 "
         f"done={len(s.done)} compiles={s.compiles} "
         f"max_meter={max_meter}/{CEILING}")
    # Fixed-seed shuffle of each block's 15, 2,880 blocks.
    import random
    rng = random.Random(20261216)

    def shuffled(b):
        labels = list(_cycling_block(b))
        rng.shuffle(labels)
        return "".join(labels)

    s, pending, totals, max_meter = _run_schedule(
        shuffled, 2_880, {6, 2_880})
    assert pending == {6: 0, 2_880: 0}
    assert len(s.done) == 15 * 2_880
    assert all(totals[label] == 7_200 for label in LABELS)
    emit(f"CAPACITY horizon shuffle seed=20261216 15/block "
         f"pending@6=0 @2880=0 done={len(s.done)} "
         f"per-text=7200 compiles={s.compiles} "
         f"max_meter={max_meter}/{CEILING}")
