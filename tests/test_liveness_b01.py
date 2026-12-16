"""B01 sustained liveness: adversarial arrival and text churn.

Closes the one open axis in the consolidated design: capacity was
measured for fixed totals and a fixed 15/block schedule, but not
for work that keeps arriving while older work is still pending,
with new rule texts churning past the distinct-text cap.

Scheduler measured here is the design's own, combined as posted:
K = 64 executions/block, at most 6 distinct texts compile/block
with a persistent text cache (cached texts are not blocked by the
compile cap), combined ceiling 8,000 meter units/block. Order:
aged cohorts before fresh arrivals, round-robin across texts
within one arrival cohort (the deferral lane's tiebreak), bounded
skip -- an item that cannot run this block carries labelled and
does not head-of-line block items behind it that can.

Units: one meter unit per execution step, 9 units to compile an
ordinary text (the capacity lane's measured cold meter: six
compiles + 15 steps = 69). Heavy items carry their stated cost.

Domain, stated plainly: deterministic simulation of the stated
constants in this prototype test file, not a node run and not
node code. No clock wake is claimed; an arrival is a submitted
execution. Constants are maintainer decisions. Cache growth
under churn is measured and reported, not hidden: this prototype
cache does not evict, so distinct texts seen = cache entries.

Definitions fixed before measuring:
- Conservation, every block: arrived == completed + pending.
- Starvation: an eligible item pending forever while later
  arrivals complete, or oldest pending age growing without bound
  at an arrival rate stated sustainable. Bounded skip overtakes
  (a cached fresh item passing an uncached aged item that the
  compile cap defers) are counted, not denied.
- A completion bound is claimed only where arrival rate a <
  service rate s, as ceil(backlog / (s - a)) drain blocks.
"""
from __future__ import annotations

import hashlib
from collections import Counter, defaultdict, deque

K = 64
DISTINCT_CAP = 6
CEILING = 8_000
COMPILE = 9
LABELS = "ABCDEF"

_CAPSYS = None


def emit(msg):
    print(msg, flush=True)


class Item:
    __slots__ = ("seq", "text", "arrival", "cost", "label")

    def __init__(self, seq, text, arrival, cost=1):
        self.seq, self.text, self.arrival, self.cost = seq, text, arrival, cost
        self.label = None


class Scheduler:
    def __init__(self):
        self.cache = set()
        self.compiles = 0
        self.queue = []
        self.block = 0
        self.seq = 0
        self.arrived = 0
        self.completed = 0
        self.max_pending = 0
        self.max_oldest_age = 0
        self.max_wait = 0
        self.max_meter = 0
        self.overtakes = 0
        self.carry_labels = Counter()
        self.per_text_done = Counter()
        self.last_done_block = {}
        self.max_service_gap = defaultdict(int)
        self.waits = []

    def submit(self, texts, cost=1):
        for text in texts:
            self.queue.append(Item(self.seq, text, self.block, cost))
            self.seq += 1
            self.arrived += 1

    def _ordered(self):
        # Aged cohorts first; round-robin across texts per cohort.
        cohorts = defaultdict(lambda: defaultdict(deque))
        for it in self.queue:
            cohorts[it.arrival][it.text].append(it)
        ordered = []
        for arrival in sorted(cohorts):
            groups = cohorts[arrival]
            while any(groups.values()):
                for text in sorted(groups):
                    if groups[text]:
                        ordered.append(groups[text].popleft())
        return ordered

    def run_block(self):
        ordered = self._ordered()
        self.queue = []
        done, carried = [], []
        meter = 0
        compiled = set()
        oldest_pending_arrival = min((i.arrival for i in ordered),
                                      default=None)
        for it in ordered:
            compile_cost = (0 if it.text in self.cache
                            or it.text in compiled else COMPILE)
            if len(done) >= K:
                it.label = "EXECUTION_CAP"
            elif (it.text not in self.cache and it.text not in compiled
                    and len(compiled) >= DISTINCT_CAP):
                it.label = "DISTINCT_TEXT_CAP"
            elif meter + compile_cost + it.cost > CEILING:
                it.label = "CEILING"
            else:
                it.label = None
                if compile_cost:
                    compiled.add(it.text)
                    self.compiles += 1
                meter += compile_cost + it.cost
                done.append(it)
                if (oldest_pending_arrival is not None
                        and it.arrival > oldest_pending_arrival):
                    self.overtakes += 1
                continue
            self.carry_labels[it.label] += 1
            carried.append(it)
        self.cache |= compiled
        self.queue = carried
        self.completed += len(done)
        self.max_meter = max(self.max_meter, meter)
        self.max_pending = max(self.max_pending, len(carried))
        if carried:
            oldest_age = self.block - min(i.arrival for i in carried)
            self.max_oldest_age = max(self.max_oldest_age, oldest_age)
        for it in done:
            wait = self.block - it.arrival
            self.waits.append(wait)
            self.max_wait = max(self.max_wait, wait)
            self.per_text_done[it.text] += 1
            prev = self.last_done_block.get(it.text)
            if prev is not None:
                gap = self.block - prev
                if gap > self.max_service_gap[it.text]:
                    self.max_service_gap[it.text] = gap
            self.last_done_block[it.text] = self.block
        assert self.arrived == self.completed + len(self.queue), (
            self.arrived, self.completed, len(self.queue))
        result = {"block": self.block, "executed": len(done),
                  "pending": len(carried), "meter": meter}
        self.block += 1
        return result

    def digest(self):
        state = (self.arrived, self.completed, len(self.queue),
                 self.compiles, self.max_pending, self.max_wait,
                 sorted(self.per_text_done.items()))
        return hashlib.sha256(repr(state).encode()).hexdigest()[:16]


def _six_text_arrivals(n, block):
    return [LABELS[(block + i) % 6] for i in range(n)]


def test_sustainable_six_texts_10000_blocks():
    # 63 arrivals/block (odd, one below K) for 10,000 blocks.
    s = Scheduler()
    for b in range(10_000):
        s.submit(_six_text_arrivals(63, b))
        r = s.run_block()
        assert r["pending"] == 0 and r["executed"] == 63
    assert s.completed == 630_000 and s.compiles == 6
    assert s.max_wait == 0 and s.max_oldest_age == 0
    assert s.max_service_gap and max(s.max_service_gap.values()) == 1
    per_text = [s.per_text_done[t] for t in LABELS]
    assert max(per_text) - min(per_text) <= 10_000 // 6 + 63
    emit(f"LIVENESS sustainable 63/block x10000 done={s.completed} "
         f"pending=0 max_wait=0 compiles=6 max_meter={s.max_meter} "
         f"per-text min={min(per_text)} max={max(per_text)} "
         f"max_service_gap=1 digest={s.digest()}")
    # Exactly at capacity: 64/block, pending still 0 every block.
    s = Scheduler()
    for b in range(1_000):
        s.submit(_six_text_arrivals(64, b))
        assert s.run_block()["pending"] == 0
    assert s.completed == 64_000 and s.max_wait == 0
    emit("LIVENESS at-capacity 64/block x1000 done=64000 pending=0 "
         "max_wait=0")
    # One above capacity: backlog grows exactly 1/block, oldest
    # age grows with it -- not sustainable, stated, no bound.
    s = Scheduler()
    for b in range(1_000):
        s.submit(_six_text_arrivals(65, b))
        s.run_block()
    assert len(s.queue) == 1_000
    emit(f"LIVENESS above-capacity 65/block x1000 pending=1000 "
         f"max_oldest_age={s.max_oldest_age} grows unbounded, stated")


def test_churn_past_distinct_cap_honest_work_unaffected():
    # Honest: 15/block over six cached texts. Churn: 12 brand-new
    # texts/block, one item each -- twice the compile cap.
    s = Scheduler()
    s.submit(list(LABELS))
    s.run_block()                       # warm the honest cache
    honest_done0 = s.completed
    blocks = 1_000
    for b in range(blocks):
        s.submit(_six_text_arrivals(15, b))
        s.submit([f"churn-{b}-{i}" for i in range(12)])
        s.run_block()
    honest_done = sum(s.per_text_done[t] for t in LABELS) - 6
    assert honest_done == 15 * blocks   # every honest item, on time
    assert max(s.max_service_gap[t] for t in LABELS) == 1
    # Churn compiles at the cap: 6/block, backlog +6/block.
    churn_done = s.completed - honest_done0 - honest_done
    assert churn_done == 6 * blocks
    assert len(s.queue) == 6 * blocks
    assert s.carry_labels["DISTINCT_TEXT_CAP"] > 0
    emit(f"LIVENESS churn 12-new-texts/block x{blocks} honest "
         f"done={honest_done}/{15 * blocks} max_service_gap=1 "
         f"churn_done={churn_done} churn_pending={len(s.queue)} "
         f"oldest_age={s.max_oldest_age} overtakes={s.overtakes} "
         f"cache_entries={len(s.cache)} (no eviction in prototype)")
    # Churn exactly at the compile cap is sustainable: 6 new
    # texts/block all compile and execute, pending 0.
    s = Scheduler()
    for b in range(1_000):
        s.submit([f"new-{b}-{i}" for i in range(6)])
        assert s.run_block()["pending"] == 0
    assert s.completed == 6_000 and len(s.cache) == 6_000
    emit("LIVENESS churn-at-cap 6-new-texts/block x1000 done=6000 "
         "pending=0 cache_entries=6000")


def test_burst_then_drain_completion_bound():
    # Burst 6,400 over six texts, then sustained 32/block.
    # Backlog after block 0: 6,336. Drain bound with a=32, s=64:
    # ceil(6336/32) = 198 further blocks.
    s = Scheduler()
    s.submit(_six_text_arrivals(6_400, 0))
    s.run_block()
    assert len(s.queue) == 6_336
    clear_block = None
    for b in range(1, 400):
        s.submit(_six_text_arrivals(32, b))
        r = s.run_block()
        if r["pending"] == 0:
            clear_block = b
            break
    assert clear_block is not None and clear_block <= 198
    emit(f"LIVENESS burst 6400 then 32/block backlog=6336 "
         f"cleared_block={clear_block} bound=198 max_wait={s.max_wait}")


def test_old_big_vs_fresh_small_no_starvation():
    # Block 0: eight fresh smalls (500 each) admitted before one
    # big item (6,000). Ceiling fits smalls + not big. From block 1
    # fresh smalls keep arriving; aged priority must serve the big
    # item in block 1, not let fresh work starve it.
    s = Scheduler()
    s.submit(list("ABCDEFGH"), cost=500)
    s.submit(["Z"], cost=6_000)
    s.run_block()
    assert s.per_text_done["Z"] == 0
    for b in range(1, 6):
        s.submit(list("ABCDEFGH"), cost=500)
        s.run_block()
        if b == 1:
            assert s.per_text_done["Z"] == 1
    assert s.max_wait >= 1
    emit("LIVENESS old-big 6000 vs fresh-smalls 8x500/block "
         "big_done_block=1 wait=1 no starvation")
    # Reversed admission order, fresh scheduler: big first fits
    # block 0, smalls carry labelled and clear after.
    s = Scheduler()
    s.submit(["Z"], cost=6_000)
    s.submit(list("ABCDEFGH"), cost=500)
    s.run_block()
    # Round-robin cohort order is text-sorted, so admission order
    # does not change the outcome: big still waits one block.
    assert s.per_text_done["Z"] == 0
    s.run_block()
    assert s.per_text_done["Z"] == 1
    for _ in range(3):
        s.run_block()
    assert len(s.queue) == 0 and s.completed == 9
    emit("LIVENESS old-big reversed big_done_block=1 all 9 clear")


def test_overload_7_12_70_two_interpretations():
    # Interpretation 1: arrivals over the same six texts.
    for rate, blocks in ((7, 1_000), (12, 1_000), (70, 1_000)):
        s = Scheduler()
        for b in range(blocks):
            s.submit(_six_text_arrivals(rate, b))
            s.run_block()
        expected_pending = max(0, rate - K) * blocks
        assert len(s.queue) == expected_pending, (rate, len(s.queue))
        emit(f"LIVENESS overload six-texts {rate}/block x{blocks} "
             f"done={s.completed} pending={len(s.queue)} "
             f"max_oldest_age={s.max_oldest_age}")
    # Interpretation 2: every arrival is a brand-new text, so the
    # compile cap (6/block) binds long before K.
    for rate, blocks in ((7, 500), (12, 500), (70, 100)):
        s = Scheduler()
        for b in range(blocks):
            s.submit([f"t{b}-{i}" for i in range(rate)])
            s.run_block()
        assert s.completed == DISTINCT_CAP * blocks
        assert len(s.queue) == (rate - DISTINCT_CAP) * blocks
        emit(f"LIVENESS overload new-texts {rate}/block x{blocks} "
             f"done={s.completed} pending={len(s.queue)} "
             f"oldest_age={s.max_oldest_age} "
             f"carry={dict(s.carry_labels)}")


def test_reversal_and_fresh_rerun_deterministic():
    def run(reverse):
        s = Scheduler()
        for b in range(500):
            arrivals = _six_text_arrivals(63, b)
            if reverse:
                arrivals = arrivals[::-1]
            s.submit(arrivals)
            s.run_block()
        return s
    a, b = run(False), run(True)
    assert a.completed == b.completed == 63 * 500
    assert a.digest() == b.digest()
    c = run(False)
    assert c.digest() == a.digest()
    emit(f"LIVENESS reversal+rerun digest={a.digest()} identical "
         f"done={a.completed}")
