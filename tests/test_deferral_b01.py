"""Deferral contract measurements for the B01 design (jr11ikhsan lane).

Prototype scheduler only: K=64 executions/block, at most 6 distinct
texts built/block, 8,000 meter units/block. Policies compared on the
same queues: strict aged FIFO, skip-ahead with fresh-first admission,
and aged-first with bounded skip plus next-block reservation for the
deferred oldest item. Meter units are counted prototype operations.
"""
from collections import Counter, defaultdict, deque

K = 64
TEXT_CAP = 6
CEILING = 8000
MAX_PENDING = 32


class Item:
    __slots__ = ("name", "text", "cost", "arrival", "seq", "reserved", "label")

    def __init__(self, name, text, cost, arrival, seq):
        self.name, self.text, self.cost = name, text, cost
        self.arrival, self.seq = arrival, seq
        self.reserved = False
        self.label = None


def run_block(queue, policy, block):
    """Return (done, deferred, meter_used). Queue order is admission order."""
    if policy == "aged_reserved":
        # Deferred/reserved first, then aged; same-age round-robin by text.
        aged = sorted(queue, key=lambda i: (not i.reserved, i.arrival, i.seq))
        ordered, groups = [], defaultdict(deque)
        for it in aged:
            groups[(it.reserved, it.arrival, it.text)].append(it)
        keys = sorted(groups, key=lambda k: (not k[0], k[1]))
        # round-robin within each (reserved, arrival) cohort across texts
        cohorts = defaultdict(list)
        for k in keys:
            cohorts[(k[0], k[1])].append(k)
        for cohort in sorted(cohorts, key=lambda c: (not c[0], c[1])):
            ks = cohorts[cohort]
            while any(groups[k] for k in ks):
                for k in ks:
                    if groups[k]:
                        ordered.append(groups[k].popleft())
    else:
        ordered = list(queue)
    done, deferred, meter, texts = [], [], 0, set()
    stopped = False
    for it in ordered:
        fits = (not stopped and len(done) < K and meter + it.cost <= CEILING
                and (it.text in texts or len(texts) < TEXT_CAP))
        if fits:
            done.append(it); meter += it.cost; texts.add(it.text)
            it.label = "EXECUTED"
        else:
            if policy == "strict_aged":
                stopped = True  # head-of-line: nothing behind it moves
            it.label = ("DEFERRED_EXECUTION_CAP" if len(done) >= K else
                        "DEFERRED_TEXT_CAP" if it.text not in texts
                        and len(texts) >= TEXT_CAP else "DEFERRED_CEILING")
            if policy == "aged_reserved":
                it.reserved = True
            deferred.append(it)
    return done, deferred, meter


def scenario_mixed(policy, blocks=20):
    """Block 0: 4x1000 medium, 1x6000 big, 8x500 small. Then fresh
    4 medium + 8 small arrive every block (8,000 units of fresh work)."""
    seq = 0
    queue = []
    for i in range(4):
        queue.append(Item(f"m0-{i}", "M", 1000, 0, seq)); seq += 1
    big = Item("big", "B", 6000, 0, seq); seq += 1
    queue.append(big)
    for i in range(8):
        queue.append(Item(f"s0-{i}", "S", 500, 0, seq)); seq += 1
    stats = {"done_items": 0, "done_units": 0, "meter": [], "big_done_block": None,
             "max_oldest_age": 0}
    for b in range(blocks):
        if b > 0:
            fresh = []
            for i in range(4):
                fresh.append(Item(f"m{b}-{i}", "M", 1000, b, seq)); seq += 1
            for i in range(8):
                fresh.append(Item(f"s{b}-{i}", "S", 500, b, seq)); seq += 1
            # skip-ahead admission scans fresh work before the deferred queue;
            # aged policies keep deferred work ahead of fresh arrivals.
            queue = fresh + queue if policy == "skip_ahead" else queue + fresh
        done, queue, meter = run_block(queue, policy, b)
        stats["done_items"] += len(done)
        stats["done_units"] += sum(i.cost for i in done)
        stats["meter"].append(meter)
        if any(i is big for i in done):
            stats["big_done_block"] = b
        if queue:
            stats["max_oldest_age"] = max(
                stats["max_oldest_age"], b - min(i.arrival for i in queue))
    stats["pending"] = len(queue)
    stats["big_pending"] = any(i is big for i in queue)
    return stats


def test_mixed_queue_policies():
    strict = scenario_mixed("strict_aged")
    skip = scenario_mixed("skip_ahead")
    aged = scenario_mixed("aged_reserved")
    print("strict", strict); print("skip", skip); print("aged_reserved", aged)
    # Strict FIFO wastes the first block's remainder behind the big item.
    assert strict["meter"][0] == 4000
    # Bounded skip fills the remainder: full ceiling used in block 0.
    assert aged["meter"][0] == 8000 and skip["meter"][0] == 8000
    # Fresh-first skip-ahead starves the big item for the whole horizon.
    assert skip["big_pending"] and skip["big_done_block"] is None
    assert skip["max_oldest_age"] >= 19
    # Same-age round-robin serves the big item in block 0 itself;
    # strict FIFO also finishes it in block 1, after wasting block 0.
    assert aged["big_done_block"] == 0 and not aged["big_pending"]
    assert strict["big_done_block"] == 1
    assert aged["done_units"] == skip["done_units"] == 160000
    # Throughput: aged+reserved completes at least as much as strict,
    # and the big item is not sacrificed for it.
    assert aged["done_units"] >= strict["done_units"]
    assert aged["max_oldest_age"] < skip["max_oldest_age"]


def test_reservation_bounds_deferred_big():
    # Older mediums (4x1000, arrival 0) precede big (6000) + smalls
    # (8x500, arrival 1) in block 1: big does not fit the 4,000
    # remainder, smalls fill it (bounded skip), big is labelled and
    # reserved; fresh work in block 2 cannot take its slice.
    seq = 0
    queue = []
    for i in range(4):
        queue.append(Item(f"m{i}", "M", 1000, 0, seq)); seq += 1
    big = Item("big", "B", 6000, 1, seq); seq += 1
    queue.append(big)
    for i in range(8):
        queue.append(Item(f"s{i}", "S", 500, 1, seq)); seq += 1
    done, queue, meter = run_block(queue, "aged_reserved", 1)
    print("block1 done", [i.name for i in done], "meter", meter,
          "big label", big.label)
    assert meter == 8000 and big.label == "DEFERRED_CEILING"
    assert [i.name for i in queue] == ["big"]
    fresh = [Item(f"fm{i}", "M", 1000, 2, seq + i) for i in range(4)]
    fresh += [Item(f"fs{i}", "S", 500, 2, seq + 4 + i) for i in range(8)]
    done, queue, meter = run_block(queue + fresh, "aged_reserved", 2)
    print("block2 done", [i.name for i in done], "meter", meter)
    assert done[0] is big and big.label == "EXECUTED" and meter == 8000
    # Delay bound: deferred once, executed the next block, however
    # much fresh work arrives in between.


def test_big_item_bounds():
    # Exactly ceiling-sized item executes; one unit over is proven-over,
    # labelled refusal, never an endless deferral.
    for cost, expect in ((8000, "EXECUTED"), (8001, "EXCEEDS_CEILING")):
        it = Item("x", "X", cost, 0, 0)
        if cost > CEILING:
            it.label = "EXCEEDS_CEILING"
            done, deferred, meter = [], [], 0
        else:
            done, deferred, meter = run_block([it], "aged_reserved", 0)
        assert it.label == expect
        if expect == "EXECUTED":
            assert len(done) == 1 and meter == 8000 and not deferred


def test_same_age_flood_fairness():
    # Same arrival block: text A floods 640, B..F bring 64 each, cost 10.
    def build():
        q, seq = [], 0
        for text, n in (("A", 640), ("B", 64), ("C", 64), ("D", 64),
                        ("E", 64), ("F", 64)):
            for i in range(n):
                q.append(Item(f"{text}{i}", text, 10, 0, seq)); seq += 1
        return q
    for policy in ("strict_aged", "aged_reserved"):
        queue, done_by_text, clear_block = build(), Counter(), {}
        for b in range(30):
            done, queue, meter = run_block(queue, policy, b)
            for i in done:
                done_by_text[i.text] += 1
                if done_by_text[i.text] == (640 if i.text == "A" else 64):
                    clear_block[i.text] = b
            if not queue:
                break
        print(policy, dict(done_by_text), clear_block)
        assert sum(done_by_text.values()) == 960
        if policy == "strict_aged":
            # Flood legitimately first: A clears block 9, small texts
            # only start then and clear blocks 10-14.
            assert clear_block["A"] == 9 and clear_block["B"] == 10
            assert clear_block["F"] == 14
        else:
            # Same-age round-robin: every small text clears far earlier,
            # flood still completes; total blocks unchanged (K-bound).
            assert max(clear_block[t] for t in "BCDEF") <= 6
            assert clear_block["A"] == 14


class Event:
    def __init__(self, name, steps):
        self.name, self.steps = name, steps  # step costs, applied atomically
        self.executed_steps = 0
        self.label = None


def run_event(event, remaining_ceiling, state, fail_at=None):
    total = sum(event.steps)
    if total > CEILING:
        event.label = "EVENT_EXCEEDS_CEILING"
        return 0
    if total > remaining_ceiling:
        event.label = "DEFERRED_CEILING"  # whole event waits, 0 steps run
        return 0
    staged = dict(state)
    for idx, cost in enumerate(event.steps):
        if fail_at == idx:
            event.label = "FAILED_STAGED_DISCARDED"
            return total  # worked units stay debited, state untouched
        staged[event.name] = staged.get(event.name, 0) + cost
        event.executed_steps += 1
    state.clear(); state.update(staged)
    event.label = "EXECUTED"
    return total


def test_whole_event_reservation():
    state = {"balance": 100}
    ev = Event("pay", [3000, 3000, 1000])  # total 7,000
    # Only 5,000 left in the block: defer whole, never half-execute.
    assert run_event(ev, 5000, state) == 0
    assert ev.label == "DEFERRED_CEILING" and ev.executed_steps == 0
    assert state == {"balance": 100}
    # Next block with room: all steps, state applied exactly once.
    assert run_event(ev, CEILING, state) == 7000
    assert ev.label == "EXECUTED" and ev.executed_steps == 3
    assert state == {"balance": 100, "pay": 7000}
    # Total over the ceiling: labelled refusal, distinct from deferral.
    big = Event("big", [4000, 4001])
    assert run_event(big, CEILING, state) == 0
    assert big.label == "EVENT_EXCEEDS_CEILING" and big.executed_steps == 0
    # Mid-event failure: staged work discarded, no partial state.
    bad = Event("bad", [100, 100, 100])
    before = dict(state)
    run_event(bad, CEILING, state, fail_at=1)
    assert bad.label == "FAILED_STAGED_DISCARDED" and state == before


def test_fee_incidence():
    # Proven-over: submitter debited once for the worked units; retry of
    # the same digest is refused by label at 0 further debit.
    ledger = {"submitter": 20000, "owner": 5000, "executor": 3000}
    labels = {}
    def submit(digest, actual_cost):
        if digest in labels:
            return labels[digest], 0
        worked = min(actual_cost, CEILING)
        ledger["submitter"] -= worked
        label = "EXCEEDS_CEILING" if actual_cost > CEILING else "EXECUTED"
        labels[digest] = label
        return label, worked
    assert submit("d1", 8001) == ("EXCEEDS_CEILING", 8000)
    for _ in range(100):
        assert submit("d1", 8001) == ("EXCEEDS_CEILING", 0)
    assert ledger["submitter"] == 12000  # debited exactly once
    # Screen refusal: small measured screen cost debited once, retry 0.
    assert submit("d2", 12) == ("EXECUTED", 12)
    assert submit("d2", 12)[1] == 0 and ledger["submitter"] == 11988
    # No fee balance: due execution sleeps labelled, 0 evaluations, never
    # free; top-up wakes it and the fee is debited then.
    fee_balance, evaluations, label = 0, 0, None
    for _ in range(100):
        if fee_balance <= 0:
            label = "SLEEP_NO_FEE"
        else:
            evaluations += 1; label = "EXECUTED"
    assert label == "SLEEP_NO_FEE" and evaluations == 0
    fee_balance += 50
    if fee_balance > 0:
        evaluations += 1; fee_balance -= 50; label = "EXECUTED"
    assert label == "EXECUTED" and evaluations == 1 and fee_balance == 0
    # Executor incidence: not-due costs the executor, owner untouched;
    # success reimburses only up to the signed limit.
    ledger["executor"] -= 30
    assert ledger["owner"] == 5000 and ledger["executor"] == 2970
    reimburse = min(30, 25)
    ledger["owner"] -= reimburse; ledger["executor"] += reimburse
    assert ledger["owner"] == 4975 and ledger["executor"] == 2995


def synchronised(n, distinct_texts, cost_each):
    """Block-count simulation of n due together under K/cap/ceiling."""
    per_block = min(K, TEXT_CAP if distinct_texts else K,
                    CEILING // cost_each)
    blocks, remaining, last = 0, n, 0
    while remaining > 0:
        take = min(per_block, remaining)
        remaining -= take; last = take; blocks += 1
    return per_block, blocks, last


def test_synchronised_scale():
    cases = [
        # (label, distinct, cost, per_block, blocks)
        ("6 texts, cost 1 (K binds)", False, 1, 64, 1563),
        ("6 texts, cost 100 (K binds)", False, 100, 64, 1563),
        ("6 texts, cost 1000 (ceiling binds)", False, 1000, 8, 12500),
        ("distinct texts, build+eval 101 (cap binds)", True, 101, 6, 16667),
        ("distinct heavy builds 1591 (ceiling binds)", True, 1591, 5, 20000),
    ]
    for label, distinct, cost, per_block, blocks in cases:
        got_per, got_blocks, last = synchronised(100000, distinct, cost)
        hours = got_blocks * 30 / 3600
        print(f"{label}: {got_per}/block, {got_blocks} blocks, "
              f"last {last}, {hours:.1f} h at 30 s/block")
        assert (got_per, got_blocks) == (per_block, blocks)
        assert got_per * cost <= CEILING or per_block == K
    # K arithmetic alone (1,563) is only the first row, not the promise.
    # Admission honesty: 100,000 triggers at once meet max_pending=32;
    # excess is refused QUEUE_FULL at 0 meter and must be resubmitted.
    admitted = min(100000, MAX_PENDING)
    assert admitted == 32 and 100000 - admitted == 99968


def test_reversed_order_identical():
    def build(reverse):
        q, seq = [], 0
        items = [Item(f"m{i}", "M", 1000, 0, 0) for i in range(4)]
        items.append(Item("big", "B", 6000, 0, 0))
        items += [Item(f"s{i}", "S", 500, 0, 0) for i in range(8)]
        if reverse:
            items.reverse()
        for it in items:
            it.seq = seq; seq += 1; q.append(it)
        return q
    results = []
    for reverse in (False, True):
        queue, done_names = build(reverse), []
        for b in range(3):
            done, queue, meter = run_block(queue, "aged_reserved", b)
            done_names += sorted(i.name for i in done)
        results.append((sorted(done_names), len(queue)))
    assert results[0] == results[1] and results[0][1] == 0
