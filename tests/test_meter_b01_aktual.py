"""B01 actual-work meter: the bound is metered evaluation, not declaration.

Design-first prototype in this test file only, extending the posted
revision + supplement + lifecycle + exact-budget + build-cost lane on
main 569b09d (branch lane-meter-b01-20261213 on top of d6fc4d9). Nothing
here is node code and nothing is claimed to run on main today.

The previous lane bounded expensive builds by a counted-unit figure
declared from input size. That declaration is sender-supplied and does
not bind engine work: a build can declare 1 unit and still cost the
engine far more. This lane therefore meters the work itself:

1. The evaluator ticks a meter for every clause node it actually
   visits while evaluating a payment payload (checks and the staged
   payment). The sender's declared cost is stored for reporting and
   never read by admission, ordering or debit -- declared 0, negative
   or huge changes nothing, in either direction.
2. One consensus ceiling of meter units per block, shared across all
   owners. Debit happens during evaluation: when the ceiling is spent
   mid-evaluation the evaluation aborts deterministically, the staged
   payment state is discarded (zero partial state published), the item
   is labelled retryable, and the ticks already spent stay debited --
   that work really happened, and the per-block total is still flat.
3. A single payload whose actual work exceeds the whole ceiling aborts
   at exactly the ceiling; that first abort proves a lower bound, so
   retries carry the same EXCEEDS_CEILING label at zero meter instead
   of burning a block ceiling every retry.
4. Ordering is oldest first, then a parent-hash tiebreak -- never the
   declared cost, so lying small buys no rank and fresh churn cannot
   starve a deferred honest item.
"""
from __future__ import annotations

import hashlib
import json

import pytest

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


CEILING = 8_000          # consensus meter units per block, all owners
EXPENSIVE = 1_000        # actual meter steps of one expensive payload
PAY = 7                  # staged payment amount per published payload


def _hash(obj) -> str:
    blob = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(blob).hexdigest()


def tiebreak(parent_hash: str, item_id: str, period: int) -> str:
    """Order key among same-age items. The parent hash is not known when
    an item is created, so grinding a small id buys no rank."""
    return hashlib.sha256(
        f"{parent_hash}|{item_id}|{period}".encode()).hexdigest()


def payload_hash(payload) -> str:
    """Iterative payload digest (the block layer's hash in a real node);
    binds an id to exactly one payload without recursion."""
    h = hashlib.sha256()
    stack = [payload]
    while stack:
        node = stack.pop()
        if isinstance(node, tuple):
            h.update(b"(")
            stack.extend(reversed(node))
        else:
            h.update(repr(node).encode())
            h.update(b";")
    return h.hexdigest()


# ------------------------------------------------------------------ meter
class MeterAbort(Exception):
    """Ceiling spent mid-evaluation: abort, discard staged state."""


class InvalidPayload(Exception):
    """Payload is malformed/hostile: abort, discard staged state."""


class Meter:
    """Checked meter: the tick that would pass the ceiling raises before
    incrementing, so `used` never exceeds the ceiling and never wraps."""

    def __init__(self, ceiling=CEILING):
        self.ceiling = ceiling
        self.used = 0

    @property
    def remaining(self):
        return self.ceiling - self.used

    def tick(self, n=1):
        if n < 0 or self.used + n > self.ceiling:
            raise MeterAbort
        self.used += n


def evaluate(payload, meter: Meter, staged: dict) -> int:
    """Walk clause nodes iteratively, ticking the meter per node actually
    visited. Payments land in `staged` only; the caller publishes the
    staged state solely on complete evaluation. Returns steps executed.
    Clause forms: ("check", int), ("pay", account, amount),
    ("nest", subclause), ("all", (subclause, ...))."""
    steps = 0
    acc = 0
    stack = list(reversed(payload))
    while stack:
        clause = stack.pop()
        meter.tick()               # debit during evaluation, per step
        steps += 1
        if not isinstance(clause, tuple) or not clause:
            raise InvalidPayload
        kind = clause[0]
        if kind == "check":
            acc = (acc * 31 + int(clause[1])) & 0xFFFFFFFF
        elif kind == "pay":
            account, amount = clause[1], clause[2]
            if not isinstance(amount, int) or amount <= 0:
                raise InvalidPayload
            staged[account] = staged.get(account, 0) + amount
        elif kind == "nest":
            stack.append(clause[1])
        elif kind == "all":
            stack.extend(reversed(clause[1]))
        else:
            raise InvalidPayload
    return steps


def make_payload(actual_steps, account="payee", amount=PAY, pay_first=False):
    """Payload whose evaluation really visits `actual_steps` clause
    nodes: checks plus one staged payment."""
    checks = [("check", i) for i in range(actual_steps - 1)]
    pay = ("pay", account, amount)
    return tuple([pay] + checks) if pay_first else tuple(checks + [pay])


def make_nested(depth, account="payee", amount=PAY):
    """One clause nested `depth` deep with the payment at the bottom:
    actual work depth+1 steps, built and walked without recursion."""
    clause = ("pay", account, amount)
    for _ in range(depth):
        clause = ("nest", clause)
    return (clause,)


# ------------------------------------------------------------------ queue
class MeterQueue:
    """Metered admission for expensive payment payloads.

    `declared` is recorded but never consulted: admission, ordering and
    debit read only the meter. Evaluation runs against a staged copy of
    balances; abort (ceiling or invalid) discards it, so published state
    is never partial. Ticks spent before an abort stay debited.
    """

    def __init__(self, ceiling=CEILING):
        self.ceiling = ceiling
        self.pending = {}        # id -> {owner, declared, payload, age}
        self.published = {}      # id -> owner
        self.rejected = {}       # id -> terminal label (exceeds/invalid)
        self.balances = {}
        self.total_meter = 0

    def submit(self, build_id, owner, declared, payload):
        digest = payload_hash(payload)
        for book in (self.pending, self.published, self.rejected):
            if build_id in book:
                known = book[build_id]
                known_digest = (known["digest"] if isinstance(known, dict)
                                else known[1])
                if known_digest != digest:
                    return "ID_PAYLOAD_MISMATCH"
                if book is self.rejected:
                    return known[0]        # same label, zero meter
                return "DUPLICATE"
        self.pending[build_id] = {
            "owner": owner, "declared": declared, "payload": payload,
            "digest": digest, "age": 0, "proven_over": False,
        }
        return "QUEUED"

    def state_hash(self):
        return _hash({"published": self.published,
                      "balances": self.balances,
                      "pending": sorted(self.pending),
                      "rejected": sorted(self.rejected)})

    def process_block(self, parent_hash, period=0, pre_used=0):
        """One block. `pre_used` is meter already spent on other
        consensus work in the same block, debited first."""
        meter = Meter(self.ceiling)
        if pre_used:
            meter.tick(pre_used)
        order = sorted(
            self.pending,
            key=lambda bid: (-self.pending[bid]["age"],
                             tiebreak(parent_hash, bid, period)))
        verdicts, steps = {}, {}
        for bid in order:
            item = self.pending[bid]
            if item["proven_over"]:
                verdicts[bid] = "EXCEEDS_CEILING"
                steps[bid] = 0
                self.rejected[bid] = ("EXCEEDS_CEILING", item["digest"])
                del self.pending[bid]
                continue
            if meter.remaining == 0:
                verdicts[bid] = "DEFERRED_RETRYABLE"
                steps[bid] = 0           # not evaluated at all
                item["age"] += 1
                continue
            staged = dict(self.balances)
            start = meter.used
            try:
                steps[bid] = evaluate(item["payload"], meter, staged)
            except MeterAbort:
                steps[bid] = meter.used - start
                # Staged state discarded: zero partial publish. Ticks
                # already spent stay debited (the work happened).
                if steps[bid] == self.ceiling:
                    # Started with a full block and still unfinished:
                    # actual work provably exceeds the ceiling.
                    item["proven_over"] = True
                    verdicts[bid] = "EXCEEDS_CEILING"
                    self.rejected[bid] = ("EXCEEDS_CEILING", item["digest"])
                    del self.pending[bid]
                else:
                    verdicts[bid] = "DEFERRED_RETRYABLE"
                    item["age"] += 1
                continue
            except InvalidPayload:
                steps[bid] = meter.used - start
                verdicts[bid] = "INVALID_PAYLOAD"
                self.rejected[bid] = ("INVALID_PAYLOAD", item["digest"])
                del self.pending[bid]
                continue
            self.balances = staged       # publish only on completion
            self.published[bid] = (item["owner"], item["digest"])
            del self.pending[bid]
            verdicts[bid] = "PUBLISHED"
        self.total_meter += meter.used
        return {"verdicts": verdicts, "steps": steps,
                "meter_used": meter.used}


def _counts(verdicts):
    out = {}
    for v in verdicts.values():
        out[v] = out.get(v, 0) + 1
    return out


# ------------------------------------------------- 1. lying declarations
def test_lying_declaration_synchronised_flat():
    """Declared 1, actual 1,000: synchronised 18/100/1,000 payloads cost
    a flat ceiling in the first block, not a linear total."""
    payload = make_payload(EXPENSIVE)
    for n, drain_blocks in ((18, 3), (100, 13), (1000, 125)):
        q = MeterQueue()
        for i in range(n):
            assert q.submit(f"b{i}", "owner", 1, payload) == "QUEUED"
        first = q.process_block("parent-a", period=0)
        counts = _counts(first["verdicts"])
        assert first["meter_used"] == CEILING
        assert counts == {"PUBLISHED": 8, "DEFERRED_RETRYABLE": n - 8}
        # Deferred items were not evaluated at all: zero steps, and no
        # staged payment of theirs is visible.
        assert all(first["steps"][bid] == 0 for bid, v in
                   first["verdicts"].items() if v == "DEFERRED_RETRYABLE")
        assert q.balances == {"payee": 8 * PAY}
        # Drain: every later block also flat, everything lands once.
        blocks = 1
        while q.pending:
            r = q.process_block("parent-a", period=blocks)
            assert r["meter_used"] <= CEILING
            blocks += 1
        assert blocks == drain_blocks
        assert len(q.published) == n
        assert q.balances == {"payee": n * PAY}
        assert q.total_meter == n * EXPENSIVE
        emit(f"sync n={n} declared=1 actual={EXPENSIVE}: first block "
             f"meter={first['meter_used']} published=8 deferred={n - 8} "
             f"(unbounded would meter {n * EXPENSIVE}), drain "
             f"{blocks} blocks, total meter {q.total_meter}")


def test_declaration_ignored_both_directions():
    """Declared 0 / negative / huge / 2^64-1 changes nothing; a huge
    declaration with small actual work publishes at its actual cost."""
    payload = make_payload(EXPENSIVE)
    declared_cycle = [0, -5, 10**18, 2**64 - 1, 1, -1]
    outcomes = []
    for declared_of in (lambda i: 1,
                        lambda i: declared_cycle[i % len(declared_cycle)],
                        lambda i: 999_999):
        q = MeterQueue()
        for i in range(18):
            q.submit(f"b{i}", "owner", declared_of(i), payload)
        r = q.process_block("parent-a", period=0)
        outcomes.append((r["verdicts"], r["meter_used"], dict(q.balances),
                         q.state_hash()))
    assert outcomes[0] == outcomes[1] == outcomes[2]
    assert outcomes[0][1] == CEILING
    # Huge declaration, tiny actual work: metered at actual, publishes.
    q = MeterQueue()
    q.submit("small", "owner", 10**18, make_payload(10))
    r = q.process_block("parent-a", period=0)
    assert r["verdicts"] == {"small": "PUBLISHED"}
    assert r["meter_used"] == 10 and r["steps"]["small"] == 10
    emit("declared 0/-5/1e18/2^64-1/999999 vs actual 1000: identical "
         "verdicts/meter/balances/state; declared 1e18 actual 10 "
         "publishes metered 10")


# ------------------------------------------- 2. exact ceiling, abort waste
def test_exact_odd_and_mid_evaluation_abort():
    # Odd actual costs landing exactly on the ceiling. The three age one
    # block first (ceiling pre-spent by other consensus work), so they
    # outrank the fresh 1-step item deterministically.
    q = MeterQueue()
    for bid, actual in (("o1", 3333), ("o2", 3333), ("o3", 1334)):
        q.submit(bid, "owner", 1, make_payload(actual))
    r = q.process_block("parent-a", period=0, pre_used=CEILING)
    assert _counts(r["verdicts"]) == {"DEFERRED_RETRYABLE": 3}
    assert all(s == 0 for s in r["steps"].values())
    q.submit("one", "owner", 1, make_payload(1))
    r = q.process_block("parent-a", period=1)
    assert r["meter_used"] == CEILING
    assert _counts(r["verdicts"]) == {"PUBLISHED": 3,
                                      "DEFERRED_RETRYABLE": 1}
    assert r["verdicts"]["one"] == "DEFERRED_RETRYABLE"
    assert r["steps"]["one"] == 0
    assert q.balances == {"payee": 3 * PAY}
    r = q.process_block("parent-a", period=2)
    assert r["verdicts"] == {"one": "PUBLISHED"} and r["meter_used"] == 1

    # Mid-evaluation abort: payment staged first, then the ceiling runs
    # out. Staged payment is discarded; ticks spent stay debited.
    q = MeterQueue()
    payload = make_payload(6000, amount=11, pay_first=True)
    q.submit("big1", "owner", 1, payload)
    q.submit("big2", "owner", 1, payload)
    r = q.process_block("parent-a", period=0)
    assert r["meter_used"] == CEILING
    assert _counts(r["verdicts"]) == {"PUBLISHED": 1,
                                      "DEFERRED_RETRYABLE": 1}
    aborted = [b for b, v in r["verdicts"].items()
               if v == "DEFERRED_RETRYABLE"][0]
    assert r["steps"][aborted] == 2000        # 8000 - 6000, then abort
    assert q.balances == {"payee": 11}        # aborted payment invisible
    r = q.process_block("parent-a", period=1)
    assert r["verdicts"] == {aborted: "PUBLISHED"}
    assert r["meter_used"] == 6000
    assert q.balances == {"payee": 22}        # each paid exactly once
    emit("odd 3333+3333+1334=8000 exact, next 1 step deferred 0 steps; "
         "abort: 6000 publish + 2000 ticks then abort, staged pay "
         "discarded, retry publishes 6000 (total meter 14000 for 12000 "
         "steps of completed work -- abort waste stated, per-block "
         "total still flat 8000)")


def test_single_over_ceiling_and_replay():
    # Actual 8,001 declared 1: aborts at exactly the ceiling, labelled;
    # retries cost zero meter (proven lower bound), never publish.
    q = MeterQueue()
    over = make_payload(CEILING + 1, amount=13, pay_first=True)
    q.submit("over", "owner", 1, over)
    r = q.process_block("parent-a", period=0)
    assert r["verdicts"] == {"over": "EXCEEDS_CEILING"}
    assert r["meter_used"] == CEILING and r["steps"]["over"] == CEILING
    assert q.balances == {}                   # staged pay discarded
    for period in (1, 2):
        r = q.process_block("parent-a", period=period)
        assert r["meter_used"] == 0 and r["verdicts"] == {}
    assert q.submit("over", "owner", 1, over) == "EXCEEDS_CEILING"
    assert q.total_meter == CEILING
    # Exactly at the ceiling publishes, metered exactly.
    q.submit("exact", "owner", 1, make_payload(CEILING))
    r = q.process_block("parent-a", period=3)
    assert r["verdicts"] == {"exact": "PUBLISHED"}
    assert r["meter_used"] == CEILING
    assert q.balances == {"payee": PAY}
    # Replay of the published payload: duplicate, zero meter, no re-pay.
    assert q.submit("exact", "owner", 1,
                    make_payload(CEILING)) == "DUPLICATE"
    r = q.process_block("parent-a", period=4)
    assert r["meter_used"] == 0 and q.balances == {"payee": PAY}
    emit("actual 8001 declared 1: EXCEEDS_CEILING at meter 8000, "
         "retries/resubmit 0 meter, balances empty; actual 8000 "
         "publishes meter 8000; replay DUPLICATE 0 meter")


# ------------------------------------- 3. order, owners, split, starvation
def test_reversed_order_consensus_identical():
    """Same set, reversed arrival, same parent: identical verdicts,
    meter, balances and state hash -- the consensus determinism claim."""
    payload = make_payload(EXPENSIVE)
    results = []
    for ids in (range(100), reversed(range(100))):
        q = MeterQueue()
        for i in ids:
            q.submit(f"b{i}", f"owner{i % 7}", i, payload)
        r = q.process_block("parent-a", period=0)
        results.append((r["verdicts"], r["steps"], r["meter_used"],
                        dict(q.balances), q.state_hash()))
    assert results[0] == results[1]
    emit("100 payloads reversed arrival: verdicts/steps/meter/balances/"
         "state hash identical")


def test_owners_and_split_cannot_multiply_ceiling():
    payload = make_payload(EXPENSIVE)
    q = MeterQueue()
    for i in range(100):
        q.submit(f"b{i}", f"owner{i}", 0, payload)
    r = q.process_block("parent-a", period=0)
    assert _counts(r["verdicts"]) == {"PUBLISHED": 8,
                                      "DEFERRED_RETRYABLE": 92}
    assert r["meter_used"] == CEILING
    # Splitting one 8,000-step payload into 80 x 100 steps meters the
    # same total; the 81st small payload defers at zero steps.
    q = MeterQueue()
    small = make_payload(100)
    for i in range(81):
        q.submit(f"s{i}", "owner", 1, small)
    r = q.process_block("parent-a", period=0)
    assert _counts(r["verdicts"]) == {"PUBLISHED": 80,
                                      "DEFERRED_RETRYABLE": 1}
    assert r["meter_used"] == CEILING
    assert q.balances == {"payee": 80 * PAY}
    emit("100 owners declared 0: still 8 published / meter 8000; "
         "split 80x100 actual: meter 8000 total, 81st deferred 0 steps")


def test_fresh_churn_cannot_starve_deferred():
    q = MeterQueue()
    payload = make_payload(EXPENSIVE)
    q.submit("honest", "honest", EXPENSIVE, payload)
    r = q.process_block("parent-a", period=0, pre_used=CEILING)
    assert r["verdicts"] == {"honest": "DEFERRED_RETRYABLE"}
    for i in range(100):
        q.submit(f"churn{i}", "attacker", 0, payload)
    r = q.process_block("parent-a", period=1)
    assert r["verdicts"]["honest"] == "PUBLISHED"
    assert _counts(r["verdicts"]) == {"PUBLISHED": 8,
                                      "DEFERRED_RETRYABLE": 93}
    assert r["meter_used"] == CEILING
    emit("deferred honest item outranks 100 fresh declared-0 churn "
         "payloads next block: published, block meter flat 8000")


# ------------------------------------------------------- 4. hostile edges
def test_hostile_payloads_and_meter_overflow():
    # Id bound to one payload: same id, different payload, zero meter.
    q = MeterQueue()
    q.submit("x", "owner", 1, make_payload(10))
    assert q.submit("x", "owner", 1,
                    make_payload(11)) == "ID_PAYLOAD_MISMATCH"
    r = q.process_block("parent-a", period=0)
    assert r["verdicts"] == {"x": "PUBLISHED"} and r["meter_used"] == 10

    # Negative payment after 500 checks: invalid, staged state discarded,
    # ticks spent debited, resubmit same label at zero meter.
    q = MeterQueue()
    bad = tuple([("check", i) for i in range(500)]
                + [("pay", "payee", -50)])
    q.submit("bad", "owner", 1, bad)
    r = q.process_block("parent-a", period=0)
    assert r["verdicts"] == {"bad": "INVALID_PAYLOAD"}
    assert r["steps"]["bad"] == 501 and r["meter_used"] == 501
    assert q.balances == {}
    assert q.submit("bad", "owner", 1, bad) == "INVALID_PAYLOAD"
    assert q.total_meter == 501

    # 100,000-deep nesting, declared 1: iterative evaluator aborts at
    # the ceiling, no recursion crash, no partial payment, retry free.
    q = MeterQueue()
    deep = make_nested(100_000, amount=17)
    q.submit("deep", "owner", 1, deep)
    r = q.process_block("parent-a", period=0)
    assert r["verdicts"] == {"deep": "EXCEEDS_CEILING"}
    assert r["meter_used"] == CEILING and q.balances == {}
    assert q.submit("deep", "owner", 1, deep) == "EXCEEDS_CEILING"
    assert q.total_meter == CEILING

    # Meter arithmetic is checked before increment: no wrap at the top.
    m = Meter(ceiling=2**63 - 1)
    m.used = 2**63 - 2
    with pytest.raises(MeterAbort):
        m.tick(2)
    assert m.used == 2**63 - 2
    m.tick(1)
    assert m.used == 2**63 - 1
    with pytest.raises(MeterAbort):
        m.tick(1)
    assert m.used == 2**63 - 1
    emit("id/payload mismatch 0 meter; negative pay INVALID_PAYLOAD "
         "after 501 ticks, balances empty; nesting depth 100000 "
         "declared 1 aborts EXCEEDS_CEILING meter 8000 no crash; "
         "meter tick checked pre-increment, no wrap at 2^63-1")
