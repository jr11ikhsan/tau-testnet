"""B01 lifecycle / determinism / fee measurements (design-first, main 569b09d).

Prototype in this test file only, extending the posted revision+supplement
lane (per-account authorization record, node handler, escrow variant,
canonical payment record). Nothing here is node code and nothing is claimed
to run on main today. Measured: (1) one holding lifecycle story - fund,
partial draws, expiry while beneficiary offline, exactly-one refund -
across restart from committed state, genesis replay of the event journal,
and a branch switch that undoes a settlement; (2) next-state determinism:
no second distinct transition tuple (actions, next state, next wake) for
the same input, hostile variants enumerated; (3) fee at refund/expiry:
principal is never charged, the fee comes from a separate reserve, and an
empty reserve defers the refund with principal intact until top-up.
"""
from __future__ import annotations

import copy
import hashlib
import json
import time
from dataclasses import asdict, dataclass, field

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


FEE = 10          # per-transition fee, charged to the reserve, never principal
PERIOD = 604800   # one week, seconds


@dataclass
class Holding:
    owner: str
    hid: int
    beneficiary: str
    principal: int        # escrowed at install, drawn down by beneficiary
    draw_cap: int         # max per period
    start: int
    expiry: int
    reserve: int = 0      # fee reserve, separate from principal
    drawn_total: int = 0
    period_index: int = -1
    status: str = "active"  # active | refund_pending | closed | cancelled
    refunded: int = 0
    fees_paid: int = 0


@dataclass
class Node:
    balances: dict = field(default_factory=dict)
    holdings: dict = field(default_factory=dict)   # (owner, hid) -> Holding
    journal: list = field(default_factory=list)    # committed events, in order
    fees_collected: int = 0

    # -- canonical committed state (restart / branch snapshots) -------------
    def snapshot(self) -> bytes:
        state = {
            "balances": self.balances,
            "holdings": {f"{o}|{i}": asdict(h)
                         for (o, i), h in sorted(self.holdings.items())},
            "fees_collected": self.fees_collected,
        }
        return json.dumps(state, sort_keys=True,
                          separators=(",", ":")).encode()

    def state_hash(self) -> str:
        return hashlib.sha256(self.snapshot()).hexdigest()

    @classmethod
    def restore(cls, blob: bytes, journal: list) -> "Node":
        s = json.loads(blob)
        n = cls(balances=dict(s["balances"]),
                fees_collected=s["fees_collected"], journal=list(journal))
        for key, hd in s["holdings"].items():
            owner, hid = key.rsplit("|", 1)
            n.holdings[(owner, int(hid))] = Holding(**hd)
        return n

    # -- transitions (pure decision, then apply; journal records facts) -----
    def install(self, sender, h: Holding) -> str:
        if sender != h.owner:
            return "REJECT_NOT_OWNER"
        if (h.owner, h.hid) in self.holdings:
            return "REJECT_EXISTS"
        total = h.principal + h.reserve
        if self.balances.get(h.owner, 0) < total:
            return "REJECT_FUNDS"
        self.balances[h.owner] -= total
        self.holdings[(h.owner, h.hid)] = h
        self.journal.append(["install", asdict(h)])
        return "INSTALLED"

    def _charge_fee(self, h: Holding) -> bool:
        if h.reserve < FEE:
            return False
        h.reserve -= FEE
        h.fees_paid += FEE
        self.fees_collected += FEE
        return True

    def draw(self, sender, owner, hid, amount, now, facts=None) -> str:
        if facts:
            return "REJECT_FACTS"
        h = self.holdings.get((owner, hid))
        if h is None:
            return "UNKNOWN"
        if sender != h.beneficiary:
            return "REJECT_NOT_BENEFICIARY"
        if h.status != "active":
            return "INACTIVE"
        if now >= h.expiry:
            return "EXPIRED"
        idx = (now - h.start) // PERIOD
        if idx == h.period_index:
            return "ALREADY_DRAWN_THIS_PERIOD"
        left = h.principal - h.drawn_total
        if amount <= 0 or amount > h.draw_cap or amount > left:
            return "REJECT_AMOUNT"
        if not self._charge_fee(h):
            return "FEE_RESERVE_EMPTY_NO_DRAW"
        h.drawn_total += amount
        h.period_index = idx
        self.balances[h.beneficiary] = \
            self.balances.get(h.beneficiary, 0) + amount
        self.journal.append(["draw", owner, hid, amount, now])
        return "DRAWN"

    def expire(self, owner, hid, now) -> str:
        """Anyone may trigger; beneficiary may be offline. Refund of the
        remaining principal to the owner, exactly once; fee from reserve.
        Empty reserve defers (principal intact) until top-up."""
        h = self.holdings.get((owner, hid))
        if h is None:
            return "UNKNOWN"
        if h.status == "closed":
            return "ALREADY_CLOSED"
        if h.status == "cancelled":
            return "INACTIVE"
        if now < h.expiry and h.status == "active":
            return "NOT_EXPIRED"
        if not self._charge_fee(h):
            h.status = "refund_pending"
            self.journal.append(["expire_deferred", owner, hid, now])
            return "REFUND_DEFERRED_RESERVE_EMPTY"
        left = h.principal - h.drawn_total - h.refunded
        h.refunded += left
        self.balances[h.owner] = self.balances.get(h.owner, 0) + left
        released = h.reserve
        h.reserve = 0
        self.balances[h.owner] += released
        h.status = "closed"
        self.journal.append(["expire", owner, hid, now, left, released])
        return "REFUNDED"

    def top_up(self, sender, owner, hid, amount, now) -> str:
        h = self.holdings.get((owner, hid))
        if h is None or amount <= 0:
            return "REJECT"
        if self.balances.get(sender, 0) < amount:
            return "REJECT_FUNDS"
        self.balances[sender] -= amount
        h.reserve += amount
        self.journal.append(["top_up", sender, owner, hid, amount])
        if h.status == "refund_pending":
            return self.expire(owner, hid, now)
        return "TOPPED_UP"


def _story_node():
    n = Node(balances={"alice": 30_000, "bob": 0, "mallory": 5_000})
    h = Holding("alice", 1, "bob", principal=6_000, draw_cap=700,
                start=1_000, expiry=1_000 + 4 * PERIOD, reserve=50)
    assert n.install("alice", h) == "INSTALLED"
    return n


def _run_story(n: Node) -> Node:
    # partial draws across periods, beneficiary then goes offline
    assert n.draw("bob", "alice", 1, 700, 1_000) == "DRAWN"
    assert n.draw("bob", "alice", 1, 700, 1_000) == \
        "ALREADY_DRAWN_THIS_PERIOD"
    assert n.draw("bob", "alice", 1, 651, 1_000 + PERIOD) == "DRAWN"
    assert n.draw("bob", "alice", 1, 249, 1_000 + 2 * PERIOD) == "DRAWN"
    # expiry with bob offline: anyone triggers, refund exactly once
    assert n.expire("alice", 1, 1_000 + 4 * PERIOD) == "REFUNDED"
    assert n.expire("alice", 1, 1_000 + 5 * PERIOD) == "ALREADY_CLOSED"
    return n


def test_holding_lifecycle_restart_replay_reorg():
    n = _run_story(_story_node())
    h = n.holdings[("alice", 1)]
    # drawn 700+651+249=1600; refund 4400 principal in full; fees 4x10 from
    # reserve 50, remaining 10 released; principal never charged a fee
    assert (h.drawn_total, h.refunded, h.fees_paid) == (1_600, 4_400, 40)
    assert n.balances["bob"] == 1_600
    assert n.balances["alice"] == 30_000 - 6_050 + 4_400 + 10
    assert n.fees_collected == 40
    committed = n.snapshot()
    committed_hash = n.state_hash()

    # restart from committed state: identical hash, refund stays once
    r = Node.restore(committed, n.journal)
    assert r.state_hash() == committed_hash
    assert r.expire("alice", 1, 1_000 + 6 * PERIOD) == "ALREADY_CLOSED"
    assert r.balances == n.balances

    # genesis replay: rebuild from the journal alone, identical state
    g = Node(balances={"alice": 30_000, "bob": 0, "mallory": 5_000})
    for ev in n.journal:
        kind = ev[0]
        if kind == "install":
            assert g.install(ev[1]["owner"], Holding(**ev[1])) == "INSTALLED"
        elif kind == "draw":
            _, owner, hid, amount, now = ev
            ben = g.holdings[(owner, hid)].beneficiary
            assert g.draw(ben, owner, hid, amount, now) == "DRAWN"
        elif kind == "expire":
            assert g.expire(ev[1], ev[2], ev[3]) == "REFUNDED"
        else:  # pragma: no cover - story has no other kinds
            raise AssertionError(kind)
    assert g.state_hash() == committed_hash

    # reorg: branch A settles a refund; canonical switch to branch B from
    # the pre-expiry parent undoes it; B draws once more, then refunds once
    parent = _story_node()
    assert parent.draw("bob", "alice", 1, 700, 1_000) == "DRAWN"
    parent_blob, parent_journal = parent.snapshot(), list(parent.journal)
    branch_a = Node.restore(parent_blob, parent_journal)
    assert branch_a.expire("alice", 1, 1_000 + 4 * PERIOD) == "REFUNDED"
    a_alice = branch_a.balances["alice"]
    branch_b = Node.restore(parent_blob, parent_journal)
    assert branch_b.draw("bob", "alice", 1, 700, 1_000 + PERIOD) == "DRAWN"
    assert branch_b.expire("alice", 1, 1_000 + 4 * PERIOD) == "REFUNDED"
    assert branch_b.expire("alice", 1, 1_000 + 5 * PERIOD) == "ALREADY_CLOSED"
    hb = branch_b.holdings[("alice", 1)]
    assert (hb.drawn_total, hb.refunded) == (1_400, 4_600)  # once, on B only
    assert branch_b.balances["alice"] != a_alice
    assert branch_b.balances["bob"] == 1_400
    emit(f"BALASAN-B01 lifecycle drawn=1600 refund=4400 fees=40-from-reserve "
         f"restart+genesis-replay hash={committed_hash[:12]} identical; "
         f"reorg branchB drawn=1400 refund=4600 exactly-once")


def _transition_tuple(n: Node, fn) -> tuple:
    """(result, balance deltas, next holding state, next wake) for one call
    on a deep copy - the complete transition, not just the transfer."""
    before_bal = dict(n.balances)
    m = copy.deepcopy(n)
    result = fn(m)
    deltas = tuple(sorted(
        (k, m.balances.get(k, 0) - before_bal.get(k, 0))
        for k in set(m.balances) | set(before_bal)
        if m.balances.get(k, 0) != before_bal.get(k, 0)))
    h = m.holdings[("alice", 1)]
    wake = None if h.status != "active" else \
        h.start + (h.period_index + 1) * PERIOD
    return (result, deltas, h.drawn_total, h.period_index, h.status,
            h.refunded, h.reserve, wake)


def test_next_state_determinism_no_second_tuple():
    base = _story_node()
    assert base.draw("bob", "alice", 1, 700, 1_000) == "DRAWN"
    now = 1_000 + PERIOD
    honest = _transition_tuple(
        base, lambda m: m.draw("bob", "alice", 1, 651, now))
    assert honest[0] == "DRAWN"

    # hostile / variant inputs for the same slot: each must either reject
    # with no state change or reproduce the identical complete tuple
    variants = {
        "facts-recipient": lambda m: m.draw(
            "bob", "alice", 1, 651, now, facts={"recipient": "mallory"}),
        "facts-amount": lambda m: m.draw(
            "bob", "alice", 1, 651, now, facts={"amount": 6000}),
        "wrong-sender": lambda m: m.draw("mallory", "alice", 1, 651, now),
        "owner-draws": lambda m: m.draw("alice", "alice", 1, 651, now),
        "over-cap": lambda m: m.draw("bob", "alice", 1, 701, now),
        "zero": lambda m: m.draw("bob", "alice", 1, 0, now),
        "negative": lambda m: m.draw("bob", "alice", 1, -651, now),
        "replay-same-period": lambda m: m.draw("bob", "alice", 1, 651, 1_000),
        "early-expire": lambda m: m.expire("alice", 1, now),
    }
    t0 = time.perf_counter()
    seen = {honest}
    rejected = 0
    for name, fn in variants.items():
        tup = _transition_tuple(base, fn)
        if tup[0] == "DRAWN":
            assert tup == honest, name      # no second distinct tuple
        else:
            rejected += 1
            # rejected: no balance delta, next state untouched
            assert tup[1] == () and tup[2] == 700 and tup[5] == 0, name
        seen.add(tup)
    # repeated honest evaluation is bit-identical (deterministic)
    for _ in range(200):
        assert _transition_tuple(
            base, lambda m: m.draw("bob", "alice", 1, 651, now)) == honest
    dt_ms = (time.perf_counter() - t0) * 1000
    # expiry transition likewise unique, incl. double-trigger
    exp = _transition_tuple(base, lambda m: m.expire(
        "alice", 1, 1_000 + 4 * PERIOD))
    assert exp[0] == "REFUNDED" and exp[5] == 5_300
    emit(f"BALASAN-B01 determinism honest-tuple unique over "
         f"{len(variants)} hostile variants ({rejected} rejected no-state-"
         f"change) + 200 repeats identical; check wall={dt_ms:.1f}ms "
         f"(prototype host loop, not engine time)")


def test_fee_at_refund_expiry_reserve_empty():
    # reserve exactly covers draws but not the expiry fee: refund defers,
    # principal intact, draws stopped, top-up completes it exactly once
    n = Node(balances={"alice": 10_000, "bob": 0, "mallory": 100})
    h = Holding("alice", 1, "bob", principal=3_000, draw_cap=500,
                start=0, expiry=3 * PERIOD, reserve=20)
    assert n.install("alice", h) == "INSTALLED"
    assert n.draw("bob", "alice", 1, 500, 0) == "DRAWN"        # fee 10
    assert n.draw("bob", "alice", 1, 500, PERIOD) == "DRAWN"   # fee 10
    assert n.holdings[("alice", 1)].reserve == 0
    alice_before = n.balances["alice"]
    assert n.expire("alice", 1, 3 * PERIOD) == \
        "REFUND_DEFERRED_RESERVE_EMPTY"
    hh = n.holdings[("alice", 1)]
    assert hh.status == "refund_pending" and hh.refunded == 0
    assert n.balances["alice"] == alice_before      # nothing taken
    assert n.draw("bob", "alice", 1, 500, 3 * PERIOD) == "INACTIVE"
    # anyone may top up; refund then pays principal in full, fee from reserve
    assert n.top_up("mallory", "alice", 1, 10, 3 * PERIOD) == "REFUNDED"
    assert hh.refunded == 2_000 and hh.fees_paid == 30
    assert n.balances["alice"] == alice_before + 2_000
    assert n.expire("alice", 1, 4 * PERIOD) == "ALREADY_CLOSED"

    # draw with empty reserve: no draw, no partial, principal untouched
    n2 = Node(balances={"alice": 10_000, "bob": 0})
    h2 = Holding("alice", 1, "bob", principal=3_000, draw_cap=500,
                 start=0, expiry=3 * PERIOD, reserve=0)
    assert n2.install("alice", h2) == "INSTALLED"
    assert n2.draw("bob", "alice", 1, 500, 0) == "FEE_RESERVE_EMPTY_NO_DRAW"
    assert n2.balances["bob"] == 0
    assert n2.holdings[("alice", 1)].drawn_total == 0
    emit("BALASAN-B01 fee refund principal=2000-in-full fee-from-reserve; "
         "reserve-empty defers refund principal-intact, top-up completes "
         "once; empty-reserve draw rejected no-partial")


def test_lifecycle_scale_and_reversed_order():
    # 1000 holdings full lifecycle; install order reversed -> same totals
    def run(reverse):
        n = Node(balances={f"o{i:04d}": 2_000 for i in range(1000)})
        n.balances["bob"] = 0
        ids = list(range(1000))[::-1] if reverse else list(range(1000))
        for i in ids:
            h = Holding(f"o{i:04d}", 1, "bob", principal=1_000,
                        draw_cap=400, start=0, expiry=2 * PERIOD, reserve=30)
            assert n.install(f"o{i:04d}", h) == "INSTALLED"
        for i in range(1000):
            assert n.draw("bob", f"o{i:04d}", 1, 400, 0) == "DRAWN"
            assert n.expire(f"o{i:04d}", 1, 2 * PERIOD) == "REFUNDED"
        return n
    t0 = time.perf_counter()
    a = run(False)
    dt = time.perf_counter() - t0
    b = run(True)
    assert a.balances["bob"] == b.balances["bob"] == 400_000
    assert a.fees_collected == b.fees_collected == 20_000
    assert all(a.balances[f"o{i:04d}"] == 1_580 for i in range(1000))
    emit(f"BALASAN-B01 scale 1000 holdings lifecycle bob=400000 "
         f"fees=20000 reversed-install identical wall={dt*1000:.0f}ms "
         f"(prototype host loop, not engine time)")
