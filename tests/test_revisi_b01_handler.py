"""B01 architecture revision prototype measurements (design-first, main 569b09d).

The handler below is a DESIGN PROTOTYPE in this test file only. Nothing here
is node code and nothing is claimed to run on main today. It measures the
proposed per-account policy record + node payment handler against the
verdict points: who is debited, bounds, owner-only installation, state
spent-total, idempotency, escrow refund, hostile shared-spec outputs, and
the single-guard evaluation screen. Tree assertions pin the input map
(i1 amount, i2 parent-block sender balance) and the absence of any reader
of o200..o207 in non-test code at this pin.
"""
from __future__ import annotations

import pathlib
import re
import time
from dataclasses import dataclass, field

import pytest

import tau_defs
from consensus.clause_registry import ClauseRegistry
from consensus.governance import DEFAULT_SHARED_RULE_LIMITS
from consensus.rule_fragment import parse_rule_unit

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


ROOT = pathlib.Path(__file__).resolve().parent.parent
MAXV = tau_defs.MAX_TRANSFER_VALUE
FEE = 10  # measured feed fee on main; prototype charges it to the owner
K_PER_BLOCK = 64  # proposed due-execution bound per block (maintainer sets K)


# ---------------------------------------------------------------- tree pins
def test_input_map_and_limits_at_pin():
    assert tau_defs.TAU_INPUT_STREAM_AMOUNT == "i1"
    assert tau_defs.TAU_INPUT_STREAM_BALANCE == "i2"
    assert MAXV == (1 << 24) - 1 == 16777215
    lim = DEFAULT_SHARED_RULE_LIMITS
    assert (lim.occurrences, lim.total_nodes, lim.rule_nodes) == (10, 80, 32)
    src = (ROOT / "tau_defs.py").read_text()
    assert "i2 (balance) is the sender's balance at the PARENT block" in src
    emit(f"REVISI-B01 input-map i1=amount i2=parent-balance max={MAXV} "
          f"shared-limits=10/80/32")


def test_no_reader_of_o200_o207_in_non_test_code():
    hits = []
    for p in ROOT.rglob("*.py"):
        rel = p.relative_to(ROOT)
        if rel.parts[0] in ("tests", "android") or ".git" in rel.parts:
            continue
        for n, line in enumerate(p.read_text(errors="ignore").splitlines(), 1):
            if re.search(r"\bo20[0-7]\b", line):
                hits.append(f"{rel}:{n}")
    emit(f"REVISI-B01 o200-o207 non-test readers={len(hits)} {hits[:5]}")
    assert hits == []


def test_clause_registry_is_per_account_keyed():
    alice, bob = "aa" * 48, "bb" * 48  # pubkey48 hex, as the registry requires
    reg = ClauseRegistry()
    reg[(alice, 5)] = "body-a"
    reg[(bob, 5)] = "body-b"
    reg[(alice, 5)] = "body-a2"  # replace own entry only
    assert reg.get((alice, 5)) == "body-a2"
    assert reg.get((bob, 5)) == "body-b"
    assert len(reg) == 2
    emit("REVISI-B01 clause-registry per-account key (owner,stream) isolated")


# ------------------------------------------------------- guard screen (bound)
ALLOWED_GUARD_INPUTS = {1, 2, 3, 4, 5, 12}  # node-injected only, no custom


def screen_guard(text: str) -> tuple[bool, str, object]:
    """One guard per policy, one output (o5 verdict), node-injected inputs
    only, inside the existing per-rule shape limits. Guards are never
    conjoined across policies or with the shared spec, so the conflicting-
    output conjunction case cannot be constructed through this interface."""
    shape = parse_rule_unit(text)
    ins = {int(m) for m in re.findall(r"\bi(\d+)\[t\]", text)}
    outs = {int(m) for m in re.findall(r"\bo(\d+)\[t\]", text)}
    if outs != {5}:
        return False, f"outputs {sorted(outs)} != [5]", shape
    if not ins <= ALLOWED_GUARD_INPUTS:
        return False, f"custom inputs {sorted(ins - ALLOWED_GUARD_INPUTS)}", shape
    if shape.nodes > 32 or shape.depth > 8 or len(text.encode()) > 1024:
        return False, f"shape {shape.nodes}/{shape.depth}", shape
    return True, "ok", shape


def test_guard_screen_bounds():
    good = ("always ( (i1[t]:bv[24] <= { 1000 }:bv[24]) -> "
            "(o5[t]:bv[24] = { 1 }:bv[24]) ).")
    ok, why, shape = screen_guard(good)
    assert ok, why
    emit(f"REVISI-B01 guard ok nodes={shape.nodes} depth={shape.depth} "
          f"bytes={len(good.encode())}")
    bad_cases = {
        # the old shared-spec payment shape: many outputs, custom inputs
        "multi-output": ("always ( (i200[t]:bv[8] = { 5 }:bv[8]) -> "
                         "(o200[t]:bv[24] = i2[t]:bv[24]) )."),
        "custom-input": ("always ( (i233[t]:bv[384] = i213[t]:bv[384]) -> "
                         "(o5[t]:bv[24] = { 1 }:bv[24]) )."),
        "two-outputs": ("always ( (i1[t]:bv[24] >= { 1 }:bv[24]) -> "
                        "((o5[t]:bv[24] = { 1 }:bv[24]) && "
                        "(o8[t]:bv[24] = { 1 }:bv[24])) )."),
    }
    for name, text in bad_cases.items():
        ok, why, _ = screen_guard(text)
        assert not ok, name
        emit(f"REVISI-B01 guard rejected {name}: {why}")


# --------------------------------------------------------- handler prototype
@dataclass
class Policy:
    owner: str
    policy_id: int
    recipient: str
    amount: int            # per period, host field (i1 semantics), not i2
    period: int            # seconds, >= 1
    start: int
    expiry: int
    cap_period: int
    max_total: int
    escrow: int = 0        # >0: funded at install, refunded at expiry
    spent_total: int = 0
    spent_period: int = 0
    period_index: int = -1
    status: str = "active"  # active | cancelled | expired | exhausted
    refunded: int = 0


@dataclass
class Handler:
    balances: dict = field(default_factory=dict)
    policies: dict = field(default_factory=dict)  # (owner, policy_id) -> Policy
    fees_collected: int = 0

    def install(self, sender: str, pol: Policy) -> str:
        if sender != pol.owner:
            return "REJECT_NOT_OWNER"
        if not (1 <= pol.amount <= MAXV and 1 <= pol.cap_period <= MAXV
                and pol.amount <= pol.cap_period <= pol.max_total
                and pol.period >= 1 and pol.expiry > pol.start):
            return "REJECT_BOUNDS"
        if (pol.owner, pol.policy_id) in self.policies:
            return "REJECT_EXISTS"
        if pol.escrow:
            if self.balances.get(pol.owner, 0) < pol.escrow:
                return "REJECT_FUNDS"
            self.balances[pol.owner] -= pol.escrow
        self.policies[(pol.owner, pol.policy_id)] = pol
        return "INSTALLED"

    def cancel(self, sender: str, owner: str, pid: int) -> str:
        pol = self.policies.get((owner, pid))
        if pol is None or sender != owner:
            return "REJECT_NOT_OWNER"
        if pol.status == "active":
            pol.status = "cancelled"
            self._refund(pol)
        return "CANCELLED"

    def _refund(self, pol: Policy) -> int:
        left = pol.escrow - pol.spent_total - pol.refunded
        if left > 0:
            pol.refunded += left
            self.balances[pol.owner] = self.balances.get(pol.owner, 0) + left
            return left
        return 0

    def trigger(self, sender: str, owner: str, pid: int, now: int,
                facts: dict | None = None) -> str:
        # Fact-free: a trigger names a policy only. Any supplied facts
        # (recipient, amount, custom inputs) are rejected, never read.
        if facts:
            return "REJECT_FACTS"
        pol = self.policies.get((owner, pid))
        if pol is None:
            return "UNKNOWN_POLICY"
        return self._execute(pol, now)

    def clock_step(self, now: int) -> list:
        """Due scan in canonical (owner, policy_id) order, at most K
        executions; the rest stay due for the next block (no debt)."""
        due = [p for p in self.policies.values()
               if p.status == "active" and now >= p.start]
        due.sort(key=lambda p: (p.owner, p.policy_id))
        out = []
        for pol in due:
            if len(out) >= K_PER_BLOCK:
                break
            r = self._execute(pol, now)
            if r == "PAID":
                out.append((pol.owner, pol.policy_id))
        return out

    def _execute(self, pol: Policy, now: int) -> str:
        if pol.status != "active":
            return "INACTIVE"
        if now < pol.start:
            return "NOT_DUE"
        if now >= pol.expiry:
            pol.status = "expired"
            self._refund(pol)  # owner offline: handler refunds, once
            return "EXPIRED_REFUNDED"
        idx = (now - pol.start) // pol.period
        if idx == pol.period_index:
            return "ALREADY_PAID_THIS_PERIOD"
        amount = min(pol.amount, pol.cap_period, pol.max_total - pol.spent_total)
        if amount <= 0:
            pol.status = "exhausted"
            self._refund(pol)
            return "EXHAUSTED"
        if pol.escrow:
            if pol.escrow - pol.spent_total < amount:
                return "INSUFFICIENT_ESCROW_NO_PARTIAL"
        else:
            # Owner is debited amount + execution fee; no partial, no debt.
            if self.balances.get(pol.owner, 0) < amount + FEE:
                return "INSUFFICIENT_NO_PARTIAL_NO_DEBT"
            self.balances[pol.owner] -= amount + FEE
            self.fees_collected += FEE
        self.balances[pol.recipient] = self.balances.get(pol.recipient, 0) + amount
        pol.spent_total += amount
        pol.spent_period = amount
        pol.period_index = idx
        return "PAID"


def _h(balance=100_000):
    h = Handler(balances={"alice": balance, "carol": 0, "mallory": 50_000})
    pol = Policy("alice", 1, "carol", amount=100, period=604800,
                 start=1000, expiry=1000 + 4 * 604800,
                 cap_period=100, max_total=400)
    assert h.install("alice", pol) == "INSTALLED"
    return h


def test_named_behaviours_at_handler_level():
    h = _h()
    # before window / once per period / second feed pays nothing again
    assert h.trigger("mallory", "alice", 1, 999) == "NOT_DUE"
    assert h.trigger("mallory", "alice", 1, 1000) == "PAID"  # anyone triggers
    assert (h.balances["alice"], h.balances["carol"]) == (100_000 - 110, 100)
    assert h.trigger("alice", "alice", 1, 1000) == "ALREADY_PAID_THIS_PERIOD"
    assert h.trigger("mallory", "alice", 1, 1000 + 604799) == \
        "ALREADY_PAID_THIS_PERIOD"
    assert h.balances["carol"] == 100  # spent total held in handler state
    assert h.policies[("alice", 1)].spent_total == 100
    # next period pays once more; replay of the same trigger is a no-op
    assert h.trigger("mallory", "alice", 1, 1000 + 604800) == "PAID"
    assert h.trigger("mallory", "alice", 1, 1000 + 604800) == \
        "ALREADY_PAID_THIS_PERIOD"
    assert h.balances["carol"] == 200
    emit(f"REVISI-B01 named once-per-period alice={h.balances['alice']} "
          f"carol={h.balances['carol']} spent_total=200 fee_owner={FEE}/exec")


def test_hostile_and_owner_bounds():
    h = _h()
    # another sender cannot install/replace/cancel/step with chosen facts
    evil = Policy("alice", 2, "mallory", 100, 60, 0, 10**9, 100, 100)
    assert h.install("mallory", evil) == "REJECT_NOT_OWNER"
    assert h.cancel("mallory", "alice", 1) == "REJECT_NOT_OWNER"
    assert h.trigger("mallory", "alice", 1, 1000,
                     facts={"recipient": "mallory", "amount": 99999}) == \
        "REJECT_FACTS"
    # hostile shared-spec outputs are inert: handler never reads them
    shared_outputs = {"o200": 99999, "o201": "mallory", "o202": 2}
    assert h.trigger("mallory", "alice", 1, 1000) == "PAID"
    assert h.balances["carol"] == 100 and h.balances["mallory"] == 50_000
    assert shared_outputs["o200"] == 99999  # written, never consumed
    # bounds: amount at bv[24] max installs, max+1 rejected
    big = Policy("alice", 3, "carol", MAXV, 60, 0, 10**9, MAXV, MAXV)
    assert h.install("alice", big) == "INSTALLED"
    over = Policy("alice", 4, "carol", MAXV + 1, 60, 0, 10**9, MAXV + 1, MAXV + 1)
    assert h.install("alice", over) == "REJECT_BOUNDS"
    emit("REVISI-B01 hostile install/cancel/facts rejected; o200 write inert; "
          f"amount bound {MAXV} ok {MAXV + 1} rejected")


def test_insufficient_cancel_and_escrow_refund():
    h = _h(balance=105)  # amount 100 + fee 10 does not fit: no partial/debt
    assert h.trigger("alice", "alice", 1, 1000) == \
        "INSUFFICIENT_NO_PARTIAL_NO_DEBT"
    assert (h.balances["alice"], h.balances["carol"]) == (105, 0)
    h.balances["alice"] = 1000
    assert h.cancel("alice", "alice", 1) == "CANCELLED"
    assert h.trigger("alice", "alice", 1, 1000) == "INACTIVE"
    # escrow grant: park 5000, draw 1200/period, expiry refunds remainder
    # to the owner with the owner offline, exactly once
    h2 = Handler(balances={"alice": 10_000, "carol": 0})
    g = Policy("alice", 1, "carol", amount=1200, period=604800, start=0,
               expiry=2 * 604800, cap_period=1200, max_total=5000, escrow=5000)
    assert h2.install("alice", g) == "INSTALLED"
    assert h2.balances["alice"] == 5000
    assert h2.trigger("carol", "alice", 1, 0) == "PAID"
    assert h2.trigger("carol", "alice", 1, 604800) == "PAID"
    assert h2.balances["carol"] == 2400
    assert h2.trigger("carol", "alice", 1, 2 * 604800) == "EXPIRED_REFUNDED"
    assert h2.balances["alice"] == 5000 + 2600  # 5000-2400 refunded once
    assert h2.trigger("carol", "alice", 1, 3 * 604800) == "INACTIVE"
    assert h2.balances["alice"] == 7600
    emit("REVISI-B01 insufficient no-partial/no-debt; cancel stops; escrow "
          "5000 draw 2400 expiry refund 2600 exactly once owner-offline")


def test_clock_step_bound_and_order():
    # capacity: 1000 due policies, K bound per block, canonical order
    # independent of install order (reversed install -> same execution set)
    def build(reverse):
        h = Handler(balances={f"o{i:04d}": 1000 for i in range(1000)})
        ids = list(range(1000))[::-1] if reverse else list(range(1000))
        for i in ids:
            p = Policy(f"o{i:04d}", 1, "carol", 10, 60, 0, 10**9, 10, 10)
            assert h.install(f"o{i:04d}", p) == "INSTALLED"
        return h
    t0 = time.perf_counter()
    a = build(False).clock_step(0)
    dt = time.perf_counter() - t0
    b = build(True).clock_step(0)
    assert a == b and len(a) == K_PER_BLOCK
    emit(f"REVISI-B01 clock-step 1000 due K={K_PER_BLOCK} executed "
          f"order-stable reversed-install identical wall={dt*1000:.1f}ms "
          f"(prototype host loop, not engine time)")
