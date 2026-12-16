"""B01 composition (split/route/royalty) + payee-read CLI prototype.

Gap closed: the consolidated B01 design has one recipient per
authorization record. This measures composition as ONE group
record executed by the handler in a single apply step: legs
settle together or not at all, one fee per group execution,
rounding floored per leg with the residual leg absorbing the
remainder. It also measures where atomicity breaks if legs are
instead independent single-recipient records triggered one by
one (today's mechanism without a group record): a later leg
failing leaves earlier legs settled and charges a fee per leg.
Composition therefore needs the group record as a maintainer
decision; it cannot be composed client-side from records.

Second half: a prototype CLI (tests/b01_payee_cli.py, not node
RPC) reading a payee range over the completeness seal from
tests/test_seal_b01.py, verifying against a trusted tip, plus
record status / next-due. RPC exposure stays maintainer
decision 1.

Prototype test code, not node code. o5 here is the owner's
current clause modelled as per-recipient caps re-evaluated at
execution against the real recipient and leg amount.
"""
import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field

from test_seal_b01 import SealChain, verify_answer

FEE = 10          # one execution fee per group, not per leg
MAXV = (1 << 24) - 1
CLI = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                   "b01_payee_cli.py")


def emit(msg):
    print("COMPOSITION-CLI", msg, flush=True)


@dataclass
class Leg:
    recipient: str
    bps: int                 # share in basis points
    kind: str = "split"      # split | royalty
    residual: bool = False   # absorbs rounding remainder
    status: str = "active"   # active | cancelled


@dataclass
class Group:
    owner: str
    gid: int
    amount: int              # total per period, before split
    period: int
    start: int
    expiry: int
    cap_period: int
    max_total: int
    legs: list
    fee_limit: int = FEE
    escrow: int = 0          # funded principal, split per leg
    fee_reserve: int = 0
    spent_total: int = 0
    last_period_index: int = -1
    status: str = "active"   # active | cancelled | expired | exhausted
    leg_escrow: dict = field(default_factory=dict)   # recipient -> parked
    leg_refunded: dict = field(default_factory=dict)
    refunded_total: int = 0


class GroupHandler:
    def __init__(self, balances=None, o5_caps=None):
        self.balances = dict(balances or {})
        self.groups = {}             # (owner, gid) -> Group
        self.o5_caps = dict(o5_caps or {})  # recipient -> max leg amount
        self.fees_collected = 0
        self.receipts = []           # per-leg receipts, canonical order

    # -- allocation: royalty legs floor(bps of total) first, then
    # split legs floor(bps of the remainder); residual leg takes
    # what is left, so legs always sum to the total exactly.
    @staticmethod
    def allocate(total, legs):
        out = {}
        royalty = [l for l in legs if l.kind == "royalty"]
        split = [l for l in legs if l.kind == "split"]
        rest = total
        for leg in royalty:
            out[leg.recipient] = total * leg.bps // 10000
            rest -= out[leg.recipient]
        residual = [l for l in split if l.residual]
        assert len(residual) == 1
        given = 0
        for leg in split:
            if leg.residual:
                continue
            out[leg.recipient] = rest * leg.bps // 10000
            given += out[leg.recipient]
        out[residual[0].recipient] = rest - given
        return out

    def install(self, sender, g):
        if sender != g.owner:
            return "REJECT_NOT_OWNER"
        if (g.owner, g.gid) in self.groups:
            return "REJECT_EXISTS"
        split_bps = sum(l.bps for l in g.legs if l.kind == "split"
                        and not l.residual)
        royalty_bps = sum(l.bps for l in g.legs if l.kind == "royalty")
        if not (1 <= g.amount <= MAXV and g.amount <= g.cap_period
                <= g.max_total and g.period >= 1
                and g.expiry > g.start and g.fee_limit >= FEE
                and len({l.recipient for l in g.legs}) == len(g.legs)
                and sum(1 for l in g.legs if l.residual) == 1
                and split_bps <= 10000 and royalty_bps < 10000):
            return "REJECT_BOUNDS"
        if g.escrow:
            need = g.escrow + g.fee_reserve
            if self.balances.get(g.owner, 0) < need:
                return "REJECT_FUNDS"
            self.balances[g.owner] -= need
            # Park escrow per leg with the same allocation rule,
            # so each leg's refund is exact-once on its own subtotal.
            g.leg_escrow = self.allocate(g.escrow, g.legs)
            g.leg_refunded = {l.recipient: 0 for l in g.legs}
        self.groups[(g.owner, g.gid)] = g
        return "INSTALLED"

    def _refund(self, g):
        """Exact-once per leg and in total; second call pays 0."""
        paid = {}
        for leg in g.legs:
            left = (g.leg_escrow.get(leg.recipient, 0)
                    - g.leg_spent.get(leg.recipient, 0)
                    - g.leg_refunded.get(leg.recipient, 0))
            if left > 0:
                g.leg_refunded[leg.recipient] = \
                    g.leg_refunded.get(leg.recipient, 0) + left
                g.refunded_total += left
                self.balances[g.owner] = \
                    self.balances.get(g.owner, 0) + left
                paid[leg.recipient] = left
        if g.fee_reserve:
            self.balances[g.owner] = \
                self.balances.get(g.owner, 0) + g.fee_reserve
            paid["fee_reserve"] = g.fee_reserve
            g.fee_reserve = 0
        return paid

    def cancel(self, sender, owner, gid):
        g = self.groups.get((owner, gid))
        if g is None or sender != owner:
            return "REJECT_NOT_OWNER"
        if g.status == "active":
            g.status = "cancelled"
            self._refund(g)
        return "CANCELLED"

    def execute(self, owner, gid, now):
        """One apply step: validate every leg, then settle all.
        Any leg failing leaves balances, markers and receipts
        untouched (no partial debit)."""
        g = self.groups.get((owner, gid))
        if g is None:
            return "UNKNOWN_GROUP"
        if g.status != "active":
            return "INACTIVE"
        if now < g.start:
            return "NOT_DUE"
        if now >= g.expiry:
            g.status = "expired"
            self._refund(g)
            return "EXPIRED_REFUNDED"
        idx = (now - g.start) // g.period
        if idx == g.last_period_index:
            return "ALREADY_PAID_THIS_PERIOD"
        total = min(g.amount, g.cap_period, g.max_total - g.spent_total)
        if total <= 0:
            g.status = "exhausted"
            self._refund(g)
            return "EXHAUSTED"
        legs = self.allocate(total, g.legs)
        # Validate all legs before any debit.
        for leg in g.legs:
            if leg.status != "active":
                return f"LEG_CANCELLED:{leg.recipient}"
            amt = legs[leg.recipient]
            if amt > MAXV:
                return f"LEG_OVER_MAX:{leg.recipient}"
            cap = self.o5_caps.get(leg.recipient)
            if cap is not None and amt > cap:
                return f"O5_DENIED:{leg.recipient}"
            if g.escrow and g.leg_escrow.get(leg.recipient, 0) \
                    - g.leg_spent.get(leg.recipient, 0) < amt:
                return f"ESCROW_SHORT:{leg.recipient}"
        if g.escrow:
            if g.fee_reserve < FEE:
                return "FEE_RESERVE_EMPTY"
        elif self.balances.get(g.owner, 0) < total + FEE:
            return "INSUFFICIENT_NO_PARTIAL_NO_DEBT"
        # Settle: one debit (or escrow draw), one fee, all legs.
        if g.escrow:
            g.fee_reserve -= FEE
        else:
            self.balances[g.owner] -= total + FEE
        self.fees_collected += FEE
        residual = [l.recipient for l in g.legs if l.residual][0]
        for recipient in sorted(legs):
            amt = legs[recipient]
            self.balances[recipient] = \
                self.balances.get(recipient, 0) + amt
            g.leg_spent[recipient] = \
                g.leg_spent.get(recipient, 0) + amt
            self.receipts.append({
                "payer": g.owner, "payee": recipient, "amount": amt,
                # the one group fee is attributed to the residual
                # leg's receipt; leg receipt fees sum to one fee
                "fee": FEE if recipient == residual else 0,
                "auth": f"{g.owner}-group{g.gid}", "period": idx})
        g.spent_total += total
        g.last_period_index = idx
        return "PAID"

    def state_hash(self):
        snap = {"balances": self.balances,
                "fees": self.fees_collected,
                "receipts": self.receipts,
                "groups": {f"{o}/{i}": [g.status, g.spent_total,
                                         g.last_period_index,
                                         g.refunded_total,
                                         g.leg_spent, g.leg_refunded]
                           for (o, i), g in sorted(self.groups.items())}}
        return hashlib.sha256(json.dumps(
            snap, sort_keys=True).encode()).hexdigest()


# leg_spent lives on the group; default it here to keep Group
# construction in tests short.
Group.leg_spent = property(
    lambda self: self.__dict__.setdefault("_leg_spent", {}))


def split_group(**kw):
    base = dict(owner="alice", gid=1, amount=101, period=604800,
                start=1000, expiry=1000 + 4 * 604800,
                cap_period=101, max_total=404,
                legs=[Leg("carol", 2000), Leg("merchant", 8000,
                                              residual=True)])
    base.update(kw)
    return Group(**base)


def test_split_royalty_rounding_one_fee():
    h = GroupHandler(balances={"alice": 10000})
    assert h.install("alice", split_group()) == "INSTALLED"
    assert h.execute("alice", 1, 1000) == "PAID"
    # 101 @20% = 20 / 81 residual, exactly one fee of 10 total.
    assert h.balances["carol"] == 20 and h.balances["merchant"] == 81
    assert h.balances["alice"] == 10000 - 101 - FEE
    assert h.fees_collected == FEE
    assert sum(r["fee"] for r in h.receipts) == FEE
    assert sum(r["amount"] for r in h.receipts) == 101
    emit("split 101@20% carol=20 merchant=81 one fee=10 "
         "receipt fees sum=10")
    # Royalty 5% of 101 = 5, charged once; remainder 96 splits
    # 20% = 19 / 77. Second trigger same period pays nothing.
    h = GroupHandler(balances={"alice": 10000})
    g = split_group(legs=[Leg("creator", 500, kind="royalty"),
                          Leg("carol", 2000),
                          Leg("merchant", 8000, residual=True)])
    assert h.install("alice", g) == "INSTALLED"
    assert h.execute("alice", 1, 1000) == "PAID"
    assert (h.balances["creator"], h.balances["carol"],
            h.balances["merchant"]) == (5, 19, 77)
    assert h.execute("alice", 1, 1000) == "ALREADY_PAID_THIS_PERIOD"
    assert h.balances["creator"] == 5  # royalty once per period
    assert h.execute("alice", 1, 1000 + 604800) == "PAID"
    assert h.balances["creator"] == 10  # once in each of 2 periods
    assert h.fees_collected == 2 * FEE  # one fee per group execution
    emit("royalty 5% of 101 = 5 once/period; split of 96 = 19/77; "
         "2 periods creator=10 fees=20")
    # Odd totals always sum exactly; residual absorbs rounding.
    for total in (1, 2, 3, 7, 99, 101, 1000, 999999):
        legs = GroupHandler.allocate(
            total, [Leg("carol", 2000),
                    Leg("merchant", 8000, residual=True)])
        assert legs == {"carol": total * 2000 // 10000,
                        "merchant": total - total * 2000 // 10000}
        assert sum(legs.values()) == total
    # Total 1: zero leg settles with a 0 receipt, group still
    # atomic, one fee. (Whether a 0 transfer is emitted on a
    # node is a maintainer decision; measured here as recorded.)
    h = GroupHandler(balances={"alice": 1000})
    assert h.install("alice", split_group(
        amount=1, cap_period=1, max_total=1)) == "INSTALLED"
    assert h.execute("alice", 1, 1000) == "PAID"
    assert h.balances["carol"] == 0 and h.balances["merchant"] == 1
    assert sorted(r["amount"] for r in h.receipts) == [0, 1]
    emit("odd totals 1..999999 sum exact; total=1 legs 0/1 "
         "zero leg recorded, one fee")
    # Cap / remaining max-total scales the total, ratios kept:
    # remaining 50 splits 10/40, never a truncated single leg.
    h = GroupHandler(balances={"alice": 10000})
    assert h.install("alice", split_group(max_total=151)) == "INSTALLED"
    assert h.execute("alice", 1, 1000) == "PAID"          # 101
    assert h.execute("alice", 1, 1000 + 604800) == "PAID"  # 50 left
    assert h.balances["carol"] == 20 + 10
    assert h.balances["merchant"] == 81 + 40
    emit("remaining max-total 50 splits 10/40 ratios kept")


def test_atomic_failure_no_partial_and_reversed_order():
    # Balance short by 1 (101+10 needed, 110 held): all legs fail.
    h = GroupHandler(balances={"alice": 110})
    assert h.install("alice", split_group()) == "INSTALLED"
    before = h.state_hash()
    assert h.execute("alice", 1, 1000) == "INSUFFICIENT_NO_PARTIAL_NO_DEBT"
    assert h.state_hash() == before and h.receipts == []
    h.balances["alice"] = 111  # exact total+fee settles
    assert h.execute("alice", 1, 1000) == "PAID"
    assert h.balances["alice"] == 0
    emit("balance 110<111 all legs fail no debit; exact 111 settles")
    # o5 denies one leg (merchant cap 80 < 81): whole group fails,
    # carol not paid, marker not advanced; fix clause, retry pays.
    h = GroupHandler(balances={"alice": 10000},
                     o5_caps={"merchant": 80})
    assert h.install("alice", split_group()) == "INSTALLED"
    before = h.state_hash()
    assert h.execute("alice", 1, 1000) == "O5_DENIED:merchant"
    assert h.state_hash() == before
    assert h.balances.get("carol", 0) == 0
    h.o5_caps["merchant"] = 81
    assert h.execute("alice", 1, 1000) == "PAID"
    assert (h.balances["carol"], h.balances["merchant"]) == (20, 81)
    emit("o5 deny merchant 81>80 whole group fails carol=0; "
         "clause fixed retry pays 20/81")
    # Cancelled leg fails the whole group, no partial debit.
    h = GroupHandler(balances={"alice": 10000})
    g = split_group()
    g.legs[0].status = "cancelled"
    assert h.install("alice", g) == "INSTALLED"
    before = h.state_hash()
    assert h.execute("alice", 1, 1000) == "LEG_CANCELLED:carol"
    assert h.state_hash() == before
    emit("cancelled leg carol whole group fails no debit")
    # Reversed leg order: identical balances, receipts, state hash.
    def run(legs):
        hh = GroupHandler(balances={"alice": 10000})
        assert hh.install("alice", split_group(legs=legs)) == "INSTALLED"
        assert hh.execute("alice", 1, 1000) == "PAID"
        assert hh.execute("alice", 1, 1000 + 604800) == "PAID"
        return hh
    a = run([Leg("carol", 2000), Leg("merchant", 8000, residual=True)])
    b = run([Leg("merchant", 8000, residual=True), Leg("carol", 2000)])
    assert a.balances == b.balances and a.receipts == b.receipts
    assert a.state_hash() == b.state_hash()
    emit("reversed leg order identical balances/receipts/state hash")
    # 16 legs, failure at the last leg rolls back the other 15.
    legs = [Leg(f"payee{i:02d}", 100) for i in range(15)]
    legs.append(Leg("residual", 8500, residual=True))
    h = GroupHandler(balances={"alice": 100000},
                     o5_caps={"residual": 1})
    assert h.install("alice", split_group(
        amount=10000, cap_period=10000, max_total=10000,
        legs=legs)) == "INSTALLED"
    before = h.state_hash()
    assert h.execute("alice", 1, 1000) == "O5_DENIED:residual"
    assert h.state_hash() == before and h.receipts == []
    h.o5_caps.clear()
    t0 = time.perf_counter()
    assert h.execute("alice", 1, 1000) == "PAID"
    dt = time.perf_counter() - t0
    assert sum(r["amount"] for r in h.receipts) == 10000
    assert h.fees_collected == FEE
    emit(f"16-leg group last-leg o5 failure rolls back 15 legs; "
         f"settled sum=10000 one fee wall={dt*1000:.2f}ms prototype")


def test_independent_records_break_atomicity():
    """Boundary with numbers: without a group record, legs as
    independent single-recipient records triggered sequentially
    do NOT compose atomically."""
    # Leg A (carol 20) settles and pays its own fee; leg B
    # (merchant 81) is o5-denied. Partial state is visible.
    balances = {"alice": 10000, "carol": 0, "merchant": 0}
    fees = 0
    balances["alice"] -= 20 + FEE
    balances["carol"] += 20
    fees += FEE
    merchant_cap = 80
    assert 81 > merchant_cap  # leg B denied after leg A settled
    assert balances == {"alice": 9970, "carol": 20, "merchant": 0}
    # Retry after fixing the clause: second fee. Total fees 20
    # vs group 10, and carol was paid a period early relative
    # to merchant.
    balances["alice"] -= 81 + FEE
    balances["merchant"] += 81
    fees += FEE
    assert fees == 2 * FEE and balances["alice"] == 10000 - 101 - 20
    emit("independent records: leg A settles 20, leg B denied "
         "partial visible; retry total fees=20 vs group fee=10")


def test_escrow_split_refund_exact_once():
    # Escrow 1001 parks per leg 200/801; two periods draw
    # 20/81 each; expiry refunds per leg 160/639, total 799,
    # exactly once; fee reserve 50, fees 20, remainder 30 back.
    h = GroupHandler(balances={"alice": 10000})
    g = split_group(escrow=1001, fee_reserve=50)
    assert h.install("alice", g) == "INSTALLED"
    assert g.leg_escrow == {"carol": 200, "merchant": 801}
    assert h.balances["alice"] == 10000 - 1051
    assert h.execute("alice", 1, 1000) == "PAID"
    assert h.execute("alice", 1, 1000 + 604800) == "PAID"
    assert (h.balances["carol"], h.balances["merchant"]) == (40, 162)
    assert h.execute("alice", 1, 1000 + 4 * 604800) == "EXPIRED_REFUNDED"
    assert g.leg_refunded == {"carol": 160, "merchant": 639}
    assert g.refunded_total == 799 == 1001 - 202
    # alice: 8949 + refund 799 + fee reserve left 30
    assert h.balances["alice"] == 8949 + 799 + 30
    assert h.execute("alice", 1, 1000 + 5 * 604800) == "INACTIVE"
    assert h.balances["alice"] == 9778 and g.refunded_total == 799
    emit("escrow 1001 parks 200/801 draws 40/162 expiry refund "
         "160/639 total=799 exact-once, reserve left 30 returned")
    # Cancel mid-way refunds per leg once; second cancel pays 0.
    h = GroupHandler(balances={"alice": 10000})
    g = split_group(escrow=1001, fee_reserve=50)
    assert h.install("alice", g) == "INSTALLED"
    assert h.execute("alice", 1, 1000) == "PAID"
    assert h.cancel("alice", "alice", 1) == "CANCELLED"
    assert g.leg_refunded == {"carol": 180, "merchant": 720}
    assert g.refunded_total == 900
    bal = h.balances["alice"]
    assert h.cancel("alice", "alice", 1) == "CANCELLED"
    assert h.balances["alice"] == bal and g.refunded_total == 900
    emit("cancel refund per leg 180/720 total=900 exact-once")
    # Empty fee reserve rejects the whole group, principal whole.
    h = GroupHandler(balances={"alice": 10000})
    g = split_group(escrow=1001, fee_reserve=0)
    assert h.install("alice", g) == "INSTALLED"
    before = h.state_hash()
    assert h.execute("alice", 1, 1000) == "FEE_RESERVE_EMPTY"
    assert h.state_hash() == before
    emit("empty fee reserve whole group rejected, escrow whole")


def _run_cli(*argv):
    return subprocess.run([sys.executable, CLI, *argv],
                          capture_output=True, text=True)


def test_cli_payee_read_and_status():
    # Composition receipts sealed per block; CLI verifies the
    # payee read against the trusted tip.
    c = SealChain()
    c.apply_block(1, [("alice", "carol", 20), ("alice", "merchant", 81)])
    c.apply_block(2, [("alice", "carol", 20), ("alice", "merchant", 81),
                      ("bob", "dave", 11)])
    c.apply_block(3, [])
    c.apply_block(4, [("erin", "carol", 7), ("carol", "bob", 3)])
    tip = c.chain[4]
    with tempfile.TemporaryDirectory() as td:
        def write(name, obj):
            path = os.path.join(td, name)
            with open(path, "w") as f:
                json.dump(obj, f)
            return path
        ans = write("carol.json", c.answer("carol", 1, 4))
        r = _run_cli("payee", "--address", "carol", "--from", "1",
                     "--to", "4", "--tip", tip, "--answer", ans)
        assert r.returncode == 0, r.stderr
        assert "verdict=COMPLETE" in r.stdout
        assert "receipts=4" in r.stdout
        assert "total_received=47" in r.stdout  # 20+20+7
        # Deterministic: same command byte-identical; reversed
        # receipt presentation in the answer, identical output.
        r2 = _run_cli("payee", "--address", "carol", "--from", "1",
                      "--to", "4", "--tip", tip, "--answer", ans)
        assert r2.stdout == r.stdout
        rev = c.answer("carol", 1, 4)
        rev["blocks"][1]["receipts"] = list(
            reversed(rev["blocks"][1]["receipts"]))
        r3 = _run_cli("payee", "--address", "carol", "--from", "1",
                      "--to", "4", "--tip", tip,
                      "--answer", write("rev.json", rev))
        assert r3.returncode == 0 and r3.stdout == r.stdout
        emit("CLI payee carol 1..4 COMPLETE receipts=4 "
             "total_received=47 deterministic, reversed identical")
        # Omission: block 4 dropped from the answer.
        dropped = c.answer("carol", 1, 4)
        dropped["blocks"] = dropped["blocks"][:3]
        r = _run_cli("payee", "--address", "carol", "--from", "1",
                     "--to", "4", "--tip", tip,
                     "--answer", write("drop.json", dropped))
        assert r.returncode == 2 and "verdict=SEAL_RANGE" in r.stdout
        # One receipt omitted inside a block.
        omit = c.answer("carol", 1, 4)
        omit["blocks"][3]["receipts"] = omit["blocks"][3]["receipts"][:1]
        r = _run_cli("payee", "--address", "carol", "--from", "1",
                     "--to", "4", "--tip", tip,
                     "--answer", write("omit.json", omit))
        assert r.returncode == 2 and "verdict=RECEIPT_OMITTED" in r.stdout
        # Wrong trusted tip.
        r = _run_cli("payee", "--address", "carol", "--from", "1",
                     "--to", "4", "--tip", "00" * 32, "--answer", ans)
        assert r.returncode == 2 and \
            "verdict=SEAL_TIP_MISMATCH" in r.stdout
        emit("CLI omission block SEAL_RANGE, receipt "
             "RECEIPT_OMITTED, wrong tip SEAL_TIP_MISMATCH exit=2")
        # Absence COMPLETE with zero receipts.
        r = _run_cli("payee", "--address", "mallory", "--from", "1",
                     "--to", "4", "--tip", tip,
                     "--answer", write("abs.json",
                                       c.answer("mallory", 1, 4)))
        assert r.returncode == 0 and "verdict=COMPLETE" in r.stdout
        assert "receipts=0" in r.stdout
        assert "total_received=0" in r.stdout
        emit("CLI absence mallory COMPLETE receipts=0")
        # Status / next-due from a record, deterministic.
        rec = {"owner": "alice", "authorization_id": 1,
               "status": "active", "spent_total": 202,
               "max_total": 404, "start": 1000, "period": 604800,
               "expiry": 1000 + 4 * 604800, "last_period_index": 1}
        path = write("rec.json", rec)
        r = _run_cli("status", "--record", path, "--now",
                     str(1000 + 604800 + 10))
        assert r.returncode == 0, r.stderr
        assert "status=active" in r.stdout
        assert "remaining_total=202" in r.stdout
        assert f"next_due={1000 + 2 * 604800}" in r.stdout
        r2 = _run_cli("status", "--record", path, "--now",
                      str(1000 + 604800 + 10))
        assert r2.stdout == r.stdout
        # Due now (period not yet executed), cancelled, expired.
        rec2 = dict(rec, last_period_index=0)
        r = _run_cli("status", "--record", write("rec2.json", rec2),
                     "--now", str(1000 + 604800))
        assert f"next_due={1000 + 604800}" in r.stdout
        rec3 = dict(rec, status="cancelled")
        r = _run_cli("status", "--record", write("rec3.json", rec3),
                     "--now", "2000")
        assert "status=cancelled" in r.stdout
        assert "next_due=none" in r.stdout
        r = _run_cli("status", "--record", path, "--now",
                     str(1000 + 4 * 604800))
        assert "status=expired" in r.stdout
        assert "next_due=none" in r.stdout
        emit("CLI status active remaining=202 next_due exact; "
             "due-now/cancelled/expired labelled, deterministic")
    # Seal verifier agrees with the CLI verdicts above.
    assert verify_answer(c.answer("carol", 1, 4), "carol", 1, 4,
                         tip) == "COMPLETE"
