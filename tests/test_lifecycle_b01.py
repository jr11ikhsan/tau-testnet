"""B01 lifecycle completeness measurements (design-first, main 920e551).

Prototype record + handler in this test file only, following the
consolidated design section 1: a per-account authorization record with
owner-signed terms (recipient, amount, caps, calendar anchor against
consensus UTC with the last-day rule, start, expiry, occurrence limit,
fee limit), execution by a fact-free transaction naming (owner, id),
the handler as the only path to a transfer, the owner's current o5
clause re-evaluated at execution, a missed period skipped, and
cancel/execute races resolved by canonical block order.

Measured here, closing the three honest limits named in design
section 9 as far as a prototype can:
1. Calendar-anchor execution: anchor 31 clamped in 30-day months and
   February (28 non-leap / 29 leap), anchors 29/30, missed periods
   never collected, expiry exactly on the clamp instant, UTC
   second boundaries, reversed attempt order. Exact-once per period
   in every cell.
2. Cross-network replay: signed terms bind (network_id, genesis_hash)
   plus a domain separator. A record, update, cancel or execute
   signed for network A is rejected on network B and vice versa, with
   no debit on the wrong network; same-network controls pass.
   Signatures are real BLS, verified with consensus.bls. Network A's
   genesis hash is read from networks/tau-testnet-v2/genesis.json.
3. Admission = apply agreement: admission is a dry-run verdict on the
   tip snapshot (the checktx pattern: same verdict function, no
   mutation), apply is the same verdict on a staged copy committed
   only on success. The o5 clause is evaluated through main's
   consensus.sender_policy.clause_blocks -- the real Tau engine in the
   native job, the deterministic mock evaluator in the mock job; the
   test prints which. Same-state cells agree exactly; cells where
   state changed between admission and apply diverge only with a
   declared label and never a partial debit.

Nothing here is node code: the record transaction types do not exist
on main, so no live node admits them today and no libp2p claim is
made. Counted ceiling units are prototype operations, not engine
ticks. The network/genesis binding in signed terms is a design
decision for the maintainer, measured here as proposed.
"""
from __future__ import annotations

import calendar as _cal
import copy
import hashlib
import json
import os
import pathlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

import pytest

import tau_manager
from bls_keys import SK_ALICE, SK_BOB, SK_MALLORY, pubkey_hex, sign_message
from consensus import sender_policy
from consensus.bls import verify as bls_verify
from consensus.policy_mock import MockPolicyEvaluator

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
ALICE = pubkey_hex(SK_ALICE)      # owner
BOB = pubkey_hex(SK_BOB)          # recipient
MALLORY = pubkey_hex(SK_MALLORY)  # executor / hostile actor

# Network A is the shipped testnet identity; B is a second network with
# a different genesis. Only the binding is measured, not either chain.
_GENESIS_A = json.loads(
    (ROOT / "networks" / "tau-testnet-v2" / "genesis.json").read_text())
NET_A = (_GENESIS_A["network_id"], _GENESIS_A["block_0"]["hash"])
NET_B = ("tau-testnet-v3",
         hashlib.sha256(b"tau-testnet-v3 genesis").hexdigest())

AMOUNT = 651          # odd amount, as in the earlier lanes
FEE = 7               # execution fee reimbursed to the executor
FEE_LIMIT = 10
CEILING = 8000        # design combined ceiling per block
EXEC_COST = 41        # counted prototype units per execution
K_PER_BLOCK = 64


def ts(y, m, d, hh=0, mm=0, ss=0):
    return int(datetime(y, m, d, hh, mm, ss,
                        tzinfo=timezone.utc).timestamp())


def _canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def _sign(sk, payload: dict) -> str:
    digest = hashlib.sha256(_canonical(payload)).digest()
    return sign_message(sk, digest).hex()


def _check_sig(pk_hex, payload: dict, sig_hex) -> bool:
    digest = hashlib.sha256(_canonical(payload)).digest()
    try:
        return bls_verify(bytes.fromhex(pk_hex), digest,
                          bytes.fromhex(sig_hex))
    except Exception:
        return False


# ------------------------------------------------------------- o5 clause
def o5_body(limit: int) -> str:
    """Owner clause: block when i1 (amount) exceeds limit."""
    return ("(i1[t]:bv[24] > { #x%06x }:bv[24]) ? "
            "(o5[t]:bv[24] = { #x000000 }:bv[24]) : "
            "(o5[t]:bv[24] = { #x000001 }:bv[24])" % limit)


@pytest.fixture(autouse=True)
def _o5_evaluator():
    """Mock job: deterministic evaluator with the same semantics for
    the one clause shape used here. Native job: main's real engine
    evaluator, untouched. The label is printed by the tests."""
    if not tau_manager.is_force_test_enabled():
        yield "real-engine"
        return

    def decide(body, inputs):
        m = re.search(r"i1\[t\]:bv\[24\] > \{ #x([0-9a-f]+) \}", body)
        if not m:
            return None
        return "0" if int(inputs.get("i1", "0")) > int(m.group(1), 16) \
            else "1"

    for pool in ("admission", "apply"):
        sender_policy.set_evaluator(
            pool, MockPolicyEvaluator(decide=decide, pool=pool))
    yield "mock-evaluator"
    for pool in ("admission", "apply"):
        sender_policy.set_evaluator(pool, None)


def o5_blocks(body, amount, now, pool):
    if not body:
        return False
    blocked, _detail = sender_policy.clause_blocks(
        body, {1: str(amount), 5: str(now)}, pool=pool)
    return blocked


# ------------------------------------------------------------- calendar
def due_instant(year, month, anchor_day, anchor_secs=0):
    """Clamped anchor instant: last-day rule for short months, UTC."""
    day = min(anchor_day, _cal.monthrange(year, month)[1])
    return ts(year, month, day) + anchor_secs


def _add_months(year, month, n):
    total = (year * 12 + (month - 1)) + n
    return total // 12, total % 12 + 1


@dataclass
class Terms:
    owner: str
    auth_id: int
    version: int
    recipient: str
    amount: int
    cap_period: int
    max_total: int
    anchor_day: int
    anchor_secs: int        # UTC seconds into the anchor day
    start: int              # epoch; first due is first anchor >= start
    expiry: int             # epoch; execution requires now < expiry
    occurrence_limit: int
    fee_limit: int

    def first_due(self):
        dt = datetime.fromtimestamp(self.start, tz=timezone.utc)
        y, m = dt.year, dt.month
        if due_instant(y, m, self.anchor_day, self.anchor_secs) < self.start:
            y, m = _add_months(y, m, 1)
        return y, m

    def due_of_period(self, period):
        y, m = _add_months(*self.first_due(), period)
        return due_instant(y, m, self.anchor_day, self.anchor_secs)

    def period_at(self, now):
        """Latest period whose due instant is <= now, or -1."""
        y0, m0 = self.first_due()
        dt = datetime.fromtimestamp(now, tz=timezone.utc)
        p = (dt.year - y0) * 12 + (dt.month - m0)
        while p >= 0 and self.due_of_period(p) > now:
            p -= 1
        while self.due_of_period(p + 1) <= now:
            p += 1
        return p


def make_terms(**over):
    base = dict(owner=ALICE, auth_id=1, version=1, recipient=BOB,
                amount=AMOUNT, cap_period=700, max_total=10 ** 9,
                anchor_day=31, anchor_secs=0, start=ts(2027, 1, 1),
                expiry=ts(2029, 1, 1), occurrence_limit=10 ** 9,
                fee_limit=FEE_LIMIT)
    base.update(over)
    return Terms(**base)


def signed_payload(kind, net, terms: Terms | None = None, **extra):
    payload = {"domain": "tau-b01-record-v1", "kind": kind,
               "network_id": net[0], "genesis_hash": net[1]}
    if terms is not None:
        payload["terms"] = vars(terms)
    payload.update(extra)
    return payload


@dataclass
class Record:
    terms: Terms
    status: str = "active"       # active | cancelled | expired | exhausted
    spent_total: int = 0
    occurrences: int = 0
    last_period: int = -1


@dataclass
class Node:
    """One network's handler state. Admission never mutates it."""
    net: tuple
    balances: dict = field(default_factory=dict)
    records: dict = field(default_factory=dict)   # (owner, id) -> Record
    o5: dict = field(default_factory=dict)        # owner -> clause body

    def state_hash(self):
        snap = {
            "balances": self.balances,
            "records": {f"{k[0]}:{k[1]}": [vars(r.terms), r.status,
                                            r.spent_total, r.occurrences,
                                            r.last_period]
                        for k, r in sorted(self.records.items())},
            "o5": self.o5,
        }
        return hashlib.sha256(_canonical(snap)).hexdigest()

    # -- owner-signed lifecycle transactions -------------------------
    def _owner_tx(self, kind, payload, sig):
        if (payload.get("network_id"), payload.get("genesis_hash")) \
                != self.net or payload.get("domain") != "tau-b01-record-v1" \
                or payload.get("kind") != kind:
            return "REJECT_NETWORK"
        terms = Terms(**payload["terms"])
        if not _check_sig(terms.owner, payload, sig):
            return "REJECT_SIG"
        key = (terms.owner, terms.auth_id)
        cur = self.records.get(key)
        if kind == "create":
            if cur is not None:
                return "REJECT_EXISTS"
            if not (1 <= terms.anchor_day <= 31
                    and 0 <= terms.anchor_secs < 86400
                    and 0 < terms.amount <= terms.cap_period
                    and terms.expiry > terms.start):
                return "REJECT_BOUNDS"
            self.records[key] = Record(terms)
            return "CREATED"
        if cur is None:
            return "UNKNOWN_RECORD"
        if kind == "update":
            # New version only; lineage state (last period, spent,
            # occurrences) carries over, so replacement cannot reset
            # exact-once. A replayed older version is rejected.
            if terms.version <= cur.terms.version:
                return "REJECT_VERSION"
            if cur.status != "active":
                return "INACTIVE"
            cur.terms = terms
            return "UPDATED"
        if kind == "cancel":
            if terms.version != cur.terms.version:
                return "REJECT_VERSION"
            if cur.status == "active":
                cur.status = "cancelled"
            return "CANCELLED"
        return "REJECT_KIND"

    def create(self, payload, sig):
        return self._owner_tx("create", payload, sig)

    def update(self, payload, sig):
        return self._owner_tx("update", payload, sig)

    def cancel(self, payload, sig):
        return self._owner_tx("cancel", payload, sig)

    # -- execution: admission verdict and apply share one function ---
    def verdict(self, owner, auth_id, now, fee_quote=FEE,
                ceiling_left=CEILING, execs_left=K_PER_BLOCK,
                pool="admission"):
        """(label, retryable). Pure: reads state, mutates nothing."""
        rec = self.records.get((owner, auth_id))
        if rec is None:
            return "UNKNOWN_RECORD", False
        t = rec.terms
        if rec.status == "cancelled":
            return "CANCELLED", False
        if rec.status in ("expired", "exhausted"):
            return rec.status.upper(), False
        if now >= t.expiry:
            return "EXPIRED", False
        period = t.period_at(now)
        if period < 0:
            return "NOT_DUE", True
        if period <= rec.last_period:
            # Same period again, or an attempt stamped in an older
            # period after a later one paid: never back-collect.
            return "ALREADY_PAID_THIS_PERIOD", True
        if rec.occurrences >= t.occurrence_limit \
                or rec.spent_total + t.amount > t.max_total:
            return "EXHAUSTED", False
        if fee_quote > t.fee_limit:
            return "FEE_LIMIT", True
        if execs_left <= 0:
            return "EXECUTION_CAP", True
        if ceiling_left < EXEC_COST:
            return "CEILING", True
        if o5_blocks(self.o5.get(owner, ""), t.amount, now, pool):
            return "O5_BLOCKED", True
        if self.balances.get(owner, 0) < t.amount + fee_quote:
            return "INSUFFICIENT", True
        return "PAID", False

    def admission(self, owner, auth_id, now, **kw):
        return self.verdict(owner, auth_id, now, pool="admission", **kw)

    def apply_execute(self, payload, sig, executor, now, **kw):
        """Apply one execute transaction on a staged copy; commit only
        the verdict's own transition. Returns (label, retryable)."""
        if (payload.get("network_id"), payload.get("genesis_hash")) \
                != self.net or payload.get("domain") != "tau-b01-record-v1" \
                or payload.get("kind") != "execute":
            return "REJECT_NETWORK", False
        if set(payload) - {"domain", "kind", "network_id",
                           "genesis_hash", "owner", "auth_id", "version"}:
            return "REJECT_FACTS", False
        if not _check_sig(executor, payload, sig):
            return "REJECT_SIG", False
        rec = self.records.get((payload["owner"], payload["auth_id"]))
        if rec is not None and payload["version"] != rec.terms.version:
            return "REJECT_VERSION", False
        staged = copy.deepcopy(self)
        label, retryable = staged.verdict(
            payload["owner"], payload["auth_id"], now, pool="apply", **kw)
        srec = staged.records.get((payload["owner"], payload["auth_id"]))
        if label == "PAID":
            t = srec.terms
            fee = kw.get("fee_quote", FEE)
            staged.balances[t.owner] -= t.amount + fee
            staged.balances[t.recipient] = \
                staged.balances.get(t.recipient, 0) + t.amount
            staged.balances[executor] = \
                staged.balances.get(executor, 0) + fee
            srec.spent_total += t.amount
            srec.occurrences += 1
            srec.last_period = t.period_at(now)
        elif label in ("EXPIRED", "EXHAUSTED") and srec is not None:
            srec.status = label.lower()
        else:
            return label, retryable   # no state change at all
        self.balances, self.records = staged.balances, staged.records
        return label, retryable


def fresh_node(net=NET_A, balance=10 ** 7, terms=None, o5=""):
    node = Node(net=net, balances={ALICE: balance, BOB: 0, MALLORY: 0})
    terms = terms or make_terms()
    payload = signed_payload("create", net, terms)
    assert node.create(payload, _sign(SK_ALICE, payload)) == "CREATED"
    if o5:
        node.o5[ALICE] = o5
    return node


def exec_tx(node, version=1, sk=SK_MALLORY, executor=MALLORY, **extra):
    payload = signed_payload("execute", node.net, owner=ALICE, auth_id=1,
                             version=version, **extra)
    return payload, _sign(sk, payload), executor


def execute(node, now, **kw):
    payload, sig, executor = exec_tx(node, version=kw.pop("version", 1))
    return node.apply_execute(payload, sig, executor, now, **kw)


# ------------------------------------------------------------- 1. calendar
def test_calendar_clamp_matrix_exact_once():
    # Anchor 31 across 2027 (non-leap) and 2028 (leap): clamped due
    # dates, each period paid exactly once, second attempt refused.
    terms = make_terms()
    expected = {}
    for y in (2027, 2028):
        for m in range(1, 13):
            expected[(y, m)] = min(31, _cal.monthrange(y, m)[1])
    assert expected[(2027, 2)] == 28 and expected[(2028, 2)] == 29
    assert expected[(2027, 4)] == expected[(2027, 6)] == 30
    assert expected[(2027, 9)] == expected[(2027, 11)] == 30
    assert expected[(2027, 1)] == expected[(2027, 3)] == 31

    node = fresh_node(terms=terms)
    paid = 0
    for period in range(24):
        due = terms.due_of_period(period)
        dt = datetime.fromtimestamp(due, tz=timezone.utc)
        assert dt.day == expected[(dt.year, dt.month)], (period, dt)
        assert (dt.hour, dt.minute, dt.second) == (0, 0, 0)
        label, _ = execute(node, due)
        assert label == "PAID", (period, label)
        label2, _ = execute(node, due + 3600)
        assert label2 == "ALREADY_PAID_THIS_PERIOD", (period, label2)
        paid += 1
    rec = node.records[(ALICE, 1)]
    assert paid == 24 and rec.occurrences == 24
    assert rec.spent_total == 24 * AMOUNT
    assert node.balances[BOB] == 24 * AMOUNT
    emit(f"LIFECYCLE-B01 calendar anchor31 2027-2028 periods=24 "
         f"feb=28/29 apr-jun-sep-nov=30 spent={rec.spent_total} "
         f"exact-once every period")

    # Anchors 29 and 30: February clamps, other months exact.
    for anchor, feb27, feb28 in ((29, 28, 29), (30, 28, 29)):
        t = make_terms(anchor_day=anchor)
        node = fresh_node(terms=t)
        dues = [datetime.fromtimestamp(t.due_of_period(p),
                                       tz=timezone.utc)
                for p in range(24)]
        febs = [d.day for d in dues if d.month == 2]
        assert febs == [feb27, feb28], (anchor, febs)
        assert all(d.day == anchor for d in dues if d.month not in (2,))
        for p in range(24):
            assert execute(node, t.due_of_period(p))[0] == "PAID"
            assert execute(node, t.due_of_period(p) + 1)[0] == \
                "ALREADY_PAID_THIS_PERIOD"
        emit(f"LIFECYCLE-B01 calendar anchor{anchor} feb={feb27}/{feb28} "
             f"periods=24 exact-once")


def test_calendar_utc_boundaries_missed_and_expiry_on_clamp():
    # First due is the clamped 2027-02-28 00:00:00 UTC (start Feb 1).
    terms = make_terms(start=ts(2027, 2, 1))
    due = ts(2027, 2, 28)
    assert terms.due_of_period(0) == due
    node = fresh_node(terms=terms)
    assert node.admission(ALICE, 1, due - 1) == ("NOT_DUE", True)
    assert execute(node, due - 1)[0] == "NOT_DUE"
    assert node.balances[BOB] == 0
    assert execute(node, due)[0] == "PAID"          # exact second
    assert execute(node, due)[0] == "ALREADY_PAID_THIS_PERIOD"
    assert execute(node, ts(2027, 3, 31) - 1)[0] == \
        "ALREADY_PAID_THIS_PERIOD"                  # window ends Mar 31
    emit("LIFECYCLE-B01 utc-boundary due-1s=NOT_DUE due=PAID "
         "same-second retry=ALREADY window-end-1s=ALREADY")

    # Anchor at 23:59:59 UTC on the clamp day; one second later is
    # March 1 but still the February period.
    terms = make_terms(start=ts(2027, 2, 1), anchor_secs=86399)
    due = ts(2027, 2, 28, 23, 59, 59)
    assert terms.due_of_period(0) == due
    node = fresh_node(terms=terms)
    assert execute(node, due - 1)[0] == "NOT_DUE"
    assert execute(node, due)[0] == "PAID"
    assert execute(node, due + 1)[0] == "ALREADY_PAID_THIS_PERIOD"
    assert execute(node, ts(2027, 3, 31, 23, 59, 59))[0] == "PAID"
    emit("LIFECYCLE-B01 utc-boundary anchor 23:59:59 clamp-day "
         "due=PAID +1s=ALREADY next-period=PAID")

    # Missed periods are skipped, never collected: pay Jan, skip
    # Feb+Mar, pay Apr once. Reversed attempt order, same totals.
    for order in ("forward", "reversed"):
        node = fresh_node()
        assert execute(node, ts(2027, 1, 31))[0] == "PAID"
        attempts = [ts(2027, 4, 30), ts(2027, 4, 30) + 60,
                    ts(2027, 5, 31)]
        if order == "reversed":
            attempts = attempts[::-1]
            # May first (pays May), then April attempts are inside
            # May's window: already-paid, no back-collection.
            labels = [execute(node, t)[0] for t in attempts]
            assert labels == ["PAID", "ALREADY_PAID_THIS_PERIOD",
                              "ALREADY_PAID_THIS_PERIOD"], labels
        else:
            labels = [execute(node, t)[0] for t in attempts]
            assert labels == ["PAID", "ALREADY_PAID_THIS_PERIOD",
                              "PAID"], labels
        rec = node.records[(ALICE, 1)]
        assert node.balances[BOB] == rec.spent_total
        emit(f"LIFECYCLE-B01 missed-period order={order} labels={labels} "
             f"spent={rec.spent_total} occurrences={rec.occurrences}")
    node = fresh_node()
    execute(node, ts(2027, 1, 31))
    execute(node, ts(2027, 4, 30))
    assert node.balances[BOB] == 2 * AMOUNT     # not 4 periods' worth

    # Expiry exactly on the clamp instant: no payment that period.
    # Expiry one second after: payment at the due second stands.
    for expiry, want in ((ts(2027, 2, 28), "EXPIRED"),
                         (ts(2027, 2, 28) + 1, "PAID"),
                         (ts(2027, 2, 28, 12), "PAID")):
        terms = make_terms(start=ts(2027, 2, 1), expiry=expiry)
        node = fresh_node(terms=terms)
        label, retryable = execute(node, ts(2027, 2, 28))
        assert label == want and not retryable, (expiry, label)
        assert node.balances[BOB] == (AMOUNT if want == "PAID" else 0)
        if want == "EXPIRED":
            assert node.records[(ALICE, 1)].status == "expired"
            assert execute(node, ts(2027, 3, 31))[0] == "EXPIRED"
    emit("LIFECYCLE-B01 expiry-on-clamp exact=EXPIRED no-pay "
         "+1s=PAID clamp-day-noon-expiry=PAID")

    # Occurrence limit and max-total bind exactly (odd totals).
    terms = make_terms(occurrence_limit=3, max_total=3 * AMOUNT)
    node = fresh_node(terms=terms)
    for p in range(3):
        assert execute(node, terms.due_of_period(p))[0] == "PAID"
    assert execute(node, terms.due_of_period(3))[0] == "EXHAUSTED"
    assert node.balances[BOB] == 3 * AMOUNT == 1953
    emit("LIFECYCLE-B01 occurrence-limit=3 max-total=1953 "
         "fourth=EXHAUSTED")


def test_calendar_scale_reversed_install_order():
    # 129 records, anchor 31, all due on the 2027-02-28 clamp; blocks
    # of K=64 drain them exact-once; reversed install order identical.
    totals = []
    for order in ("forward", "reversed"):
        node = Node(net=NET_A, balances={BOB: 0, MALLORY: 0})
        owners = []
        for i in range(129):
            owner = pubkey_hex(0xB01000 + i)
            owners.append(owner)
            node.balances[owner] = 10 ** 6
        ids = list(range(129))
        if order == "reversed":
            ids = ids[::-1]
        for i in ids:
            terms = make_terms(owner=owners[i], auth_id=i,
                               start=ts(2027, 2, 1))
            payload = signed_payload("create", NET_A, terms)
            assert node.create(payload,
                               _sign(0xB01000 + i, payload)) == "CREATED"
        due = ts(2027, 2, 28)
        blocks = 0
        remaining = list(range(129))
        while remaining:
            blocks += 1
            batch, remaining = remaining[:K_PER_BLOCK], \
                remaining[K_PER_BLOCK:]
            for i in batch:
                payload = signed_payload(
                    "execute", NET_A, owner=owners[i], auth_id=i,
                    version=1)
                label, _ = node.apply_execute(
                    payload, _sign(SK_MALLORY, payload), MALLORY, due,
                    execs_left=K_PER_BLOCK)
                assert label == "PAID", (i, label)
        # Every second attempt in the same window is refused.
        refused = 0
        for i in range(129):
            payload = signed_payload("execute", NET_A, owner=owners[i],
                                     auth_id=i, version=1)
            label, _ = node.apply_execute(
                payload, _sign(SK_MALLORY, payload), MALLORY, due + 60)
            assert label == "ALREADY_PAID_THIS_PERIOD"
            refused += 1
        totals.append((node.balances[BOB], blocks, refused))
    assert totals[0] == totals[1] == (129 * AMOUNT, 3, 129)
    emit(f"LIFECYCLE-B01 calendar-scale records=129 clamp=2027-02-28 "
         f"blocks-of-64={totals[0][1]} total={totals[0][0]} "
         f"second-attempts-refused=129 reversed-install identical")


# ------------------------------------------------- 2. cross-network replay
def test_cross_network_replay_rejected_both_ways():
    assert NET_A[0] == "tau-testnet-v2" and NET_A != NET_B
    for src, dst in ((NET_A, NET_B), (NET_B, NET_A)):
        terms = make_terms()
        create = signed_payload("create", src, terms)
        sig = _sign(SK_ALICE, create)
        home = Node(net=src, balances={ALICE: 10 ** 6, BOB: 0,
                                       MALLORY: 0})
        away = Node(net=dst, balances={ALICE: 10 ** 6, BOB: 0,
                                       MALLORY: 0})
        # Create replayed on the wrong network: rejected, no record,
        # no debit. Same-network control passes and pays.
        assert away.create(create, sig) == "REJECT_NETWORK"
        assert away.records == {} and away.balances[ALICE] == 10 ** 6
        assert home.create(create, sig) == "CREATED"
        assert execute(home, ts(2027, 1, 31))[0] == "PAID"
        assert home.balances[BOB] == AMOUNT

        # A record also exists on the away network (installed with
        # away-bound terms). Update, cancel and execute signed for
        # the home network must not touch it.
        away_create = signed_payload("create", dst, terms)
        assert away.create(away_create,
                           _sign(SK_ALICE, away_create)) == "CREATED"
        v2 = make_terms(version=2, amount=653)
        upd = signed_payload("update", src, v2)
        assert away.update(upd, _sign(SK_ALICE, upd)) == "REJECT_NETWORK"
        assert away.records[(ALICE, 1)].terms.amount == AMOUNT
        can = signed_payload("cancel", src, terms)
        assert away.cancel(can, _sign(SK_ALICE, can)) == "REJECT_NETWORK"
        assert away.records[(ALICE, 1)].status == "active"
        exe = signed_payload("execute", src, owner=ALICE, auth_id=1,
                             version=1)
        label, _ = away.apply_execute(
            exe, _sign(SK_MALLORY, exe), MALLORY, ts(2027, 1, 31))
        assert label == "REJECT_NETWORK"
        assert away.balances == {ALICE: 10 ** 6, BOB: 0, MALLORY: 0}
        # Away-network control still pays exactly once.
        assert execute(away, ts(2027, 1, 31))[0] == "PAID"
        assert away.balances[BOB] == AMOUNT
        emit(f"LIFECYCLE-B01 cross-network {src[0]}->{dst[0]} "
             f"create/update/cancel/execute=REJECT_NETWORK "
             f"wrong-network-debit=0 controls=PAID")

    # Hostile mutations of a correctly bound payload.
    node = Node(net=NET_A, balances={ALICE: 10 ** 6, BOB: 0, MALLORY: 0})
    terms = make_terms()
    good = signed_payload("create", NET_A, terms)
    sig = _sign(SK_ALICE, good)
    for name, mutated in (
            ("network-id-swapped", dict(good, network_id=NET_B[0])),
            ("genesis-swapped", dict(good, genesis_hash=NET_B[1])),
            ("binding-stripped", {k: v for k, v in good.items()
                                  if k not in ("network_id",
                                               "genesis_hash")}),
            ("amount-raised", signed_payload(
                "create", NET_A, make_terms(amount=10 ** 6))),
            ("recipient-swapped", signed_payload(
                "create", NET_A, make_terms(recipient=MALLORY)))):
        label = node.create(mutated, sig)
        assert label in ("REJECT_NETWORK", "REJECT_SIG"), (name, label)
        emit(f"LIFECYCLE-B01 cross-network hostile {name}={label}")
    # Wrong signer on a well-bound payload.
    assert node.create(good, _sign(SK_MALLORY, good)) == "REJECT_SIG"
    assert node.records == {}
    assert node.create(good, sig) == "CREATED"
    # Replay of the same create, and version rollback after update.
    assert node.create(good, sig) == "REJECT_EXISTS"
    v2 = signed_payload("update", NET_A, make_terms(version=2,
                                                    amount=653))
    assert node.update(v2, _sign(SK_ALICE, v2)) == "UPDATED"
    v1 = signed_payload("update", NET_A, make_terms(version=1))
    assert node.update(v1, _sign(SK_ALICE, v1)) == "REJECT_VERSION"
    # Execute naming the superseded version, and fact-carrying execute.
    payload, esig, executor = exec_tx(node, version=1)
    assert node.apply_execute(payload, esig, executor,
                              ts(2027, 1, 31))[0] == "REJECT_VERSION"
    payload, esig, executor = exec_tx(node, version=2, amount=1)
    assert node.apply_execute(payload, esig, executor,
                              ts(2027, 1, 31))[0] == "REJECT_FACTS"
    assert node.balances[BOB] == 0
    emit("LIFECYCLE-B01 cross-network hostile wrong-signer=REJECT_SIG "
         "replay-create=REJECT_EXISTS rollback=REJECT_VERSION "
         "superseded-execute=REJECT_VERSION fact-execute=REJECT_FACTS")


def test_update_lineage_exact_once_across_replacement():
    node = fresh_node()
    assert execute(node, ts(2027, 1, 31))[0] == "PAID"       # 651 v1
    v2 = signed_payload("update", NET_A,
                        make_terms(version=2, amount=653))
    assert node.update(v2, _sign(SK_ALICE, v2)) == "UPDATED"
    # Same period after replacement: lineage already paid, no second.
    assert execute(node, ts(2027, 2, 27), version=2)[0] == \
        "ALREADY_PAID_THIS_PERIOD"
    assert execute(node, ts(2027, 2, 28), version=2)[0] == "PAID"
    assert node.balances[BOB] == 651 + 653
    emit("LIFECYCLE-B01 update-lineage jan=651 same-period-after-"
         "replacement=ALREADY feb-clamp=653 total=1304")


# --------------------------------------------- 3. admission = apply agree
def test_admission_apply_agreement_same_state(_o5_evaluator):
    due = ts(2027, 1, 31)
    cells = []

    def cell(name, node, now, want, **kw):
        before = node.state_hash()
        adm = node.admission(ALICE, 1, now, **kw)
        assert node.state_hash() == before, name   # dry-run, no mutation
        app = execute(node, now, **kw)
        assert adm == app == want, (name, adm, app, want)
        cells.append(name)
        emit(f"LIFECYCLE-B01 admission=apply {name} verdict={adm[0]} "
             f"retryable={adm[1]}")
        return node

    cell("due", fresh_node(), due, ("PAID", False))
    cell("not-due", fresh_node(), due - 1, ("NOT_DUE", True))
    # Exact balance amount+fee pays; one unit below does not, and the
    # marker does not advance: funding then retrying pays once.
    cell("balance-exact", fresh_node(balance=AMOUNT + FEE), due,
         ("PAID", False))
    node = cell("balance-one-below", fresh_node(balance=AMOUNT + FEE - 1),
                due, ("INSUFFICIENT", True))
    assert node.balances[BOB] == 0
    node.balances[ALICE] += 1
    assert execute(node, due)[0] == "PAID"
    assert execute(node, due)[0] == "ALREADY_PAID_THIS_PERIOD"
    emit("LIFECYCLE-B01 admission=apply insufficient-retry-after-"
         "funding=PAID exact-once")
    # Fee limit: quote at the limit pays, one above refused, no debit.
    cell("fee-at-limit", fresh_node(), due, ("PAID", False),
         fee_quote=FEE_LIMIT)
    node = cell("fee-over-limit", fresh_node(), due, ("FEE_LIMIT", True),
                fee_quote=FEE_LIMIT + 1)
    assert node.balances[BOB] == 0
    # Ceiling / execution cap exhausted: deferred labelled, next
    # block (full ceiling) pays.
    node = cell("ceiling-one-below", fresh_node(), due,
                ("CEILING", True), ceiling_left=EXEC_COST - 1)
    assert execute(node, due, ceiling_left=EXEC_COST)[0] == "PAID"
    cell("ceiling-exact", fresh_node(), due, ("PAID", False),
         ceiling_left=EXEC_COST)
    node = cell("execution-cap-full", fresh_node(), due,
                ("EXECUTION_CAP", True), execs_left=0)
    assert execute(node, due, execs_left=1)[0] == "PAID"
    # o5 clause: limit one below the amount blocks, at the amount
    # allows. Evaluated through main's sender_policy (see header).
    cell("o5-blocks", fresh_node(o5=o5_body(AMOUNT - 1)), due,
         ("O5_BLOCKED", True))
    cell("o5-at-amount", fresh_node(o5=o5_body(AMOUNT)), due,
         ("PAID", False))
    # Cancelled and expired are terminal and agree.
    node = fresh_node()
    can = signed_payload("cancel", NET_A, make_terms())
    assert node.cancel(can, _sign(SK_ALICE, can)) == "CANCELLED"
    cell("cancelled", node, due, ("CANCELLED", False))
    terms = make_terms(expiry=due)
    cell("expired-at-due", fresh_node(terms=terms), due,
         ("EXPIRED", False))
    # Unknown record.
    node = Node(net=NET_A, balances={ALICE: 1})
    assert node.admission(ALICE, 9, due) == ("UNKNOWN_RECORD", False)
    emit(f"LIFECYCLE-B01 admission=apply same-state cells={len(cells)} "
         f"all agree, admission dry-run mutated nothing, "
         f"o5-evaluator={_o5_evaluator}")


def test_admission_apply_divergence_only_labelled_no_partial():
    """State changes between admission and apply (earlier transactions
    in the same block): divergence is always a declared label, the
    recipient is never partially paid, and retryable labels really
    can succeed later without a new signature."""
    due = ts(2027, 1, 31)
    divergences = []

    def diverge(name, mutate, want_apply, retryable):
        node = fresh_node(balance=10 ** 6)
        adm = node.admission(ALICE, 1, due)
        assert adm == ("PAID", False), (name, adm)
        mutate(node)
        bob_before = node.balances[BOB]
        app = execute(node, due)
        assert app == (want_apply, retryable), (name, app)
        assert node.balances[BOB] == bob_before, name
        divergences.append(name)
        emit(f"LIFECYCLE-B01 admission!=apply {name} admission=PAID "
             f"apply={want_apply} retryable={retryable} partial=0")
        return node

    # Earlier transfer drains the owner below amount+fee.
    node = diverge("balance-drained",
                   lambda n: n.balances.__setitem__(ALICE, AMOUNT),
                   "INSUFFICIENT", True)
    node.balances[ALICE] = AMOUNT + FEE
    assert execute(node, due)[0] == "PAID"      # retry succeeds
    # Owner cancels earlier in the block (canonical order decides).
    def cancel_first(n):
        can = signed_payload("cancel", NET_A, make_terms())
        assert n.cancel(can, _sign(SK_ALICE, can)) == "CANCELLED"
    diverge("cancel-earlier-in-block", cancel_first, "CANCELLED", False)
    # Reverse race: execute earlier in the block pays, cancel after
    # does not claw it back; next period is cancelled.
    node = fresh_node()
    assert execute(node, due)[0] == "PAID"
    cancel_first(node)
    assert node.balances[BOB] == AMOUNT
    assert execute(node, ts(2027, 2, 28))[0] == "CANCELLED"
    emit("LIFECYCLE-B01 race execute-then-cancel paid=651 kept, "
         "next-period=CANCELLED")
    # o5 clause tightened between admission and apply.
    node = diverge("o5-tightened",
                   lambda n: n.o5.__setitem__(ALICE, o5_body(AMOUNT - 1)),
                   "O5_BLOCKED", True)
    node.o5[ALICE] = o5_body(AMOUNT)
    assert execute(node, due)[0] == "PAID"
    # Duplicate execute earlier in the block.
    def execute_first(n):
        assert execute(n, due)[0] == "PAID"
    node = fresh_node(balance=10 ** 6)
    adm = node.admission(ALICE, 1, due)
    execute_first(node)
    app = execute(node, due)
    assert adm == ("PAID", False)
    assert app == ("ALREADY_PAID_THIS_PERIOD", True)
    assert node.balances[BOB] == AMOUNT        # paid once, not twice
    divergences.append("duplicate-execute-earlier")
    emit("LIFECYCLE-B01 admission!=apply duplicate-execute-earlier "
         "apply=ALREADY_PAID_THIS_PERIOD total=651")
    # Ceiling consumed by earlier work in the block.
    node = fresh_node()
    assert node.admission(ALICE, 1, due,
                          ceiling_left=CEILING) == ("PAID", False)
    assert execute(node, due, ceiling_left=EXEC_COST - 1) == \
        ("CEILING", True)
    assert node.balances[BOB] == 0
    assert execute(node, due, ceiling_left=CEILING)[0] == "PAID"
    divergences.append("ceiling-consumed")
    emit("LIFECYCLE-B01 admission!=apply ceiling-consumed "
         "apply=CEILING retryable=True next-block=PAID")
    # Favourable divergence: admission insufficient, funding lands
    # before apply, apply pays.
    node = fresh_node(balance=AMOUNT)
    assert node.admission(ALICE, 1, due) == ("INSUFFICIENT", True)
    node.balances[ALICE] += FEE
    assert execute(node, due)[0] == "PAID"
    divergences.append("funding-lands")
    emit(f"LIFECYCLE-B01 admission!=apply funding-lands "
         f"admission=INSUFFICIENT apply=PAID; divergences="
         f"{len(divergences)} all labelled, partial payments=0")


def test_main_signing_preimage_has_no_network_binding_yet():
    """Factual pin for the design decision above: main's current
    transaction signing preimage carries no network/genesis field, so
    the record transaction types proposed here must add the binding
    measured in this file. This asserts the preimage shape only."""
    from consensus.tx_signing import signing_message_bytes
    payload = {"sender_pubkey": ALICE, "sequence_number": 0,
               "expiration_time": 9999999999, "fee_limit": "100",
               "tx_type": "user_tx", "operations": {}}
    keys = sorted(json.loads(signing_message_bytes(payload)))
    assert not any("network" in k or "genesis" in k or "chain" in k
                   for k in keys), keys
    emit(f"LIFECYCLE-B01 main tx signing preimage keys={keys} "
         f"network/genesis binding absent -> record terms add it")
