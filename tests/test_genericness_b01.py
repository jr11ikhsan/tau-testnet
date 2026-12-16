"""B01 genericness prototype: recurring, split and royalty payments
through ONE generic evaluator, one parameter table, one acceptance
matrix. No per-type handler.

Design context (Bounty 01, issue #34): an execution transaction
names only (owner, authorization id); it cannot supply or alter
recipient, amount, schedule or policy, and a fact-carrying trigger
is rejected. The owner's current o5 policy is re-evaluated at apply
against the real recipients and amounts. The executor pays the
transaction fee and is reimbursed up to the signed fee limit on
success. Composition (split/royalty) settles as one group in a
single apply step, residual leg absorbing rounding.

State on main 920e551 (tau-lang pin 0cfd91ba, v0.8.6): the
standing-payment record transaction types do not exist, so this is
prototype test code, not node code. It measures the claim that the
three payment kinds need no separate handlers: one evaluate()
function, a KIND_TABLE with one parameter row per kind, and the
same acceptance matrix run against every kind.

The single leg formula for every kind: each non-residual leg gets
floor(total * bps / 10000); the last (residual) leg absorbs the
remainder, so leg amounts always sum to the total exactly.
Recurring is one residual leg (the full amount); split is
2000 bps + residual; royalty is 500 + 1900 bps + residual. Kinds
differ only in table parameters (leg count bounds, first-leg bps
cap), never in code path: evaluate() contains no branch on the
kind name, which the structural test below checks directly, and a
fourth kind added as one runtime table row passes the same matrix
with no evaluator change.

Apply re-checks everything from current state -- status, period
marker/replay, due time, current policy per leg, owner balance --
so an admission-time snapshot that passed does not carry a stale
decision into apply. Only a PAID execution mutates balances and
the period marker, atomically; every labelled rejection mutates
nothing and a later retry that succeeds pays exactly once.
Missed periods are skipped: one execution pays one period.
"""
import copy
import inspect

FEE = 10
ANCHOR = 1_700_000_000
PERIOD = 30 * 86400

# One row per payment kind. Parameters only -- no behaviour.
KIND_TABLE = {
    "recurring": {"min_legs": 1, "max_legs": 1,
                  "first_leg_bps_max": None},
    "split": {"min_legs": 2, "max_legs": 16,
              "first_leg_bps_max": None},
    "royalty": {"min_legs": 2, "max_legs": 16,
                "first_leg_bps_max": 1000},
}


def emit(msg):
    print("GENERICNESS", msg, flush=True)


class State:
    """Balances, authorization records, current owner policy.
    Prototype only."""

    def __init__(self):
        self.balances = {}
        self.records = {}       # (owner, id) -> record dict
        self.o5_max = {}        # owner -> max amount per leg
        self.o5_denied = {}     # owner -> set of denied payees

    def fund(self, who, amount):
        self.balances[who] = self.balances.get(who, 0) + amount

    def install(self, owner, auth_id, kind, total, legs,
                fee_limit=FEE, anchor=ANCHOR, period=PERIOD):
        self.records[(owner, auth_id)] = {
            "kind": kind, "total": total, "legs": list(legs),
            "fee_limit": fee_limit, "anchor": anchor,
            "period": period, "last_period": -1,
            "status": "active", "spent_total": 0}

    def snapshot(self):
        return (dict(self.balances),
                {k: (v["last_period"], v["status"], v["spent_total"])
                 for k, v in self.records.items()})


def leg_amounts(total, legs):
    """The one leg formula: floor per bps leg, residual absorbs."""
    amounts = []
    assigned = 0
    for _payee, bps in legs[:-1]:
        amount = total * bps // 10000
        amounts.append(amount)
        assigned += amount
    amounts.append(total - assigned)     # residual leg, always last
    return amounts


def evaluate(state, trigger, executor, now):
    """The single generic evaluator for every payment kind.

    trigger must name exactly (owner, id). Everything else --
    kind, total, legs, schedule, policy, balance, marker -- is
    read from current state at apply time.
    """
    if set(trigger) != {"owner", "id"}:
        return "FACT_CARRYING_TRIGGER", []
    owner, auth_id = trigger["owner"], trigger["id"]
    rec = state.records.get((owner, auth_id))
    if rec is None:
        return "UNKNOWN_AUTHORIZATION", []
    row = KIND_TABLE.get(rec["kind"])
    if row is None:
        return "UNKNOWN_KIND", []
    legs = rec["legs"]
    bps_sum = sum(bps for _p, bps in legs if bps is not None)
    if (not row["min_legs"] <= len(legs) <= row["max_legs"]
            or legs[-1][1] is not None
            or any(bps is None for _p, bps in legs[:-1])
            or bps_sum >= 10000
            or (row["first_leg_bps_max"] is not None
                and legs[0][1] is not None
                and legs[0][1] > row["first_leg_bps_max"])):
        return "INVALID_LEGS", []
    if rec["status"] != "active":
        return "CANCELLED", []
    if now < rec["anchor"]:
        return "NOT_DUE", []
    period = (now - rec["anchor"]) // rec["period"]
    if period <= rec["last_period"]:
        return "ALREADY", []
    amounts = leg_amounts(rec["total"], legs)
    denied = state.o5_denied.get(owner, set())
    cap = state.o5_max.get(owner)
    for (payee, _bps), amount in zip(legs, amounts):
        if payee in denied or (cap is not None and amount > cap):
            return "O5_DENIED", []
    reimburse = min(FEE, rec["fee_limit"])
    if state.balances.get(owner, 0) < rec["total"] + reimburse:
        return "INSUFFICIENT", []
    # The single mutating step, identical for every kind.
    state.balances[owner] -= rec["total"] + reimburse
    state.balances[executor] = state.balances.get(executor, 0) \
        - FEE + reimburse
    receipts = []
    for (payee, _bps), amount in zip(legs, amounts):
        state.balances[payee] = state.balances.get(payee, 0) + amount
        receipts.append((payee, amount))
    rec["last_period"] = period
    rec["spent_total"] += rec["total"]
    return "PAID", receipts


def admit(state, trigger, executor, now):
    """Admission-time dry run on a copy; decides nothing."""
    return evaluate(copy.deepcopy(state), trigger, executor, now)[0]


# kind -> (total, legs, expected leg amounts)
SPECS = {
    "recurring": (651, [("payee", None)], [651]),
    "split": (101, [("alice", 2000), ("bob", None)], [20, 81]),
    "royalty": (101, [("creator", 500), ("alice", 1900),
                      ("bob", None)], [5, 19, 77]),
}
TRIGGER = {"owner": "owner", "id": "auth-1"}


def fresh(kind, balance=100000, **kw):
    total, legs, _amounts = SPECS[kind]
    state = State()
    state.fund("owner", balance)
    state.fund("executor", 1000)
    state.install("owner", "auth-1", kind, total, legs, **kw)
    return state


def run_matrix(kind):
    """The one acceptance matrix. Returns the label sequence;
    asserts exact amounts and no-mutation on every rejection."""
    total, _legs, amounts = SPECS[kind]
    labels = []

    # PAID exact, then replay ALREADY, marker/spent exact.
    s = fresh(kind)
    label, receipts = evaluate(s, TRIGGER, "executor", ANCHOR)
    labels.append(label)
    assert [a for _p, a in receipts] == amounts, (kind, receipts)
    assert sum(amounts) == total
    assert s.balances["owner"] == 100000 - total - FEE
    assert s.balances["executor"] == 1000      # fee fully reimbursed
    before = s.snapshot()
    labels.append(evaluate(s, TRIGGER, "executor", ANCHOR)[0])
    assert s.snapshot() == before
    # Second period pays again, same amounts, spent doubles.
    label, receipts = evaluate(s, TRIGGER, "executor",
                               ANCHOR + PERIOD)
    labels.append(label)
    assert [a for _p, a in receipts] == amounts
    assert s.records[("owner", "auth-1")]["spent_total"] == 2 * total

    # Not due before the anchor; at the anchor it pays once.
    s = fresh(kind)
    before = s.snapshot()
    labels.append(evaluate(s, TRIGGER, "executor", ANCHOR - 1)[0])
    assert s.snapshot() == before
    labels.append(evaluate(s, TRIGGER, "executor", ANCHOR)[0])

    # Policy denies the largest leg: no mutation, marker unmoved,
    # retry after the clause is fixed pays exactly once.
    s = fresh(kind)
    s.o5_max["owner"] = max(amounts) - 1
    before = s.snapshot()
    labels.append(evaluate(s, TRIGGER, "executor", ANCHOR)[0])
    assert s.snapshot() == before
    assert s.records[("owner", "auth-1")]["last_period"] == -1
    s.o5_max["owner"] = max(amounts)
    labels.append(evaluate(s, TRIGGER, "executor", ANCHOR)[0])
    labels.append(evaluate(s, TRIGGER, "executor", ANCHOR)[0])

    # Insufficient by one unit (total + fee - 1): nothing moves;
    # one more unit and it settles exactly.
    s = fresh(kind, balance=total + FEE - 1)
    before = s.snapshot()
    labels.append(evaluate(s, TRIGGER, "executor", ANCHOR)[0])
    assert s.snapshot() == before
    s.fund("owner", 1)
    labels.append(evaluate(s, TRIGGER, "executor", ANCHOR)[0])
    assert s.balances["owner"] == 0

    # Cancelled: labelled, nothing moves.
    s = fresh(kind)
    s.records[("owner", "auth-1")]["status"] = "cancelled"
    before = s.snapshot()
    labels.append(evaluate(s, TRIGGER, "executor", ANCHOR)[0])
    assert s.snapshot() == before

    # Fact-carrying triggers and wrong references: rejected whole.
    s = fresh(kind)
    before = s.snapshot()
    for bad in ({"owner": "owner", "id": "auth-1", "amount": 1},
                {"owner": "owner", "id": "auth-1",
                 "recipient": "mallory"},
                {"owner": "owner", "id": "auth-1", "period": 99},
                {"owner": "owner"}):
        labels.append(evaluate(s, bad, "executor", ANCHOR)[0])
    for bad in ({"owner": "mallory", "id": "auth-1"},
                {"owner": "owner", "id": "auth-2"}):
        labels.append(evaluate(s, bad, "executor", ANCHOR)[0])
    assert s.snapshot() == before

    # Fee limit caps reimbursement; executor bears the rest.
    s = fresh(kind, fee_limit=4)
    labels.append(evaluate(s, TRIGGER, "executor", ANCHOR)[0])
    assert s.balances["owner"] == 100000 - total - 4
    assert s.balances["executor"] == 1000 - FEE + 4

    # Missed periods skipped: five periods late pays one period.
    s = fresh(kind)
    label, receipts = evaluate(s, TRIGGER, "executor",
                               ANCHOR + 5 * PERIOD)
    labels.append(label)
    assert [a for _p, a in receipts] == amounts
    assert s.records[("owner", "auth-1")]["spent_total"] == total
    assert s.records[("owner", "auth-1")]["last_period"] == 5
    labels.append(evaluate(s, TRIGGER, "executor",
                           ANCHOR + 5 * PERIOD)[0])
    return labels


EXPECTED_LABELS = [
    "PAID", "ALREADY", "PAID",                    # pay, replay, period 2
    "NOT_DUE", "PAID",                            # schedule
    "O5_DENIED", "PAID", "ALREADY",               # policy + retry once
    "INSUFFICIENT", "PAID",                       # balance boundary
    "CANCELLED",                                  # status
    "FACT_CARRYING_TRIGGER", "FACT_CARRYING_TRIGGER",
    "FACT_CARRYING_TRIGGER", "FACT_CARRYING_TRIGGER",
    "UNKNOWN_AUTHORIZATION", "UNKNOWN_AUTHORIZATION",
    "PAID",                                       # fee-limit cap
    "PAID", "ALREADY",                            # missed skipped
]


def test_one_evaluator_three_kinds_exact_amounts():
    for kind, (total, _legs, amounts) in SPECS.items():
        s = fresh(kind)
        label, receipts = evaluate(s, TRIGGER, "executor", ANCHOR)
        assert label == "PAID"
        assert [a for _p, a in receipts] == amounts
        for (payee, _bps), amount in zip(SPECS[kind][1], amounts):
            assert s.balances[payee] == amount
        emit(f"{kind} total={total} legs={amounts} "
             f"sum={sum(amounts)} one fee={FEE} PAID")
    emit("recurring 651, split 101@20%=20/81, royalty "
         "5+19/77 all through evaluate(), KIND_TABLE rows="
         f"{len(KIND_TABLE)}")


def test_acceptance_matrix_identical_across_kinds():
    seen = {}
    for kind in SPECS:
        labels = run_matrix(kind)
        assert labels == EXPECTED_LABELS, (kind, labels)
        seen[kind] = labels
    assert len({tuple(v) for v in seen.values()}) == 1
    emit(f"acceptance matrix {len(EXPECTED_LABELS)} cells x "
         f"{len(SPECS)} kinds = "
         f"{len(EXPECTED_LABELS) * len(SPECS)} cells, label "
         "sequences identical across kinds: "
         + ",".join(EXPECTED_LABELS))


def test_executor_only_owner_id():
    # Any executor gets the identical outcome; the trigger carries
    # no facts, so there is nothing for an executor to alter.
    outcomes = []
    for executor in ("executor", "keeper-2", "mallory"):
        s = fresh("split")
        s.fund(executor, 1000)
        label, receipts = evaluate(s, TRIGGER, executor, ANCHOR)
        outcomes.append((label, tuple(receipts),
                         s.balances["alice"], s.balances["bob"],
                         s.balances["owner"]))
    assert len(set(outcomes)) == 1
    # Tampering attempts are rejected whole, state untouched,
    # for every kind.
    attempts = 0
    for kind in SPECS:
        s = fresh(kind)
        before = s.snapshot()
        for extra in ({"amount": 999999}, {"recipient": "mallory"},
                      {"legs": [("mallory", None)]},
                      {"fee_limit": 0}, {"now": 0}):
            bad = dict(TRIGGER, **extra)
            assert evaluate(s, bad, "mallory", ANCHOR)[0] \
                == "FACT_CARRYING_TRIGGER"
            attempts += 1
        assert s.snapshot() == before
    emit(f"executor swap 3 executors identical outcome; "
         f"{attempts} fact-carrying tamper triggers rejected, "
         "0 state change, all kinds")


def test_apply_rechecks_current_state():
    # Admission snapshot passes for every kind; policy, balance or
    # status then changes; apply re-checks and refuses labelled
    # with no partial debit and no marker movement.
    cells = 0
    for kind in SPECS:
        total, _legs, amounts = SPECS[kind]
        for mutation, expected in (
                ("policy", "O5_DENIED"),
                ("balance", "INSUFFICIENT"),
                ("cancel", "CANCELLED")):
            s = fresh(kind)
            assert admit(s, TRIGGER, "executor", ANCHOR) == "PAID"
            if mutation == "policy":
                s.o5_denied["owner"] = {SPECS[kind][1][0][0]}
            elif mutation == "balance":
                s.balances["owner"] = total + FEE - 1
            else:
                s.records[("owner", "auth-1")]["status"] = "cancelled"
            before = s.snapshot()
            label, receipts = evaluate(s, TRIGGER, "executor", ANCHOR)
            assert label == expected, (kind, mutation, label)
            assert receipts == [] and s.snapshot() == before
            assert s.records[("owner", "auth-1")]["last_period"] == -1
            cells += 1
        # Replay re-checked at apply: a first apply pays, a second
        # trigger in the same period is ALREADY even from a
        # different executor.
        s = fresh(kind)
        assert evaluate(s, TRIGGER, "executor", ANCHOR)[0] == "PAID"
        s.fund("keeper-2", 1000)
        before = s.snapshot()
        assert evaluate(s, TRIGGER, "keeper-2", ANCHOR)[0] == "ALREADY"
        assert s.snapshot() == before
        cells += 1
    emit(f"apply re-check {cells} cells: admission PAID then "
         "policy/balance/cancel mutation refused at apply "
         "O5_DENIED/INSUFFICIENT/CANCELLED, replay ALREADY, "
         "0 partial debit, marker unmoved, all kinds")


def test_new_kind_is_one_table_row_no_code_change():
    # Structural: the evaluator has no branch on the kind name and
    # mentions no kind literal -- kinds are data, not handlers.
    src = inspect.getsource(evaluate)
    for token in ("recurring", "split", "royalty",
                  'kind ==', 'kind==', '["kind"] =='):
        assert token not in src, token
    assert src.count("def ") == 1
    # A fourth kind is one new table row at runtime; the same
    # matrix then passes for it with zero evaluator changes.
    KIND_TABLE["creator_split"] = {"min_legs": 2, "max_legs": 4,
                                   "first_leg_bps_max": 5000}
    SPECS["creator_split"] = (
        1000, [("a", 3333), ("b", 3333), ("c", None)],
        [333, 333, 334])
    try:
        labels = run_matrix("creator_split")
        assert labels == EXPECTED_LABELS
    finally:
        del KIND_TABLE["creator_split"], SPECS["creator_split"]
    # Invalid legs are refused from table parameters alone:
    # recurring with 2 legs, split with 1, royalty first leg over
    # its 1000 bps cap, bps sum reaching 10000.
    cases = [
        ("recurring", 100, [("a", 5000), ("b", None)]),
        ("split", 100, [("a", None)]),
        ("royalty", 100, [("creator", 2000), ("b", None)]),
        ("split", 100, [("a", 6000), ("b", 4000), ("c", None)]),
        ("split", 100, [("a", None), ("b", 2000)]),
    ]
    for kind, total, legs in cases:
        s = State()
        s.fund("owner", 100000)
        s.fund("executor", 1000)
        s.install("owner", "auth-1", kind, total, legs)
        before = s.snapshot()
        assert evaluate(s, TRIGGER, "executor", ANCHOR)[0] \
            == "INVALID_LEGS", (kind, legs)
        assert s.snapshot() == before
    emit("structural: evaluate() 1 function, 0 kind-name branches/"
         "literals; 4th kind creator_split = 1 runtime table row, "
         f"same {len(EXPECTED_LABELS)}-cell matrix PAID 333/333/334; "
         f"{len(cases)} invalid-leg shapes INVALID_LEGS from "
         "table parameters alone")


def test_leg_sum_sweep_exact_all_kinds():
    checked = 0
    for total in range(1, 10000):
        for legs in ([("payee", None)],
                     [("alice", 2000), ("bob", None)],
                     [("creator", 500), ("alice", 1900),
                      ("bob", None)]):
            amounts = leg_amounts(total, legs)
            assert sum(amounts) == total
            assert all(a >= 0 for a in amounts)
            checked += 1
    # Odd totals through the full evaluator, not just the formula.
    for total in (1, 3, 101, 999, 999999):
        s = State()
        s.fund("owner", total + FEE)
        s.fund("executor", 1000)
        s.install("owner", "auth-1", "royalty", total,
                  [("creator", 500), ("alice", 1900), ("bob", None)])
        label, receipts = evaluate(s, TRIGGER, "executor", ANCHOR)
        assert label == "PAID"
        assert sum(a for _p, a in receipts) == total
        assert s.balances["owner"] == 0
    emit(f"leg-sum sweep {checked} (total,kind) pairs totals "
         "1..9999 sum exact, no negative leg; odd totals "
         "1/3/101/999/999999 through evaluate() exact")
