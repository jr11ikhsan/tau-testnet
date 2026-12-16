"""B01 five payment profiles through ONE generic rules-form evaluator.

Profiles: standing/recurring, receive route, payout/split,
conditional grant/holding, refund/expiry. Each profile is one row
of parameters in PROFILE_TABLE; a single evaluate() runs all five.
The executor trigger names only (owner, id); apply re-checks
status, time gate, marker, condition, current policy and funds
against current state. Settlement is atomic and exactly-once:
only a PAID result moves money or advances the marker.

Honest labels. Measured here (prototype test code, not node code;
the record transaction types do not exist on main 920e551, pin
tau-lang 0cfd91ba / v0.8.6): the shared evaluator, leg arithmetic
(floor bps, residual absorbs rounding), exactly-once markers,
atomic refusal, executor fee/reimburse cap, admission-vs-apply
re-check, grant/refund race on one holding.
Design only, NOT measured: how an incoming credit is observed by
consensus for the receive route (here the credit is a state entry
the executor cannot supply or alter), who may write the condition
flag for a conditional grant (here a state flag), and the policy
set standing in for current o5. Those are maintainer decisions.
"""
import copy
import inspect

T0 = 1_800_000_000
PERIOD = 2592000          # 30 days
FEE = 7
FEE_LIMIT = 10


def emit(msg):
    print("ACCEPTANCE5", msg, flush=True)


# One row per profile: parameters only, no code.
# legs: (recipient_role, bps or None for the residual leg)
PROFILE_TABLE = {
    "standing": dict(source="owner", total=651, period=PERIOD,
                     legs=[("payee", None)], require_expired=False,
                     condition_key=None, credit_key=None),
    "receive_route": dict(source="owner", total=None, period=0,
                          legs=[("savings", 2000), ("owner", None)],
                          require_expired=False, condition_key=None,
                          credit_key="incoming"),
    "payout_split": dict(source="owner", total=101, period=0,
                         legs=[("leg_a", 2000), ("leg_b", None)],
                         require_expired=False, condition_key=None,
                         credit_key=None),
    "conditional_grant": dict(source="holding", total=None, period=0,
                              legs=[("grantee", None)],
                              require_expired=False,
                              condition_key="milestone", credit_key=None),
    "refund_expiry": dict(source="holding", total=None, period=0,
                          legs=[("owner", None)], require_expired=True,
                          condition_key=None, credit_key=None),
}


def fresh_state():
    return {"balances": {"owner": 100000, "executor_x": 1000,
                         "executor_y": 1000},
            "records": {}, "policy_denied": {"owner": set()},
            "flags": {}, "credits": {}}


def install(state, profile, rid, roles, not_before=T0, expiry=None,
            holding_amount=None, **overrides):
    row = dict(PROFILE_TABLE[profile])
    row.update(overrides)
    source = "owner" if row["source"] == "owner" else "holding:" + rid
    if row["source"] == "holding":
        state["balances"][source] = holding_amount
    rec = {"owner": "owner", "id": rid, "source": source,
           "total": row["total"], "period": row["period"],
           "legs": [(roles.get(role, role), bps)
                    for role, bps in row["legs"]],
           "require_expired": row["require_expired"],
           "condition_key": row["condition_key"],
           "credit_key": row["credit_key"],
           "not_before": not_before, "expiry": expiry,
           "fee_limit": FEE_LIMIT, "status": "active", "marker": None}
    state["records"][("owner", rid)] = rec
    return rec


def evaluate(state, trigger, executor, now, fee=FEE):
    """The one generic evaluator. Returns (label, legs_paid,
    reimburse). Mutates state only on PAID, atomically."""
    if set(trigger) != {"owner", "id"}:
        return ("FACT_CARRYING", [], 0)
    rec = state["records"].get((trigger["owner"], trigger["id"]))
    if rec is None:
        return ("UNKNOWN_RECORD", [], 0)
    if rec["status"] != "active":
        return ("CANCELLED", [], 0)
    if now < rec["not_before"]:
        return ("NOT_DUE", [], 0)
    if rec["expiry"] is not None:
        if rec["require_expired"] and now < rec["expiry"]:
            return ("NOT_EXPIRED", [], 0)
        if not rec["require_expired"] and now >= rec["expiry"]:
            return ("EXPIRED", [], 0)
    credit = None
    if rec["credit_key"] is not None:
        credit = state["credits"].get(rec["owner"])
        if credit is None:
            return ("NO_CREDIT", [], 0)
        marker_key = ("credit", credit[0])
    elif rec["period"]:
        marker_key = ("period", now // rec["period"])
    else:
        marker_key = ("once", 0)
    if rec["marker"] == marker_key:
        return ("ALREADY", [], 0)
    if rec["condition_key"] is not None and \
            not state["flags"].get(rec["condition_key"], False):
        return ("CONDITION_UNMET", [], 0)
    denied = state["policy_denied"].get(rec["owner"], set())
    if any(rcpt in denied for rcpt, _ in rec["legs"]):
        return ("POLICY_DENIED", [], 0)
    if credit is not None:
        total = credit[1]
    elif rec["total"] is None:
        total = state["balances"].get(rec["source"], 0)
    else:
        total = rec["total"]
    if total <= 0:
        return ("ZERO_REMAINDER", [], 0)
    legs, allocated = [], 0
    for rcpt, bps in rec["legs"]:
        if bps is None:
            amount = total - allocated
        else:
            amount = total * bps // 10000
            allocated += amount
        legs.append((rcpt, amount))
    reimburse = min(fee, rec["fee_limit"])
    bal = state["balances"]
    owner_need = reimburse + (total if rec["source"] == rec["owner"]
                              else 0)
    if bal.get(rec["source"], 0) < total or \
            bal.get(rec["owner"], 0) < owner_need or \
            bal.get(executor, 0) < fee:
        return ("INSUFFICIENT", [], 0)
    # Commit: every check passed, one atomic step.
    bal[rec["source"]] -= total
    bal[rec["owner"]] -= reimburse
    bal[executor] = bal.get(executor, 0) - fee + reimburse
    for rcpt, amount in legs:
        bal[rcpt] = bal.get(rcpt, 0) + amount
    rec["marker"] = marker_key
    return ("PAID", legs, reimburse)


def admission(state, trigger, executor, now, fee=FEE):
    """Dry-run on a snapshot; admission never mutates real state."""
    return evaluate(copy.deepcopy(state), trigger, executor, now, fee)


ROLES = {"payee": "payee", "savings": "savings", "owner": "owner",
         "leg_a": "leg_a", "leg_b": "leg_b", "grantee": "grantee"}


def make(profile):
    """Fresh eligible state per profile. Returns (state, rid, now,
    expected_legs)."""
    st = fresh_state()
    if profile == "standing":
        install(st, profile, "r1", ROLES, expiry=T0 + 10 * PERIOD)
        return st, "r1", T0, [("payee", 651)]
    if profile == "receive_route":
        st["balances"]["owner"] = 5000
        st["credits"]["owner"] = ("c1", 1001)
        install(st, profile, "r1", ROLES, expiry=T0 + PERIOD)
        return st, "r1", T0, [("savings", 200), ("owner", 801)]
    if profile == "payout_split":
        install(st, profile, "r1", ROLES, expiry=T0 + PERIOD)
        return st, "r1", T0, [("leg_a", 20), ("leg_b", 81)]
    if profile == "conditional_grant":
        st["flags"]["milestone"] = True
        install(st, profile, "r1", ROLES, expiry=T0 + PERIOD,
                holding_amount=5000)
        return st, "r1", T0, [("grantee", 5000)]
    if profile == "refund_expiry":
        install(st, profile, "r1", ROLES, not_before=0, expiry=T0,
                holding_amount=4400)
        return st, "r1", T0, [("owner", 4400)]
    raise AssertionError(profile)


PROFILES = list(PROFILE_TABLE)


def snapshot(state):
    return copy.deepcopy(state)


def test_one_evaluator_no_profile_branch():
    src = inspect.getsource(evaluate)
    for name in PROFILES:
        assert name not in src, name
    assert "profile" not in src
    assert len(PROFILE_TABLE) == 5
    emit("structural: 5 profile rows, evaluate() names no profile")


def test_matrix_paid_replay_exact_legs():
    for profile in PROFILES:
        st, rid, now, expected = make(profile)
        trig = {"owner": "owner", "id": rid}
        label, legs, reimb = evaluate(st, trig, "executor_x", now)
        assert (label, legs, reimb) == ("PAID", expected, FEE), profile
        after = snapshot(st)
        label2, legs2, _ = evaluate(st, trig, "executor_y", now)
        assert (label2, legs2) == ("ALREADY", []), profile
        assert st == after, profile          # replay moves nothing
        emit(f"{profile}: PAID legs={expected} replay=ALREADY")


def test_matrix_not_eligible_labelled_no_mutation():
    cases = {}
    st, rid, now, _ = make("standing")
    cases["standing"] = (st, rid, T0 - 1, "NOT_DUE")
    st, rid, now, _ = make("receive_route")
    del st["credits"]["owner"]
    cases["receive_route"] = (st, rid, now, "NO_CREDIT")
    st, rid, now, _ = make("payout_split")
    cases["payout_split"] = (st, rid, T0 - 1, "NOT_DUE")
    st, rid, now, _ = make("conditional_grant")
    st["flags"]["milestone"] = False
    cases["conditional_grant"] = (st, rid, now, "CONDITION_UNMET")
    st, rid, now, _ = make("refund_expiry")
    cases["refund_expiry"] = (st, rid, T0 - 1, "NOT_EXPIRED")
    for profile, (st, rid, now, want) in cases.items():
        before = snapshot(st)
        label, legs, _ = evaluate(st, {"owner": "owner", "id": rid},
                                  "executor_x", now)
        assert (label, legs) == (want, []), (profile, label)
        assert st == before, profile
        emit(f"{profile}: not-eligible={want} 0 mutation")


def test_matrix_refusals_atomic_then_retry_once():
    for profile in PROFILES:
        trig = {"owner": "owner", "id": "r1"}
        # Policy denies one leg: atomic, marker stays, retry pays once.
        st, rid, now, expected = make(profile)
        st["policy_denied"]["owner"].add(expected[0][0])
        before = snapshot(st)
        assert evaluate(st, trig, "executor_x", now)[0] == \
            "POLICY_DENIED", profile
        assert st == before, profile
        st["policy_denied"]["owner"].clear()
        assert evaluate(st, trig, "executor_x", now)[:2] == \
            ("PAID", expected), profile
        assert evaluate(st, trig, "executor_x", now)[0] == \
            "ALREADY", profile
        # Insufficient (owner cannot cover reimburse/source): atomic.
        st, rid, now, expected = make(profile)
        st["balances"]["owner"] = FEE - 1
        before = snapshot(st)
        assert evaluate(st, trig, "executor_x", now)[0] == \
            "INSUFFICIENT", profile
        assert st == before, profile
        # Cancelled / fact-carrying / unknown: labelled, no mutation.
        st, rid, now, expected = make(profile)
        st["records"][("owner", "r1")]["status"] = "cancelled"
        before = snapshot(st)
        assert evaluate(st, trig, "executor_x", now)[0] == \
            "CANCELLED", profile
        assert st == before, profile
        st, rid, now, expected = make(profile)
        before = snapshot(st)
        assert evaluate(st, {"owner": "owner", "id": "r1",
                             "amount": 1}, "executor_x", now)[0] == \
            "FACT_CARRYING", profile
        assert evaluate(st, {"owner": "mallory", "id": "r1"},
                        "executor_x", now)[0] == "UNKNOWN_RECORD"
        assert evaluate(st, {"owner": "owner", "id": "nope"},
                        "executor_x", now)[0] == "UNKNOWN_RECORD"
        assert st == before, profile
        emit(f"{profile}: POLICY_DENIED/INSUFFICIENT/CANCELLED/"
             "FACT_CARRYING/UNKNOWN atomic, retry PAID once")


def test_executor_identity_and_fee_cap():
    for profile in PROFILES:
        results = []
        for executor in ("executor_x", "executor_y"):
            st, rid, now, expected = make(profile)
            label, legs, reimb = evaluate(
                st, {"owner": "owner", "id": rid}, executor, now,
                fee=25)
            results.append((label, legs, reimb,
                            st["balances"][executor]))
        # Fee 25, limit 10: reimburse capped at 10 whoever triggers.
        assert results[0][:3] == results[1][:3] == \
            ("PAID", make(profile)[3], FEE_LIMIT), profile
        assert results[0][3] == results[1][3] == 1000 - 25 + 10
        emit(f"{profile}: executor_x==executor_y fee25 reimburse10")


def test_apply_recheck_after_admission():
    for profile in PROFILES:
        trig = {"owner": "owner", "id": "r1"}
        for mutate, want in (
                (lambda st, exp: st["policy_denied"]["owner"]
                 .add(exp[0][0]), "POLICY_DENIED"),
                (lambda st, exp: st["records"][("owner", "r1")]
                 .update(status="cancelled"), "CANCELLED"),
                (lambda st, exp: st["balances"]
                 .update(owner=FEE - 1), "INSUFFICIENT")):
            st, rid, now, expected = make(profile)
            assert admission(st, trig, "executor_x", now)[0] == \
                "PAID", profile
            mutate(st, expected)
            before = snapshot(st)
            label, legs, _ = evaluate(st, trig, "executor_x", now)
            assert (label, legs) == (want, []), (profile, want, label)
            assert st == before, profile
        emit(f"{profile}: admission PAID -> apply re-check "
             "POLICY_DENIED/CANCELLED/INSUFFICIENT, 0 partial debit")
    # Profile-specific state changes between admission and apply.
    st, rid, now, _ = make("conditional_grant")
    assert admission(st, {"owner": "owner", "id": rid},
                     "executor_x", now)[0] == "PAID"
    st["flags"]["milestone"] = False
    assert evaluate(st, {"owner": "owner", "id": rid},
                    "executor_x", now)[0] == "CONDITION_UNMET"
    st, rid, now, _ = make("standing")
    assert admission(st, {"owner": "owner", "id": rid},
                     "executor_x", now)[0] == "PAID"
    assert evaluate(st, {"owner": "owner", "id": rid},
                    "executor_x", T0 + 10 * PERIOD)[0] == "EXPIRED"
    assert st["balances"]["payee"] == 0 if "payee" in \
        st["balances"] else True
    emit("grant condition revoked / standing expiry passed at "
         "apply: CONDITION_UNMET/EXPIRED")


def test_recurrence_second_period_and_second_credit():
    st, rid, now, _ = make("standing")
    trig = {"owner": "owner", "id": rid}
    assert evaluate(st, trig, "executor_x", T0)[0] == "PAID"
    assert evaluate(st, trig, "executor_x", T0 + PERIOD)[1] == \
        [("payee", 651)]
    assert st["balances"]["payee"] == 1302
    st, rid, now, _ = make("receive_route")
    trig = {"owner": "owner", "id": rid}
    assert evaluate(st, trig, "executor_x", T0)[1] == \
        [("savings", 200), ("owner", 801)]
    # Same credit again: ALREADY. A new credit routes exactly once.
    assert evaluate(st, trig, "executor_x", T0)[0] == "ALREADY"
    st["credits"]["owner"] = ("c2", 501)
    st["balances"]["owner"] += 501
    assert evaluate(st, trig, "executor_x", T0)[1] == \
        [("savings", 100), ("owner", 401)]
    assert evaluate(st, trig, "executor_x", T0)[0] == "ALREADY"
    emit("standing period2 payee total 1302; receive c1 200/801 "
         "ALREADY, c2 100/401 ALREADY")


def test_grant_refund_race_both_orders():
    for first in ("conditional_grant", "refund_expiry"):
        st = fresh_state()
        st["flags"]["milestone"] = True
        roles = dict(ROLES)
        install(st, "conditional_grant", "g1", roles, not_before=0,
                expiry=T0, holding_amount=5000)
        # Refund record shares the same holding account.
        rec = install(st, "refund_expiry", "x1", roles, not_before=0,
                      expiry=T0, holding_amount=0)
        rec["source"] = "holding:g1"
        del st["balances"]["holding:x1"]
        # Canonical order across the expiry boundary decides: the
        # grant is eligible before expiry, the refund at expiry.
        # Whichever settles first empties the holding; the loser
        # sees ZERO_REMAINDER and pays nothing. Total out = 5000.
        if first == "conditional_grant":
            labels = [evaluate(st, {"owner": "owner", "id": "g1"},
                               "executor_x", T0 - 1)[0],
                      evaluate(st, {"owner": "owner", "id": "x1"},
                               "executor_x", T0)[0]]
        else:
            labels = [evaluate(st, {"owner": "owner", "id": "x1"},
                               "executor_x", T0)[0],
                      evaluate(st, {"owner": "owner", "id": "g1"},
                               "executor_x", T0 - 1)[0]]
        assert labels == ["PAID", "ZERO_REMAINDER"], (first, labels)
        assert st["balances"]["holding:g1"] == 0
        assert st["balances"].get("grantee", 0) == \
            (5000 if first == "conditional_grant" else 0)
        emit(f"race {first} first: PAID then ZERO_REMAINDER, "
             f"holding 5000 -> 0, grantee="
             f"{st['balances'].get('grantee', 0)}")


def test_odd_totals_legs_sum_exact():
    for total in range(1, 1000, 2):
        st = fresh_state()
        install(st, "payout_split", "r1", ROLES, total=total)
        label, legs, _ = evaluate(st, {"owner": "owner", "id": "r1"},
                                  "executor_x", T0)
        assert label == "PAID" and sum(a for _, a in legs) == total
        assert legs[0][1] == total * 2000 // 10000
    emit("payout_split odd totals 1..999: legs sum exact, "
         "residual absorbs rounding")


def test_sixth_profile_is_one_table_row():
    PROFILE_TABLE["subscription_split"] = dict(
        source="owner", total=101, period=PERIOD,
        legs=[("royalty", 500), ("leg_a", 1900), ("leg_b", None)],
        require_expired=False, condition_key=None, credit_key=None)
    try:
        st = fresh_state()
        roles = dict(ROLES, royalty="royalty")
        install(st, "subscription_split", "r1", roles,
                expiry=T0 + 10 * PERIOD)
        trig = {"owner": "owner", "id": "r1"}
        label, legs, _ = evaluate(st, trig, "executor_x", T0)
        assert (label, legs) == ("PAID", [("royalty", 5),
                                          ("leg_a", 19),
                                          ("leg_b", 77)])
        assert evaluate(st, trig, "executor_x", T0)[0] == "ALREADY"
        emit("6th profile subscription_split one table row: "
             "5/19/77 PAID, replay ALREADY, no evaluator change")
    finally:
        del PROFILE_TABLE["subscription_split"]
