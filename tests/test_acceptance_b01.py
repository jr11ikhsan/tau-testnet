"""B01 acceptance 7 + 9 prototype: spend-cap/cooldown exactly once,
capability/check endpoint semantics.

Issue #34 acceptance 7: current wallet policy, spend-cap and
cooldown decisions apply exactly once to execution. Acceptance 9:
capability/check endpoints report support and canonical schedule
semantics before a wallet offers the feature.

State on main 920e551 (read-only check, 2026-12-16): the i16
cooldown stream exists in the engine but COOLDOWN_STREAM_ACTIVE is
False (#30 open, activation and same-block semantics undecided);
there are no consensus daily/weekly spend totals (#31 open, epoch
-aligned buckets floor(ts/86400) / floor(ts/604800) proposed); there
is no capability/check endpoint; the standing-payment record
transaction types do not exist. This file is therefore prototype
test code, not node code: it measures the exactly-once accounting
the handler must do when those pieces land, and the canonical
capability answer a wallet would gate on.

Semantics measured here, stated once:
- Spend totals are epoch-aligned UTC buckets, amount only; the
  execution fee never counts toward the cap (#31: rejected
  transactions and fees must not increase the spend total).
- Only a PAID execution mutates bucket totals, the cooldown
  last-transfer time, the period marker and spent total, atomically
  in one apply step. Replay, not-due, o5-denied, insufficient,
  cap-rejected and cooldown-rejected attempts mutate none of them,
  so a later retry that succeeds counts exactly once.
- Same-block sends use projected totals / last-transfer in
  canonical order (the consecutive-send choice, #30 option 2);
  whether main adopts that over block-granularity is a maintainer
  decision, labelled as such.
- Replacement carries spent total and period marker across the
  lineage; the superseded id is rejected and replacement itself
  moves no bucket.
- Reorg is modelled as restore-to-parent-snapshot then apply the
  canonical branch; only the canonical branch's execution counts.
"""
import copy
import hashlib
import json

DAY = 86400
WEEK = 604800
AMOUNT = 651
FEE = 7
COOLDOWN = 3600
T0 = 2858 * WEEK          # aligned to both a UTC day and week bucket


def emit(msg):
    print("ACCEPTANCE", msg, flush=True)


class Handler:
    """One owner account: balance, spend buckets, cooldown state,
    authorization lineage markers. Prototype only."""

    def __init__(self, balance, daily_cap, weekly_cap,
                 cooldown=COOLDOWN, o5_cap=None):
        self.balances = {"owner": balance, "payee": 0}
        self.daily_cap = daily_cap
        self.weekly_cap = weekly_cap
        self.cooldown = cooldown
        self.o5_cap = o5_cap            # current o5: max per payment
        self.daily = {}                 # day bucket -> spent
        self.weekly = {}                # week bucket -> spent
        self.last_transfer = None       # cooldown state; None = never
        self.records = {}               # auth id -> record dict

    def install(self, auth_id, amount=AMOUNT, lineage=None):
        self.records[auth_id] = {
            "amount": amount, "status": "active",
            "lineage": lineage or auth_id,
            "spent_total": 0, "last_period": -1}
        if lineage and lineage in self.records:
            parent = self.records[lineage]
            self.records[auth_id]["spent_total"] = parent["spent_total"]
            self.records[auth_id]["last_period"] = parent["last_period"]
            parent["status"] = "superseded"

    def execute(self, auth_id, period, due_ts, now):
        rec = self.records[auth_id]
        if rec["status"] == "superseded":
            return "SUPERSEDED"
        if period <= rec["last_period"]:
            return "ALREADY"
        if now < due_ts:
            return "NOT_DUE"
        amount = rec["amount"]
        if self.o5_cap is not None and amount > self.o5_cap:
            return "O5_DENIED"
        if self.balances["owner"] < amount + FEE:
            return "INSUFFICIENT"
        if (self.last_transfer is not None
                and now - self.last_transfer < self.cooldown):
            return "COOLDOWN"
        day, week = now // DAY, now // WEEK
        if self.daily.get(day, 0) + amount > self.daily_cap:
            return "SPEND_CAP_DAILY"
        if self.weekly.get(week, 0) + amount > self.weekly_cap:
            return "SPEND_CAP_WEEKLY"
        # The single mutating step: debit, buckets, cooldown, marker.
        self.balances["owner"] -= amount + FEE
        self.balances["payee"] += amount
        self.daily[day] = self.daily.get(day, 0) + amount
        self.weekly[week] = self.weekly.get(week, 0) + amount
        self.last_transfer = now
        rec["spent_total"] += amount
        rec["last_period"] = period
        return "PAID"

    def state(self):
        return (dict(self.balances), dict(self.daily), dict(self.weekly),
                self.last_transfer,
                {k: (v["spent_total"], v["last_period"], v["status"])
                 for k, v in self.records.items()})


def test_spend_cap_exactly_once_across_periods_and_replay():
    h = Handler(balance=100000, daily_cap=2000, weekly_cap=5000)
    h.install("rent")
    t0 = T0 + 3600
    assert h.execute("rent", 0, t0, t0) == "PAID"
    day0, week0 = t0 // DAY, t0 // WEEK
    # Fee debited from balance but never counted toward the cap.
    assert h.balances == {"owner": 100000 - AMOUNT - FEE, "payee": AMOUNT}
    assert h.daily == {day0: AMOUNT} and h.weekly == {week0: AMOUNT}
    # Replay of the same period: ALREADY, nothing counts twice.
    before = h.state()
    assert h.execute("rent", 0, t0, t0 + COOLDOWN) == "ALREADY"
    assert h.state() == before
    # Not-due and o5-denied attempts count nothing, marker unmoved.
    t1 = t0 + DAY
    assert h.execute("rent", 1, t1, t1 - 1) == "NOT_DUE"
    h.o5_cap = AMOUNT - 1
    assert h.execute("rent", 1, t1, t1) == "O5_DENIED"
    assert h.state() == before
    # Retry after the clause is fixed succeeds and counts once.
    h.o5_cap = None
    assert h.execute("rent", 1, t1, t1) == "PAID"
    assert h.daily == {day0: AMOUNT, day0 + 1: AMOUNT}
    assert h.weekly == {week0: 2 * AMOUNT}       # same week bucket
    # Next week: fresh weekly bucket, old buckets untouched.
    t2 = T0 + WEEK + 3600
    assert h.execute("rent", 2, t2, t2) == "PAID"
    assert h.weekly == {week0: 2 * AMOUNT, week0 + 1: AMOUNT}
    assert h.records["rent"]["spent_total"] == 3 * AMOUNT
    emit(f"spend periods daily={sorted(h.daily.values())} "
         f"weekly={sorted(h.weekly.values())} spent=1953 "
         f"replay/not-due/o5 counted 0 fee {FEE} not in cap")


def test_spend_cap_rejection_counts_nothing_and_same_block_projection():
    # Daily cap: second authorization same day would exceed.
    h = Handler(balance=100000, daily_cap=1000, weekly_cap=100000)
    h.install("a")
    h.install("b")
    t0 = T0 + 3600
    assert h.execute("a", 0, t0, t0) == "PAID"
    before = h.state()
    assert h.execute("b", 0, t0, t0 + COOLDOWN) == "SPEND_CAP_DAILY"
    assert h.state() == before                    # no headroom consumed
    # Next day the same retry succeeds, counted exactly once.
    assert h.execute("b", 0, t0, t0 + DAY) == "PAID"
    assert sorted(h.daily.values()) == [AMOUNT, AMOUNT]
    # Weekly cap binds across days inside one week bucket.
    h = Handler(balance=100000, daily_cap=100000, weekly_cap=1000)
    h.install("a")
    assert h.execute("a", 0, t0, t0) == "PAID"
    before = h.state()
    assert h.execute("a", 1, t0 + DAY, t0 + DAY) == "SPEND_CAP_WEEKLY"
    assert h.state() == before
    assert h.execute("a", 1, t0 + DAY, T0 + WEEK + 3600) == "PAID"
    assert sorted(h.weekly.values()) == [AMOUNT, AMOUNT]
    # Same block, canonical order, projected totals: cap exactly
    # 2*651 admits two of three; reversed order same total/count.
    for order in (["a", "b", "c"], ["c", "b", "a"]):
        h = Handler(balance=100000, daily_cap=2 * AMOUNT,
                    weekly_cap=100000, cooldown=0)
        for auth in order:
            h.install(auth)
        labels = [h.execute(auth, 0, t0, t0) for auth in order]
        assert labels == ["PAID", "PAID", "SPEND_CAP_DAILY"], labels
        assert list(h.daily.values()) == [2 * AMOUNT]
        assert h.balances["payee"] == 2 * AMOUNT
    # Insufficient balance counts nothing; funded retry counts once.
    h = Handler(balance=AMOUNT + FEE - 1, daily_cap=100000,
                weekly_cap=100000)
    h.install("a")
    before = h.state()
    assert h.execute("a", 0, t0, t0) == "INSUFFICIENT"
    assert h.state() == before
    h.balances["owner"] += 1
    assert h.execute("a", 0, t0, t0) == "PAID"
    assert list(h.daily.values()) == [AMOUNT]
    emit("spend cap daily/weekly rejection counted 0, retry next "
         "bucket PAID once; same-block cap 1302 admits 2/3 both "
         "orders total 1302; insufficient counted 0")


def test_spend_cap_reorg_and_replacement_lineage():
    h = Handler(balance=100000, daily_cap=100000, weekly_cap=100000)
    h.install("rent-v1")
    t0 = T0 + 3600
    parent = copy.deepcopy(h)
    # Branch A executes; reorg restores parent; branch B executes.
    assert h.execute("rent-v1", 0, t0, t0) == "PAID"
    assert list(h.daily.values()) == [AMOUNT]
    h = copy.deepcopy(parent)                     # branch A orphaned
    assert h.daily == {} and h.balances["payee"] == 0
    assert h.execute("rent-v1", 0, t0, t0) == "PAID"
    # Canonical branch counted once, never 2*651.
    assert list(h.daily.values()) == [AMOUNT]
    assert list(h.weekly.values()) == [AMOUNT]
    assert h.balances["payee"] == AMOUNT
    # Replacement: lineage spent/marker carry, buckets unmoved by
    # the replacement itself, superseded id rejected uncounted.
    before_buckets = (dict(h.daily), dict(h.weekly))
    h.install("rent-v2", lineage="rent-v1")
    assert (h.daily, h.weekly) == before_buckets
    assert h.records["rent-v2"]["spent_total"] == AMOUNT
    assert h.execute("rent-v1", 1, t0 + DAY, t0 + DAY) == "SUPERSEDED"
    assert (h.daily, h.weekly) == before_buckets
    # Next period through the replacement counts exactly once more.
    assert h.execute("rent-v2", 1, t0 + DAY, t0 + DAY) == "PAID"
    assert h.records["rent-v2"]["spent_total"] == 2 * AMOUNT
    assert sorted(h.daily.values()) == [AMOUNT, AMOUNT]
    assert list(h.weekly.values()) == [2 * AMOUNT]
    emit("reorg branch A orphaned, canonical B counted 651 not 1302; "
         "replacement carried spent 651, superseded counted 0, "
         "next period total 1302")


def test_cooldown_exactly_once():
    h = Handler(balance=100000, daily_cap=100000, weekly_cap=100000)
    h.install("rent")
    t0 = T0 + 3600
    # First-ever send: sentinel (no previous transfer) passes.
    assert h.last_transfer is None
    assert h.execute("rent", 0, t0, t0) == "PAID"
    assert h.last_transfer == t0
    # Inside cooldown: labelled rejection, no debit/marker/bucket,
    # and the attempt does not extend the cooldown.
    before = h.state()
    assert h.execute("rent", 1, t0 + 1800, t0 + 1800) == "COOLDOWN"
    assert h.execute("rent", 1, t0 + 1800, t0 + COOLDOWN - 1) == "COOLDOWN"
    assert h.state() == before and h.last_transfer == t0
    # Exactly at the interval end it passes and re-arms once.
    assert h.execute("rent", 1, t0 + 1800, t0 + COOLDOWN) == "PAID"
    assert h.last_transfer == t0 + COOLDOWN
    # Replay does not move the cooldown clock.
    assert h.execute("rent", 1, t0 + 1800, t0 + 2 * COOLDOWN) == "ALREADY"
    assert h.last_transfer == t0 + COOLDOWN
    # A failed attempt after cooldown expiry does not start a new
    # cooldown: o5-denied, then immediate retry succeeds.
    t2 = t0 + 2 * COOLDOWN
    h.o5_cap = AMOUNT - 1
    assert h.execute("rent", 2, t2, t2) == "O5_DENIED"
    assert h.last_transfer == t0 + COOLDOWN
    h.o5_cap = None
    assert h.execute("rent", 2, t2, t2 + 1) == "PAID"
    assert h.last_transfer == t2 + 1
    # Not-due attempt does not trigger cooldown either.
    t3 = t2 + 1 + COOLDOWN
    assert h.execute("rent", 3, t3 + DAY, t3) == "NOT_DUE"
    assert h.last_transfer == t2 + 1
    assert h.execute("rent", 3, t3 + DAY, t3 + DAY) == "PAID"
    emit(f"cooldown {COOLDOWN}s armed once per PAID, inside-window "
         "COOLDOWN no debit/marker/extension, boundary exact PAID, "
         "o5/not-due/replay moved clock 0")


def test_cooldown_same_block_consecutive_projection():
    # Consecutive-send choice (#30 option 2): second send from the
    # same account in the same block observes the first. Reversed
    # canonical order: still exactly one PAID, one COOLDOWN.
    t0 = T0 + 3600
    for order in (["a", "b"], ["b", "a"]):
        h = Handler(balance=100000, daily_cap=100000,
                    weekly_cap=100000)
        for auth in order:
            h.install(auth)
        labels = [h.execute(auth, 0, t0, t0) for auth in order]
        assert labels == ["PAID", "COOLDOWN"], labels
        assert h.balances["payee"] == AMOUNT
        assert list(h.daily.values()) == [AMOUNT]
        assert h.last_transfer == t0
    emit("same-block consecutive projection: 1 PAID + 1 COOLDOWN "
         "both orders, total 651 (maintainer choice vs "
         "block-granularity, #30)")


CAPABILITY_VERSION = "b01-capability/1"

# What main 920e551 would truthfully report today.
MAIN_TODAY = {
    "version": CAPABILITY_VERSION,
    "support": {"standing_payment": False,
                "cooldown_stream_active": False,
                "spend_totals": False,
                "capability_endpoint": False},
}


def capability_check(version):
    """Prototype capability/check answer. Canonical bytes or a
    labelled rejection; never a guessable partial answer."""
    if version != CAPABILITY_VERSION:
        return {"label": "UNKNOWN_VERSION", "payload": None}
    payload = {
        "version": CAPABILITY_VERSION,
        "support": {"standing_payment": True,
                    "cooldown_stream_active": True,
                    "spend_totals": True,
                    "capability_endpoint": True},
        "schedule": {"kind": "calendar_monthly_anchor",
                     "timezone": "UTC",
                     "anchor_day_missing": "last_day_of_month",
                     "missed_periods": "skipped",
                     "periods_per_execution": 1},
        "spend_cap": {"buckets": "epoch_aligned_utc",
                      "daily_seconds": DAY, "weekly_seconds": WEEK,
                      "fee_counts_toward_cap": False,
                      "rejected_counts": False},
        "cooldown": {"stream": "i16_seconds_since_previous_transfer",
                     "same_block": "consecutive_projected",
                     "first_send": "sentinel_passes"},
        "rounding": {"split": "floor_per_leg",
                     "remainder": "residual_leg_absorbs"},
        "fee": {"payer": "executor",
                "reimbursement": "owner_up_to_signed_fee_limit_on_success",
                "failed_attempt": "executor_pays"},
        "bounds": {"executions_per_block": 64,
                   "distinct_rule_texts_per_block": 6,
                   "meter_ceiling_per_block": 8000,
                   "max_pending": 32},
    }
    canonical = json.dumps(payload, sort_keys=True,
                           separators=(",", ":")).encode()
    return {"label": "OK", "payload": payload, "canonical": canonical}


def wallet_offers(answer, expected_schedule):
    """A wallet offers the feature only on a supported answer whose
    canonical schedule semantics match what it would display."""
    if answer.get("label") != "OK":
        return False
    payload = answer["payload"]
    return (payload["support"]["standing_payment"]
            and payload["support"]["cooldown_stream_active"]
            and payload["support"]["spend_totals"]
            and payload["schedule"] == expected_schedule)


def test_capability_check_canonical_and_wallet_gate():
    answer = capability_check(CAPABILITY_VERSION)
    assert answer["label"] == "OK"
    payload = answer["payload"]
    assert payload["bounds"] == {"executions_per_block": 64,
                                 "distinct_rule_texts_per_block": 6,
                                 "meter_ceiling_per_block": 8000,
                                 "max_pending": 32}
    assert payload["schedule"]["anchor_day_missing"] == "last_day_of_month"
    assert payload["schedule"]["missed_periods"] == "skipped"
    assert payload["schedule"]["periods_per_execution"] == 1
    assert payload["rounding"]["remainder"] == "residual_leg_absorbs"
    assert payload["fee"]["payer"] == "executor"
    # Deterministic: 100 calls byte-identical, one hash.
    hashes = {hashlib.sha256(
        capability_check(CAPABILITY_VERSION)["canonical"]).hexdigest()
        for _ in range(100)}
    assert len(hashes) == 1
    digest = hashes.pop()
    # Unknown versions rejected labelled, no payload to guess from.
    for bad in ("b01-capability/2", "b01-capability/0", "", None, 1):
        rejected = capability_check(bad)
        assert rejected == {"label": "UNKNOWN_VERSION", "payload": None}
    # Wallet gate: offers only on the supported canonical answer.
    expected = payload["schedule"]
    assert wallet_offers(answer, expected) is True
    # Main today truthfully reports no support: wallet must not offer.
    main_answer = {"label": "OK", "payload": {
        **MAIN_TODAY, "schedule": expected}}
    assert wallet_offers(main_answer, expected) is False
    # Semantics mismatch (rolling instead of canonical) refuses.
    tampered = copy.deepcopy(answer)
    tampered["payload"]["schedule"]["missed_periods"] = "catch_up_all"
    assert wallet_offers(tampered, expected) is False
    assert wallet_offers(capability_check("nope"), expected) is False
    emit(f"capability {CAPABILITY_VERSION} canonical "
         f"{len(answer['canonical'])}B sha256={digest[:16]} "
         "100/100 byte-identical, unknown version UNKNOWN_VERSION, "
         "wallet offers only supported canonical semantics, "
         "main-today unsupported answer refused")


def test_capability_semantics_match_measured_behaviour():
    # The advertised semantics are the ones measured above, not a
    # second description: bucket widths, residual rounding example,
    # fee excluded from cap.
    payload = capability_check(CAPABILITY_VERSION)["payload"]
    assert payload["spend_cap"]["daily_seconds"] == DAY
    assert payload["spend_cap"]["weekly_seconds"] == WEEK
    total, bps = 101, 2000                       # 20% split of 101
    first = total * bps // 10000
    residual = total - first
    assert (first, residual) == (20, 81)         # residual absorbs
    h = Handler(balance=100000, daily_cap=AMOUNT, weekly_cap=AMOUNT)
    h.install("rent")
    t0 = T0 + 3600
    # Cap exactly the amount admits it although amount+fee > cap:
    # the fee is outside the spend total, as advertised.
    assert h.execute("rent", 0, t0, t0) == "PAID"
    assert list(h.daily.values()) == [AMOUNT]
    emit("advertised semantics = measured: buckets 86400/604800, "
         "split 101@20% = 20/81 residual, cap=651 admits 651+fee7")
