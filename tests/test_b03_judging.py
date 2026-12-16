"""Bounty 03 block judging ceiling (issue #47): many distinct receivers.

The answer-cache lane stated its own limit: a block of many distinct
receivers still judged every one, cold, with no ceiling. Measured
here first, then bounded. Distinct receiver i carries a distinct
clause text (hold cap 600+i); the mock verdict reads the cap out of
the body it is handed, so the semantics are the clause's own. Counts
are deterministic; the native cost model is the bucket lane's
measured 9.13 ms per evaluation, labelled as a model wherever used.

Pre-ceiling, one block of 1/10/100/500/1,000 distinct receivers costs
exactly that many judging evaluations admitted, and 1,320 total
evaluations refused at 1,000 (1,000 judging + 320 attribution
probes), about 12 s at the measured cost -- 40% of the 30-second
block interval on gate work alone, before distinct clause builds.

The ceiling is 320 judging evaluations per block, the same
tenth-of-interval share the probe ceiling takes, so total gate work
in one block stays inside 640 evaluations. A gated transfer past it
is not judged: apply defers the transaction retryable, no debit, no
fee, sequence unconsumed, and the same transaction in a later block
reaches the same verdict. Ungated recipients are never counted.
"""
import re

import pytest

from commands import createblock
from consensus import sender_policy
from consensus.policy_mock import MockPolicyEvaluator

import test_approval_apply as ap

EVAL_MS = 9.13  # measured native median, bucket lane (model here)
SENDER = "aa" * 48
CEILING = sender_policy.GATE_BLOCK_JUDGING_CEILING


@pytest.fixture(autouse=True)
def _reset():
    sender_policy.set_evaluator("apply", None)
    yield
    sender_policy.set_evaluator("apply", None)


def _body(i):
    return ("(i16[t]:bv[64] = { #x0000 }:bv[64] || "
            "i17[t]:bv[64] <= { #x%04x }:bv[64]) "
            "? (o5[t]:bv[24] = { #x000001 }:bv[24]) "
            ": (o5[t]:bv[24] = { #x000000 }:bv[24])" % (600 + i))


def _recipient(i):
    return "%096x" % (0xB000 + i)


_CAP = re.compile(r"i17\[t\]:bv\[64\] <= \{ #x([0-9a-f]+) \}")


def _decide(body, inputs):
    ctx = int(inputs.get("i16") or 0)
    hold = int(inputs.get("i17") or 0)
    cap = int(_CAP.search(body).group(1), 16)
    return "1" if ctx == 0 or hold <= cap else "0"


def _block(n, *, hold, ceiling=CEILING, order=None, same=False,
           bodies=None):
    """One block wired as apply wires it: shared probe budget, shared
    judging budget, per-transaction budget, a ledger that moves only
    on admission."""
    if bodies is None:
        bodies = {_recipient(0 if same else i): _body(0 if same else i)
                  for i in range(n)}
    ev = MockPolicyEvaluator(decide=_decide, pool="apply")
    sender_policy.set_evaluator("apply", ev)
    probes = sender_policy.GateEvaluationBudget(
        ceiling=sender_policy.GATE_BLOCK_PROBE_CEILING)
    judging = (sender_policy.GateBlockJudgingBudget(ceiling=ceiling)
               if ceiling is not None else None)
    ledger = {SENDER: 10 ** 9}
    out = {"admitted": 0, "refused": 0, "deferred": 0, "judging": 0,
           "probes": 0, "verdicts": [], "ledger": ledger, "ev": ev}
    for i in (order if order is not None else range(n)):
        recip = _recipient(0 if same else i)
        budget = sender_policy.GateEvaluationBudget(block=probes)
        try:
            blocked, info = sender_policy.recipient_clause_blocks(
                lambda addr, stream: bodies.get(addr), recip,
                {1: "100", 3: "{ #x" + SENDER + " }:bv[384]"},
                hold=hold, context=2, pool="apply", eval_budget=budget,
                judging_budget=judging)
        except sender_policy.GateJudgingDeferred as deferred:
            out["deferred"] += 1
            assert deferred.ceiling == ceiling
            assert deferred.judged == ceiling
            out["verdicts"].append((i, "deferred"))
            continue
        out["judging"] += budget.evaluations - budget.probes
        out["probes"] += budget.probes
        if blocked:
            out["refused"] += 1
            out["verdicts"].append((i, info.get("code") or info["reason"]))
        else:
            out["admitted"] += 1
            ledger[SENDER] -= 100
            ledger[recip] = ledger.get(recip, 0) + 100
            out["verdicts"].append((i, "admit"))
    out["distinct_bodies"] = len({b for b, _ in ev.verdict_calls})
    out["validate_calls"] = len(ev.validate_calls)
    return out


# --- the gap, measured -----------------------------------------------------

@pytest.mark.parametrize("n", [1, 10, 100, 500, 1000])
def test_judging_was_linear_and_unbounded(n):
    admitted = _block(n, hold=100, ceiling=None)
    refused = _block(n, hold=100000, ceiling=None)
    print("n=%d admit judging=%d refuse judging=%d probes=%d total=%d "
          "model_ms=%.0f" % (n, admitted["judging"], refused["judging"],
                             refused["probes"],
                             refused["judging"] + refused["probes"],
                             (refused["judging"] + refused["probes"])
                             * EVAL_MS))
    assert admitted["judging"] == n and admitted["probes"] == 0
    assert admitted["distinct_bodies"] == n
    assert refused["judging"] == n
    assert refused["probes"] == min(320, 5 * n)
    # Refusal atomicity at every scale: no debit, no credit.
    assert refused["ledger"] == {SENDER: 10 ** 9}


# --- the ceiling -----------------------------------------------------------

@pytest.mark.parametrize("n", [1, 10, 100, 500, 1000])
def test_ceiling_bounds_judging_at_every_scale(n):
    admitted = _block(n, hold=100)
    refused = _block(n, hold=100000)
    print("n=%d admit %d/%d deferred, refuse %d/%d deferred, "
          "judging=%d probes=%d" % (n, admitted["admitted"],
                                    admitted["deferred"],
                                    refused["refused"],
                                    refused["deferred"],
                                    refused["judging"], refused["probes"]))
    assert admitted["judging"] == min(n, CEILING)
    assert admitted["admitted"] == min(n, CEILING)
    assert admitted["deferred"] == max(0, n - CEILING)
    assert admitted["distinct_bodies"] == min(n, CEILING)
    assert refused["judging"] == min(n, CEILING)
    assert refused["judging"] + refused["probes"] <= 640
    assert refused["ledger"] == {SENDER: 10 ** 9}
    # Deferred transfers cost no evaluation at all.
    assert len(refused["ev"].verdict_calls) == \
        refused["judging"] + refused["probes"]
    assert admitted["validate_calls"] == 0


@pytest.mark.parametrize("ceiling", [1, 2, 7, 13, 319, 320, 321])
def test_ceiling_is_exact_at_odd_boundaries(ceiling):
    out = _block(400, hold=100, ceiling=ceiling)
    assert out["judging"] == ceiling
    assert out["admitted"] == ceiling
    assert out["deferred"] == 400 - ceiling


def test_deferred_transfer_judged_next_block_same_verdict():
    # Admitted shape and refused shape both: deferred in a full block,
    # judged in the next, verdict and refusal code identical to a
    # block where it was judged at once.
    for hold, expected in ((100, "admit"),
                           (100000, "RECIPIENT_MAX_HOLD")):
        full = _block(CEILING + 1, hold=hold)
        assert full["verdicts"][-1] == (CEILING, "deferred")
        alone = _block(1, hold=hold, bodies={_recipient(CEILING):
                                             _body(CEILING)},
                       order=[CEILING])
        assert alone["verdicts"] == [(CEILING, expected)]
        assert alone["judging"] == 1


def test_replay_past_ceiling_costs_nothing_and_changes_nothing():
    # The same deferred transfer presented again in another full block
    # defers again at zero evaluations; presented where the ceiling
    # has room it is judged exactly once, same verdict.
    for _ in range(3):
        full = _block(CEILING + 1, hold=100)
        assert full["deferred"] == 1
        assert full["ledger"][SENDER] == 10 ** 9 - 100 * CEILING
        assert _recipient(CEILING) not in full["ledger"]
    room = _block(1, hold=100, bodies={_recipient(CEILING):
                                       _body(CEILING)}, order=[CEILING])
    assert room["admitted"] == 1 and room["judging"] == 1


def test_controls_reversed_odd_rerun_same_recipient():
    fwd = _block(500, hold=100000)
    rev = _block(500, hold=100000, order=list(reversed(range(500))))
    # Totals and the verdict multiset are order-invariant; which
    # receivers are judged is block order, deterministically.
    assert (fwd["judging"], fwd["probes"], fwd["deferred"]) == \
        (rev["judging"], rev["probes"], rev["deferred"])
    assert sorted(v for _, v in fwd["verdicts"]) == \
        sorted(v for _, v in rev["verdicts"])
    for n in (7, 13, 999):
        out = _block(n, hold=100)
        assert out["judging"] == min(n, CEILING)
    a = _block(100, hold=100000)
    b = _block(100, hold=100000)
    assert a["verdicts"] == b["verdicts"]
    # Same receiver repeated: apply never reads the admission answer
    # cache (its state differs per node), so repeats spend judging
    # like any gated transfer and defer past the ceiling.
    same = _block(1000, hold=100, same=True)
    assert same["judging"] == CEILING and same["deferred"] == 680
    assert same["distinct_bodies"] == 1


def test_ungated_recipient_never_spends_the_ceiling():
    bodies = {_recipient(i): _body(i) for i in range(CEILING)}
    ev = MockPolicyEvaluator(decide=_decide, pool="apply")
    sender_policy.set_evaluator("apply", ev)
    judging = sender_policy.GateBlockJudgingBudget()
    for i in range(CEILING):
        sender_policy.recipient_clause_blocks(
            lambda addr, stream: bodies.get(addr), _recipient(i),
            {1: "100", 3: "{ #x" + SENDER + " }:bv[384]"},
            hold=100, context=2, pool="apply", judging_budget=judging)
    assert judging.judged == CEILING
    # Ceiling spent: an ungated recipient is still paid, unjudged.
    blocked, info = sender_policy.recipient_clause_blocks(
        lambda addr, stream: bodies.get(addr), _recipient(9999),
        {1: "100", 3: "{ #x" + SENDER + " }:bv[384]"},
        hold=100, context=2, pool="apply", judging_budget=judging)
    assert not blocked and info is None
    assert judging.judged == CEILING and judging.deferred == 0


def test_hostile_flood_defers_honest_gated_never_refuses_it():
    # An attacker fills the ceiling with distinct new receivers; the
    # honest gated payment behind them defers retryable at zero
    # evaluations -- not refused, not debited -- an ungated honest
    # payment settles in the same block, and the honest gated payment
    # settles in the next block. Ordering is the proposer's; the
    # ceiling bounds the work, it does not choose the order.
    bodies = {_recipient(i): _body(i) for i in range(CEILING)}
    honest = _recipient(5000)
    bodies[honest] = _body(5000)
    ev = MockPolicyEvaluator(decide=_decide, pool="apply")
    sender_policy.set_evaluator("apply", ev)
    judging = sender_policy.GateBlockJudgingBudget()
    ledger = {SENDER: 10 ** 9}
    for i in range(CEILING):
        blocked, _ = sender_policy.recipient_clause_blocks(
            lambda addr, stream: bodies.get(addr), _recipient(i),
            {1: "100", 3: "{ #x" + SENDER + " }:bv[384]"},
            hold=100, context=2, pool="apply", judging_budget=judging)
        assert not blocked
        ledger[SENDER] -= 100
    before = len(ev.verdict_calls)
    with pytest.raises(sender_policy.GateJudgingDeferred):
        sender_policy.recipient_clause_blocks(
            lambda addr, stream: bodies.get(addr), honest,
            {1: "100", 3: "{ #x" + SENDER + " }:bv[384]"},
            hold=100, context=2, pool="apply", judging_budget=judging)
    assert len(ev.verdict_calls) == before  # zero evaluations
    assert honest not in ledger
    blocked, info = sender_policy.recipient_clause_blocks(
        lambda addr, stream: bodies.get(addr), _recipient(9999),
        {1: "100", 3: "{ #x" + SENDER + " }:bv[384]"},
        hold=100, context=2, pool="apply", judging_budget=judging)
    assert not blocked and info is None
    # Next block: fresh ceiling, honest payment judged and admitted.
    blocked, _ = sender_policy.recipient_clause_blocks(
        lambda addr, stream: bodies.get(addr), honest,
        {1: "100", 3: "{ #x" + SENDER + " }:bv[384]"},
        hold=100, context=2, pool="apply",
        judging_budget=sender_policy.GateBlockJudgingBudget())
    assert not blocked


# --- apply: deferral semantics on the real engine path ---------------------

def _engine_lm(n_recipients):
    lm = ap._lm()
    lm.activate_recipient_policy()
    recipients = []
    for i in range(n_recipients):
        _, recip = ap._key(900000 + i)
        recipients.append(recip)
        lm.rule_offers.accepted_clauses[(recip, 5)] = _body(i)
    return lm, recipients


def _pay(sender, sk, recipient, seq, amount=100):
    return ap._sign({
        "tx_id": f"judge-{next(ap._TX_SEQ)}",
        "tx_type": "user_tx",
        "sender_pubkey": sender,
        "sequence_number": seq,
        "expiration_time": 9999999999,
        "expire_at_height": 5000,
        "fee_limit": "100",
        "operations": {"1": [[sender, recipient, str(amount)]]},
    }, sk)


def test_apply_defers_past_ceiling_retryable_no_debit(monkeypatch):
    monkeypatch.setattr(sender_policy, "GATE_BLOCK_JUDGING_CEILING", 3)
    lm, recipients = _engine_lm(5)
    ev = MockPolicyEvaluator(decide=_decide, pool="apply")
    sender_policy.set_evaluator("apply", ev)
    senders = [ap._key(800000 + i) for i in range(5)]
    balances = {pk: 10000 for _, pk in senders}
    balances[ap.ALICE] = 100000
    txs = [_pay(pk, sk, recipients[i], 0)
           for i, (sk, pk) in enumerate(senders)]
    result, post_lm, _ = ap._apply(txs, lm=lm, balances=balances)
    assert [t["tx_id"] in result.accepted_tx_ids for t in txs] == \
        [True, True, True, False, False]
    outcomes = {o.tx_id: o for o in result.outcomes}
    for tx in txs[3:]:
        assert outcomes[tx["tx_id"]].reason == \
            "recipient_judging_deferred"
    after = ap._balances(result)
    for i, (_, pk) in enumerate(senders):
        # Judged senders paid amount+fee; deferred senders untouched.
        assert after[pk] == (9900 if i < 3 else 10000)
        assert after.get(recipients[i], 0) == (100 if i < 3 else 0)
    assert len(ev.verdict_calls) == 3
    # Next block, the deferred transactions as-is (sequence unconsumed):
    # judged now, admitted, same verdict as if judged at once.
    result2, _, _ = ap._apply(txs[3:], lm=post_lm, balances=after)
    assert all(t["tx_id"] in result2.accepted_tx_ids for t in txs[3:])
    after2 = ap._balances(result2)
    assert after2[senders[3][1]] == 9900
    assert after2[recipients[4]] == 100


def test_apply_multi_leg_transaction_defers_atomically(monkeypatch):
    monkeypatch.setattr(sender_policy, "GATE_BLOCK_JUDGING_CEILING", 1)
    lm, recipients = _engine_lm(2)
    ev = MockPolicyEvaluator(decide=_decide, pool="apply")
    sender_policy.set_evaluator("apply", ev)
    first = _pay(ap.ALICE, ap.SK_ALICE, recipients[0], 0)
    # Second tx: an ungated leg first, then a gated leg past the
    # ceiling. The whole transaction defers; the ungated leg does not
    # settle either, and no partial debit survives.
    batch = ap._sign({
        "tx_id": f"judge-{next(ap._TX_SEQ)}",
        "tx_type": "user_tx",
        "sender_pubkey": ap.BOB,
        "sequence_number": 0,
        "expiration_time": 9999999999,
        "expire_at_height": 5000,
        "fee_limit": "100",
        "operations": {"1": [[ap.BOB, ap.STRANGER, "100"],
                             [ap.BOB, recipients[1], "100"]]},
    }, ap.SK_BOB)
    result, _, _ = ap._apply(
        [first, batch], lm=lm,
        balances={ap.ALICE: 100000, ap.BOB: 10000, ap.STRANGER: 0})
    assert first["tx_id"] in result.accepted_tx_ids
    assert batch["tx_id"] in result.invalid_tx_ids
    outcomes = {o.tx_id: o for o in result.outcomes}
    assert outcomes[batch["tx_id"]].reason == "recipient_judging_deferred"
    after = ap._balances(result)
    assert after[ap.BOB] == 10000
    assert after.get(ap.STRANGER, 0) == 0
    assert after.get(recipients[1], 0) == 0


def test_apply_real_ceiling_at_321_distinct_receivers():
    lm, recipients = _engine_lm(CEILING + 1)
    ev = MockPolicyEvaluator(decide=_decide, pool="apply")
    sender_policy.set_evaluator("apply", ev)
    txs = [_pay(ap.ALICE, ap.SK_ALICE, recipients[i], i)
           for i in range(CEILING + 1)]
    result, _, _ = ap._apply(txs, lm=lm,
                             balances={ap.ALICE: 10 ** 7})
    accepted = [t for t in txs if t["tx_id"] in result.accepted_tx_ids]
    print("321 distinct receivers: accepted", len(accepted),
          "judging evaluations", len(ev.verdict_calls))
    assert len(accepted) == CEILING
    assert len(ev.verdict_calls) == CEILING
    outcomes = {o.tx_id: o for o in result.outcomes}
    assert outcomes[txs[-1]["tx_id"]].reason == \
        "recipient_judging_deferred"


# --- createblock selection guard -------------------------------------------

def test_createblock_guard_defers_over_ceiling_keeps_ungated(monkeypatch):
    bodies = {_recipient(i): _body(i) for i in range(10)}
    clause_for = lambda addr, stream: bodies.get(addr)
    unreserved = []
    monkeypatch.setattr(createblock.db, "unreserve_mempool_txs",
                        lambda ids: unreserved.extend(ids))
    txs = []
    for i in range(6):
        txs.append({"tx_type": "user_tx", "sender_pubkey": SENDER,
                    "sequence_number": i,
                    "operations": {"1": [[SENDER, _recipient(i), "100"]]}})
    # An ungated payment after the gated ones is never dropped.
    txs.append({"tx_type": "user_tx", "sender_pubkey": SENDER,
                "sequence_number": 6,
                "operations": {"1": [[SENDER, _recipient(9999), "100"]]}})
    # A multi-leg tx counts every gated leg.
    txs.append({"tx_type": "user_tx", "sender_pubkey": SENDER,
                "sequence_number": 7,
                "operations": {"1": [[SENDER, _recipient(6), "100"],
                                     [SENDER, _recipient(7), "100"]]}})
    execution = [dict(t) for t in txs]
    ids = list(range(len(txs)))
    dropped = createblock._drop_over_judging_ceiling(
        txs, execution, ids, clause_for, ceiling=4)
    assert dropped == [4, 5, 7]
    assert unreserved == [4, 5, 7]
    assert [t["sequence_number"] for t in txs] == [0, 1, 2, 3, 6]
    assert ids == [0, 1, 2, 3, 6]


def test_apply_approval_completion_defers_without_killing_request(
        monkeypatch):
    # A completion past the ceiling was not judged, so it must not
    # resolve the request failed or consume the vote: the request
    # stays open and the same vote executes it in the next block.
    monkeypatch.setattr(sender_policy, "GATE_BLOCK_JUDGING_CEILING", 1)
    lm, recipients = _engine_lm(1)
    lm.rule_offers.accepted_clauses[(ap.BOB, 5)] = _body(0)
    ev = MockPolicyEvaluator(decide=_decide, pool="apply")
    sender_policy.set_evaluator("apply", ev)
    req = ap._request()
    filler = _pay(ap.STRANGER, ap.SK_STRANGER, recipients[0], 0)
    vote = ap.vote_tx(req)
    result, post_lm, _ = ap._apply(
        [ap.request_tx(req), filler, vote], lm=lm,
        balances={ap.ALICE: 100000, ap.AUTH: 10, ap.SCAN: 10,
                  ap.BOB: 0, ap.STRANGER: 10000})
    outcomes = {o.tx_id: o for o in result.outcomes}
    assert outcomes[vote["tx_id"]].reason == "recipient_judging_deferred"
    entry = post_lm.approval_requests.get_request(req.request_id)
    assert entry is not None, "deferred completion must stay open"
    assert entry.voted == {}, "the vote must not be consumed"
    assert ap._balances(result)[ap.BOB] == 0
    result2, post_lm2, _ = ap._apply(
        [vote], lm=post_lm, balances=ap._balances(result))
    assert post_lm2.approval_requests.get_request(req.request_id) is None
    assert ap._balances(result2)[ap.BOB] == req.amount


def test_apply_park_defers_without_escrow(monkeypatch):
    import test_retractable_apply as ra
    monkeypatch.setattr(sender_policy, "GATE_BLOCK_JUDGING_CEILING", 0)
    chain = ra.Chain({ra.ALICE: 100000, ra.BOB: 0, ra.CAROL: 0})
    chain.lm.activate_recipient_policy()
    chain.lm.rule_offers.accepted_clauses[(ra.BOB, 5)] = _body(0)
    sender_policy.set_evaluator(
        "apply", MockPolicyEvaluator(decide=_decide, pool="apply"))
    park = ra.park_tx(amount=100, at_height=ra.HEIGHT + 10)
    result = chain.block([park])
    assert park["tx_id"] in result.invalid_tx_ids
    outcomes = {o.tx_id: o for o in result.outcomes}
    assert outcomes[park["tx_id"]].reason == "recipient_judging_deferred"
    assert chain.bal[ra.ALICE] == 100000, "no escrow debit on deferral"
    assert not chain.book.open
    monkeypatch.setattr(sender_policy, "GATE_BLOCK_JUDGING_CEILING",
                        CEILING)
    result = chain.block([park], height=ra.HEIGHT + 1)
    assert park["tx_id"] in result.accepted_tx_ids
    assert chain.book.open
