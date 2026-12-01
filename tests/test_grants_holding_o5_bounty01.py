"""Bounty 01, G4 (errnex): the funder's CURRENT o5 judges every grant draw,
and the grant shared cap is a rule change (kind 16).

D1 — a draw is asked of the funder's current o5 as a transfer of the draw
amount from the funder to the beneficiary, in BOTH seams (admission +
apply), through the existing `sender_policy.clause_blocks`, fail-closed.
A blocked draw settles nothing: no credit, no book entry, no fee, and
exactly one o5 evaluation is paid for it. A funder with no o5 keeps the
old behaviour. D2 — the freeze is emergent: a funder who installs a
block-all o5 after creation stops every later draw, while the deadline
refund still settles in full, fee-free, asking no o5 at all. D3 — setting
or replacing the shared cap is kind 16: the funder's rule-change guard
judges the direct transaction in admission and at apply, and the change
goes through as a rule-change request instead (parked under a blocking
guard, released by a co-signer vote or the time escape, installing
exactly what the direct transaction would have installed). The snapshot:
a draw steps the grant's STORED clause_text — the release schedule is
fixed at creation, and the o5 ask is an additional gate on top of it,
not a replacement for it.

Fresh tests, written from the G4 code itself — no rival test body is
copied. The mock harness is the grants engine suite's (`_Chain`,
scripted evaluator) plus the rule-change suites' (`Chain`, `_request`,
`_vote`) for the kind-16 lifecycle.
"""
import pytest

import tau_defs
from consensus import sender_policy
from consensus.admission import (
    validate_draw_grant_payload,
    validate_mempool_admission,
    validate_set_grant_shared_cap_payload,
)
from consensus.approvals import (
    STATUS_EXECUTED,
    STATUS_OPEN,
    grant_shared_cap_payload_text,
    parse_rule_change_request_checked,
)
from consensus.facade import TipAdmissionView
from consensus.grants import (
    FORM_TAU_CLAUSE,
    GrantBook,
    parse_create_grant,
    parse_set_grant_shared_cap,
)
from consensus.policy_mock import MockPolicyEvaluator

import chain_state
from test_grants_engine_bounty01 import (
    ALICE,
    BOB,
    CAROL,
    DEC1,
    DEADLINE,
    EXECUTOR,
    FEE,
    FUNDER,
    SK_EXECUTOR,
    SK_FUNDER,
    WEEK,
    _book,
    _cap_tx,
    _create_tx,
    _created_chain,
    _draw_tx,
    _grant_id,
    _TipView,
)
from test_grants_clause_engine_bounty01 import (
    CLAUSE,
    _Chain as _ClauseChain,
    _create_clause_tx,
    _draw_tx as _clause_draw_tx,
    _release_for,
)
from test_rule_change_payout_standing_bounty01 import (
    TS,
    _install_tx,
    _payout_book,
    _vote,
)
from test_rule_change_release import Chain as _RCChain
from test_rule_change_requests import (
    ALICE as RC_ALICE,
    GUARD_BODY,
    GUARD_KEY,
    _lm as _rc_lm,
    _request,
    _tx as _rc_tx,
    _view as _rc_view,
)
from bls_keys import SK_ALICE as RC_SK_ALICE

KIND_SET_GRANT_SHARED_CAP = tau_defs.RULE_CHANGE_KIND_SET_GRANT_SHARED_CAP
D = tau_defs.RULE_CHANGE_DELAY_BLOCKS

# Stored-form o5 bodies (no "always ( ... )." wrapper — the form the
# registry holds). The mock verdict decides by the inputs it is fed, so
# the whitelist body below is judged on the i4 it actually receives.
O5_BLOCK_ALL = "o5[t]:bv[24] = { #x000000 }:bv[24]"
O5_ALLOW_ALL = "o5[t]:bv[24] = { #x000001 }:bv[24]"


def _whitelist_body(beneficiary):
    return (
        f"(i4[t]:bv[384] = {{ #x{beneficiary} }}:bv[384]) ? "
        "(o5[t]:bv[24] = { #x000001 }:bv[24]) : "
        "(o5[t]:bv[24] = { #x000000 }:bv[24])"
    )


@pytest.fixture(autouse=True)
def evaluators():
    """One mock evaluator per pool, fresh per test; default decide None
    (an unregistered body allows). Tests register their own verdicts."""
    evs = {}
    for pool in ("apply", "admission"):
        evs[pool] = MockPolicyEvaluator(pool=pool)
        sender_policy.set_evaluator(pool, evs[pool])
    yield evs
    for pool in evs:
        sender_policy.set_evaluator(pool, None)


@pytest.fixture
def _no_chain_lm():
    """`_admission_standing_paid` reads the module-global lifecycle
    manager; pin it to None so the standing-paid fact is a clean "0"."""
    saved = chain_state._lifecycle_manager
    chain_state._lifecycle_manager = None
    try:
        yield
    finally:
        chain_state._lifecycle_manager = saved


def _register_o5(chain, body):
    chain.lm.rule_offers.accepted_clauses[
        (FUNDER, tau_defs.USER_POLICY_STREAM_INDEX)] = body


def _o5_calls(evs, pool, body):
    return [c for c in evs[pool].verdict_calls if c[0] == body]


class _O5TipView(_TipView):
    """The grants admission view, with the funder's o5 supplied by hand
    and the approval slots genuinely active."""

    approval_slots_active = True

    def __init__(self, book, balances, clauses, ts=DEC1 + 10):
        super().__init__(book, balances, ts)
        self._clauses = clauses

    def clause_for(self, who, idx):
        return self._clauses.get((who, idx))


# --- D1 at apply -----------------------------------------------------------------


def test_draw_blocked_by_funder_block_all_o5_at_apply(evaluators):
    evaluators["apply"].set_verdict(O5_BLOCK_ALL, "0")
    chain, grant_id = _created_chain()
    _register_o5(chain, O5_BLOCK_ALL)
    chain.ts = DEC1 + 10
    draw = _draw_tx(EXECUTOR, SK_EXECUTOR, grant_id, 500, seq=0)
    result = chain.apply([draw])
    assert draw["tx_id"] in result.invalid_tx_ids
    outcome = next(o for o in result.outcomes if o.tx_id == draw["tx_id"])
    assert outcome.reason == "grant_not_drawn"
    assert "o5 clause blocks" in " | ".join(outcome.receipt_logs or [])
    assert chain.balances[BOB] == 0
    assert _book(chain).accounting(grant_id)["drawn"] == 0
    assert chain.balances[EXECUTOR] == 1000  # no fee for a refused draw
    # Exactly one o5 evaluation paid for the refused draw.
    assert len(_o5_calls(evaluators, "apply", O5_BLOCK_ALL)) == 1


def test_draw_allowed_by_whitelist_o5_and_the_ask_feeds_the_transfer_map(
        evaluators):
    """The ask feeds the transfer input map: i1 amount, i2 the funder's
    head balance, i3/i4/i12 the real pubkeys, i17 the standing-paid fact,
    i5 the block timestamp, the approval slots emptied while active."""
    seen = []

    def decide(inputs):
        seen.append(dict(inputs))
        # The evaluator sees BARE input values: clause_blocks feeds the
        # map through WorkerSession._bare, which strips the
        # "{ #x.. }:bv[384]" literal wrapper, so i4 arrives as "#x" + hex.
        return "1" if inputs.get("i4") == "#x" + BOB else "0"

    body = _whitelist_body(BOB)
    evaluators["apply"].set_verdict(body, decide)
    chain, grant_id = _created_chain()
    _register_o5(chain, body)
    chain.ts = DEC1 + 10
    draw = _draw_tx(EXECUTOR, SK_EXECUTOR, grant_id, 500, seq=0)
    result = chain.apply([draw])
    assert draw["tx_id"] in result.accepted_tx_ids
    assert chain.balances[BOB] == 500
    assert len(seen) == 1
    inputs = seen[0]
    assert inputs["i1"] == "500"
    assert inputs["i2"] == str(100000 - 5000 - FEE)
    assert inputs["i3"] == "#x" + FUNDER
    assert inputs["i4"] == "#x" + BOB
    assert inputs["i12"] == "#x" + FUNDER
    assert inputs["i5"] == str(DEC1 + 10)
    assert inputs["i17"] == "0"
    assert all(inputs.get(f"i{s}") == "0"
               for s in tau_defs.approval_slot_indices())


def test_whitelist_o5_blocks_a_draw_to_another_beneficiary(evaluators):
    """The same whitelist that allows Bob blocks Carol: the ask is judged
    on the draw's own beneficiary, not on a fixed one."""
    seen = []

    def decide(inputs):
        seen.append(dict(inputs))
        return "1" if inputs.get("i4") == "#x" + BOB else "0"

    body = _whitelist_body(BOB)
    evaluators["apply"].set_verdict(body, decide)
    chain, grant_id = _created_chain(beneficiary=CAROL)
    _register_o5(chain, body)
    chain.ts = DEC1 + 10
    draw = _draw_tx(EXECUTOR, SK_EXECUTOR, grant_id, 500, seq=0)
    result = chain.apply([draw])
    assert draw["tx_id"] in result.invalid_tx_ids
    assert chain.balances[CAROL] == 0
    assert _book(chain).accounting(grant_id)["drawn"] == 0
    assert len(seen) == 1
    assert seen[0]["i4"] == "#x" + CAROL


# --- D1 at admission ---------------------------------------------------------------


def test_draw_admission_refuses_when_funder_o5_blocks(evaluators, _no_chain_lm):
    evaluators["admission"].set_verdict(O5_BLOCK_ALL, "0")
    book = GrantBook()
    good = _create_tx(FUNDER, SK_FUNDER, seq=0)
    book.create(parse_create_grant(good), DEC1 - 100)
    view = _O5TipView(book, {FUNDER: 100000},
                      {(FUNDER, tau_defs.USER_POLICY_STREAM_INDEX): O5_BLOCK_ALL})
    res = validate_draw_grant_payload(
        _draw_tx(EXECUTOR, SK_EXECUTOR, _grant_id(good), 500, seq=0), view)
    assert not res.is_valid
    assert "o5 clause blocks" in (res.error or "")
    calls = _o5_calls(evaluators, "admission", O5_BLOCK_ALL)
    assert len(calls) == 1
    inputs = calls[0][1]
    assert inputs["i1"] == "500"
    assert inputs["i2"] == "100000"
    assert inputs["i3"] == "#x" + FUNDER
    assert inputs["i4"] == "#x" + BOB
    assert inputs["i5"] == str(DEC1 + 10)
    assert inputs["i17"] == "0"


def test_draw_admission_allows_when_no_o5_registered(evaluators, _no_chain_lm):
    """No o5 clause means nothing to ask: the old behaviour is preserved,
    and the evaluator is never consulted for the draw."""
    book = GrantBook()
    good = _create_tx(FUNDER, SK_FUNDER, seq=0)
    book.create(parse_create_grant(good), DEC1 - 100)
    view = _O5TipView(book, {FUNDER: 100000}, {})
    res = validate_draw_grant_payload(
        _draw_tx(EXECUTOR, SK_EXECUTOR, _grant_id(good), 500, seq=0), view)
    assert res.is_valid and res.data["amount"] == 500
    assert evaluators["admission"].verdict_calls == []


def test_draw_admission_allows_under_an_allow_all_o5(evaluators, _no_chain_lm):
    evaluators["admission"].set_verdict(O5_ALLOW_ALL, "1")
    book = GrantBook()
    good = _create_tx(FUNDER, SK_FUNDER, seq=0)
    book.create(parse_create_grant(good), DEC1 - 100)
    view = _O5TipView(book, {FUNDER: 100000},
                      {(FUNDER, tau_defs.USER_POLICY_STREAM_INDEX): O5_ALLOW_ALL})
    res = validate_draw_grant_payload(
        _draw_tx(EXECUTOR, SK_EXECUTOR, _grant_id(good), 500, seq=0), view)
    assert res.is_valid and res.data["amount"] == 500
    assert len(_o5_calls(evaluators, "admission", O5_ALLOW_ALL)) == 1


# --- D2: the freeze is emergent ------------------------------------------------------


def test_freeze_emergent_draws_refused_but_refund_still_settles(evaluators):
    """A funder who installs a block-all o5 after creation stops every
    later draw — and the deadline refund still settles in full, fee-free,
    asking no o5 at all (0 evaluations for the refund)."""
    evaluators["apply"].set_verdict(O5_BLOCK_ALL, "0")
    chain, grant_id = _created_chain()
    _register_o5(chain, O5_BLOCK_ALL)
    chain.ts = DEC1 + 10
    draw = _draw_tx(EXECUTOR, SK_EXECUTOR, grant_id, 500, seq=0)
    assert draw["tx_id"] in chain.apply([draw]).invalid_tx_ids
    assert chain.balances[BOB] == 0
    assert len(_o5_calls(evaluators, "apply", O5_BLOCK_ALL)) == 1
    chain.ts = DEADLINE
    funder_before = chain.balances[FUNDER]
    result = chain.apply([])
    assert chain.balances[FUNDER] - funder_before == 5000
    assert _book(chain).held_total() == 0
    assert _book(chain).accounting(grant_id)["refunded"] == 5000
    assert len(_o5_calls(evaluators, "apply", O5_BLOCK_ALL)) == 1


# --- D3 snapshot: the draw steps the STORED clause -----------------------------------


def test_snapshot_draw_steps_the_stored_clause_under_an_allowing_o5(evaluators):
    """The Tau-form draw steps the clause stored at creation (o30 at the
    draw's timestamp) and the o5 ask is an additional gate on top of it:
    the release schedule still comes from the stored text, and a draw
    past what the stored schedule released is refused by the schedule
    itself, not by the o5."""
    clause_calls = []

    def serve_clause(inputs):
        clause_calls.append(dict(inputs))
        return _release_for(DEC1)(inputs)

    for pool in ("apply", "admission"):
        evaluators[pool].set_outputs(CLAUSE, serve_clause)
        evaluators[pool].set_verdict(O5_ALLOW_ALL, "1")
    chain = _ClauseChain({ALICE: 0, FUNDER: 100000, BOB: 0, EXECUTOR: 1000})
    create = _create_clause_tx(seq=0)
    result = chain.apply([create])
    assert create["tx_id"] in result.accepted_tx_ids
    grant_id = parse_create_grant(create).grant_id
    assert _book(chain).get(grant_id).clause_text == CLAUSE
    assert _book(chain).get(grant_id).form == FORM_TAU_CLAUSE
    _register_o5(chain, O5_ALLOW_ALL)
    chain.ts = DEC1 + 10
    draw = _clause_draw_tx(EXECUTOR, SK_EXECUTOR, grant_id, 500, seq=0)
    result = chain.apply([draw])
    assert draw["tx_id"] in result.accepted_tx_ids
    assert chain.balances[BOB] == 500
    assert clause_calls and clause_calls[-1]["i5"] == str(DEC1 + 10)
    o5_calls = _o5_calls(evaluators, "apply", O5_ALLOW_ALL)
    assert len(o5_calls) == 1
    assert o5_calls[0][1]["i1"] == "500"
    # Week 2 releases the second 500; 501 is refused by the stored
    # schedule, and the second 500 settles under the same allowing o5.
    chain.ts = DEC1 + WEEK + 10
    over = _clause_draw_tx(EXECUTOR, SK_EXECUTOR, grant_id, 501, seq=1)
    assert over["tx_id"] in chain.apply([over]).invalid_tx_ids
    draw2 = _clause_draw_tx(EXECUTOR, SK_EXECUTOR, grant_id, 500, seq=1)
    assert draw2["tx_id"] in chain.apply([draw2]).accepted_tx_ids
    assert chain.balances[BOB] == 1000


# --- D3: kind 16, the grant shared cap as a rule change ------------------------------


class _CapLmView(TipAdmissionView):
    """The real facade view bound to one rule-change lifecycle manager."""

    def __init__(self, lm):
        self._lm = lm

    @property
    def next_block_timestamp(self):
        return TS

    def _tip_grant_book(self):
        return self._lm.grants

    def clause_for(self, who, idx):
        return self._lm.rule_offers.accepted_clauses.get((who, idx))


def _cap_body(**over):
    """The canonical kind-16 request body for a shared cap."""
    fields = {"amount": 500, "period_seconds": WEEK, "anchor_ts": TS - 100,
              "version": 1}
    fields.update(over)
    tx = _cap_tx(RC_ALICE, RC_SK_ALICE, seq=0, **fields)
    return grant_shared_cap_payload_text(parse_set_grant_shared_cap(tx))


def _admit_cap_request(tx, lm):
    """Mempool admission for a kind-16 request: the rule-change mock view,
    with the shared-cap lookup patched to the real facade rows."""
    view = _rc_view(lm)
    facade = _CapLmView(lm)
    view.get_shared_cap.side_effect = facade.get_shared_cap
    view.next_block_timestamp = TS
    return validate_mempool_admission(tx, view)


def _grant_book(chain):
    return chain.lm.grants


def _slot_gated_guard(evaluators):
    """The FIX 5B guard verdict: a change is blocked until slot i18 holds
    a pubkey — a co-signer vote fills it, so the vote releases."""
    for pool in ("apply", "admission"):
        evaluators[pool].set_verdict(
            GUARD_BODY,
            lambda inputs: "0" if inputs.get("i18", "0") == "0" else "1")


def test_guard_blocks_direct_cap_change_at_admission_and_apply(evaluators):
    for pool in ("apply", "admission"):
        evaluators[pool].set_verdict(GUARD_BODY, "0")
    chain = _RCChain(_rc_lm(guard=True))
    cap = _cap_tx(RC_ALICE, RC_SK_ALICE, seq=0, anchor_ts=TS - 100)
    result = validate_set_grant_shared_cap_payload(cap, _CapLmView(chain.lm))
    assert not result.is_valid
    assert "guard requires approval" in (result.error or "")
    assert result.code == "RULE_CHANGE_NEEDS_APPROVAL"
    applied = chain.block(cap)
    assert cap["tx_id"] not in applied.accepted_tx_ids
    outcome = next(o for o in applied.outcomes if o.tx_id == cap["tx_id"])
    assert outcome.reason == "rule_change_needs_approval"
    assert _grant_book(chain).shared_cap_for(RC_ALICE) is None


def test_granularity_a_guard_blocking_only_kind_16(evaluators):
    for pool in ("apply", "admission"):
        evaluators[pool].set_verdict(
            GUARD_BODY,
            lambda inputs: "0" if inputs.get("i1") == "16" else "1")
    chain = _RCChain(_rc_lm(guard=True))
    install = _install_tx(0)
    applied = chain.block(install)
    assert install["tx_id"] in applied.accepted_tx_ids
    assert _payout_book(chain).get(RC_ALICE) is not None
    # The same guard, judging kind 16, refuses the cap change.
    cap = _cap_tx(RC_ALICE, RC_SK_ALICE, seq=1, anchor_ts=TS - 100)
    applied = chain.block(cap)
    assert cap["tx_id"] not in applied.accepted_tx_ids
    assert _grant_book(chain).shared_cap_for(RC_ALICE) is None


def test_kind16_request_sets_the_cap_by_vote(evaluators):
    _slot_gated_guard(evaluators)
    chain = _RCChain(_rc_lm(guard=True))
    req = _request(KIND_SET_GRANT_SHARED_CAP, text=_cap_body(), seq=0,
                   expire=3000)
    chain.block(_rc_tx(req))
    assert chain.entry(req).status == STATUS_OPEN
    chain.block(_vote(req.request_id, seq=0))
    assert chain.entry(req).status == STATUS_EXECUTED
    cap = _grant_book(chain).shared_cap_for(RC_ALICE)
    assert cap is not None and cap.cap_amount == 500 and cap.version == 1
    assert cap.period_seconds == WEEK and cap.period_anchor_ts == TS - 100
    # The guard itself was never touched by the cap change.
    assert chain.lm.rule_offers.accepted_clauses.get(GUARD_KEY) is not None


def test_kind16_request_releases_on_the_time_escape(evaluators):
    _slot_gated_guard(evaluators)
    chain = _RCChain(_rc_lm(guard=True))
    req = _request(KIND_SET_GRANT_SHARED_CAP, text=_cap_body(), seq=0,
                   expire=3000)
    created = chain.height
    chain.block(_rc_tx(req))
    assert chain.entry(req).status == STATUS_OPEN
    chain.block(height=created + D - 1)
    assert chain.entry(req).status == STATUS_OPEN
    chain.block(height=created + D)
    assert chain.entry(req).status == STATUS_EXECUTED
    cap = _grant_book(chain).shared_cap_for(RC_ALICE)
    assert cap is not None and cap.cap_amount == 500


def test_kind16_request_refused_when_the_cap_cannot_install(evaluators):
    lm = _rc_lm()
    # An amount of 0 fails the book's own shape check at parking time.
    bad = _request(KIND_SET_GRANT_SHARED_CAP, text=_cap_body(amount=0),
                   seq=0, expire=3000, approvers={})
    assert not _admit_cap_request(_rc_tx(bad), lm).is_valid
    # A well-formed first cap is admitted...
    good = _request(KIND_SET_GRANT_SHARED_CAP, text=_cap_body(), seq=0,
                    expire=3000, approvers={})
    assert _admit_cap_request(_rc_tx(good), lm).is_valid
    # ...but the identical cap twice is refused once it is installed.
    chain = _RCChain(lm)
    chain.block(_cap_tx(RC_ALICE, RC_SK_ALICE, seq=0, anchor_ts=TS - 100))
    assert _grant_book(chain).shared_cap_for(RC_ALICE) is not None
    dup = _request(KIND_SET_GRANT_SHARED_CAP, text=_cap_body(), seq=1,
                   expire=3000, approvers={})
    res = _admit_cap_request(_rc_tx(dup), chain.lm)
    assert not res.is_valid
    assert "already set" in (res.error or "")


def test_kind16_payload_spelling_is_canonical():
    entry = parse_set_grant_shared_cap(
        _cap_tx(RC_ALICE, RC_SK_ALICE, seq=0, anchor_ts=TS - 100))
    body = grant_shared_cap_payload_text(entry)
    req, why = parse_rule_change_request_checked(_rc_tx(
        _request(KIND_SET_GRANT_SHARED_CAP, text=body, seq=0, expire=3000,
                 approvers={})))
    assert req is not None and why == ""
    assert req.kind == KIND_SET_GRANT_SHARED_CAP
    assert req.body == body
    # The same payload re-spelled (spaces, shuffled keys) is refused:
    # a kind-16 body must already be the canonical spelling.
    respelled = (
        '{ "grant_shared_cap_version": 1, "grant_shared_cap_amount": 500, '
        '"grant_shared_cap_period_seconds": 604800, '
        '"grant_shared_cap_anchor_ts": %d }' % (TS - 100))
    _, why = parse_rule_change_request_checked(_rc_tx(
        _request(KIND_SET_GRANT_SHARED_CAP, text=respelled, seq=0,
                 expire=3000, approvers={})))
    assert "canonical spelling" in why
    # Kind 13 stays refused: 16 joins the set by name, not by range.
    _, why = parse_rule_change_request_checked(_rc_tx(
        _request(13, text=body, seq=0, expire=3000, approvers={})))
    assert "kind must be 1..12 or 16" in why


# --- the CLI builds kind-16 requests ---------------------------------------------------


def test_the_cli_builds_kind16_requests():
    """The user-facing builder accepts kind 16 (it used to refuse anything
    past 12): without it the "file a rule-change request instead" remedy
    would be unreachable from the CLI."""
    from tau_testnet_cli.tx import build_rule_change_request_tx

    base = dict(sender_pubkey=RC_ALICE, sequence_number=0,
                expiration_time=9999999999, expire_at_height=5000)
    body = _cap_body()
    tx = build_rule_change_request_tx(kind=KIND_SET_GRANT_SHARED_CAP,
                                      rule_text=body, **base)
    assert tx["kind"] == KIND_SET_GRANT_SHARED_CAP and tx["rule_text"] == body
    for bad in (dict(kind=13), dict(kind=KIND_SET_GRANT_SHARED_CAP),
                dict(kind=KIND_SET_GRANT_SHARED_CAP, rule_text=body,
                     offer_id="ab" * 32)):
        with pytest.raises(ValueError):
            build_rule_change_request_tx(**bad, **base)
