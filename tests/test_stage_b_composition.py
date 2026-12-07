"""Stage B evidence (Bounty 01, design #34 section 4 / Amendment 1
section 4): the composition trace, stepped by the real Tau engine.

The mock suites compute payout legs in Python (a scripted evaluator
playing the clause's role). This file instead registers ONE payout
clause for seller S through the production offer lifecycle
(offer -> admit -> accept decision -> registry, the Stage A Part 1
path -- no direct writes to accepted_clauses), seeds the registered
unit into the real interpreter, and runs the design's composition
trace end to end through the production apply path:

  setup   S registers the clause on o24 and installs an arrival
          rule: recipients [S, C], ceilings 10,000 / 10,000, weekly
          periods anchored 25 Nov 2026. S is offline after setup:
          every later transaction is signed by the payer or by an
          executor, never by S.
  1 Dec   a sale credit of 2,000 arrives at S. The arrival firing
          (trigger kind 1) splits it: 1,400 to S free, 400 into the
          rule's held balance, 200 to collaborator C.
  2 Dec   an executor submits a held-source draw of 100. The clause
          reads i5 against its time gate (no draws before 3 Dec)
          and refuses: nothing moves.
  4 Dec   a draw of 100 is approved (partial spending). A second
          draw of 100 in the same period reads i26 = 100, would
          exceed the clause's 150-per-period pacing, and refuses.
  9 Dec   the next period: a draw of 150 is approved. Total drawn
          250; the held balance holds 150.
  16 Dec  the remainder leaves the held balance to S: a held-source
          execution of 150, submitted by the executor. This trace
          installs the rule WITHOUT due terms, so no clock step
          runs for it and the executor form is the only refund
          available to it -- the non-due rule's refund. The
          automatic form -- the clock sweep settling the remainder
          out of held, no executor transaction -- is proven in
          test_stage_b_clock_refund_native below, which installs
          the same rule WITH due terms: the refund fires at the
          9 Dec block end, the moment the 250th unit is drawn, and
          the executor's 16 Dec submission is then refused because
          the held balance is already empty.

The clause is the policy, in the design's sense: the signed terms
carry only the recipient set and the ceilings; the split, the time
gate, the 150-per-period pacing and the refusals are clause
arithmetic over the revised feed (i1 gross, i5 block time,
i30 trigger kind, i26 settled this period, i31 held remaining,
i32 total drawn from held). In COMPOSITION_CLAUSE
refusals are expressed as a leg count of 0, which the execution
path refuses exactly as it refuses a skip verdict ("the rule
produced no legs"). That was originally the only form available:
the offer screen filed a payout clause by its leg streams
(o20..o36) and refused a clause writing o37 at registration.
COMPOSITION_CLAUSE_V2 below carries the refusals on o37 instead;
it registers because the screen's payout family was extended to
include the verdict stream (see the verdict-variant note at the
end of this docstring).

Trigger kinds are the engine's (consensus/engine.py feeds
1 = arrival, 2 = submitted execution, 3 = clock); the revised
design adopts this numbering, correcting the design text, which
numbered them 1 = execute, 2 = clock, 3 = arrival.

Gate: idiom A, as in tests/test_payout_triggers_native.py. Locally
the test skips unless the native tau module is built; the native
CI job (and any checkout with tau-lang built for the running
interpreter) runs it. Fees are the real genesis program's flat fee,
measured off the proposer's balance, never assumed.

Verdict variant: COMPOSITION_CLAUSE_V2 is the same composition
with the refusals carried by the o37 fire verdict instead of a
zero leg count (every case pins o37: 1 = fire, 0 = refuse, 2 =
fire from held). It registers only because the offer screen's
payout family was extended to include o37
(consensus/rule_offers.py: PAYOUT_CLAUSE_STREAMS now spans
o20..o37); before that change the lifecycle refused it at
admission. The trace runs against both clauses and must produce
identical observable outcomes. The V2 clause additionally carries
the clock cases the revision adds: at a clock step it refunds
the held remainder to S (o37 = 2) once the total drawn from held
reaches 250, and explicitly skips (o37 = 0) at every earlier clock
step. Those cases never fire in the shared trace -- the rule
there has no due terms -- and are proven in
test_stage_b_clock_refund_native.
"""
import hashlib
import itertools
import os
from datetime import datetime, timezone

import pytest
from py_ecc.bls import G2Basic

import tau_manager
from block import Block
from consensus.engine import ActiveConsensusView, TauConsensusEngine
from consensus.governance import ConsensusLifecycleManager
from consensus.payouts import PAYOUT_STREAM_INDEX, arrival_settlement_id
from consensus.rule_offers import (
    RuleOffer,
    RuleOfferDecision,
    RuleOfferLifecycleManager,
    canonicalize_clause_v1,
    clause_body_v1,
    normalize_offer_rule_text,
)
from consensus.state import TauStateSnapshot
from consensus.tx_signing import signing_message_bytes

from test_payouts_apply import execute_tx as _apply_execute_tx

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GENESIS_TAU = os.path.join(REPO_ROOT, "genesis.tau")
TRANSFER_RULE = os.path.join(REPO_ROOT, "rules", "04_handle_valid_transfer.tau")


def _native_available():
    try:
        import tau_native

        tau_native.load_tau_module()
        return True
    except Exception:
        return False


native_only = pytest.mark.skipif(
    not _native_available(), reason="native tau module not built"
)


@pytest.fixture(autouse=True)
def live_tau():
    """Real engine behind tau_manager; identical seeding to
    tests/test_payout_triggers_native.py. A no-op when the native
    module is not built, so the offer-screens test above still
    runs in a plain checkout."""
    if not _native_available():
        yield None
        return
    import json

    import chain_state
    import tau_native

    iface = tau_native.TauInterface(GENESIS_TAU)
    old_iface = tau_manager.tau_direct_interface
    old_mode = tau_manager.tau_test_mode
    tau_manager.tau_direct_interface = iface
    tau_manager.tau_test_mode = False
    tau_manager.tau_ready.set()
    prev_rules_state = chain_state.get_application_rules_state()
    chain_state.save_application_rules_state("")
    with open(TRANSFER_RULE) as fh:
        tau_manager.communicate_with_tau(
            rule_text=fh.read(), target_output_stream_index=0,
            apply_rules_update=False, source="seed-transfer-rule",
        )
    with open(os.path.join(REPO_ROOT, "data", "genesis.json")) as fh:
        consensus_rules = json.load(fh)["consensus_rules"]
    tau_manager.communicate_with_tau(
        rule_text=chain_state._preprocess_tau_spec_text(consensus_rules),
        target_output_stream_index=0,
        apply_rules_update=False, source="seed-genesis-consensus",
    )
    yield iface
    tau_manager.tau_direct_interface = old_iface
    tau_manager.tau_test_mode = old_mode
    tau_manager.tau_ready.clear()
    chain_state.save_application_rules_state(prev_rules_state)


# --- keys, timestamps, transaction builders ---------------------------------

FAR = 9_999_999_999


def _ts(year, month, day, hour=0):
    return int(datetime(year, month, day, hour, tzinfo=timezone.utc).timestamp())


def _key(seed: int):
    return seed, G2Basic.SkToPk(seed).hex()


SK_ALICE, ALICE = _key(11111)   # S, the seller / rule owner
SK_BOB, BOB = _key(44444)       # the payer of the sale credit
SK_CAROL, CAROL = _key(55555)   # collaborator C and executor
PROPOSER = "d4" * 48

_TX_SEQ = itertools.count()


def _sign(tx: dict, sk: int) -> dict:
    digest = hashlib.sha256(signing_message_bytes(tx)).digest()
    tx["signature"] = G2Basic.Sign(sk, digest).hex()
    return tx


def install_tx(owner=ALICE, sk=SK_ALICE, seq=0, extra=None, **kw):
    tx = {
        "tx_id": f"payout-install-{next(_TX_SEQ)}",
        "tx_type": "payout_rule_install",
        "sender_pubkey": owner,
        "sequence_number": seq,
        "expiration_time": FAR,
        "expire_at_height": 1000,
        "fee_limit": "100",
        "max_per_execution": kw.get("max_per_execution", 10000),
        "max_per_period": kw.get("max_per_period", 10000),
        "recipients": kw.get("recipients", [ALICE, CAROL]),
        "period_kind": kw.get("period_kind", 2),  # weekly
        "anchor_ts": kw.get("anchor_ts", _ts(2026, 11, 25)),
    }
    tx.update(extra or {})
    return _sign(tx, sk)


def transfer_tx(to, amount, sk, *, sender, seq=0, tx_id=None):
    tx = {
        "tx_id": tx_id or f"transfer-{next(_TX_SEQ)}",
        "tx_type": "user_tx",
        "sender_pubkey": sender,
        "sequence_number": seq,
        "expiration_time": FAR,
        "expire_at_height": 1000,
        "fee_limit": "100",
        "operations": {"1": [[sender, to, str(amount)]]},
    }
    return _sign(tx, sk)


def draw_tx(settlement_id, gross, seq):
    """A held-source execution against S's rule, signed by the
    executor (CAROL) -- S never signs after setup. Sequence
    numbers count ACCEPTED executions only: on the native path a
    refused execution does not consume the executor's sequence
    number (measured -- the mock path consumes it)."""
    return _apply_execute_tx(
        owner=ALICE, executor=CAROL, sk=SK_CAROL, seq=seq,
        settlement_id=settlement_id, gross=gross,
        extra={"source": "held"})


# --- the composition clause ---------------------------------------------------
#
# One clause, three cases, decided by the trigger kind on i30:
#   arrival (1): split the gross 70% to S free (recipient index 0),
#     20% into the held balance (leg index 255), 10% to C (index 1);
#   execution (2): a draw of the gross on i1, paid to S, approved
#     only at or after the 3 Dec gate and only while the period's
#     settled total (i26) plus this draw stays within 150;
#   anything else (a refused draw, a clock step): no legs.
# Amounts are bv[24] as in the shipped templates; the gate compares
# i5 at bv[64], the width the grants clause uses for block time.
#
# The cases are IMPLICATIONS, not a disjunction of conjunctions:
# a Tau unit must hold at every step of the trace, so a guarded
# conjunction (guard && legs) is false at every non-payout step
# and the interpreter produces no outputs for the unit at all --
# measured on the real engine while building this file (the
# shipped templates are unconditional for the same reason, and
# the policy idiom in tau_defs.py is `guard -> consequent`).
# With implications, steps whose case does not apply are vacuous
# and exactly one case pins the outputs at a payout step.

GATE_TS = _ts(2026, 12, 3)

COMPOSITION_CLAUSE = (
    "always ("
    " (i30[t]:bv[16] = { #x0001 }:bv[16]"
    " -> (o20[t]:bv[24] = { #x000003 }:bv[24]"
    " && o21[t]:bv[24] = ((i1[t]:bv[24] * { #x000046 }:bv[24])"
    " / { #x000064 }:bv[24])"
    " && o22[t]:bv[24] = { #x000000 }:bv[24]"
    " && o23[t]:bv[24] = ((i1[t]:bv[24] * { #x000014 }:bv[24])"
    " / { #x000064 }:bv[24])"
    " && o24[t]:bv[24] = { #x0000ff }:bv[24]"
    " && o25[t]:bv[24] = ((i1[t]:bv[24] * { #x00000a }:bv[24])"
    " / { #x000064 }:bv[24])"
    " && o26[t]:bv[24] = { #x000001 }:bv[24]))"
    " && ((i30[t]:bv[16] = { #x0002 }:bv[16]"
    f" && i5[t]:bv[64] >= {{ #x{GATE_TS:016x} }}:bv[64]"
    " && i26[t]:bv[24] + i1[t]:bv[24] <= { #x000096 }:bv[24])"
    " -> (o20[t]:bv[24] = { #x000001 }:bv[24]"
    " && o21[t]:bv[24] = i1[t]:bv[24]"
    " && o22[t]:bv[24] = { #x000000 }:bv[24]))"
    " && ((i30[t]:bv[16] = { #x0002 }:bv[16]"
    f" && (i5[t]:bv[64] < {{ #x{GATE_TS:016x} }}:bv[64]"
    " || i26[t]:bv[24] + i1[t]:bv[24] > { #x000096 }:bv[24]))"
    " -> o20[t]:bv[24] = { #x000000 }:bv[24])"
    " && (i30[t]:bv[16] = { #x0003 }:bv[16]"
    " -> o20[t]:bv[24] = { #x000000 }:bv[24])"
    " )."
)

# The same composition with the fire verdict live: identical cases
# and arithmetic, plus o37 pinned in every case (1 = fire,
# 0 = refuse, 2 = fire from held). The refusal case writes the
# verdict and no legs; the evaluator reads the verdict before the
# legs, so the refusal no longer depends on the zero-leg
# expression. The clock cases are the revision's refund: at a
# clock step, once the total drawn from held (i32) reaches 250
# and a remainder is held (i31 > 0), the clause returns the
# remainder to S (o37 = 2, one leg, amount i31); at every earlier
# clock step it explicitly skips (o37 = 0), consuming the due
# point with no firing. The two clock guards are disjoint by
# construction, so exactly one pins the outputs at a clock step.
COMPOSITION_CLAUSE_V2 = (
    "always ("
    " (i30[t]:bv[16] = { #x0001 }:bv[16]"
    " -> (o20[t]:bv[24] = { #x000003 }:bv[24]"
    " && o21[t]:bv[24] = ((i1[t]:bv[24] * { #x000046 }:bv[24])"
    " / { #x000064 }:bv[24])"
    " && o22[t]:bv[24] = { #x000000 }:bv[24]"
    " && o23[t]:bv[24] = ((i1[t]:bv[24] * { #x000014 }:bv[24])"
    " / { #x000064 }:bv[24])"
    " && o24[t]:bv[24] = { #x0000ff }:bv[24]"
    " && o25[t]:bv[24] = ((i1[t]:bv[24] * { #x00000a }:bv[24])"
    " / { #x000064 }:bv[24])"
    " && o26[t]:bv[24] = { #x000001 }:bv[24]"
    " && o37[t]:bv[24] = { #x000001 }:bv[24]))"
    " && ((i30[t]:bv[16] = { #x0002 }:bv[16]"
    f" && i5[t]:bv[64] >= {{ #x{GATE_TS:016x} }}:bv[64]"
    " && i26[t]:bv[24] + i1[t]:bv[24] <= { #x000096 }:bv[24])"
    " -> (o20[t]:bv[24] = { #x000001 }:bv[24]"
    " && o21[t]:bv[24] = i1[t]:bv[24]"
    " && o22[t]:bv[24] = { #x000000 }:bv[24]"
    " && o37[t]:bv[24] = { #x000001 }:bv[24]))"
    " && ((i30[t]:bv[16] = { #x0002 }:bv[16]"
    f" && (i5[t]:bv[64] < {{ #x{GATE_TS:016x} }}:bv[64]"
    " || i26[t]:bv[24] + i1[t]:bv[24] > { #x000096 }:bv[24]))"
    " -> (o20[t]:bv[24] = { #x000000 }:bv[24]"
    " && o37[t]:bv[24] = { #x000000 }:bv[24]))"
    " && ((i30[t]:bv[16] = { #x0003 }:bv[16]"
    " && i32[t]:bv[64] >= { #x00000000000000fa }:bv[64]"
    " && i31[t]:bv[24] > { #x000000 }:bv[24])"
    " -> (o20[t]:bv[24] = { #x000001 }:bv[24]"
    " && o21[t]:bv[24] = i31[t]:bv[24]"
    " && o22[t]:bv[24] = { #x000000 }:bv[24]"
    " && o37[t]:bv[24] = { #x000002 }:bv[24]))"
    " && ((i30[t]:bv[16] = { #x0003 }:bv[16]"
    " && (i32[t]:bv[64] < { #x00000000000000fa }:bv[64]"
    " || i31[t]:bv[24] = { #x000000 }:bv[24]))"
    " -> (o20[t]:bv[24] = { #x000000 }:bv[24]"
    " && o37[t]:bv[24] = { #x000000 }:bv[24]))"
    " )."
)


class Chain:
    """The native trigger suite's Chain, unchanged: snapshot-carried
    balances with no patches on the Tau path."""

    def __init__(self, balances):
        self.bal = dict(balances)
        self.seq = {}
        self.lts = {}
        self.lm = ConsensusLifecycleManager(active_validators=[ALICE])
        self.last = None

    def block(self, txs, height=20, ts=None):
        parent = TauStateSnapshot(
            state_hash="0" * 64,
            tau_bytes=b"always (o0[t]=1).",
            metadata={
                "balances": dict(self.bal),
                "sequence_numbers": dict(self.seq),
                "last_transfer_ts": dict(self.lts),
                "lifecycle_manager": self.lm,
                "consensus_rules_state": "always (o6[t]:bv[16] = i10[t]:bv[16]).",
                "active_consensus_id": "",
            },
        )
        view = ActiveConsensusView(
            target_height=height,
            consensus_rules=parent.metadata["consensus_rules_state"],
            active_validators=[bytes.fromhex(ALICE)],
            mechanism_specific_metadata={"poa": True},
        )
        blk = Block.create(
            block_number=height, previous_hash="00" * 32, transactions=txs,
            proposer_pubkey=PROPOSER, timestamp=ts,
        )
        engine = TauConsensusEngine()
        result = engine.apply_block(view, blk, parent)
        meta = result.next_snapshot.metadata
        self.bal = dict(meta["balances"])
        self.seq = dict(meta["sequence_numbers"])
        self.lts = dict(meta["last_transfer_ts"])
        self.lm = meta["lifecycle_manager"]
        self.last = result
        return result

    @property
    def book(self):
        return self.lm.payout_rules

    def accepted(self, tx):
        return tx["tx_id"] in self.last.accepted_tx_ids

    def receipt(self, tx):
        for outcome in self.last.outcomes:
            if outcome.tx_id == tx["tx_id"]:
                return {"logs": outcome.receipt_logs, "reason": outcome.reason}
        raise KeyError(tx["tx_id"])

    def payout_events(self):
        return self.last.next_snapshot.metadata.get("payout_events", [])


def _register_clause_through_offer_lifecycle(ch: Chain, clause: str):
    """Stage A Part 1, driven as production drives it: an offer is
    admitted, the recipient accepts it, and the decision writes the
    registry entry the payout paths look up. Returns the target
    stream the registry filed the clause under."""
    offers = ch.lm.rule_offers
    offer = RuleOffer(
        offerer_pubkey=BOB,
        recipient_pubkey=ALICE,
        rule_text=clause,
        expire_at_height=5000,
    )
    ok, reason = offers.can_admit_offer(offer, 20)
    assert ok, reason
    assert offers.submit_offer(offer)
    decision = RuleOfferDecision(
        offer_id=offer.offer_id,
        actor_pubkey=ALICE,
        accept=True,
        rule_text=clause,
    )
    ok, reason = offers.can_admit_decision(decision)
    assert ok, reason
    target = offers.submit_decision(decision)
    assert target == PAYOUT_STREAM_INDEX
    assert offers.clause_for(ALICE, PAYOUT_STREAM_INDEX) == clause_body_v1(clause)
    # The interpreter holds the same registered unit, seeded the way
    # the native suites seed a registered clause: the canonical
    # text, with the rules update on.
    tau_manager.communicate_with_tau(
        rule_text=canonicalize_clause_v1(clause),
        target_output_stream_index=0,
        apply_rules_update=True, source="stage-b-composition-clause",
    )
    return target


# --- the trace ------------------------------------------------------------------


def test_composition_clause_registers_through_the_offer_screens():
    """The registration half of the run, exercisable without the
    native module: the composition clause passes the production
    offer screens and the offer lifecycle files it under the payout
    stream (24) -- the Stage A Part 1 path, with no direct writes
    to accepted_clauses anywhere in this file."""
    body, target = normalize_offer_rule_text(COMPOSITION_CLAUSE)
    assert target == PAYOUT_STREAM_INDEX
    manager = RuleOfferLifecycleManager()
    offer = RuleOffer(
        offerer_pubkey=BOB,
        recipient_pubkey=ALICE,
        rule_text=COMPOSITION_CLAUSE,
        expire_at_height=5000,
    )
    ok, reason = manager.can_admit_offer(offer, 20)
    assert ok, reason
    assert manager.submit_offer(offer)
    decision = RuleOfferDecision(
        offer_id=offer.offer_id,
        actor_pubkey=ALICE,
        accept=True,
        rule_text=COMPOSITION_CLAUSE,
    )
    ok, reason = manager.can_admit_decision(decision)
    assert ok, reason
    assert manager.submit_decision(decision) == PAYOUT_STREAM_INDEX
    assert manager.clause_for(ALICE, PAYOUT_STREAM_INDEX) == body


def test_verdict_clause_registers_through_the_production_lifecycle():
    """Registration proof for the o37 fix, step by step, without
    the native module: the verdict-carrying clause is admitted,
    offered, accepted and filed under the payout stream (24) by
    the production RuleOfferLifecycleManager -- the same manager
    the node's ConsensusLifecycleManager carries. Before the
    PAYOUT_CLAUSE_STREAMS extension this clause died at admission
    (its outputs are not a subset of o20..o36 and it writes more
    than one stream)."""
    body, target = normalize_offer_rule_text(COMPOSITION_CLAUSE_V2)
    assert target == PAYOUT_STREAM_INDEX
    manager = RuleOfferLifecycleManager()
    offer = RuleOffer(
        offerer_pubkey=BOB,
        recipient_pubkey=ALICE,
        rule_text=COMPOSITION_CLAUSE_V2,
        expire_at_height=5000,
    )
    ok, reason = manager.can_admit_offer(offer, 20)
    assert ok, reason
    assert manager.submit_offer(offer) is True
    decision = RuleOfferDecision(
        offer_id=offer.offer_id,
        actor_pubkey=ALICE,
        accept=True,
        rule_text=COMPOSITION_CLAUSE_V2,
    )
    ok, reason = manager.can_admit_decision(decision)
    assert ok, reason
    assert manager.submit_decision(decision) == PAYOUT_STREAM_INDEX
    assert manager.clause_for(ALICE, PAYOUT_STREAM_INDEX) == body


def _assert_refusal_reason(receipt):
    """A refused execution's outcome reason, in either dialect:
    the native apply path's code (payout_not_executed) or the
    mock path's sentence (execution refused (...))."""
    reason = receipt["reason"] or ""
    assert reason == "payout_not_executed" or "refused" in reason, receipt


def _run_composition_trace(clause):
    ch = Chain({ALICE: 10_000, BOB: 10_000, CAROL: 0, PROPOSER: 0})
    _register_clause_through_offer_lifecycle(ch, clause)

    # Setup: S installs the arrival rule (recipients [S, C], the
    # held slot is leg index 255, not a declared recipient). Weekly
    # periods anchored 25 Nov 2026: the 1 Dec arrival lands in
    # period 0, the 2/4 Dec draws in period 1, the 9 Dec draw in
    # period 2 and the 16 Dec remainder in period 3 -- so the
    # arrival's own settlement never pollutes the draws' i26.
    install = install_tx(period_kind=1, extra={"on_arrival": True})
    ch.block([install], height=20, ts=_ts(2026, 11, 30, 12))
    assert ch.accepted(install), ch.receipt(install)
    state = ch.book.get(ALICE)
    assert state is not None
    alice_after_setup = ch.bal[ALICE]

    # 1 Dec: the 2,000 sale credit arrives; the arrival firing
    # splits it 1,400 / 400 held / 200.
    credit = transfer_tx(ALICE, 2000, SK_BOB, sender=BOB, seq=0,
                         tx_id="sale-credit-2000")
    before = dict(ch.bal)
    ch.block([credit], height=21, ts=_ts(2026, 12, 1, 12))
    assert ch.accepted(credit), ch.receipt(credit)
    fee_credit = ch.bal[PROPOSER] - before[PROPOSER]
    assert fee_credit > 0
    assert ch.bal[ALICE] == alice_after_setup + 1400
    assert ch.bal[CAROL] == 200
    assert ch.bal[BOB] == 10_000 - 2000 - fee_credit
    state = ch.book.get(ALICE)
    assert state.held == 400
    assert state.settlements == [arrival_settlement_id("sale-credit-2000")]
    assert ch.payout_events() == [
        (arrival_settlement_id("sale-credit-2000"), "executed")]

    # 2 Dec: a draw of 100 before the 3 Dec gate refuses; nothing
    # moves and the rejected execution pays no fee.
    early = draw_tx("draw-early", 100, seq=0)
    before = dict(ch.bal)
    ch.block([early], height=22, ts=_ts(2026, 12, 2, 12))
    assert not ch.accepted(early), ch.receipt(early)
    _assert_refusal_reason(ch.receipt(early))
    assert ch.bal == before
    assert ch.book.get(ALICE).held == 400

    # 4 Dec: the same draw is approved -- partial spending out of
    # the held balance; S's free balance gains exactly the draw.
    draw1 = draw_tx("draw-1", 100, seq=0)
    ch.block([draw1], height=23, ts=_ts(2026, 12, 4, 12))
    assert ch.accepted(draw1), ch.receipt(draw1)
    assert ch.bal[ALICE] == alice_after_setup + 1500
    assert ch.book.get(ALICE).held == 300

    # 4 Dec, same period: a second draw of 100 would take the
    # period's draws to 200 > 150; the clause refuses it.
    draw2 = draw_tx("draw-2", 100, seq=1)
    before = dict(ch.bal)
    ch.block([draw2], height=24, ts=_ts(2026, 12, 4, 13))
    assert not ch.accepted(draw2), ch.receipt(draw2)
    _assert_refusal_reason(ch.receipt(draw2))
    assert ch.bal == before
    assert ch.book.get(ALICE).held == 300

    # 9 Dec, the next period: a draw of 150 is approved. Total
    # drawn is now 250; the held balance holds 150.
    draw3 = draw_tx("draw-3", 150, seq=1)
    ch.block([draw3], height=25, ts=_ts(2026, 12, 9, 12))
    assert ch.accepted(draw3), ch.receipt(draw3)
    assert ch.bal[ALICE] == alice_after_setup + 1650
    state = ch.book.get(ALICE)
    assert state.held == 150
    assert state.settlements == [
        arrival_settlement_id("sale-credit-2000"),
        "draw-1", "draw-3",
    ]

    # 16 Dec: the remainder leaves the held balance to S, submitted
    # by the executor with S still offline (see the module docstring
    # for why this step is an execution and not the clock sweep).
    refund = draw_tx("refund-remainder", 150, seq=2)
    ch.block([refund], height=26, ts=_ts(2026, 12, 16, 12))
    assert ch.accepted(refund), ch.receipt(refund)
    assert ch.bal[ALICE] == alice_after_setup + 1800
    state = ch.book.get(ALICE)
    assert state.held == 0
    assert state.settlements == [
        arrival_settlement_id("sale-credit-2000"),
        "draw-1", "draw-3", "refund-remainder",
    ]
    # C kept its 200 share, less the fees of the three executions
    # she signed that were accepted (a refused execution pays none).
    assert ch.bal[CAROL] < 200
    # Conservation: every coin is in a balance or was in the held
    # balance, and the held balance ends empty.
    assert sum(ch.bal.values()) + state.held == 20_000


@native_only
def test_stage_b_composition_trace_native():
    """The trace with refusals expressed as a zero leg count."""
    _run_composition_trace(COMPOSITION_CLAUSE)


@native_only
def test_stage_b_composition_trace_native_verdict():
    """The same trace with the o37 fire verdict live: refusals are
    verdict refusals, and every observable outcome -- balances,
    held balance, settlement list, accepted/rejected per step --
    must be identical to the zero-leg run."""
    _run_composition_trace(COMPOSITION_CLAUSE_V2)
    # Variant-specific proof that the verdict stream carried the
    # decisions: step the registered clause directly for a draw
    # the gate refuses and one it approves, and read o37 back.
    import tau_session
    from consensus.payouts import PayoutTerms, payout_values

    terms = PayoutTerms(
        owner=ALICE, max_per_execution=10000, max_per_period=10000,
        recipients=(ALICE, CAROL), period_kind=1,
        anchor_ts=_ts(2026, 11, 25), sequence_number=0,
        due=False, on_arrival=True)
    session = tau_session.InProcessSession(manager=tau_manager)
    refused = session.evaluate(
        payout_values(
            {2: "10150", 5: str(_ts(2026, 12, 2, 12))},
            terms, executor=CAROL, gross=100, trigger_kind=2,
            period_index=1, settled_in_period=0, firings=0,
            total_paid=0),
        multi=True, apply_rules_update=False)
    assert refused.get(37) == "0", refused
    assert refused.get(20) == "0", refused
    approved = session.evaluate(
        payout_values(
            {2: "10150", 5: str(_ts(2026, 12, 4, 12))},
            terms, executor=CAROL, gross=100, trigger_kind=2,
            period_index=1, settled_in_period=0, firings=0,
            total_paid=0),
        multi=True, apply_rules_update=False)
    assert approved.get(37) == "1", approved
    assert approved.get(20) == "1", approved
    assert approved.get(21) == "100", approved
    # The clock cases, read back directly: before the end the
    # clause skips (o37 = 0); at the end it refunds the held
    # remainder (o37 = 2, one leg of i31 to S).
    clock_skip = session.evaluate(
        payout_values(
            {2: "10150", 5: str(_ts(2026, 12, 2, 12))},
            terms, executor="0" * 96, gross=0, trigger_kind=3,
            period_index=1, settled_in_period=0, firings=0,
            total_paid=0, held_balance=400, held_drawn_total=0),
        multi=True, apply_rules_update=False)
    assert clock_skip.get(37) == "0", clock_skip
    assert clock_skip.get(20) == "0", clock_skip
    clock_refund = session.evaluate(
        payout_values(
            {2: "10150", 5: str(_ts(2026, 12, 9, 12))},
            terms, executor="0" * 96, gross=0, trigger_kind=3,
            period_index=2, settled_in_period=150, firings=0,
            total_paid=0, held_balance=150, held_drawn_total=250),
        multi=True, apply_rules_update=False)
    assert clock_refund.get(37) == "2", clock_refund
    assert clock_refund.get(20) == "1", clock_refund
    assert clock_refund.get(21) == "150", clock_refund
    assert clock_refund.get(22) == "0", clock_refund


@native_only
def test_stage_b_clock_refund_native():
    """The automatic refund (revision 2 Dec 2026, maintainer
    review 7347398876): the same composition, the same rule
    installed WITH due terms, so the block-end sweep steps the
    clause. No executor transaction submits the refund.

    The trace replays the shared steps to 9 Dec; the only
    difference from _run_composition_trace is the install's due
    terms. At the 9 Dec block end -- the block in which the
    250th unit leaves held -- the sweep steps the clause, the
    clause reads i32 = 250 and i31 = 150, returns o37 = 2 with
    one leg of 150 to S, and the sweep settles it out of the
    held balance: S gains 150, held empties, the owner's free
    balance is never debited for it, and the clock settlement
    id is on the books. The 16 Dec executor submission that the
    shared trace accepts is then refused: the held balance is
    already empty.
    """
    from consensus.payouts import clock_settlement_id

    ch = Chain({ALICE: 10_000, BOB: 10_000, CAROL: 0, PROPOSER: 0})
    _register_clause_through_offer_lifecycle(ch, COMPOSITION_CLAUSE_V2)

    install = install_tx(
        period_kind=1,
        extra={"on_arrival": True, "due": True, "end_period_index": 3})
    ch.block([install], height=20, ts=_ts(2026, 11, 30, 12))
    assert ch.accepted(install), ch.receipt(install)
    state = ch.book.get(ALICE)
    assert state is not None
    alice_after_setup = ch.bal[ALICE]
    # The setup block's own clock step: nothing drawn yet, so the
    # clause skips and period 0's due point is consumed.
    assert state.settlements == [clock_settlement_id(
        state.terms.rule_id, 0)]

    credit = transfer_tx(ALICE, 2000, SK_BOB, sender=BOB, seq=0,
                         tx_id="sale-credit-2000")
    before = dict(ch.bal)
    ch.block([credit], height=21, ts=_ts(2026, 12, 1, 12))
    assert ch.accepted(credit), ch.receipt(credit)
    fee_credit = ch.bal[PROPOSER] - before[PROPOSER]
    assert fee_credit > 0
    assert ch.bal[ALICE] == alice_after_setup + 1400
    assert ch.bal[CAROL] == 200
    assert ch.bal[BOB] == 10_000 - 2000 - fee_credit
    state = ch.book.get(ALICE)
    assert state.held == 400
    assert state.held_drawn_total == 0

    # 2 Dec: the early draw refuses; the block-end clock step
    # skips (nothing drawn) and consumes period 1's due point.
    early = draw_tx("draw-early", 100, seq=0)
    before = dict(ch.bal)
    ch.block([early], height=22, ts=_ts(2026, 12, 2, 12))
    assert not ch.accepted(early), ch.receipt(early)
    _assert_refusal_reason(ch.receipt(early))
    assert ch.bal == before
    state = ch.book.get(ALICE)
    assert state.held == 400
    assert state.held_drawn_total == 0
    assert clock_settlement_id(state.terms.rule_id, 1) in state.settlements

    # 4 Dec: draw-1 approved, draw-2 refused (period pacing).
    # Period 1 is already consumed, so no clock step runs.
    draw1 = draw_tx("draw-1", 100, seq=0)
    ch.block([draw1], height=23, ts=_ts(2026, 12, 4, 12))
    assert ch.accepted(draw1), ch.receipt(draw1)
    assert ch.bal[ALICE] == alice_after_setup + 1500
    assert ch.book.get(ALICE).held == 300
    draw2 = draw_tx("draw-2", 100, seq=1)
    before = dict(ch.bal)
    ch.block([draw2], height=24, ts=_ts(2026, 12, 4, 13))
    assert not ch.accepted(draw2), ch.receipt(draw2)
    _assert_refusal_reason(ch.receipt(draw2))
    assert ch.bal == before
    assert ch.book.get(ALICE).held == 300
    assert ch.book.get(ALICE).held_drawn_total == 100

    # 9 Dec: draw-3 approved (150; total drawn 250, held 150) --
    # and at THIS block's end the sweep refunds the remainder
    # without any executor transaction.
    draw3 = draw_tx("draw-3", 150, seq=1)
    ch.block([draw3], height=25, ts=_ts(2026, 12, 9, 12))
    assert ch.accepted(draw3), ch.receipt(draw3)
    state = ch.book.get(ALICE)
    assert state.held == 0
    assert state.held_drawn_total == 400
    assert ch.bal[ALICE] == alice_after_setup + 1800
    refund_sid = clock_settlement_id(state.terms.rule_id, 2)
    assert refund_sid in state.settlements
    assert state.settlements == [
        clock_settlement_id(state.terms.rule_id, 0),
        arrival_settlement_id("sale-credit-2000"),
        clock_settlement_id(state.terms.rule_id, 1),
        "draw-1", "draw-3", refund_sid,
    ]
    assert state.fires == 1
    # total_spent counts clock firings only (the submitted draws
    # are not in it): the refund's 150, and nothing else.
    assert state.total_spent == 150
    # C kept its 200 share, less the fees of the two executions
    # she signed that were accepted (a refused execution pays
    # none; the clock refund is node work, no executor fee).
    assert ch.bal[CAROL] < 200
    assert sum(ch.bal.values()) + state.held == 20_000

    # 16 Dec: the executor's refund submission is now refused --
    # the held balance is already empty. The clock already did
    # this step; nothing moves.
    refund = draw_tx("refund-remainder", 150, seq=2)
    before = dict(ch.bal)
    ch.block([refund], height=26, ts=_ts(2026, 12, 16, 12))
    assert not ch.accepted(refund), ch.receipt(refund)
    _assert_refusal_reason(ch.receipt(refund))
    assert ch.bal == before
    state = ch.book.get(ALICE)
    assert state.held == 0
    assert state.held_drawn_total == 400
    # Period 3's clock step skips (held empty) and is consumed.
    assert clock_settlement_id(state.terms.rule_id, 3) in state.settlements
    assert sum(ch.bal.values()) + state.held == 20_000
