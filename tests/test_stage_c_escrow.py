"""Stage C, gap 3 (Bounty 01, issue #63 work escrow): the
settlement-sum trace on the real Tau engine.

The 1 Dec counternote named the gap plainly: "the work-escrow
of #63 has no worked trace here". Issue #63 asks for payouts
whose recipients and amounts are computed from state -- a DAO
work escrow: worker, reviewers, defect bounties, remainder to
the poster, a warranty holdback. This file runs that shape end
to end and asserts the conservation the escrow exists for: at
every step,

    leg payouts so far + refund so far + held remainder
        == the escrowed total, exactly,

with the held balance read off the book after every block.

The shape (one rule, owner S = the escrow holder; the clause is
registered through the production offer lifecycle, as in
Stage B):

  recipients [W (worker, index 0), R (reviewer, index 1),
  P (poster, index 2)]; ceilings 10,000 / 10,000; weekly periods
  anchored 25 Nov 2026. The funding lands in period 0, the draws
  in period 1, so the draws' i26 (settled this period) counts
  only the draws -- the phase key the clause reads, the same
  feed discipline as Stage B.

  funding   30 Nov: P transfers the escrow total 6,000 to S.
            The arrival firing (trigger kind 1) splits it by
            clause arithmetic: (i1 * 2)/6 = 2,000 to W (first
            milestone, paid on funding), (i1 * 1)/12 = 500 to R
            (review fee), (i1 * 7)/12 = 3,500 into the rule's
            held balance (the holdback the later milestones and
            the refund draw on). Legs sum to the gross: 6,000.
            Payouts 2,500 + held 3,500 = 6,000.
  draw 1    4 Dec: a held-source execution, gross 2,000, phase
            i26 = 0: the clause pays the gross in full to W
            (milestone 2). Held 3,500 -> 1,500.
            Payouts 4,500 + held 1,500 = 6,000.
  draw 2    4 Dec: a held-source execution, gross 1,200, phase
            i26 = 2,000: the clause's phase cap is 900, so the
            settlement is PARTIAL -- one leg of 900 to R (the
            defect bounty), 300 of the submitted gross simply
            not paid. The book records the settled total (900),
            not the submitted gross; held is debited by the
            legs' total, not the gross. Held 1,500 -> 600.
            Payouts 5,400 + held 600 = 6,000.
  refund    4 Dec: a held-source execution, gross 600, phase
            i26 = 2,900: the clause pays the gross to P -- the
            remainder returns to the poster as a leg, the
            closing the design's Amendment 1 section 3 names
            ("the held balance's governing clause names its own
            refund recipient ... as a leg, when it closes"),
            here in the one-clause form Stage B established.
            Held 600 -> 0. Payouts 5,400 + refund 600 +
            remainder 0 = 6,000.

The phase cases are clause text over i26; the executor (CAROL
signs as W -- she is the worker; the executor identity is not
what the phases key on) submits each gross, and the remainder's
size (600) is the executor's off-chain knowledge, exactly as in
Stage B's remainder step: no fed input carries the held
balance, so the clause cannot size the refund itself. That is
recorded as a limit, not hidden.

Conservation is also asserted globally after every block:
sum(all balances, proposer included) + held == 20,000, the
initial endowment -- fees move to the proposer, they do not
leave the sum.

Harness: the Stage B file's, unchanged.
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
    canonicalize_clause_v1,
    clause_body_v1,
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
    tests/test_stage_b_composition.py."""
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


FAR = 9_999_999_999


def _ts(year, month, day, hour=0):
    return int(datetime(year, month, day, hour, tzinfo=timezone.utc).timestamp())


def _key(seed: int):
    return seed, G2Basic.SkToPk(seed).hex()


SK_ALICE, ALICE = _key(11111)    # S, escrow holder / rule owner
SK_BOB, BOB = _key(44444)        # P, the poster (funder, index 2)
SK_CAROL, CAROL = _key(55555)    # W, the worker (index 0, executor)
SK_MALLORY, MALLORY = _key(66666)  # R, the reviewer (index 1)
PROPOSER = "d4" * 48

_TX_SEQ = itertools.count()


def _sign(tx: dict, sk: int) -> dict:
    digest = hashlib.sha256(signing_message_bytes(tx)).digest()
    tx["signature"] = G2Basic.Sign(sk, digest).hex()
    return tx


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
    worker as executor. Sequence numbers count accepted
    executions only (the native path's measured behaviour)."""
    return _apply_execute_tx(
        owner=ALICE, executor=CAROL, sk=SK_CAROL, seq=seq,
        settlement_id=settlement_id, gross=gross,
        extra={"source": "held"})


# --- the escrow clause ----------------------------------------------------------
#
# Cases are implications (Stage B). Amounts bv[24]; phases key
# on i26, the amount settled in the current period (draws only:
# the funding settled in period 0, the draws run in period 1).
#
#   arrival (1): the funding split -- (i1*2)/6 to W (index 0),
#     (i1*1)/12 to R (index 1), (i1*7)/12 into held (index 255).
#   execution (2), i26 = 0, i1 <= 2,000: milestone 2 -- the
#     gross in full to W (index 0).
#   execution (2), i26 = 0, i1 > 2,000: refuse (o37 = 0).
#   execution (2), i26 = 2,000, i1 <= 900: the defect bounty in
#     full to R (index 1).
#   execution (2), i26 = 2,000, i1 > 900: PARTIAL -- 900 to R.
#   execution (2), i26 = 2,900: the refund -- the gross to P
#     (index 2).
#   execution (2), any other phase: refuse (o37 = 0).
#   clock (3): no legs (this rule declares no clock case).

ESCROW_CLAUSE = (
    "always ("
    " (i30[t]:bv[16] = { #x0001 }:bv[16]"
    " -> (o20[t]:bv[24] = { #x000003 }:bv[24]"
    " && o21[t]:bv[24] = ((i1[t]:bv[24] * { #x000002 }:bv[24])"
    " / { #x000006 }:bv[24])"
    " && o22[t]:bv[24] = { #x000000 }:bv[24]"
    " && o23[t]:bv[24] = ((i1[t]:bv[24] * { #x000001 }:bv[24])"
    " / { #x00000c }:bv[24])"
    " && o24[t]:bv[24] = { #x000001 }:bv[24]"
    " && o25[t]:bv[24] = ((i1[t]:bv[24] * { #x000007 }:bv[24])"
    " / { #x00000c }:bv[24])"
    " && o26[t]:bv[24] = { #x0000ff }:bv[24]"
    " && o37[t]:bv[24] = { #x000001 }:bv[24]))"
    " && ((i30[t]:bv[16] = { #x0002 }:bv[16]"
    " && i26[t]:bv[24] = { #x000000 }:bv[24]"
    " && i1[t]:bv[24] <= { #x0007d0 }:bv[24])"
    " -> (o20[t]:bv[24] = { #x000001 }:bv[24]"
    " && o21[t]:bv[24] = i1[t]:bv[24]"
    " && o22[t]:bv[24] = { #x000000 }:bv[24]"
    " && o37[t]:bv[24] = { #x000001 }:bv[24]))"
    " && ((i30[t]:bv[16] = { #x0002 }:bv[16]"
    " && i26[t]:bv[24] = { #x000000 }:bv[24]"
    " && i1[t]:bv[24] > { #x0007d0 }:bv[24])"
    " -> (o20[t]:bv[24] = { #x000000 }:bv[24]"
    " && o37[t]:bv[24] = { #x000000 }:bv[24]))"
    " && ((i30[t]:bv[16] = { #x0002 }:bv[16]"
    " && i26[t]:bv[24] = { #x0007d0 }:bv[24]"
    " && i1[t]:bv[24] <= { #x000384 }:bv[24])"
    " -> (o20[t]:bv[24] = { #x000001 }:bv[24]"
    " && o21[t]:bv[24] = i1[t]:bv[24]"
    " && o22[t]:bv[24] = { #x000001 }:bv[24]"
    " && o37[t]:bv[24] = { #x000001 }:bv[24]))"
    " && ((i30[t]:bv[16] = { #x0002 }:bv[16]"
    " && i26[t]:bv[24] = { #x0007d0 }:bv[24]"
    " && i1[t]:bv[24] > { #x000384 }:bv[24])"
    " -> (o20[t]:bv[24] = { #x000001 }:bv[24]"
    " && o21[t]:bv[24] = { #x000384 }:bv[24]"
    " && o22[t]:bv[24] = { #x000001 }:bv[24]"
    " && o37[t]:bv[24] = { #x000001 }:bv[24]))"
    " && ((i30[t]:bv[16] = { #x0002 }:bv[16]"
    " && i26[t]:bv[24] = { #x000b54 }:bv[24])"
    " -> (o20[t]:bv[24] = { #x000001 }:bv[24]"
    " && o21[t]:bv[24] = i1[t]:bv[24]"
    " && o22[t]:bv[24] = { #x000002 }:bv[24]"
    " && o37[t]:bv[24] = { #x000001 }:bv[24]))"
    " && ((i30[t]:bv[16] = { #x0002 }:bv[16]"
    " && ((i26[t]:bv[24] > { #x000000 }:bv[24]"
    " && i26[t]:bv[24] < { #x0007d0 }:bv[24])"
    " || (i26[t]:bv[24] > { #x0007d0 }:bv[24]"
    " && i26[t]:bv[24] < { #x000b54 }:bv[24])"
    " || i26[t]:bv[24] > { #x000b54 }:bv[24]))"
    " -> (o20[t]:bv[24] = { #x000000 }:bv[24]"
    " && o37[t]:bv[24] = { #x000000 }:bv[24]))"
    " && (i30[t]:bv[16] = { #x0003 }:bv[16]"
    " -> (o20[t]:bv[24] = { #x000000 }:bv[24]"
    " && o37[t]:bv[24] = { #x000001 }:bv[24]))"
    " )."
)

ESCROW_TOTAL = 6_000
INITIAL_SUM = 20_000


class Chain:
    """The Stage B file's Chain, unchanged."""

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
    """Stage B's registration, unchanged."""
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
    tau_manager.communicate_with_tau(
        rule_text=canonicalize_clause_v1(clause),
        target_output_stream_index=0,
        apply_rules_update=True, source="stage-c-escrow-clause",
    )
    return target


def _note(line):
    print(line)


@native_only
def test_escrow_settlement_sum_trace_native():
    ch = Chain({ALICE: 10_000, BOB: 10_000, CAROL: 0, MALLORY: 0,
                PROPOSER: 0})
    _register_clause_through_offer_lifecycle(ch, ESCROW_CLAUSE)

    def state():
        return ch.book.get(ALICE)

    def check(label, paid_out, refund, expect_held):
        st = state()
        _note(
            f"{label}: held={st.held} paid_out={paid_out} "
            f"refund={refund} sum={paid_out + refund + st.held} "
            f"(escrow {ESCROW_TOTAL}) settlements={st.settlements} "
            f"W={ch.bal[CAROL]} R={ch.bal[MALLORY]} P={ch.bal[BOB]} "
            f"S={ch.bal[ALICE]}")
        assert st.held == expect_held, label
        assert paid_out + refund + st.held == ESCROW_TOTAL, label
        assert sum(ch.bal.values()) + st.held == INITIAL_SUM, label

    # Setup, 28 Nov 2026: S installs the escrow rule (recipients
    # [W, R, P], weekly periods anchored 25 Nov 2026).
    install = {
        "tx_id": f"payout-install-{next(_TX_SEQ)}",
        "tx_type": "payout_rule_install",
        "sender_pubkey": ALICE,
        "sequence_number": 0,
        "expiration_time": FAR,
        "expire_at_height": 1000,
        "fee_limit": "100",
        "max_per_execution": 10000,
        "max_per_period": 10000,
        "recipients": [CAROL, MALLORY, BOB],
        "period_kind": 1,  # PERIOD_WEEK
        "anchor_ts": _ts(2026, 11, 25),
        "on_arrival": True,
    }
    install = _sign(install, SK_ALICE)
    ch.block([install], height=20, ts=_ts(2026, 11, 28, 12))
    assert ch.accepted(install), ch.receipt(install)
    assert state() is not None
    _note(f"setup: install accepted, S={ch.bal[ALICE]} "
          f"(install fee paid), held={state().held}")

    # Funding, 30 Nov (period 0): P transfers the 6,000 escrow
    # total; the arrival firing splits it 2,000 / 500 / 3,500.
    fund = transfer_tx(ALICE, ESCROW_TOTAL, SK_BOB, sender=BOB, seq=0,
                       tx_id="escrow-fund-6000")
    before = dict(ch.bal)
    ch.block([fund], height=21, ts=_ts(2026, 11, 30, 12))
    assert ch.accepted(fund), ch.receipt(fund)
    fee = ch.bal[PROPOSER] - before[PROPOSER]
    assert fee > 0
    assert ch.bal[CAROL] == 2_000
    assert ch.bal[MALLORY] == 500
    assert ch.payout_events() == [
        (arrival_settlement_id("escrow-fund-6000"), "executed")]
    check("funding 30 Nov", 2_500, 0, 3_500)

    # Draw 1, 4 Dec (period 1, i26 = 0): milestone 2, the gross
    # in full to W out of held.
    d1 = draw_tx("escrow-milestone-2", 2_000, seq=0)
    before = dict(ch.bal)
    ch.block([d1], height=22, ts=_ts(2026, 12, 4, 12))
    assert ch.accepted(d1), ch.receipt(d1)
    fee_d1 = ch.bal[PROPOSER] - before[PROPOSER]
    assert fee_d1 > 0
    # W receives the 2,000 leg and pays the execution fee as
    # executor; nothing else of hers moves.
    assert ch.bal[CAROL] == 2_000 + 2_000 - fee_d1
    check("draw-1 milestone-2 4 Dec", 4_500, 0, 1_500)

    # Draw 2, 4 Dec (period 1, i26 = 2,000): gross 1,200 against
    # the clause's 900 phase cap -- a partial settlement of 900
    # to R; the book records 900, held is debited 900.
    d2 = draw_tx("escrow-defect-bounty", 1_200, seq=1)
    ch.block([d2], height=23, ts=_ts(2026, 12, 4, 13))
    assert ch.accepted(d2), ch.receipt(d2)
    assert ch.bal[MALLORY] == 500 + 900
    st = state()
    assert st.spent_in_period == 2_900
    check("draw-2 partial 4 Dec", 5_400, 0, 600)

    # Refund, 4 Dec (period 1, i26 = 2,900): the remaining 600
    # leaves held to P, the poster -- the refund leg.
    rf = draw_tx("escrow-refund-remainder", 600, seq=2)
    before_bob = ch.bal[BOB]
    ch.block([rf], height=24, ts=_ts(2026, 12, 4, 14))
    assert ch.accepted(rf), ch.receipt(rf)
    assert ch.bal[BOB] == before_bob + 600
    check("refund 4 Dec", 5_400, 600, 0)

    st = state()
    _note(
        f"final: settlements={st.settlements} held={st.held} "
        f"W={ch.bal[CAROL]} R={ch.bal[MALLORY]} P={ch.bal[BOB]} "
        f"S={ch.bal[ALICE]} proposer_fees={ch.bal[PROPOSER]}")
    assert st.settlements == [
        arrival_settlement_id("escrow-fund-6000"),
        "escrow-milestone-2", "escrow-defect-bounty",
        "escrow-refund-remainder",
    ]
