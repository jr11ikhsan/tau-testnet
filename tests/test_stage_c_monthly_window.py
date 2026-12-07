"""Stage C, gap 1 (Bounty 01, design #34, Amendment 2 section 2):
a monthly payout rule with an execution window, traced on the
real Tau engine.

Amendment 2 section 2: "A schedule -- weekly, anchored on the
31st, weekdays only, skip a month -- is clause text over i5 and
i27, not a signed field." The 1 Dec counternote named the gap
plainly: "a monthly rule with a window has not been run as an
engine trace on this line ... there is no monthly trace with
numbers yet". This file is that trace.

The rule: owner S installs a clock rule (due) on the monthly
schedule anchored 1 Dec 2026 00:00 UTC (period_kind = MONTH, the
book's own calendar arithmetic in consensus/periods.py), signed
end condition max_fires = 3, recipients [C], ceilings 1,000 /
1,000. The clause -- registered through the production offer
lifecycle, exactly as in Stage B -- pays a fixed 500 to C when
the node's block-end sweep steps it (trigger kind 3), but only
inside the execution window: the first five days of the period,
[i5 at the period start, period start + 5 days). The window is
clause text over i27 (the period index the node feeds) and i5
(the block timestamp): one fire case per period in the traced
horizon, and a skip case (o37 = 0) for a first touch after the
window closes. Outside the window the clause's verdict is 0, so
the node consumes the due point with a zero settlement
(settle_clock_skip) and nothing moves.

Trace (predictions stated here, asserted in the test):

  setup   25 Nov 2026: install accepted; no firing (period -1).
  before  30 Nov 2026: a block before the anchor -- the sweep
          does not step the clause (period index -1); only the
          block's own transfer moves.
  due 0   2 Dec 2026 (period 0, inside the window): the sweep
          fires -- 500 out of S's free balance to C. fires = 1,
          total_spent = 500, settlement clock:<rule>:0 recorded.
  again   4 Dec 2026 (period 0, inside the window): the due
          point is consumed; nothing moves.
  late 0  10 Dec 2026 (period 0, after the window): nothing
          moves (here the mask is the consumed settlement id;
          the window gate itself is isolated in period 1).
  late 1  10 Jan 2027 (period 1, FIRST block of the period lands
          after the window closed on 6 Jan): the sweep steps the
          clause, the verdict is 0, the node records a skip --
          settlement clock:<rule>:1 at total 0, fires stays 1,
          nothing moves.
  after   12 Jan 2027 (period 1): the skipped due point does
          not refire; nothing moves.
  due 2   1 Feb 2027 00:30 (period 2, at the due point, inside
          the window): the sweep fires again -- 500 to C.
          fires = 2, total_spent = 1,000.
  after   20 Feb 2027 (period 2): nothing moves.

Fees: installs and transfers pay the genesis program's flat fee
to the proposer; clock settlements are fee-free (the engine's
sweep moves no fee). Every fee below is measured off the
proposer's balance, never assumed. Each block also carries a
7-unit BOB -> S transfer so the block is never empty; the
assertions are on per-block deltas, so the transfer is accounted
exactly.

Harness: the Stage B file's, unchanged (idiom A seeding, the
same Chain, registration through the offer lifecycle -- no
direct writes to accepted_clauses).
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
from consensus.payouts import PAYOUT_STREAM_INDEX, clock_settlement_id
from consensus.rule_offers import (
    RuleOffer,
    RuleOfferDecision,
    canonicalize_clause_v1,
    clause_body_v1,
)
from consensus.state import TauStateSnapshot
from consensus.tx_signing import signing_message_bytes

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


def _ts(year, month, day, hour=0, minute=0):
    return int(datetime(year, month, day, hour, minute,
                        tzinfo=timezone.utc).timestamp())


def _key(seed: int):
    return seed, G2Basic.SkToPk(seed).hex()


SK_ALICE, ALICE = _key(11111)   # S, the rule owner
SK_BOB, BOB = _key(44444)       # the block-activity transfer sender
SK_CAROL, CAROL = _key(55555)   # C, the standing-payment recipient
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


# --- the monthly-with-window clause -------------------------------------------
#
# Anchor 1 Dec 2026 00:00 UTC, monthly periods: period 0 = Dec
# 2026, period 1 = Jan 2027, period 2 = Feb 2027. The window of
# each period is its first five days. The fire cases key on the
# fed period index (i27, bv[64] per Amendment 1) and the block
# time (i5, bv[64]); the skip cases pin o37 = 0 so the node
# consumes the due point with a zero settlement. Cases are
# implications, as Stage B established. Non-clock triggers pin
# o20 = 0 with o37 = 1: this rule declares no arrival or
# execution case, so an arrival settles nothing and a submitted
# execution refuses on "the rule produced no legs".

ANCHOR = _ts(2026, 12, 1)
WINDOW = 5 * 86_400
W0_END = _ts(2026, 12, 6)   # period 0 window: [1 Dec, 6 Dec)
W1_END = _ts(2027, 1, 6)    # period 1 window: [1 Jan, 6 Jan)
W2_END = _ts(2027, 2, 6)    # period 2 window: [1 Feb, 6 Feb)


def _bv64(value):
    return "{ #x%016x }:bv[64]" % value


def _fire(period, window_end):
    return (
        f"(i30[t]:bv[16] = {{ #x0003 }}:bv[16]"
        f" && i27[t]:bv[64] = {{ #x{period:016x} }}:bv[64]"
        f" && i5[t]:bv[64] < {_bv64(window_end)}"
        " -> (o20[t]:bv[24] = { #x000001 }:bv[24]"
        " && o21[t]:bv[24] = { #x0001f4 }:bv[24]"
        " && o22[t]:bv[24] = { #x000000 }:bv[24]"
        " && o37[t]:bv[24] = { #x000001 }:bv[24]))"
    )


def _skip(period, window_end):
    return (
        f"(i30[t]:bv[16] = {{ #x0003 }}:bv[16]"
        f" && i27[t]:bv[64] = {{ #x{period:016x} }}:bv[64]"
        f" && i5[t]:bv[64] >= {_bv64(window_end)}"
        " -> (o20[t]:bv[24] = { #x000000 }:bv[24]"
        " && o37[t]:bv[24] = { #x000000 }:bv[24]))"
    )


MONTHLY_WINDOW_CLAUSE = (
    "always ("
    + _fire(0, W0_END)
    + " && " + _fire(1, W1_END)
    + " && " + _fire(2, W2_END)
    + " && " + _skip(0, W0_END)
    + " && " + _skip(1, W1_END)
    + " && " + _skip(2, W2_END)
    + " && (i30[t]:bv[16] = { #x0003 }:bv[16]"
      " && i27[t]:bv[64] > { #x0000000000000002 }:bv[64]"
      " -> (o20[t]:bv[24] = { #x000000 }:bv[24]"
      " && o37[t]:bv[24] = { #x000000 }:bv[24]))"
      " && (i30[t]:bv[16] = { #x0001 }:bv[16]"
      " -> (o20[t]:bv[24] = { #x000000 }:bv[24]"
      " && o37[t]:bv[24] = { #x000001 }:bv[24]))"
      " && (i30[t]:bv[16] = { #x0002 }:bv[16]"
      " -> (o20[t]:bv[24] = { #x000000 }:bv[24]"
      " && o37[t]:bv[24] = { #x000001 }:bv[24]))"
      " )."
)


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
    """Stage B's registration, unchanged: offer -> admit ->
    accept decision -> registry, then the canonical text seeded
    into the interpreter."""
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
        apply_rules_update=True, source="stage-c-monthly-window-clause",
    )
    return target


TRACE = []


def _note(line):
    TRACE.append(line)
    print(line)


@native_only
def test_monthly_window_trace_native():
    ch = Chain({ALICE: 10_000, BOB: 10_000, CAROL: 0, PROPOSER: 0})
    _register_clause_through_offer_lifecycle(ch, MONTHLY_WINDOW_CLAUSE)
    rule_id_holder = {}

    def state():
        return ch.book.get(ALICE)

    def step(label, height, ts, bob_seq, expect_carol_delta,
             expect_fires, expect_total_spent, expect_settlements):
        before = dict(ch.bal)
        tx = transfer_tx(ALICE, 7, SK_BOB, sender=BOB, seq=bob_seq,
                         tx_id=f"activity-{height}")
        ch.block([tx], height=height, ts=ts)
        assert ch.accepted(tx), ch.receipt(tx)
        fee = ch.bal[PROPOSER] - before[PROPOSER]
        assert fee > 0
        d_carol = ch.bal[CAROL] - before[CAROL]
        d_alice = ch.bal[ALICE] - before[ALICE]
        st = state()
        _note(
            f"{label}: block ts={ts} fee={fee} "
            f"dC={d_carol} dS={d_alice} fires={st.fires} "
            f"total_spent={st.total_spent} held={st.held} "
            f"settlements={st.settlements} "
            f"events={ch.payout_events()}")
        assert d_carol == expect_carol_delta, label
        # S gains the 7 activity transfer and loses any firing.
        assert d_alice == 7 - expect_carol_delta, label
        assert st.fires == expect_fires, label
        assert st.total_spent == expect_total_spent, label
        assert st.held == 0, label
        assert st.settlements == expect_settlements, label

    # Setup, 25 Nov 2026: install the monthly clock rule.
    install = {
        "tx_id": f"payout-install-{next(_TX_SEQ)}",
        "tx_type": "payout_rule_install",
        "sender_pubkey": ALICE,
        "sequence_number": 0,
        "expiration_time": FAR,
        "expire_at_height": 1000,
        "fee_limit": "100",
        "max_per_execution": 1000,
        "max_per_period": 1000,
        "recipients": [CAROL],
        "period_kind": 2,  # PERIOD_MONTH
        "anchor_ts": ANCHOR,
        "due": True,
        "max_fires": 3,
    }
    install = _sign(install, SK_ALICE)
    ch.block([install], height=20, ts=_ts(2026, 11, 25, 12))
    assert ch.accepted(install), ch.receipt(install)
    st = state()
    assert st is not None
    rule_id_holder["id"] = st.terms.rule_id
    sid = lambda idx: clock_settlement_id(rule_id_holder["id"], idx)
    _note(
        f"setup: install accepted, rule_id={rule_id_holder['id']}, "
        f"S={ch.bal[ALICE]} (install fee paid), settlements={st.settlements}")

    # Before the anchor: period index -1, the sweep does not step.
    step("before-anchor 30 Nov", 21, _ts(2026, 11, 30, 12), 0,
         0, 0, 0, [])
    # Period 0, inside the window: the due point fires.
    step("due-0 in-window 2 Dec", 22, _ts(2026, 12, 2, 12), 1,
         500, 1, 500, [sid(0)])
    # Period 0, inside the window, due point consumed: no refire.
    step("again in-window 4 Dec", 23, _ts(2026, 12, 4, 12), 2,
         0, 1, 500, [sid(0)])
    # Period 0, after the window: nothing (settlement id consumed).
    step("late-0 after-window 10 Dec", 24, _ts(2026, 12, 10, 12), 3,
         0, 1, 500, [sid(0)])
    # Period 1, first touch after the window closed: verdict 0,
    # the node records a skip at total 0 and consumes the point.
    step("late-1 skip 10 Jan", 25, _ts(2027, 1, 10, 12), 4,
         0, 1, 500, [sid(0), sid(1)])
    # Period 1, after the skip: the point does not refire.
    step("after-skip 12 Jan", 26, _ts(2027, 1, 12, 12), 5,
         0, 1, 500, [sid(0), sid(1)])
    # Period 2, at the due point, inside the window: fires again.
    step("due-2 in-window 1 Feb", 27, _ts(2027, 2, 1, 0, 30), 6,
         500, 2, 1000, [sid(0), sid(1), sid(2)])
    # Period 2, after the firing: nothing more.
    step("after-due-2 20 Feb", 28, _ts(2027, 2, 20, 12), 7,
         0, 2, 1000, [sid(0), sid(1), sid(2)])

    st = state()
    _note(
        f"final: S={ch.bal[ALICE]} C={ch.bal[CAROL]} "
        f"fires={st.fires} total_spent={st.total_spent} "
        f"period_index={st.period_index}")
    assert ch.bal[CAROL] == 1000
