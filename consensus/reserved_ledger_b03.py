"""B03 prototype: part-aware recipient decision + reserved work ledger.

Evidence prototype for Bounty 03 preparation (B03 opens after B01). This is
not wired into consensus apply and does not claim the B01 design contract as
main's contract. It builds only on merged main policy parts (PR #284):
``sender_policy.policy_parts`` reads a recipient's registered parts from
parent state, ascending, at most four.

Two rules carry the design:

1. Reserved work is counted from parent state before the first evaluation:
   one reserved evaluation per (leg, registered recipient part). An early
   refusal, a warm verdict cache, or a build hit never reduces the count.
   A block reserves at most ``RESERVED_CAP`` evaluations; a settlement that
   would exceed the cap is refused whole, before any evaluation, with no
   debit, fee, escrow, or sequence change.

2. Every registered part of every recipient is evaluated, ascending, and
   each refusal is reported with its exact part number. One refusal refuses
   the whole multi-recipient settlement; nothing settles partially.
   ``policy_blocks`` is deliberately not used as the recipient evaluator:
   it stops at the first block and cannot report later parts.
"""
from __future__ import annotations

import hashlib
import json
import threading
from dataclasses import dataclass, field

from consensus import sender_policy

RESERVED_CAP = 320


@dataclass(frozen=True)
class Leg:
    recipient: str
    amount: int


@dataclass
class SettlementState:
    """The state a settlement may touch; refused settlements change none."""

    balances: dict = field(default_factory=dict)
    fees_paid: int = 0
    escrow: dict = field(default_factory=dict)
    sequences: dict = field(default_factory=dict)

    def snapshot(self) -> str:
        return json.dumps(
            {"balances": self.balances, "fees_paid": self.fees_paid,
             "escrow": self.escrow, "sequences": self.sequences},
            sort_keys=True)


@dataclass(frozen=True)
class PartVerdict:
    recipient: str
    part: int
    blocked: bool
    detail: str


@dataclass(frozen=True)
class Decision:
    accepted: bool
    reason: str                 # "accepted" | "refused" | "over_cap"
    reserved: int               # counted from parent state, pre-evaluation
    evaluated: int              # actual evaluator calls (cache may lower)
    verdicts: tuple             # PartVerdict, ascending per recipient

    def digest(self) -> str:
        body = json.dumps(
            {"accepted": self.accepted, "reason": self.reason,
             "reserved": self.reserved,
             "verdicts": [[v.recipient, v.part, v.blocked]
                          for v in self.verdicts]},
            sort_keys=True)
        return hashlib.sha256(body.encode()).hexdigest()


class ReservedLedger:
    """One block's reserved-evaluation budget, reserved atomically.

    Concurrent copies of the same settlement race on ``reserve``; the lock
    makes the check-and-add atomic, so the cap can never be oversubscribed
    and exactly the copies that fit are admitted, in arrival order.
    """

    def __init__(self, cap: int = RESERVED_CAP):
        self.cap = cap
        self._reserved = 0
        self._lock = threading.Lock()

    @property
    def reserved(self) -> int:
        with self._lock:
            return self._reserved

    def reserve(self, amount: int) -> bool:
        with self._lock:
            if self._reserved + amount > self.cap:
                return False
            self._reserved += amount
            return True


class RecipientDecider:
    """Decides multi-recipient settlements against parent-state parts.

    ``clause_for(recipient, index)`` reads parent consensus state exactly as
    main's policy-parts lookup does. The verdict cache is local build/cache
    state only: it can lower actual evaluator calls, never the reservation.
    """

    def __init__(self, clause_for, *, pool: str = "apply",
                 cap: int = RESERVED_CAP):
        self._clause_for = clause_for
        self._pool = pool
        self._cap = cap
        self._cache: dict = {}

    def _parts_by_leg(self, legs) -> list:
        return [sender_policy.policy_parts(self._clause_for, leg.recipient)
                for leg in legs]

    def reserved_for(self, legs) -> int:
        """Reserved evaluations from parent state, before any evaluation."""
        return sum(len(parts) for parts in self._parts_by_leg(legs))

    def decide(self, legs, state: SettlementState, *, sender: str,
               fee: int, values_for=None) -> Decision:
        parts_by_leg = self._parts_by_leg(legs)
        reserved = sum(len(parts) for parts in parts_by_leg)
        if reserved > self._cap:
            return Decision(False, "over_cap", reserved, 0, ())

        verdicts = []
        evaluated = 0
        for leg, parts in zip(legs, parts_by_leg):
            values = values_for(leg) if values_for else {}
            for part, body in parts:  # ascending, every part evaluated
                key = (body, json.dumps(values, sort_keys=True, default=str))
                if key in self._cache:
                    blocked, detail = self._cache[key]
                else:
                    blocked, detail = sender_policy.clause_blocks(
                        body, values, pool=self._pool)
                    evaluated += 1
                    self._cache[key] = (blocked, detail)
                verdicts.append(PartVerdict(leg.recipient, part, blocked,
                                            detail))

        if any(v.blocked for v in verdicts):
            return Decision(False, "refused", reserved, evaluated,
                            tuple(verdicts))

        total = sum(leg.amount for leg in legs)
        state.balances[sender] = state.balances.get(sender, 0) - total - fee
        state.fees_paid += fee
        for leg in legs:
            state.balances[leg.recipient] = (
                state.balances.get(leg.recipient, 0) + leg.amount)
        state.sequences[sender] = state.sequences.get(sender, 0) + 1
        return Decision(True, "accepted", reserved, evaluated,
                        tuple(verdicts))
