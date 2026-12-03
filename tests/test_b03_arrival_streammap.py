"""Revisi B03 — stream-map validation, payment-text screens, and a
reference model of the apply function (B01 §5) run through the B03
composition (draft §10).

What this file proves, and what it does NOT prove (read first):

* SCREENS + STREAM MAP — real checks against real code: both texts pass
  the payment-text screens (one-`always`-unit shape via main's
  `clause_body_v1`; byte/depth/comparison bounds counted by main's own
  counters — Text C under B01 §1.4's 128 for payment texts, Text C-min
  under the clause screen's 32), every stream occurrence in either text
  is inside the draft §2 map at exactly its frozen width, and neither
  text reads any main stream (no i2, no i5, no i1/i3/i4/i12): the arrival
  amount is i202, the sender's balance is not the receiver's business.
  The record builder below constructs a full record, proving every map
  field can be fed at its declared width.
* MODEL — the apply model below is a fresh, compact transcription of
  B01 §5's `apply_step` (refuse, BadCreated, BadAmount, hold-of-0,
  BadSlot, HoldLimit, BadAddress, BadArrivalPay, BadClose, and the o5
  leg screen: one evaluation per non-return pay leg, none per return).
  It proves the design self-consistent and its composition numbers
  exact (600/550/50, 500/450/50, 120 draws, 160 refund, 50 + 50
  royalty). It is NOT node evidence: the node path of B01 §5 is not
  implemented (design-first), and the two-node / reorg gate is a
  Stage-1 test (draft §12, open gap 1). The texts' arithmetic is proven
  independently on the real engine by `test_b03_arrival_text_native.py`.

Fresh texts, fresh tests — no rival test body is copied here. The model
transcribes B01 §5, the team's own agreed apply function; the harness
shape follows the repo's own native suites, not any rival.
"""

import re

import pytest

from consensus.rule_offers import (
    clause_body_v1,
    clause_comparison_count,
    clause_paren_depth,
)
from revisi_b03_texts import TEXT_C, TEXT_C_MIN

TEXTS = {
    "C-arrival-controls": TEXT_C,
    "C-min-allow-list": TEXT_C_MIN,
}

# --- Draft §2 stream map: index -> (width, meaning) -------------------------
RECORD_INPUTS = {200: (8, "cause"), 201: (384, "origin"), 202: (24, "amount"),
                 203: (8, "hold clock"), 204: (64, "hold left"),
                 205: (8, "conditions presented"), 206: (8, "truncated"),
                 207: (8, "admissibility"), 208: (64, "height"),
                 229: (64, "created"), 230: (64, "reg1"),
                 231: (384, "owner"), 232: (384, "asker"),
                 233: (384, "named recipient")}
for _k in range(4):
    _b = 209 + 5 * _k
    RECORD_INPUTS[_b] = (16, f"slot{_k} tag")
    RECORD_INPUTS[_b + 1] = (24, f"slot{_k} paramA")
    RECORD_INPUTS[_b + 2] = (64, f"slot{_k} paramB")
    RECORD_INPUTS[_b + 3] = (24, f"slot{_k} cumulative")
    RECORD_INPUTS[_b + 4] = (384, f"slot{_k} party")
RECORD_OUTPUTS = {200: (24, "amount"), 201: (384, "address"),
                  202: (16, "hold slot"), 203: (24, "reg0"),
                  204: (64, "reg1"), 205: (64, "wake"), 206: (8, "close"),
                  207: (8, "refuse")}
# B03 tags (draft §2): 1-4 are B01's (allowance cap, deadline/lock,
# royalty party, rent); 5 allow-list origin, 6 amount floor, 7 hold cap.
TAG_MEANINGS = {0: "no entry (unpresented slot, fed all-zero)",
                1: "allowance cap (B01)", 2: "deadline/lock (B01)",
                3: "royalty/hold party (B01)", 4: "rent (B01)",
                5: "allow-list origin (B03)", 6: "amount floor (B03)",
                7: "hold cap (B03)"}

_OCC_RE = re.compile(r"([io])(\d+)\[t\]:bv\[(\d+)\]")


def _occurrences(text):
    """(kind, index, width) for every stream occurrence in `text`."""
    return [(m.group(1), int(m.group(2)), int(m.group(3)))
            for m in _OCC_RE.finditer(text)]


# --- Screens ----------------------------------------------------------------

@pytest.mark.parametrize("name,text", sorted(TEXTS.items()))
def test_text_passes_payment_screens(name, text):
    # One `always (...)` unit, no nested temporal operator.
    assert clause_body_v1(text)
    assert len(text.encode("utf-8")) <= 8192
    assert clause_paren_depth(text) <= 32


def test_full_text_under_payment_bound():
    # Payment-text bound (B01 §1.4): 128, counted by main's own counter.
    # The clause screen's 32 does not apply: it counts every `=`, so eight
    # output writes per branch already consume the budget.
    assert clause_comparison_count(TEXT_C) <= 128


def test_minimal_text_under_clause_bound():
    # The minimal text fits main's clause screen (32) as well: it is the
    # 32-fitting example (draft §9). Counted by the same counter.
    assert clause_comparison_count(TEXT_C_MIN) <= 32


@pytest.mark.parametrize("name,text", sorted(TEXTS.items()))
def test_text_writes_all_eight_action_outputs(name, text):
    written = sorted({idx for kind, idx, _w in _occurrences(text)
                      if kind == "o"})
    assert written == [200, 201, 202, 203, 204, 205, 206, 207], name


def test_every_occurrence_is_in_the_map_at_its_frozen_width():
    for name, text in TEXTS.items():
        for kind, idx, width in _occurrences(text):
            if kind == "i":
                assert idx in RECORD_INPUTS, (name, f"i{idx} not in map")
                assert width == RECORD_INPUTS[idx][0], (
                    name, f"i{idx} width {width} != "
                    f"{RECORD_INPUTS[idx][0]}")
            else:
                assert idx in RECORD_OUTPUTS, (name, f"o{idx} not in map")
                assert width == RECORD_OUTPUTS[idx][0], (
                    name, f"o{idx} width {width} != "
                    f"{RECORD_OUTPUTS[idx][0]}")


def test_arrival_texts_read_no_main_stream():
    """Neither text reads i2 (the sender's balance), i5, or any other
    main stream: the arrival amount is i202. This is the answer to the
    AWAITING point (2) — the receive ask is decided from the record
    alone, so no decision depends on the sender's balance."""
    for name, text in TEXTS.items():
        read = sorted({idx for kind, idx, _w in _occurrences(text)
                       if kind == "i"})
        assert all(idx >= 200 for idx in read), (name, read)
        assert 2 not in read and 5 not in read, (name, read)


def test_every_map_input_can_be_fed_at_its_width():
    """The record builder feeds every §2 field at its declared width.

    The arrival texts do not read every field (i203/i204/i208/i229/i230
    are node-side facts for other texts) — the claim checked here is
    feedability, not readership: a field no text reads must still be
    well-typed when the node feeds it."""
    record = build_record()
    assert sorted(record) == sorted(RECORD_INPUTS)
    for idx, (width, _meaning) in RECORD_INPUTS.items():
        value = record[idx]
        if width == 384:
            assert re.fullmatch(r"[0-9a-f]{96}", value), (idx, value)
        else:
            assert 0 <= int(value) < (1 << width), (idx, value)


def test_unpresented_slots_are_all_zero():
    """Tag 0 = no entry: the builder's defaults feed every slot
    all-zero, which is what the texts treat as 'no rule' (draft §2)."""
    record = build_record()
    for k in range(4):
        base = 209 + 5 * k
        assert record[base] == "0", k  # tag
        assert record[base + 4] == "0" * 96, k  # party


def build_record(**overrides):
    """A full §2 record with defaults; overrides set scenario values.

    Keys are stream indices (ints); values are the bare strings the engine
    takes (decimal for bv[8..64], 96-hex for bv[384]).
    """
    zero384 = "0" * 96
    rec = {idx: ("0" if width != 384 else zero384)
           for idx, (width, _m) in RECORD_INPUTS.items()}
    rec.update(overrides)
    return rec


# --- Apply model (B01 §5, fresh compact transcription) ----------------------
# Balances are ints; holdings are dicts. o5 is a stub: allow-all, except
# a block-all flag on the owner (the G4 freeze shape). Returns to origin
# are never asked (0 evaluations).

class Model:
    def __init__(self):
        self.free = {}          # account -> free balance
        self.holdings = {}      # holding id -> dict
        self.books = {}         # account -> {slot: text name}
        self.o5_block_all = set()
        self.o5_evaluations = 0
        self._next_hid = 1

    def install(self, account, slot, text):
        self.books.setdefault(account, {})[slot] = text

    def apply_step(self, source, action, cause, home, origin):
        """source: ('slot', account) or ('holding', hid). action: dict with
        o200..o207. Returns 'Ok' or a refusal reason; refused = no change.
        Transcribes B01 §5's apply_step."""
        if action["refuse"] == 1:
            return "Refused"
        if cause == "created" and (action["amount"] != 0
                                   or action["slot"] != 0
                                   or action["close"] == 1):
            return "BadCreated"
        src_amount = self._source_amount(source)
        if action["amount"] > src_amount:
            return "BadAmount"
        if action["slot"] != 0:
            if action["amount"] == 0:
                # Hold of 0 is no hold (§5): no holding, no created step;
                # registers/wake still apply to a holding source.
                if source[0] == "holding":
                    h = self.holdings[source[1]]
                    h["reg0"], h["reg1"], h["wake"] = (
                        action["reg0"], action["reg1"], action["wake"])
                return "Ok"
            if action["slot"] not in self.books.get(home, {}):
                return "BadSlot"
            if sum(1 for h in self.holdings.values()
                   if h["owner"] == home) >= 64:
                return "HoldLimit"
            if action["address"] == 0:
                return "BadAddress"
        if cause == "arrival" and action["slot"] == 0 and action["amount"] != 0:
            return "BadArrivalPay"
        if action["close"] == 1:
            if source[0] != "holding":
                return "BadClose"
            if action["amount"] != src_amount:
                return "BadClose"
        if (action["slot"] == 0 and action["amount"] != 0
                and action["address"] != origin):
            if home in self.o5_block_all:
                return "Refused"  # o5 blocks the leg; whole step refused
            self.o5_evaluations += 1
        # Apply.
        if source[0] == "holding":
            h = self.holdings[source[1]]
            h["reg0"], h["reg1"], h["wake"] = (
                action["reg0"], action["reg1"], action["wake"])
        if action["slot"] != 0:
            hid = self._next_hid
            self._next_hid += 1
            self.holdings[hid] = {
                "owner": home, "slot": action["slot"],
                "text": self.books[home][action["slot"]],
                "beneficiary": action["address"], "amount": action["amount"],
                "payer": origin, "reg0": 0, "reg1": 0, "wake": 0,
                "deadline": None}
            self._take(source, action["amount"])
            if action.get("created_wake") is not None:
                self.holdings[hid]["wake"] = action["created_wake"]
                self.holdings[hid]["reg1"] = action.get("created_reg1", 0)
                self.holdings[hid]["deadline"] = action.get("deadline")
        else:
            self._take(source, action["amount"])
            self.free[action["address"]] = (
                self.free.get(action["address"], 0) + action["amount"])
        if action["close"] == 1:
            del self.holdings[source[1]]
        return "Ok"

    def _source_amount(self, source):
        if source[0] == "holding":
            return self.holdings[source[1]]["amount"]
        return self.free.get(source[1], 0)

    def _take(self, source, amount):
        if source[0] == "holding":
            self.holdings[source[1]]["amount"] -= amount
        else:
            self.free[source[1]] -= amount


def _pay(address, amount, reg0=0, reg1=0, wake=0):
    return {"amount": amount, "address": address, "slot": 0,
            "reg0": reg0, "reg1": reg1, "wake": wake, "close": 0, "refuse": 0}


def _hold(address, amount, slot, wake=0, deadline=None):
    return {"amount": amount, "address": address, "slot": slot,
            "reg0": 0, "reg1": 0, "wake": 0, "close": 0, "refuse": 0,
            "created_wake": wake, "deadline": deadline}


def _refuse():
    return {"amount": 0, "address": 0, "slot": 0,
            "reg0": 0, "reg1": 0, "wake": 0, "close": 0, "refuse": 1}


def _noop():
    return {"amount": 0, "address": 0, "slot": 0, "reg0": 0, "reg1": 0,
            "wake": 0, "close": 0, "refuse": 0}


CAROL, ALICE, DANA, BOB, MALLORY = "carol", "alice", "dana", "bob", "mallory"


def _composition_model():
    m = Model()
    m.free = {CAROL: 1000, ALICE: 0, DANA: 0, BOB: 700, MALLORY: 500}
    m.install(CAROL, 1, "S")
    m.install(CAROL, 2, "W")
    m.install(ALICE, 0, "C")
    m.install(ALICE, 3, "Y")
    return m


def test_composition_split_royalty_refund():
    """Draft §10, steps 1-7: Carol's 1,000 split (600/400), Text C holds
    50 of the 600 for Dana; Bob's 500 holds 50; Mallory refused (not
    listed); Bob's 50 refused (below the floor); the 120 draws arrive
    whole; the 160 refund costs 0 o5 evaluations; Dana releases 50+50."""
    m = _composition_model()
    # 1. Carol sends 1,000 naming slot 1 (Text S): hold 400 under slot 2
    #    for Alice; remainder 600 paid to Alice by the send default.
    #    (The model applies the action; the caller applies the cause
    #    default remainder explicitly: 600 leaves Carol, arrives Alice.)
    assert m.apply_step(("slot", CAROL), _hold(ALICE, 400, 2), "send",
                        CAROL, CAROL) == "Ok"
    m.free[CAROL] -= 600
    m.free[ALICE] += 600  # send default remainder
    assert m.free[CAROL] == 0
    # Arrival step at Alice (Text C): hold 50 under slot 3 for Dana
    # (share 600/10 = 60, capped at 50); remainder 550 free.
    assert m.apply_step(("slot", ALICE), _hold(DANA, 50, 3), "arrival",
                        ALICE, CAROL) == "Ok"
    assert m.free[ALICE] == 550
    assert len(m.holdings) == 2
    allow = next(h for h in m.holdings.values() if h["slot"] == 2)
    assert allow["amount"] == 400 and allow["beneficiary"] == ALICE
    # 2. Bob pays Alice 500 (plain transfer): the 500 stages at Alice,
    #    Text C holds 50 (share 50, at the cap); remainder 450 free.
    m.free[BOB] -= 500
    m.free[ALICE] += 500
    assert m.apply_step(("slot", ALICE), _hold(DANA, 50, 3), "arrival",
                        ALICE, BOB) == "Ok"
    assert m.free[ALICE] == 550 + 500 - 50
    assert m.free[BOB] == 200
    # 3. Mallory pays Alice 500: origin not listed -> Text C refuses.
    #    The transfer fails; nothing moves (fee aside, which the model
    #    does not charge: the sender keeps the funds).
    assert m.apply_step(("slot", ALICE), _refuse(), "arrival",
                        ALICE, MALLORY) == "Refused"
    assert m.free[MALLORY] == 500 and m.free[ALICE] == 1000
    assert len(m.holdings) == 3
    # 4. Bob pays Alice 50: listed, but below the 100 floor -> refuse.
    assert m.apply_step(("slot", ALICE), _refuse(), "arrival",
                        ALICE, BOB) == "Refused"
    assert m.free[BOB] == 200 and m.free[ALICE] == 1000
    # 5. Alice draws 120 from the allowance holding twice (2 Dec, then
    #    9 Dec — Text W, as in B01's composition steps 3 and 5): each
    #    arrives WHOLE — a rule-made credit runs no arrival step and no
    #    royalty.
    hid = next(k for k, h in m.holdings.items() if h["slot"] == 2)
    assert m.apply_step(("holding", hid), _pay(ALICE, 120, reg0=120, reg1=1),
                        "request", CAROL, CAROL) == "Ok"
    assert m.free[ALICE] == 1000 + 120
    assert m.apply_step(("holding", hid), _pay(ALICE, 120, reg0=120, reg1=2),
                        "request", CAROL, CAROL) == "Ok"
    assert m.free[ALICE] == 1000 + 240
    assert len([h for h in m.holdings.values() if h["slot"] == 3]) == 2
    # 6. Deadline clock: close, refund 160 to Carol (origin), 0 o5 asks.
    before = m.o5_evaluations
    assert m.apply_step(("holding", hid),
                        {"amount": 160, "address": CAROL, "slot": 0,
                         "reg0": 120, "reg1": 2, "wake": 0,
                         "close": 1, "refuse": 0},
                        "clock", CAROL, CAROL) == "Ok"
    assert hid not in m.holdings
    assert m.free[CAROL] == 160
    assert m.o5_evaluations == before  # refund: 0 evaluations
    # 7. Dana releases both royalty holdings: 50 + 50, each closes.
    for _ in range(2):
        rid = next(k for k, h in m.holdings.items() if h["slot"] == 3)
        assert m.apply_step(("holding", rid),
                            {"amount": 50, "address": DANA, "slot": 0,
                             "reg0": 0, "reg1": 0, "wake": 0,
                             "close": 1, "refuse": 0},
                            "request", ALICE, CAROL) == "Ok"
    assert m.free[DANA] == 100
    assert m.free[ALICE] == 1240  # draws arrived whole: no royalty
    assert len(m.holdings) == 0
    # o5 legs: two draws (1 each) + two releases (1 each) = 4; the
    # refund added 0 (asserted above). Holds are never screened.
    assert m.o5_evaluations == 4


def test_refusing_payee_is_per_leg_and_holding_legs_arrive_whole():
    """Draft §5: a refusing payee stops its own leg only. Bob pays Dana
    100 (Dana's Text C-min lists Carol only) -> refused, Bob keeps it,
    while Carol's leg to Alice (a separate step) already stands. Holding
    legs to two parties arrive whole — no arrival step runs on a
    holding-step credit — and the deadline refunds the remainder."""
    m = _composition_model()
    # Carol's leg to Alice stands (Text C accepts: origin listed).
    # The caller stages the 600 arrival first (B01 model convention);
    # the arrival step holds 50 of it under Alice's slot 3.
    m.free[ALICE] += 600
    assert m.apply_step(("slot", ALICE), _hold(DANA, 50, 3), "arrival",
                        ALICE, CAROL) == "Ok"
    assert m.free[ALICE] == 550
    # Bob's leg to Dana refuses (Text C-min: Bob not listed).
    assert m.apply_step(("slot", DANA), _refuse(), "arrival",
                        DANA, BOB) == "Refused"
    assert m.free[BOB] == 700 and m.free[DANA] == 0
    # A holding paying two parties, one step per leg: both legs arrive
    # whole even though Bob's arrival text would refuse a plain transfer
    # from Alice — holding-step credits run no arrival step. The 300 is
    # a fund (rule_fund): the hold IS the funded amount, so no remainder
    # leaves Carol here, unlike a send step's default.
    m.install(CAROL, 2, "split")
    assert m.apply_step(("slot", CAROL), _hold(ALICE, 300, 2), "send",
                        CAROL, CAROL) == "Ok"
    hid = next(k for k, h in m.holdings.items() if h["slot"] == 2)
    assert m.apply_step(("holding", hid), _pay(ALICE, 150), "request",
                        CAROL, CAROL) == "Ok"
    assert m.apply_step(("holding", hid), _pay(BOB, 150), "request",
                        CAROL, CAROL) == "Ok"
    assert m.free[ALICE] == 550 + 150
    assert m.free[BOB] == 700 + 150
    # Deadline: the holding is empty, close returns 0 to the origin.
    assert m.apply_step(("holding", hid),
                        {"amount": 0, "address": CAROL, "slot": 0,
                         "reg0": 0, "reg1": 0, "wake": 0,
                         "close": 1, "refuse": 0},
                        "clock", CAROL, CAROL) == "Ok"
    assert hid not in m.holdings
    # o5 legs: the two holding legs (1 each); the arrival hold and the
    # refused leg cost 0 (holds are not screened; a refusal screens
    # nothing — the step fails before any leg is written).
    assert m.o5_evaluations == 2


def test_hold_of_zero_is_no_hold():
    m = _composition_model()
    assert m.apply_step(("slot", CAROL), _hold(ALICE, 0, 2), "send",
                        CAROL, CAROL) == "Ok"
    assert len(m.holdings) == 0
    assert m.free[CAROL] == 1000  # nothing taken; remainder is the whole


def test_arrival_pay_to_third_party_is_refused_and_freeze_is_emergent():
    m = _composition_model()
    # §4 invariant: an arrival step that pays a third party is refused.
    # Stage the arrival first: BadAmount precedes BadArrivalPay in the
    # §5 check order, so the step needs the funds present to reach it.
    m.free[ALICE] += 600
    assert m.apply_step(("slot", ALICE), _pay(DANA, 10), "arrival",
                        ALICE, CAROL) == "BadArrivalPay"
    # Freeze (G4 shape): owner installs a block-all o5; draws refuse,
    # the refund still lands (0 evaluations). The send remainder (600)
    # leaves Carol by the send default, so she ends at 400, not 1000.
    m2 = _composition_model()
    m2.o5_block_all.add(CAROL)
    assert m2.apply_step(("slot", CAROL), _hold(ALICE, 400, 2), "send",
                         CAROL, CAROL) == "Ok"
    m2.free[CAROL] -= 600
    m2.free[ALICE] += 600
    hid = next(k for k, h in m2.holdings.items() if h["slot"] == 2)
    assert m2.apply_step(("holding", hid), _pay(ALICE, 120), "request",
                         CAROL, CAROL) == "Refused"
    assert m2.holdings[hid]["amount"] == 400
    assert m2.apply_step(("holding", hid),
                         {"amount": 400, "address": CAROL, "slot": 0,
                          "reg0": 0, "reg1": 0, "wake": 0,
                          "close": 1, "refuse": 0},
                         "clock", CAROL, CAROL) == "Ok"
    assert m2.free[CAROL] == 400
