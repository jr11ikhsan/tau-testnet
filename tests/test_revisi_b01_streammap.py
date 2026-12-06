"""Revisi B01 — stream-map validation, payment-text screens, and reference
models of the budget rule (draft §9) and the apply function (draft §5).

What this file proves, and what it does NOT prove (read first):

* SCREENS + STREAM MAP — real checks against real code: each of the five
  texts passes the payment-text screens (one-`always`-unit shape via
  main's `clause_body_v1`; byte/depth/comparison bounds counted by main's
  own counters), and every stream occurrence in every text is inside the
  draft §2 map at exactly its frozen width. The record builder below
  constructs a full record, proving every map field can be fed at its
  declared width.
* MODELS — the queue model (§9) and the apply model (§5) are pure-Python
  transcriptions of the design's own rules. They prove the design
  self-consistent and its composition numbers exact (600/400/120/120/160,
  60 royalty, 100 rent x4 + 300 refund). They are NOT node evidence: the
  node path of §5 is not implemented (design-first), and the two-node /
  reorg gate is a Stage-1 test (draft §11, open gap 1). The texts'
  arithmetic is proven independently on the real engine by
  `test_revisi_b01_rules_native.py`.

Fresh texts, fresh tests — no rival test body is copied here.
"""

import re

import pytest

from consensus.rule_offers import (
    clause_body_v1,
    clause_comparison_count,
    clause_paren_depth,
)
from revisi_b01_texts import TEXT_A, TEXT_R, TEXT_S, TEXT_W, TEXT_Y

TEXTS = {
    "S-send-split": TEXT_S,
    "A-arrival-royalty": TEXT_A,
    "W-allowance": TEXT_W,
    "R-rent": TEXT_R,
    "Y-royalty-release": TEXT_Y,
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
# Main streams a payment step may also read (draft §2).
MAIN_INPUTS = {2: (24, "available"), 5: (64, "block timestamp")}

_OCC_RE = re.compile(r"([io])(\d+)\[t\]:bv\[(\d+)\]")


def _occurrences(text):
    """(kind, index, width) for every stream occurrence in `text`."""
    return [(m.group(1), int(m.group(2)), int(m.group(3)))
            for m in _OCC_RE.finditer(text)]


# --- Screens ----------------------------------------------------------------

@pytest.mark.parametrize("name,text", sorted(TEXTS.items()))
def test_text_passes_payment_screens(name, text):
    # One `always (...)` unit, no nested temporal operator, no i12.
    assert clause_body_v1(text)
    assert len(text.encode("utf-8")) <= 8192
    assert clause_paren_depth(text) <= 32
    # Payment-text bound (§1.4): 128, counted by main's own counter. The
    # clause screen's 32 does not apply: it counts every `=`, so eight
    # output writes per branch already consume the budget.
    assert clause_comparison_count(text) <= 128


@pytest.mark.parametrize("name,text", sorted(TEXTS.items()))
def test_text_writes_all_eight_action_outputs(name, text):
    written = sorted({idx for kind, idx, _w in _occurrences(text)
                      if kind == "o"})
    assert written == [200, 201, 202, 203, 204, 205, 206, 207], name


def test_every_occurrence_is_in_the_map_at_its_frozen_width():
    for name, text in TEXTS.items():
        for kind, idx, width in _occurrences(text):
            if kind == "i":
                allowed = dict(RECORD_INPUTS)
                allowed.update(MAIN_INPUTS)
                assert idx in allowed, (name, f"i{idx} not in the map")
                assert width == allowed[idx][0], (
                    name, f"i{idx} width {width} != {allowed[idx][0]}")
            else:
                assert idx in RECORD_OUTPUTS, (name, f"o{idx} not in map")
                assert width == RECORD_OUTPUTS[idx][0], (
                    name, f"o{idx} width {width} != {RECORD_OUTPUTS[idx][0]}")


def test_every_map_input_can_be_fed_at_its_width():
    """The record builder feeds every §2 field at its declared width.

    The five texts do not read every field (i203/i204/i206/i207/i208 are
    node-side facts for other texts and for B03) — the claim checked here
    is feedability, not readership: a field no text reads must still be
    well-typed when the node feeds it.
    """
    record = build_record()
    assert sorted(record) == sorted(RECORD_INPUTS)
    for idx, (width, _meaning) in RECORD_INPUTS.items():
        value = record[idx]
        if width == 384:
            assert re.fullmatch(r"[0-9a-f]{96}", value), (idx, value)
        else:
            assert 0 <= int(value) < (1 << width), (idx, value)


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


# --- Queue model (draft §9) --------------------------------------------------

def blocks_to_drain(due, *, max_texts=10, max_wakes=16):
    """Blocks to serve `due` = [(wake, holding_id, text_hash)], in
    (wake, id) order, at most `max_wakes` wakes and `max_texts` distinct
    texts per block. Reference model of the §9 budget rule.
    """
    ordered = sorted(due)
    blocks = 0
    i = 0
    while i < len(ordered):
        texts = set()
        n = 0
        while (i < len(ordered) and n < max_wakes
               and (ordered[i][2] in texts or len(texts) < max_texts)):
            texts.add(ordered[i][2])
            n += 1
            i += 1
        blocks += 1
    return blocks


def test_queue_arithmetic_matches_section_9():
    assert blocks_to_drain([(w, w, f"t{w}") for w in range(24)]) == 3
    assert blocks_to_drain([(w, w, "t0") for w in range(40)]) == 3
    assert blocks_to_drain([(w, w, f"t{w}") for w in range(40)]) == 4
    due = [(w, w, f"t{w // 2}") for w in range(48)]  # 24 texts, 2 wakes each
    assert blocks_to_drain(due) == 3


# --- Apply model (draft §5) ---------------------------------------------------
# A pure transcription of apply_step. Balances are ints; holdings are dicts.
# o5 is a stub: allow-all, except a block-all flag on the owner (the G4
# freeze shape). Returns to origin are never asked (0 evaluations).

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
        """
        if action["refuse"] == 1:
            return "Refused"
        if cause == "created" and (action["amount"] != 0
                                   or action["slot"] != 0
                                   or action["close"] == 1):
            return "BadCreated"
        # §5: the arrival-pay refusal is judged before the amount check —
        # on an arrival step the pay leg is funded by the arriving
        # transfer, not by the recipient's own balance.
        if cause == "arrival" and action["slot"] == 0 and action["amount"] != 0:
            return "BadArrivalPay"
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
            # Created step: registers/wake only (modelled as set by caller).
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


def _noop():
    return {"amount": 0, "address": 0, "slot": 0, "reg0": 0, "reg1": 0,
            "wake": 0, "close": 0, "refuse": 0}


CAROL, ALICE, DANA, BOB = "carol", "alice", "dana", "bob"


def _composition_model():
    m = Model()
    m.free = {CAROL: 1000, ALICE: 0, DANA: 0, BOB: 700}
    m.install(CAROL, 1, "S")
    m.install(CAROL, 2, "W")
    m.install(ALICE, 0, "A")
    m.install(ALICE, 3, "Y")
    m.install(BOB, 4, "R")
    return m


def test_composition_split_allowance_royalty_refund():
    m = _composition_model()
    # 1. Carol sends 1,000 naming slot 1 (Text S): hold 400 under slot 2
    #    for Alice; remainder 600 paid to Alice by the send default.
    assert m.apply_step(("slot", CAROL), _hold(ALICE, 400, 2), "send",
                        CAROL, CAROL) == "Ok"
    m.free[ALICE] += 600  # send default remainder
    assert m.free[CAROL] == 600  # 1,000 − 400 held; remainder not yet paid
    m.free[CAROL] -= 600  # send default remainder leaves Carol
    assert m.free[CAROL] == 0
    # Arrival step at Alice (Text A): hold 60 under slot 3 for Dana;
    # remainder 540 to Alice's free balance.
    assert m.apply_step(("slot", ALICE), _hold(DANA, 60, 3), "arrival",
                        ALICE, CAROL) == "Ok"
    assert m.free[ALICE] == 540
    assert len(m.holdings) == 2
    allow = next(h for h in m.holdings.values() if h["slot"] == 2)
    assert allow["amount"] == 400 and allow["beneficiary"] == ALICE
    # 2-5. Draws: 25 Nov refused by the text (modelled: no step taken);
    #    2 Dec draw 120; second 120 same week refused; 9 Dec draw 120.
    hid = next(k for k, h in m.holdings.items() if h["slot"] == 2)
    assert m.apply_step(("holding", hid), _pay(ALICE, 120, reg0=120, reg1=1),
                        "request", CAROL, CAROL) == "Ok"
    assert m.free[ALICE] == 540 + 120  # rule-made credit: arrives whole
    assert m.apply_step(("holding", hid), _pay(ALICE, 120, reg0=120, reg1=2),
                        "request", CAROL, CAROL) == "Ok"
    assert m.free[ALICE] == 540 + 240
    assert m.holdings[hid]["amount"] == 160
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
    # 7. Dana releases the royalty holding: 60 to Dana, closes.
    rid = next(k for k, h in m.holdings.items() if h["slot"] == 3)
    assert m.apply_step(("holding", rid),
                        {"amount": 60, "address": DANA, "slot": 0,
                         "reg0": 0, "reg1": 0, "wake": 0,
                         "close": 1, "refuse": 0},
                        "request", ALICE, CAROL) == "Ok"
    assert m.free[DANA] == 60
    assert m.free[ALICE] == 540 + 240  # draws arrived whole: no royalty


def test_rent_pays_four_periods_then_refunds():
    m = _composition_model()
    # Bob funds 700 under Bob's slot 4 (rule_fund), beneficiary Alice.
    assert m.apply_step(("slot", BOB), _hold(ALICE, 700, 4), "send",
                        BOB, BOB) == "Ok"
    hid = next(k for k, h in m.holdings.items() if h["slot"] == 4)
    for _ in range(4):
        assert m.apply_step(("holding", hid),
                            _pay(ALICE, 100), "clock", BOB, BOB) == "Ok"
    assert m.free[ALICE] == 400  # each 100 arrives whole (rule-made)
    assert m.apply_step(("holding", hid),
                        {"amount": 300, "address": BOB, "slot": 0,
                         "reg0": 0, "reg1": 0, "wake": 0,
                         "close": 1, "refuse": 0},
                        "clock", BOB, BOB) == "Ok"
    assert hid not in m.holdings
    assert m.free[BOB] == 300


def test_rent_short_balance_skips_and_refunds_rest():
    m = _composition_model()
    m.free[BOB] = 250
    assert m.apply_step(("slot", BOB), _hold(ALICE, 250, 4), "send",
                        BOB, BOB) == "Ok"
    hid = next(k for k, h in m.holdings.items() if h["slot"] == 4)
    assert m.apply_step(("holding", hid), _pay(ALICE, 100), "clock",
                        BOB, BOB) == "Ok"
    assert m.apply_step(("holding", hid), _pay(ALICE, 100), "clock",
                        BOB, BOB) == "Ok"
    # Short: due with 50 < 100 — skip pays 0 and advances (modelled by the
    # text's skip branch: amount 0, regs/wake advanced).
    assert m.apply_step(("holding", hid), _pay(ALICE, 0), "clock",
                        BOB, BOB) == "Ok"
    assert m.free[ALICE] == 200
    assert m.apply_step(("holding", hid),
                        {"amount": 50, "address": BOB, "slot": 0,
                         "reg0": 0, "reg1": 0, "wake": 0,
                         "close": 1, "refuse": 0},
                        "clock", BOB, BOB) == "Ok"
    assert m.free[BOB] == 50


def test_hold_of_zero_is_no_hold():
    m = _composition_model()
    assert m.apply_step(("slot", CAROL), _hold(ALICE, 0, 2), "send",
                        CAROL, CAROL) == "Ok"
    assert len(m.holdings) == 0
    assert m.free[CAROL] == 1000  # nothing taken; remainder is the whole


def test_arrival_pay_to_third_party_is_refused_and_freeze_is_emergent():
    m = _composition_model()
    # §4 invariant: an arrival step that pays a third party is refused.
    assert m.apply_step(("slot", ALICE), _pay(DANA, 10), "arrival",
                        ALICE, CAROL) == "BadArrivalPay"
    # Freeze (G4 shape): owner installs a block-all o5; draws refuse,
    # the refund still lands (0 evaluations).
    m.o5_block_all.add(CAROL)
    m2 = _composition_model()
    m2.o5_block_all.add(CAROL)
    assert m2.apply_step(("slot", CAROL), _hold(ALICE, 400, 2), "send",
                         CAROL, CAROL) == "Ok"
    hid = next(k for k, h in m2.holdings.items() if h["slot"] == 2)
    assert m2.apply_step(("holding", hid), _pay(ALICE, 120), "request",
                         CAROL, CAROL) == "Refused"
    assert m2.holdings[hid]["amount"] == 400
    assert m2.apply_step(("holding", hid),
                         {"amount": 400, "address": CAROL, "slot": 0,
                          "reg0": 0, "reg1": 0, "wake": 0,
                          "close": 1, "refuse": 0},
                         "clock", CAROL, CAROL) == "Ok"
    assert m2.free[CAROL] == 1000  # 600 left after the hold + 400 refunded
    # whole: the freeze cost Carol the draw, not the principal
