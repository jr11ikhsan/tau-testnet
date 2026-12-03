"""Revisi B03 — the two arrival texts (slot 0) of the revised Bounty 03
design (draft REVISI-B03-DRAFT.md §9).

TEXT_C is the full recipient-control text: an allow-list of up to two
origins (tag 5), an amount floor (tag 6), and a hold entry (tag 7 capped,
tag 3 uncapped — B01 Text A behaviour) in the receiver's own slot-0
condition entries. It steps only on cause 1 (arrival); on any other cause
it writes the do-nothing action. It refuses when the node's admissibility
pre-check failed (i207 != 1 with conditions presented), when conditions
were truncated (i206 = 1), when a presented slot carries a tag this text
does not read (tags 1, 2, 4 and anything else), when the origin matches
no listed party, or when the amount is below the floor. An unpresented
slot is fed all-zero (tag 0 = no entry); the text treats tag 0 as no rule.
It never reads i2 (the sender's balance is not the receiver's business)
and never pays a third party: its only non-zero action is a hold under
the receiver's own slot 3.

TEXT_C_MIN is the minimal allow-list text: one tag-5 entry in slot 0,
closed by default (no entry installed refuses everything). 27 comparisons
counted by main's own counter — the 32-fitting example (draft §9).

Both texts are written in B01's idiom (one `always` unit, every branch
writing all eight action outputs o200–o207, decimal `{ N }:bv[W]`
literals, nested ternaries plus `||` guards — `||` is attested in main's
own native clause texts, e.g. tests/test_approval_rpc.py:48 and
tests/test_fee_model.py:568). The test files are the authoritative copies
for byte-identity, checked by script before dispatch.

Fresh texts, fresh tests — no rival text is copied here. Text A (B01 §8)
is adopted only as the behaviour a lone tag-3 entry reproduces, not as
prose: this file's strings are written here.
"""

# --- Shared action packets (B01 idiom: every branch writes all eight) ----

_NOOP = (
    "(o200[t]:bv[24] = { 0 }:bv[24]) && "
    "(o201[t]:bv[384] = i231[t]:bv[384]) && "
    "(o202[t]:bv[16] = { 0 }:bv[16]) && "
    "(o203[t]:bv[24] = { 0 }:bv[24]) && "
    "(o204[t]:bv[64] = { 0 }:bv[64]) && "
    "(o205[t]:bv[64] = { 0 }:bv[64]) && "
    "(o206[t]:bv[8] = { 0 }:bv[8]) && "
    "(o207[t]:bv[8] = { 0 }:bv[8])"
)

_REFUSE = (
    "(o200[t]:bv[24] = { 0 }:bv[24]) && "
    "(o201[t]:bv[384] = i231[t]:bv[384]) && "
    "(o202[t]:bv[16] = { 0 }:bv[16]) && "
    "(o203[t]:bv[24] = { 0 }:bv[24]) && "
    "(o204[t]:bv[64] = { 0 }:bv[64]) && "
    "(o205[t]:bv[64] = { 0 }:bv[64]) && "
    "(o206[t]:bv[8] = { 0 }:bv[8]) && "
    "(o207[t]:bv[8] = { 1 }:bv[8])"
)


def _slot_vf(tag, param_a):
    """A slot's tag is one this text reads (0, 5, or 6), and a floor
    entry's amount clears its floor. Tag 5 passes validity here: the
    allow-list match is NOT checked per slot — it is the separate
    global ALLOW check below. (An earlier draft checked the origin
    per slot, which wrongly required the origin to match EVERY listed
    party; the origin need match only one.)"""
    return (
        f"((i{tag}[t]:bv[16] = {{ 0 }}:bv[16]) || "
        f"(i{tag}[t]:bv[16] = {{ 5 }}:bv[16]) || "
        f"((i{tag}[t]:bv[16] = {{ 6 }}:bv[16]) && "
        f"(i202[t]:bv[24] >= i{param_a}[t]:bv[24])))"
    )


# The allow-list, globally: either no tag-5 entry is installed anywhere,
# or the origin equals the party of (at least) one installed tag-5 entry.
_ALLOW = (
    "(((i209[t]:bv[16] != { 5 }:bv[16]) && "
    "(i214[t]:bv[16] != { 5 }:bv[16]) && "
    "(i219[t]:bv[16] != { 5 }:bv[16])) || "
    "((i209[t]:bv[16] = { 5 }:bv[16]) && "
    "(i201[t]:bv[384] = i213[t]:bv[384])) || "
    "((i214[t]:bv[16] = { 5 }:bv[16]) && "
    "(i201[t]:bv[384] = i218[t]:bv[384])) || "
    "((i219[t]:bv[16] = { 5 }:bv[16]) && "
    "(i201[t]:bv[384] = i223[t]:bv[384])))"
)


# Slot 3 carries the hold entry (tag 3 uncapped, tag 7 capped) or nothing.
_SLOT3_OK = (
    "((i224[t]:bv[16] = { 0 }:bv[16]) || "
    "(i224[t]:bv[16] = { 3 }:bv[16]) || "
    "(i224[t]:bv[16] = { 7 }:bv[16]))"
)

# Held share: one tenth of the arrival (division first, so it never
# overflows bv[24]). A tag-7 hold is capped at param A by a branch, not
# by a nested ternary inside the output value: only top-level ternaries
# (B01's attested idiom) are used anywhere in these texts.
_SHARE = "(i202[t]:bv[24] / { 10 }:bv[24])"


def _hold(amount_expr):
    return (
        f"(o200[t]:bv[24] = {amount_expr}) && "
        "(o201[t]:bv[384] = i228[t]:bv[384]) && "
        "(o202[t]:bv[16] = { 3 }:bv[16]) && "
        "(o203[t]:bv[24] = { 0 }:bv[24]) && "
        "(o204[t]:bv[64] = { 0 }:bv[64]) && "
        "(o205[t]:bv[64] = { 0 }:bv[64]) && "
        "(o206[t]:bv[8] = { 0 }:bv[8]) && "
        "(o207[t]:bv[8] = { 0 }:bv[8])"
    )


_HOLD_SHARE = _hold(_SHARE)
_HOLD_CAP = _hold("i225[t]:bv[24]")

# After the guard, slot 3 is tag 0, 3 or 7: tag 7 holds min(share, cap)
# via two leaves; tag 3 holds the share; tag 0 holds nothing.
_HOLD_DISPATCH = (
    "(i224[t]:bv[16] = { 7 }:bv[16]) ? ( "
    f"({_SHARE} <= i225[t]:bv[24]) ? ( {_HOLD_SHARE} ) : ( {_HOLD_CAP} ) "
    ") : ( "
    "(i224[t]:bv[16] = { 3 }:bv[16]) ? ( " + _HOLD_SHARE + " ) : ( "
    + _NOOP + " ) "
    ")"
)

TEXT_C = (
    "always ( "
    "(i200[t]:bv[8] = { 1 }:bv[8]) ? ( "
    "(i205[t]:bv[8] = { 0 }:bv[8]) ? ( " + _NOOP + " ) : ( "
    "((i207[t]:bv[8] = { 1 }:bv[8]) && (i206[t]:bv[8] = { 0 }:bv[8]) && "
    + _slot_vf(209, 210) + " && "
    + _slot_vf(214, 215) + " && "
    + _slot_vf(219, 220) + " && "
    + _ALLOW + " && "
    + _SLOT3_OK + ") ? ( "
    + _HOLD_DISPATCH + " "
    ") : ( " + _REFUSE + " ) "
    ") "
    ") : ( " + _NOOP + " ) "
    ")."
)

TEXT_C_MIN = (
    "always ( "
    "(i200[t]:bv[8] = { 1 }:bv[8]) ? ( "
    "((i209[t]:bv[16] = { 5 }:bv[16]) && "
    "(i201[t]:bv[384] = i213[t]:bv[384])) ? ( " + _NOOP + " ) : ( "
    + _REFUSE + " ) "
    ") : ( " + _NOOP + " ) "
    ")."
)
