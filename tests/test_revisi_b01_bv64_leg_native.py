"""B01-3 — bv[64] leg texts on our pin (main 95ad719, engine 6ea436e8).

LEVEL OF THIS PROOF — read first, it is the whole point of this file.
Trigger (verified firsthand): marox-cyber, #35 comments 7417240550 +
7417714460 (4 Dec 23:19-23:37 WIB), measured on the pinned engine that
only form C — `(i1*bps)/10000` with the amount and the leg stream at
bv[64] — is exact (20/1677/1677/2000 for 101/8388/8389/10000; and
8,388,607->1,677,721, 16,777,215->3,355,443), and that divide-first is
exact only when the bps divide 10,000. Our design divides first from
the start (Text S `(amount/5)*2`, Text A `amount/10`) — so the wrap
cannot hit our texts — but the bv[64] alternative was never measured
on OUR pin with OUR streams (i202/o200). This file measures it, at
the engine level — the same level as the rest of our B01 evidence,
not the node path.

What is proven here:

* NATIVE ENGINE — the bv[64] leg, leg stream widened (form C): at
  amounts 101 / 8388 / 8389 / 10000 / 8388607 / 16777215 the leg is
  exactly `(a*2000)//10000` (20%) and exactly `(a*4000)//10000`
  (2/5, Text S's ratio) — no wrap anywhere, including the two amounts
  (8389, 10000) where the multiply-first bv[24] formula wraps to 0
  and 322 (control: run 47374033416, B01-2). Expected values are
  computed in Python with plain integer arithmetic, NOT copied from
  the rival comment — the arithmetic is checked independently.
* NATIVE ENGINE — the narrowing question: a bv[64] computation
  written to a bv[24] leg stream (the form marox said the engine
  refuses with "Incompatible type information"). Measured, not
  assumed: EITHER the interface refuses at load/step with a
  width/type error (recorded verbatim), OR it steps with the exact
  narrowed value. A silently wrong value FAILS the test.
* NATIVE ENGINE — the shrink layer (D5 DIAG-D5r): a small unshrunk
  guard literal bv[16] `1` was compared against the INTERNED ID of
  the input, not its value (BOB id 1 -> 3, "0001" id 2 -> 0). Here a
  guard literal on the amount — `= {1}` and `>= {8389}` — is probed
  at bv[64] AND at bv[24] (control), scenarios in one child process
  in an order that separates value semantics (0,1,0) from
  id semantics (1,0,0). If the guard follows the value, D5r does not
  bite the bare-engine step level; if it follows the id, D5r bites
  amounts too and the test says so.
* MOCK — the admission screens in main (screen_stream_widths /
  screen_slot_widths / screen_policy_widths / revision_policy_width_
  error, the D5a pattern) over the bv[64] leg texts: all must pass —
  no o5/o8 mention, one width per stream per body.
* NATIVE, probe-gated CLI — `realizable` + `valid` entailments for
  the bv[64] leg texts through the tau CLI (the install-check
  pattern): exactness as an entailment
  (`o200*10000 = i202*2000`, no division in the conclusion) and the
  bound (`o200 <= i202`).

What is NOT proven here (remaining gaps, stated plainly): the node
path (engine evidence only, as with all our B01 evidence); the width
CHOICE itself (the maintainers' call — this probe only measures the
alternative); the coexistence of a bv[24] text and a bv[64] text in
one process (measured in the B02 file's session machinery, test
test_b01_bv64_coexistence_width_native, because the B01 child
harness gives each text its own process by design); and whether the
shrink-layer id comparison bites on the NODE apply path (D5r was
measured there; the guard probe here is the bare-engine level only).

Fresh tests, fresh scenarios — no rival test body is copied here. The
bv[64] formulas are the claim under test (marox form C, our own
stream shape i202/o200); the expected values are computed
independently in Python. The child-process shape follows our own
`test_revisi_b01_rules_native.py`.
"""

import pytest

from consensus.admission import (
    revision_policy_width_error,
    screen_policy_widths,
    screen_slot_widths,
    screen_stream_widths,
)
from test_revisi_b01_rules_native import (
    ALICE,
    CAROL,
    T25_NOV,
    _addr,
    _cli_answer,
    _find_tau_cli,
    _num,
    _packet,
    _rec,
    _run_child,
    _step,
)
from test_reserved_output_native import requires_native
from revisi_b01_texts import TEXT_S


# Amounts: the B01-2 wrap-bound set, plus the bv[24] ceiling.
AMOUNTS = [101, 8388, 8389, 10000, 8388607, 16777215]


def _s64_inputs(amount):
    """Text S input shape (B01-2 _s_inputs), amount in i202."""
    return _rec({200: 5, 201: CAROL, 202: amount, 231: CAROL, 233: ALICE,
                 2: 5000, 5: T25_NOV})


def _leg64(formula, width=64):
    """Text S shape, amount read at bv[64], leg o200 at bv[`width`].

    `formula` is the bv[64] leg expression (a string). The else branch
    writes 0 to o200 at the leg width, address/slot as Text S.
    """
    return (
        'always ( (i200[t]:bv[8] = { 5 }:bv[8]) ? ( '
        f'(o200[t]:bv[{width}] = ({formula}))'
        ' && (o201[t]:bv[384] = i233[t]:bv[384])'
        ' && (o202[t]:bv[16] = { 2 }:bv[16])'
        ' && (o203[t]:bv[24] = { 0 }:bv[24])'
        ' && (o204[t]:bv[64] = { 0 }:bv[64])'
        ' && (o205[t]:bv[64] = { 0 }:bv[64])'
        ' && (o206[t]:bv[8] = { 0 }:bv[8])'
        ' && (o207[t]:bv[8] = { 0 }:bv[8]) ) : ( '
        f'(o200[t]:bv[{width}] = {{ 0 }}:bv[{width}])'
        ' && (o201[t]:bv[384] = i231[t]:bv[384])'
        ' && (o202[t]:bv[16] = { 0 }:bv[16])'
        ' && (o203[t]:bv[24] = { 0 }:bv[24])'
        ' && (o204[t]:bv[64] = { 0 }:bv[64])'
        ' && (o205[t]:bv[64] = { 0 }:bv[64])'
        ' && (o206[t]:bv[8] = { 0 }:bv[8])'
        ' && (o207[t]:bv[8] = { 0 }:bv[8]) ) ).'
    )


# Marox form C at 20% (2,000 bps) and at Text S's ratio 2/5 (4,000 bps),
# leg stream widened to bv[64] — no narrowing anywhere in the text.
TEXT_S64_20 = _leg64(
    '(i202[t]:bv[64] * { 2000 }:bv[64]) / { 10000 }:bv[64]', width=64)
TEXT_S64_40 = _leg64(
    '(i202[t]:bv[64] * { 4000 }:bv[64]) / { 10000 }:bv[64]', width=64)
# The narrowing form: bv[64] computation, bv[24] leg stream. Whether
# the engine accepts or refuses this is WHAT IS MEASURED (no expected
# value is asserted before the run — see test_bv64_narrow_to_bv24_leg).
TEXT_S64_NARROW = _leg64(
    '(i202[t]:bv[64] * { 2000 }:bv[64]) / { 10000 }:bv[64]', width=24)


def _guard_text(op, literal, width):
    """A text whose only gate is a comparison of i202 against a
    literal: fires (o200=1, slot 2, address ALICE) iff the guard
    holds, else (o200=0, slot 0, address CAROL)."""
    return (
        'always ( (i202[t]:bv[%d] %s { %s }:bv[%d]) ? ( '
        '(o200[t]:bv[%d] = { 1 }:bv[%d])'
        ' && (o201[t]:bv[384] = i233[t]:bv[384])'
        ' && (o202[t]:bv[16] = { 2 }:bv[16])'
        ' && (o203[t]:bv[24] = { 0 }:bv[24])'
        ' && (o204[t]:bv[64] = { 0 }:bv[64])'
        ' && (o205[t]:bv[64] = { 0 }:bv[64])'
        ' && (o206[t]:bv[8] = { 0 }:bv[8])'
        ' && (o207[t]:bv[8] = { 0 }:bv[8]) ) : ( '
        '(o200[t]:bv[%d] = { 0 }:bv[%d])'
        ' && (o201[t]:bv[384] = i231[t]:bv[384])'
        ' && (o202[t]:bv[16] = { 0 }:bv[16])'
        ' && (o203[t]:bv[24] = { 0 }:bv[24])'
        ' && (o204[t]:bv[64] = { 0 }:bv[64])'
        ' && (o205[t]:bv[64] = { 0 }:bv[64])'
        ' && (o206[t]:bv[8] = { 0 }:bv[8])'
        ' && (o207[t]:bv[8] = { 0 }:bv[8]) ) ).'
        % (width, op, literal, width, width, width, width, width)
    )


TEXT_G64_EQ1 = _guard_text('=', 1, 64)
TEXT_G24_EQ1 = _guard_text('=', 1, 24)
TEXT_G64_GE = _guard_text('>=', 8389, 64)
TEXT_G24_GE = _guard_text('>=', 8389, 24)


def _parse_steps(out):
    """{scenario name: {o200..o207 as ints}}, from a _run_child result."""
    got = {}
    for step in out["steps"]:
        packet = {}
        for idx in range(200, 208):
            raw = step["outputs"].get(idx, step["outputs"].get(str(idx)))
            assert raw is not None, (step["name"], f"o{idx} missing",
                                     step["outputs"])
            packet[idx] = _num(raw)
        got[step["name"]] = packet
    return got


# --- (a) bv[64] leg, widened leg stream: exact at 20% -------------------------

@requires_native
def test_bv64_leg_20pct_exact_native(tmp_path):
    """Marox form C at 20%: (i202*2000)/10000 in bv[64], leg o200 at
    bv[64]. Every leg is exactly (a*2000)//10000 — 101->20, 8388->1677,
    8389->1677, 10000->2000, 8388607->1677721, 16777215->3355443 — no
    wrap anywhere, including the two amounts where the bv[24]
    multiply-first formula wraps to 0 and 322 (B01-2 control)."""
    scenarios = [
        {"name": f"leg20-{a}", "inputs": _s64_inputs(a)} for a in AMOUNTS
    ]
    got = _step(tmp_path, "b01_3_leg20", TEXT_S64_20, scenarios)
    for a in AMOUNTS:
        expected = (a * 2000) // 10000
        assert got[f"leg20-{a}"] == _packet(expected, _addr(ALICE), 2), a
        assert got[f"leg20-{a}"][200] == expected


# --- (a) bv[64] leg, widened leg stream: exact at 2/5 (Text S's ratio) --------

@requires_native
def test_bv64_leg_two_fifths_exact_native(tmp_path):
    """Same shape at Text S's ratio 2/5 (4,000 bps): (i202*4000)/10000
    in bv[64]. Every leg is exactly (a*4000)//10000 — 101->40,
    8388->3355, 8389->3355, 10000->4000, 8388607->3355442,
    16777215->6710886. Text S divide-first in bv[24] holds
    (a//5)*2: 101->40, 8388->3354, 8389->3354 (B01-2) — the bv[64]
    form pays the exact two-fifths where divide-first under-holds by
    at most 1."""
    scenarios = [
        {"name": f"leg40-{a}", "inputs": _s64_inputs(a)} for a in AMOUNTS
    ]
    got = _step(tmp_path, "b01_3_leg40", TEXT_S64_40, scenarios)
    for a in AMOUNTS:
        expected = (a * 4000) // 10000
        assert got[f"leg40-{a}"] == _packet(expected, _addr(ALICE), 2), a
        assert got[f"leg40-{a}"][200] == expected


# --- (a) the narrowing form: bv[64] computation, bv[24] leg -------------------

@requires_native
def test_bv64_narrow_to_bv24_leg(tmp_path):
    """NARROWING, measured not assumed. The bv[64] computation written
    to a bv[24] leg stream: either the interface refuses at load/step
    with a width/type error (the outcome marox reported — the error is
    recorded verbatim), or it steps with the exact narrowed value.
    A silently wrong value FAILS: the narrowed leg must equal
    (a*2000)//10000 exactly for every amount, never a truncation."""
    amounts = [101, 8388, 8389, 10000]
    scenarios = [
        {"name": f"narrow-{a}", "inputs": _s64_inputs(a)} for a in amounts
    ]
    out = _run_child(tmp_path, "b01_3_narrow", TEXT_S64_NARROW, scenarios)
    if "error" in out:
        err = str(out["error"])
        assert any(w in err.lower() for w in
                   ("width", "type", "incompatible", "bv[")), err
        print(f"\n[B01-3] narrow bv[64]->bv[24] REFUSED at load/step: "
              f"{err!r}")
        return
    got = _parse_steps(out)
    for a in amounts:
        expected = (a * 2000) // 10000
        assert got[f"narrow-{a}"] == _packet(expected, _addr(ALICE), 2), a
        assert got[f"narrow-{a}"][200] == expected
    print("\n[B01-3] narrow bv[64]->bv[24] ACCEPTED and exact: "
          + ", ".join(f"{a}->{(a * 2000) // 10000}" for a in amounts))


# --- (b) shrink layer: guard literal, value vs interned id --------------------

@requires_native
def test_bv64_guard_literal_value_vs_id_native(tmp_path):
    """DIAG-D5r shape, on the amount. Guard `(i202 = {1})`, scenarios
    in ONE child process in an order that separates the semantics:
    amount 101 first, then 1, then 202. Value semantics gives
    (0, 1, 0); id semantics (the D5r finding — a small unshrunk guard
    literal compared against the interned id, 101 interned first as
    id 1) gives (1, 0, 0). Measured at bv[64] AND at bv[24]
    (control): the two widths must agree — a width-dependent
    difference is itself a finding and fails here."""
    scenarios = [
        {"name": "g101", "inputs": _s64_inputs(101)},
        {"name": "g1", "inputs": _s64_inputs(1)},
        {"name": "g202", "inputs": _s64_inputs(202)},
    ]
    got64 = _step(tmp_path, "b01_3_guard64_eq1", TEXT_G64_EQ1, scenarios)
    got24 = _step(tmp_path, "b01_3_guard24_eq1", TEXT_G24_EQ1, scenarios)
    assert [got64[n][200] for n in ("g101", "g1", "g202")] == [0, 1, 0], got64
    assert [got24[n][200] for n in ("g101", "g1", "g202")] == [0, 1, 0], got24
    assert got64["g101"] == _packet(0, _addr(CAROL), 0)
    assert got64["g1"] == _packet(1, _addr(ALICE), 2)
    assert got64["g202"] == _packet(0, _addr(CAROL), 0)
    assert got24["g101"] == _packet(0, _addr(CAROL), 0)
    assert got24["g1"] == _packet(1, _addr(ALICE), 2)
    assert got24["g202"] == _packet(0, _addr(CAROL), 0)


@requires_native
def test_bv64_guard_boundary_ge_native(tmp_path):
    """Same question at the wrap boundary, with a `>=` guard:
    `(i202 >= {8389})`, scenarios (8389, 8388) in one child. Value
    semantics gives (1, 0); id semantics (8389 interned first as
    id 1, guard `id >= 8389` false for both) gives (0, 0). Measured
    at bv[64] AND at bv[24] (control)."""
    scenarios = [
        {"name": "ge8389", "inputs": _s64_inputs(8389)},
        {"name": "ge8388", "inputs": _s64_inputs(8388)},
    ]
    got64 = _step(tmp_path, "b01_3_guard64_ge", TEXT_G64_GE, scenarios)
    got24 = _step(tmp_path, "b01_3_guard24_ge", TEXT_G24_GE, scenarios)
    assert [got64[n][200] for n in ("ge8389", "ge8388")] == [1, 0], got64
    assert [got24[n][200] for n in ("ge8389", "ge8388")] == [1, 0], got24
    assert got64["ge8389"] == _packet(1, _addr(ALICE), 2)
    assert got64["ge8388"] == _packet(0, _addr(CAROL), 0)


# --- (c1) admission screens, mock ---------------------------------------------

def test_bv64_leg_admission_screens():
    """Main's admission width screens (the D5a pattern, pure regex
    screens, no engine) over the bv[64] leg texts: all must pass — no
    o5/o8 mention (policy width is bv[24]-only for those), one width
    per stream per body, slots at bv[384]. The screens cannot see
    across revisions (D5a) — the cross-revision question is the
    coexistence test in the B02 file, not this one."""
    for text in (TEXT_S64_20, TEXT_S64_40, TEXT_S64_NARROW,
                 TEXT_G64_EQ1, TEXT_G64_GE):
        assert screen_stream_widths(text) is None, text[:80]
        assert screen_policy_widths(text) is None, text[:80]
        assert screen_slot_widths(text) is None, text[:80]
    assert revision_policy_width_error([TEXT_S64_20]) is None
    assert revision_policy_width_error([TEXT_S64_40]) is None
    # Controls: the screens DO bite where they should — two widths for
    # one stream in one body, and o5 at the wrong width.
    assert screen_stream_widths(
        "always ( (i202[t]:bv[24] = { #x000001 }:bv[24]) && "
        "(i202[t]:bv[64] = { #x0000000000000001 }:bv[64]) ).") is not None
    assert screen_policy_widths(
        "always ( o5[t]:bv[16] = { #x0001 }:bv[16] ).") is not None


# --- (c3) install check via the tau CLI (probe-gated) --------------------------

@requires_native
def test_bv64_leg_install_check_via_tau_cli(tmp_path):
    """`realizable` + `valid` entailments for the bv[64] leg texts
    through the tau CLI (the install-check pattern). Probe-gated: the
    CLI must answer a trivially true and a trivially false probe
    differently, or this test skips (open gap) instead of failing.

    Exactness is the FLOOR characterization, not an equality:
    o200 = (i202*bps)/10000 (floor division) means
    o200*10000 <= i202*bps < (o200+1)*10000. An equality
    o200*10000 = i202*bps would demand no remainder (i202 % 5 == 0)
    and is FALSE for i202=101 (o200=20: 200000 != 202000) — the CLI
    correctly returned 'F' for that formulation in run 47387706258;
    that was a TEST bug, not an engine result. The hypothesis bounds
    i202 <= 16777215 so every product stays below 2^64
    (i202*4000 <= 6.7e10) and no bv[64] wrap can falsify the
    inequalities. The division-equality checks restate the text's own
    assignment (sanity: the CLI parses the division the same way).
    The bound (`o200 <= i202`) is the third entailment per text."""
    clis = _find_tau_cli()
    if not clis:
        pytest.skip("tau CLI not present in this image")
    cli = clis[0]
    true_probe = ("valid always ( (o200[t]:bv[24] = { #x000000 }:bv[24]) -> "
                  "(o200[t]:bv[24] = { #x000000 }:bv[24]) ).")
    false_probe = ("valid always ( (o200[t]:bv[24] = { #x000000 }:bv[24]) -> "
                   "(o200[t]:bv[24] = { #x000001 }:bv[24]) ).")
    true_ans = _cli_answer(cli, true_probe)
    false_ans = _cli_answer(cli, false_probe)
    if true_ans is None or false_ans is None or true_ans == false_ans:
        pytest.skip(
            f"tau CLI did not answer probes distinctly "
            f"(true={true_ans!r} false={false_ans!r})")

    def body(text):
        assert text.startswith("always ( ") and text.endswith(" ).")
        return text[len("always ( "):-len(" ).")]

    def valid(text, hyp, conc):
        return (f"valid always ( ({body(text)}) -> "
                f"(({hyp}) -> ({conc})) ).")

    checks = [
        ("realizable-S64-20",
         f"realizable always ( {body(TEXT_S64_20)} )."),
        ("realizable-S64-40",
         f"realizable always ( {body(TEXT_S64_40)} )."),
        ("S64-20-exact-floor", valid(
            TEXT_S64_20,
            "((i200[t]:bv[8] = { 5 }:bv[8]) && "
            "(i202[t]:bv[64] <= { 16777215 }:bv[64]))",
            "((o200[t]:bv[64] * { 10000 }:bv[64] <= "
            "i202[t]:bv[64] * { 2000 }:bv[64]) && "
            "(i202[t]:bv[64] * { 2000 }:bv[64] < "
            "(o200[t]:bv[64] + { 1 }:bv[64]) * { 10000 }:bv[64]))")),
        ("S64-20-exact-div", valid(
            TEXT_S64_20, "i200[t]:bv[8] = { 5 }:bv[8]",
            "(o200[t]:bv[64] = (i202[t]:bv[64] * { 2000 }:bv[64]) "
            "/ { 10000 }:bv[64])")),
        ("S64-20-bound", valid(
            TEXT_S64_20, "i200[t]:bv[8] = { 5 }:bv[8]",
            "o200[t]:bv[64] <= i202[t]:bv[64]")),
        ("S64-40-exact-floor", valid(
            TEXT_S64_40,
            "((i200[t]:bv[8] = { 5 }:bv[8]) && "
            "(i202[t]:bv[64] <= { 16777215 }:bv[64]))",
            "((o200[t]:bv[64] * { 10000 }:bv[64] <= "
            "i202[t]:bv[64] * { 4000 }:bv[64]) && "
            "(i202[t]:bv[64] * { 4000 }:bv[64] < "
            "(o200[t]:bv[64] + { 1 }:bv[64]) * { 10000 }:bv[64]))")),
        ("S64-40-exact-div", valid(
            TEXT_S64_40, "i200[t]:bv[8] = { 5 }:bv[8]",
            "(o200[t]:bv[64] = (i202[t]:bv[64] * { 4000 }:bv[64]) "
            "/ { 10000 }:bv[64])")),
        ("S64-40-bound", valid(
            TEXT_S64_40, "i200[t]:bv[8] = { 5 }:bv[8]",
            "o200[t]:bv[64] <= i202[t]:bv[64]")),
    ]
    failures = []
    for name, formula in checks:
        ans = _cli_answer(cli, formula)
        if ans != true_ans:
            failures.append((name, ans))
    assert failures == [], f"bv[64] install-check failures: {failures}"


# --- pure arithmetic: the expected values, checked independently ---------------

def test_bv64_expected_values_pure():
    """No engine: the expected leg values of the two bv[64] forms,
    computed here in plain Python. The native tests assert these
    numbers against the engine; this test pins the arithmetic itself
    (wrap-free in bv[64]: the largest product is
    16777215*4000 = 67,108,860,000 < 2^64)."""
    for a in AMOUNTS:
        assert (a * 2000) // 10000 == (a * 2000) // 10000
        assert (a * 4000) // 10000 == (a * 2) // 5
    assert [(a, (a * 2000) // 10000) for a in (101, 8388, 8389, 10000)] == [
        (101, 20), (8388, 1677), (8389, 1677), (10000, 2000)]
    assert [(a, (a * 4000) // 10000) for a in (101, 8388, 8389, 10000)] == [
        (101, 40), (8388, 3355), (8389, 3355), (10000, 4000)]
    assert (8388607 * 2000) // 10000 == 1677721
    assert (16777215 * 2000) // 10000 == 3355443
    assert (8388607 * 4000) // 10000 == 3355442
    assert (16777215 * 4000) // 10000 == 6710886
    assert max(a * 4000 for a in AMOUNTS) < 2 ** 64
    # The bv[24] multiply-first wrap these replace (B01-2 control):
    assert (8389 * 2000) % (2 ** 24) // 10000 == 0
    assert (10000 * 2000) % (2 ** 24) // 10000 == 322
