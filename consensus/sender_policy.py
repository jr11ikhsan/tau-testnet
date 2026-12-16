"""The sender's own o5 clause as a second, independent block condition.

Every call site (apply, admission, approval preview) goes through here so the
inputs, the failure mapping and the evaluator choice cannot drift apart.
"""
from __future__ import annotations

import atexit
import re
import threading
from typing import NamedTuple

import tau_defs
import tau_manager
import tau_policy
from consensus.policy_mock import MockPolicyEvaluator
from tau_policy import PolicyBuildError, PolicyStepError
from tau_session import WorkerSession
from tau_speculation import _SESSION_DEFAULT

_lock = threading.Lock()
_overrides: dict = {}
_mocks: dict = {}
_atexit_registered = False


def set_evaluator(pool: str, evaluator) -> None:
    """Install `evaluator` for `pool`; None restores the default."""
    with _lock:
        if evaluator is None:
            _overrides.pop(pool, None)
        else:
            _overrides[pool] = evaluator


def evaluator(pool: str):
    global _atexit_registered
    with _lock:
        override = _overrides.get(pool)
        if override is not None:
            return override
        if tau_manager.is_force_test_enabled():
            if pool not in _mocks:
                _mocks[pool] = MockPolicyEvaluator(pool=pool)
            return _mocks[pool]
        if not _atexit_registered:
            atexit.register(tau_policy.close_policy_evaluators)
            _atexit_registered = True
    return tau_policy.get_policy_evaluator(pool)


def clause_inputs(values: dict) -> dict:
    """Per-transfer input map -> the bare, one-value-per-stream map the policy
    worker takes, keyed `iN`."""
    out = {}
    for key, value in (values or {}).items():
        name = key if isinstance(key, str) and key.startswith("i") else f"i{key}"
        out[name] = WorkerSession._bare(WorkerSession._single(value))
    return out


def change_inputs(kind: int, timestamp: int, slot_values: dict = None) -> dict:
    """Input map for a rule-change guard: i1 = change kind, i5 = block timestamp
    (as the transfer path feeds it), i18..i25 = approval slots, 0 when empty."""
    values = {1: str(kind)}
    values.update({idx: "0" for idx in tau_defs.approval_slot_indices()})
    for slot, value in (slot_values or {}).items():
        values[slot] = value
    values[5] = str(timestamp)
    return clause_inputs(values)


def slot_literals(voted: dict) -> dict:
    """slot -> approver pubkey, as the `{ #x.. }:bv[384]` literal the transfer path feeds."""
    return {
        int(slot): "{ #x" + str(pubkey) + " }:bv[%d]" % tau_defs.APPROVAL_SLOT_BV_WIDTH
        for slot, pubkey in (voted or {}).items()
    }


class JudgeChoice(NamedTuple):
    """Who judges a rule change: no judge (allow), a judge (level, body), or an
    invalid change (reason)."""

    status: str                       # "none" | "judge" | "invalid"
    level: int = 0
    body: str = ""
    reason: str = ""


JUDGE_NONE = "none"
JUDGE_PRESENT = "judge"
JUDGE_INVALID = "invalid"


def authority_top(clause_for, sender: str) -> int:
    """Highest present authority level; levels are contiguous, so the scan
    stops at the first missing one."""
    top = 0
    for level in range(1, tau_defs.MAX_AUTHORITY_LEVELS + 1):
        body = clause_for(sender, tau_defs.authority_index(level))
        if not isinstance(body, str) or not body:
            break
        top = level
    return top


def rule_change_judge(clause_for, sender: str, kind: int) -> JudgeChoice:
    """Select the authority rule that judges `kind`, after checking the
    change is valid against the present chain. Never evaluates a body."""
    try:
        target, op = tau_defs.kind_target(kind)
    except ValueError as exc:
        return JudgeChoice(JUDGE_INVALID, reason=str(exc))
    top = authority_top(clause_for, sender)
    if target > 0:
        if op == "set" and target > top + 1:
            return JudgeChoice(
                JUDGE_INVALID, reason=f"R{target} needs R{target - 1} first")
        if op == "revoke" and target != top:
            return JudgeChoice(
                JUDGE_INVALID, reason=f"only the top rule R{top} can be revoked")
    if top == 0:
        return JudgeChoice(JUDGE_NONE)
    level = min(target + 1, top)
    return JudgeChoice(
        JUDGE_PRESENT, level, clause_for(sender, tau_defs.authority_index(level)))


def rule_change_state_error(clause_for, sender: str, kind: int):
    """Why the sender's present rules cannot take this change, or None. Offer
    acceptance (kind 3) has its own checks against the offer book."""
    target, op = tau_defs.kind_target(kind)
    if target == 0:
        if op == "revoke" and not clause_for(sender, tau_defs.USER_POLICY_STREAM_INDEX):
            return "there is no registered o5 policy to revoke"
        return None
    if op == "revoke" and not clause_for(sender, tau_defs.authority_index(target)):
        name = "rule-change guard" if target == 1 else f"R{target} authority rule"
        return f"there is no registered {name} to revoke"
    choice = rule_change_judge(clause_for, sender, kind)
    return choice.reason if choice.status == JUDGE_INVALID else None


def rule_change_blocked(clause_for, sender: str, kind: int, timestamp: int, *,
                        pool: str, timeout=_SESSION_DEFAULT,
                        voted: dict = None) -> tuple[bool, str]:
    """(blocked, detail) from the authority rule judging the change; (False, "")
    when none applies. `voted` is slot -> approver pubkey for filled slots."""
    choice = rule_change_judge(clause_for, sender, kind)
    if choice.status == JUDGE_NONE:
        return False, ""
    if choice.status == JUDGE_INVALID:
        return True, choice.reason
    return clause_blocks(
        choice.body, change_inputs(kind, timestamp, slot_literals(voted)),
        pool=pool, timeout=timeout,
    )



# --- Recipient-gate evaluation ceilings (issue #47, refusal bound) --------
#
# Attributing a refusal's reason re-judges the clause: one judging
# evaluation plus probe families sized by the clause's own
# change points and listed literals. Measured on this gate, the worst
# refusal shape takes 20 evaluations in total (combined allow-list, hold
# and condition facts; hold shapes 6, refuse-all 13), and one native
# evaluation of the combined clause takes about 9 ms. Two ceilings bound
# the optional part of that work -- the attribution probes -- by count,
# never by time, so every node stops at the same evaluation:
#
# - per transaction: 40 evaluations, twice the worst measured refusal,
#   so every measured shape keeps full attribution with 2x headroom;
# - per block, probes only: 320, which at the measured evaluation cost
#   is about a tenth of the 30-second block interval. Apply runs the
#   same attribution probes as admission, so one block's reasons stay
#   inside that share on every validator.
#
# The judging evaluation itself is never ceilinged per transaction: one
# evaluation per gated transfer always runs, so a ceiling can lose a
# reason (the refusal reads as the plain block) but can never change a
# verdict. The time-based limit is separate and admission-only: sendtx
# charges gate time to the sender's existing admission estimate bucket,
# which no consensus path reads.
#
# Per block, judging is ceilinged by count, for the same reason probes
# are: a block of many distinct receivers is many distinct clause texts,
# each judged cold. Measured on this gate (mock counts, native cost
# model 9.13 ms per evaluation): 1/10/100/500/1,000 distinct receivers
# in one block cost exactly 1/10/100/500/1,000 judging evaluations,
# and a refusing block of 1,000 costs 1,320 evaluations in total
# (1,000 judging + the 320 probes above), about 12 s at the measured
# cost -- 40% of the 30-second block interval on gate work alone,
# before the distinct clause builds are counted (the evaluator caches
# 256 built interpreters and recycles after 500 builds, so a block of
# 500+ distinct texts also recycles the worker mid-block). The ceiling
# is 320 judging evaluations per block, the same tenth-of-interval
# share the probe ceiling takes, so total gate work in one block stays
# inside 640 evaluations, about a fifth of the interval at the
# measured cost. It counts gated transfers, not transactions: a
# 64-leg transaction spends 64. A transfer past the ceiling is not
# judged at all -- apply defers its transaction, labelled retryable,
# with no debit, no fee and its sequence unconsumed, so the same
# transaction judged in a later block reaches the same verdict. No
# verdict already reached changes, and an ungated recipient is never
# counted. The trade-off is stated plainly: sustained gated throughput
# is 320 transfers per block, about 11 per second at a 30-second
# interval, however many ungated transfers the block could carry; the
# number is a governance decision, like the rule-transaction budget,
# and the final value is the maintainer's.
GATE_TX_EVALUATION_CEILING = 40
GATE_BLOCK_PROBE_CEILING = 320
GATE_BLOCK_JUDGING_CEILING = 320


class _GateCeilingReached(Exception):
    """Attribution probes hit an evaluation ceiling; the verdict stands."""


class GateJudgingDeferred(Exception):
    """The block's judging ceiling is spent; this transfer was not judged.

    Raised before any evaluation, so deferring it cannot change a
    verdict: judged in a later block, the same transfer reaches the
    same result. Apply turns it into a retryable deferral of the whole
    transaction (no debit, no fee, sequence unconsumed).
    """

    def __init__(self, ceiling: int, judged: int):
        super().__init__(
            f"recipient judging deferred: {judged} gated transfers "
            f"already judged in this block (ceiling {ceiling})")
        self.ceiling = int(ceiling)
        self.judged = int(judged)


class GateBlockJudgingBudget:
    """One block's recipient-gate judging evaluations, counted in block
    order. `reserve` is called before a gated transfer is judged and
    raises `GateJudgingDeferred` past the ceiling, before the clause
    runs. Count-based, so every validator defers at the same transfer.
    """

    def __init__(self, ceiling: int = GATE_BLOCK_JUDGING_CEILING):
        self.ceiling = int(ceiling)
        self.judged = 0
        self.deferred = 0

    def reserve(self) -> None:
        if self.judged >= self.ceiling:
            self.deferred += 1
            raise GateJudgingDeferred(self.ceiling, self.judged)
        self.judged += 1



class GateEvaluationBudget:
    """Evaluation counter for one transaction's recipient-gate work.

    `block` is the optional shared per-block probe budget (another
    GateEvaluationBudget whose ceiling counts probes only). Judging
    evaluations are counted but never refused; a probe past either
    ceiling raises `_GateCeilingReached` before the clause runs.
    """

    def __init__(self, ceiling: int = GATE_TX_EVALUATION_CEILING,
                 block: "GateEvaluationBudget" = None):
        self.ceiling = int(ceiling)
        self.block = block
        self.evaluations = 0
        self.probes = 0
        self.ceiling_reached = False

    def spend_judging(self) -> None:
        self.evaluations += 1

    def spend_probe(self) -> None:
        if self.evaluations >= self.ceiling or (
                self.block is not None
                and self.block.probes >= self.block.ceiling):
            self.ceiling_reached = True
            raise _GateCeilingReached
        self.evaluations += 1
        self.probes += 1
        if self.block is not None:
            self.block.probes += 1
            self.block.evaluations += 1


def gate_applies(clause_for, recipient: str) -> bool:
    """True when the recipient has an inbound-capable clause, i.e. the
    gate would evaluate anything at all for a payment to them."""
    body = clause_for(recipient, tau_defs.USER_POLICY_STREAM_INDEX)
    return bool(body) and clause_is_inbound_capable(body)


def clause_blocks(body, values: dict, *, pool: str,
                  timeout=_SESSION_DEFAULT,
                  eval_budget: GateEvaluationBudget = None) -> tuple[bool, str]:
    """(blocked, detail) for `body` against one transfer's inputs.

    A clause that does not build, or that the engine refuses to step, blocks:
    every node reaches the same result.
    Loss of the evaluator propagates, because it says nothing about the transfer.
    """
    if not body:
        return False, ""
    if eval_budget is not None:
        # A probe evaluation: refused before the clause runs when a
        # ceiling is spent. The judging evaluation never passes a budget.
        eval_budget.spend_probe()
    try:
        verdict = evaluator(pool).verdict(
            body, clause_inputs(values), timeout=timeout
        )
    except (PolicyBuildError, PolicyStepError) as exc:
        return True, str(exc)
    return verdict.blocked, str(verdict.o5)


def clause_builds(body, *, pool: str, timeout=_SESSION_DEFAULT) -> tuple[bool, str]:
    """(ok, engine_error) for building `always ( body ).` in the pool's evaluator.

    Loss or timeout of the evaluator propagates: it says nothing about the clause.
    """
    result = evaluator(pool).validate(body, timeout=timeout)
    return result.ok, result.error


# --- Recipient gate (issues #47 + #76) ---------------------------------------
#
# The recipient's own o5 clause as a second, independent block condition,
# evaluated through the SAME machinery as the sender's clause above — same
# input-map builder upstream, same evaluator pools, same failure mapping — so
# the two directions cannot drift apart. The only differences are the ones the
# feature is made of: the clause is the RECIPIENT's, and the input map carries
# the hold/context overlay (i17/i16) the gate forces in.


def _streams_read(body) -> set:
    """Input stream indices a clause body reads (comments stripped)."""
    if not body:
        return set()
    from consensus.rule_offers import strip_clause_comments

    scrubbed = strip_clause_comments(body)
    return {int(m.group(1)) for m in re.finditer(r"\bi(\d+)\b", scrubbed)}


def clause_is_inbound_capable(body) -> bool:
    """True when a clause opts into inbound judging by reading i17 or i16,
    or any of the condition-fact streams (i28/i29/i32, parts 3-4).

    The opt-in is what makes the set of inbound-capable clauses statically
    decidable at deploy: a clause reading none of those streams is never
    invoked inbound (the neutral default), and a clause reading only i3
    keeps exactly its outbound meaning.
    """
    read = _streams_read(body)
    return (
        tau_defs.HOLD_STREAM_INDEX in read
        or tau_defs.CONTEXT_STREAM_INDEX in read
        or any(idx in read for idx in tau_defs.recipient_fact_indices())
    )


def condition_facts(terms) -> dict:
    """Stream index -> fed value for a payment's condition terms
    (`consensus.retractable.ConditionTerms`, or None for a payment that
    carries none — a plain transfer, or a park without terms).

    Every fact stream is present in the result: an absent term feeds 0,
    which is each stream's "no condition" value (no allowance cap, never
    refundable / no refund term, never expires). The allowance is fed
    normalised to a 30-day rate — the exact integer normalisation in
    `consensus.retractable.normalize_allowance_30d`. The refund delay is
    fed ENCODED: a delay of N seconds feeds 1+N (0 = never refundable,
    1 = refundable at once) — the same encoding the gate decodes, so a
    clause reading i29 sees the encoded value, never the raw seconds.
    """
    facts = {idx: 0 for idx in tau_defs.recipient_fact_indices()}
    if terms is None:
        return facts
    if terms.allowance_amount is not None:
        from consensus.retractable import normalize_allowance_30d

        facts[tau_defs.ALLOWANCE_STREAM_INDEX] = normalize_allowance_30d(
            terms.allowance_amount, terms.allowance_period_seconds)
    if terms.refund_delay is not None:
        facts[tau_defs.REFUND_DELAY_STREAM_INDEX] = int(terms.refund_delay) + 1
    if terms.expiry_seconds is not None:
        facts[tau_defs.EXPIRY_STREAM_INDEX] = int(terms.expiry_seconds)
    return facts


def clause_reads_hold_without_context(body) -> bool:
    """True for a unit-blind hold rule: reads i17 but never i16.

    Such a rule would have to judge seconds and blocks with one number — a
    height park would reach it denominated in blocks while its cap was
    written for seconds (or the reverse). Refused at deploy
    (consensus/admission.py), so no deployed hold rule can silently admit
    the other unit.
    """
    read = _streams_read(body)
    return (
        tau_defs.HOLD_STREAM_INDEX in read
        and tau_defs.CONTEXT_STREAM_INDEX not in read
    )


def recipient_hold_inputs(values: dict, *, hold: int, context: int,
                          facts: dict = None) -> dict:
    """A copy of a transfer input map with the gate's overlay forced in.

    i17 = the hold in its native unit, i16 = the judgment context. Forced —
    never merged — so a sender-supplied value on either stream (possible in
    a parked request's custom inputs before activation) never reaches the
    recipient's clause.

    When `facts` is given (the recipient pass always gives it), the
    condition-fact streams i28/i29/i32 are forced the same way from it —
    a stream missing from `facts` feeds 0, its "no condition" value — so
    a sender-supplied custom input on a fact stream never reaches the
    recipient's clause either. Callers that judge the SENDER's own clause
    (the sender pass) pass no facts and leave those streams alone.

    Forced under EVERY key shape: the same stream can be spelled `17`,
    `"17"` or `"i17"` in a hand-built map, and the clause path collapses
    those spellings last-one-wins (`clause_inputs`), so forcing only the
    integer key would let a forged `"i17"` entry sitting after it win.
    The alias spellings are removed and the canonical integer key carries
    the gate's value — one shape per gated stream, which is also the only
    shape the raw evaluator path accepts (it rejects duplicate aliases).
    """
    out = dict(values or {})
    for idx in (tau_defs.HOLD_STREAM_INDEX, tau_defs.CONTEXT_STREAM_INDEX):
        out.pop(str(idx), None)
        out.pop(f"i{idx}", None)
    out[tau_defs.HOLD_STREAM_INDEX] = str(int(hold))
    out[tau_defs.CONTEXT_STREAM_INDEX] = str(int(context))
    if facts is not None:
        for idx in tau_defs.recipient_fact_indices():
            out.pop(str(idx), None)
            out.pop(f"i{idx}", None)
            out[idx] = str(int(facts.get(idx, 0)))
    return out


def sender_pass_inputs(values: dict) -> dict:
    """The overlay the SENDER pass always carries while the gate is active:
    i17 = 0, i16 = 0 ("judging an outgoing payment"), so an owner's inbound
    rules can never fire on their own outgoing payments."""
    return recipient_hold_inputs(
        values, hold=0, context=tau_defs.CONTEXT_OUTGOING
    )


def park_hold(kind: int, release_at: int, block_height: int,
              block_timestamp: int) -> tuple[int, int]:
    """(hold, context) for a park, measured against the given block clock.

    The hold is denominated in the park's own unit — seconds against the
    block timestamp for a time park, blocks against the block height for a
    height park — and saturates at 0 rather than going negative (a park
    whose release is not in the future is refused by the park shape screen
    before the gate ever sees it; this is the belt on those braces).
    """
    from consensus.retractable import KIND_HEIGHT

    if kind == KIND_HEIGHT:
        return max(0, int(release_at) - int(block_height)), \
            tau_defs.CONTEXT_INCOMING_HEIGHT_PARK
    return max(0, int(release_at) - int(block_timestamp)), \
        tau_defs.CONTEXT_INCOMING_TIME_PARK


def _stream_patterns(idx: int):
    """The comparison/mention patterns for one gated stream, compiled once:
    (literal cmp, flipped literal cmp, stream cmp, flipped stream cmp,
    mention). The cap machinery below is written against these, so the
    hold stream (i17) and the allowance stream (i28) share one
    implementation — a cap is extracted and verified by exactly the same
    rules whichever gated stream a clause caps."""
    cached = _STREAM_PATTERNS.get(idx)
    if cached is not None:
        return cached
    s = str(idx)
    patterns = (
        re.compile(
            r"\bi" + s + r"\s*\[\s*t\s*\]\s*:\s*bv\s*\[\s*64\s*\]\s*(<=|>=|<|>)\s*"
            r"\{\s*(?:#x([0-9a-fA-F]+)|#b([01]+)|(\d+))\s*\}\s*:\s*bv\s*\[\s*64\s*\]"
        ),
        re.compile(
            r"\{\s*(?:#x([0-9a-fA-F]+)|#b([01]+)|(\d+))\s*\}\s*:\s*bv\s*\[\s*64\s*\]"
            r"\s*(<=|>=|<|>)\s*\bi" + s + r"\s*\[\s*t\s*\]\s*:\s*bv\s*\[\s*64\s*\]"
        ),
        re.compile(
            r"\bi" + s + r"\s*\[\s*t\s*\]\s*:\s*bv\s*\[\s*64\s*\]\s*(<=|>=|<|>)\s*"
            r"i(\d+)\s*\[\s*t\s*\]\s*:\s*bv\s*\[\s*64\s*\]"
        ),
        re.compile(
            r"\bi(\d+)\s*\[\s*t\s*\]\s*:\s*bv\s*\[\s*64\s*\]\s*(<=|>=|<|>)\s*"
            r"i" + s + r"\s*\[\s*t\s*\]\s*:\s*bv\s*\[\s*64\s*\]"
        ),
        re.compile(
            r"\bi" + s + r"\s*\[\s*t\s*\]\s*:\s*bv\s*\[\s*64\s*\]"
        ),
    )
    _STREAM_PATTERNS[idx] = patterns
    return patterns


_STREAM_PATTERNS: dict = {}

_HOLD_CMP_RE, _HOLD_CMP_FLIPPED_RE, _HOLD_STREAM_CMP_RE, \
    _HOLD_STREAM_CMP_FLIPPED_RE, _HOLD_MENTION_RE = _stream_patterns(
        tau_defs.HOLD_STREAM_INDEX)
_CONTEXT_GUARD_RE = re.compile(
    r"\bi" + str(tau_defs.CONTEXT_STREAM_INDEX) +
    r"\s*\[\s*t\s*\]\s*:\s*bv\s*\[\s*64\s*\]\s*=\s*"
    r"\{\s*(?:#x([0-9a-fA-F]+)|#b([01]+)|(\d+))\s*\}\s*:\s*bv\s*\[\s*64\s*\]"
)

# Past this many change points in one branch the cap is reported without a
# number rather than verified point by point (each point costs an engine
# evaluation on the refusal path).
_MAX_CAP_CHANGE_POINTS = 24


def _literal_value(match, base: int) -> int:
    hex_part, bin_part, dec_part = match.group(base), match.group(base + 1), \
        match.group(base + 2)
    if hex_part is not None:
        return int(hex_part, 16)
    if bin_part is not None:
        return int(bin_part, 2)
    return int(dec_part)


def _branch_change_points(body, context: int, fed: dict = None,
                          stream: int = tau_defs.HOLD_STREAM_INDEX):
    """The values of `stream` at which the verdict for `context` can
    change, or None when this branch's cap cannot be named soundly.

    A cap is named ONLY from change points this payment fixes:

    - every mention of `stream` attributed to this branch must be a
      DIRECT comparison — against a bv[64] literal, or against another
      bv[64] stream whose value this payment fixes (resolved from `fed`,
      the input map the clause is judged with). A mention doing anything
      else (arithmetic, a comparison with i16 or the stream itself, a
      stream this payment does not fix) means the branch's threshold is
      not a fixed set of points, and no cap is named;
    - comparisons in other branches are that branch's business: a mention
      belongs to an i16 guard only when it sits inside that guard's
      parenthesised group, in the same top-level disjunct as the guard
      (``(i16 = 2 && i17 > 600)`` scopes its i17; the ``i16 = 0`` of
      ``(i16 = 0 || (... && i28 <= 2000))`` does not scope the other
      disjunct). A mention inside no guard's group applies to every
      context — that is what lets a combined clause's allowance cap,
      written after the hold guards, name its change point in the
      seconds context. A mention scoped by two different guards at once
      names no cap. The threshold verification downstream remains the
      guard against printing a wrong number either way.

    Returns the sorted, de-duplicated polarity-adjusted bounds (the same
    operator-to-cap mapping the literal extractor has always used); the
    caller verifies them against actual evaluation before printing.
    Written for the hold stream (i17) originally; the allowance stream
    (i28) runs through the identical rules.
    """
    if not body:
        return None
    from consensus.rule_offers import strip_clause_comments

    cmp_re, cmp_flipped_re, stream_cmp_re, stream_cmp_flipped_re, \
        mention_re = _stream_patterns(stream)
    scrubbed = strip_clause_comments(body)

    # Parenthesis groups, matched once: (open, close) index pairs.
    groups = []
    stack = []
    for pos, ch in enumerate(scrubbed):
        if ch == "(":
            stack.append(pos)
        elif ch == ")" and stack:
            groups.append((stack.pop(), pos))
    if stack:
        return None  # unbalanced text names no cap soundly

    def guard_scope(match):
        """The (start, end) span a guard scopes: its smallest enclosing
        parenthesis group, narrowed to the top-level disjunct of that
        group the guard itself sits in — a guard in one disjunct of an
        ``||`` says nothing about the other. None when the guard sits in
        no group at all (it then scopes nothing)."""
        enclosing = [
            (o, c) for o, c in groups if o < match.start() and match.end() <= c
        ]
        if not enclosing:
            return None
        open_pos, close_pos = min(enclosing, key=lambda g: g[1] - g[0])
        # Split the group's interior at top-level `||`.
        depth = 0
        seg_start = open_pos + 1
        pos = seg_start
        while pos < close_pos:
            ch = scrubbed[pos]
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            elif depth == 0 and scrubbed.startswith("||", pos):
                if seg_start <= match.start() < pos:
                    return seg_start, pos
                seg_start = pos + 2
                pos += 1
            pos += 1
        return seg_start, close_pos

    scopes = [
        (guard_scope(m), _literal_value(m, 1))
        for m in _CONTEXT_GUARD_RE.finditer(scrubbed)
    ]
    scopes = [(span, val) for span, val in scopes if span is not None]

    def branch_of(pos: int):
        """The one context `pos` is scoped to, None when it applies to
        every context, or -1 when two different guards scope it."""
        owners = {
            val for (start, end), val in scopes if start <= pos < end
        }
        if not owners:
            return None
        if len(owners) > 1:
            return -1
        return owners.pop()

    def in_branch(pos: int) -> bool:
        branch = branch_of(pos)
        return branch is None or branch == context

    if any(branch_of(m.start()) == -1
           for m in mention_re.finditer(scrubbed)):
        return None
    mentions = [
        m.start() for m in mention_re.finditer(scrubbed)
        if in_branch(m.start())
    ]
    if not mentions:
        return None

    points = []
    covered = []

    def note_literal(match, bound: int, op: str, flipped: bool) -> None:
        if not in_branch(match.start()):
            return
        adjust = ("<", ">=") if not flipped else (">", "<")
        points.append(bound - 1 if op in adjust else bound)
        covered.append((match.start(), match.end()))

    for m in cmp_re.finditer(scrubbed):
        note_literal(m, _literal_value(m, 2), m.group(1), flipped=False)
    for m in cmp_flipped_re.finditer(scrubbed):
        note_literal(m, _literal_value(m, 1), m.group(4), flipped=True)

    for match in stream_cmp_re.finditer(scrubbed):
        if not in_branch(match.start()):
            continue
        op, idx = match.group(1), int(match.group(2))
        if idx in (stream, tau_defs.CONTEXT_STREAM_INDEX):
            return None
        raw = (fed or {}).get(f"i{idx}")
        if raw is None or not re.fullmatch(r"\d+", str(raw).strip()):
            return None
        points.append(int(raw) - 1 if op in ("<", ">=") else int(raw))
        covered.append((match.start(), match.end()))
    for match in stream_cmp_flipped_re.finditer(scrubbed):
        if not in_branch(match.start()):
            continue
        idx, op = int(match.group(1)), match.group(2)
        if idx in (stream, tau_defs.CONTEXT_STREAM_INDEX):
            return None
        raw = (fed or {}).get(f"i{idx}")
        if raw is None or not re.fullmatch(r"\d+", str(raw).strip()):
            return None
        points.append(int(raw) - 1 if op in (">", "<") else int(raw))
        covered.append((match.start(), match.end()))

    for pos in mentions:
        if not any(start <= pos < end for start, end in covered):
            return None
    points = sorted({p for p in points if p >= 0})
    if not points or len(points) > _MAX_CAP_CHANGE_POINTS:
        return None
    return points


def _fed_values(values: dict, context: int, facts: dict = None) -> dict:
    """The bare input map the recipient's clause is judged with for this
    payment (gate overlay forced, hold irrelevant to every other stream;
    the condition facts ride along when given)."""
    return clause_inputs(recipient_hold_inputs(
        values, hold=0, context=context, facts=facts))


def extract_candidate_cap(body, context: int, values: dict = None,
                          stream: int = tau_defs.HOLD_STREAM_INDEX,
                          facts: dict = None):
    """A candidate cap for `context` on `stream`, from the branch's
    change points.

    A HINT, never a verdict: the caller verifies the candidate against the
    clause's actual evaluation before printing it (see
    `recipient_clause_blocks`). Change points are branch-aware — a
    comparison is attributed to an i16 guard only inside that guard's
    parenthesised group (same top-level disjunct); a comparison outside
    every guard group applies to all contexts — and per-branch
    restrictive (the
    minimum bound in the branch), never a global "most restrictive wins"
    over the whole clause, which would print one counterparty's cap to
    another. A comparison against another stream counts only when
    `values` (this payment's input map) fixes that stream's value; with
    `values=None` such a clause names no cap here.
    """
    fed = _fed_values(values, context, facts) if values is not None else None
    points = _branch_change_points(body, context, fed, stream=stream)
    if not points:
        return None
    return min(points)


def _threshold_verified(judge, *, cap: int, points, unit_max: int) -> bool:
    """True when `judge(value) -> blocked` is a single threshold at `cap`
    across the whole change-point set: admitted exactly at values <= cap.
    Evaluates 0, the unit maximum, and every change point and its
    successor — a holed rule (admits 0..101 and 5000..6000, refuses
    between) fails at the hole's edge and is honestly reported without a
    number, as is any rule whose verdict moves anywhere the points did
    not predict."""
    probes = {0, unit_max}
    for point in points:
        probes.add(min(point, unit_max))
        probes.add(min(point + 1, unit_max))
    for value in sorted(probes):
        if judge(value) == (value <= cap):
            return False
    return True


def _cap_verified(body, values: dict, *, cap: int, context: int,
                  points, pool: str, timeout, facts: dict = None,
                  eval_budget=None) -> bool:
    """`_threshold_verified` for the hold stream: the clause's verdict for
    THIS counterparty (the actual sender, amount, context and condition
    facts in `values`/`facts`) is a single threshold at `cap`, admitted
    exactly at holds <= cap."""
    from consensus.retractable import (
        MAX_RELEASE_WINDOW_BLOCKS,
        MAX_RELEASE_WINDOW_SECONDS,
    )

    unit_max = MAX_RELEASE_WINDOW_SECONDS \
        if context == tau_defs.CONTEXT_INCOMING_TIME_PARK \
        else MAX_RELEASE_WINDOW_BLOCKS

    def judge(hold):
        blocked, _ = clause_blocks(
            body, recipient_hold_inputs(
                values, hold=hold, context=context, facts=facts),
            pool=pool, timeout=timeout, eval_budget=eval_budget,
        )
        return blocked

    return _threshold_verified(
        judge, cap=cap, points=points, unit_max=unit_max)


def _fact_refusal(body, values: dict, *, idx: int, fact_values: dict,
                  hold: int, context: int, pool: str, timeout,
                  eval_budget=None) -> dict:
    """The receipt fields for a refusal attributed to ONE condition fact.

    The measured fact is node-computed, so it is always reported. A cap
    number is printed only for the allowance, and only when verified
    against this payer's actual evaluation by the same change-point
    machinery as the hold cap; refund and expiry refusals carry
    `cap_kind` "rule" and no cap number — the gate does not print a
    threshold it has not verified.
    """
    measured = fact_values[idx]
    if idx == tau_defs.ALLOWANCE_STREAM_INDEX:
        info = {
            "reason": "recipient_allowance_limit",
            "code": "RECIPIENT_ALLOWANCE_LIMIT",
            "allowance_30d": measured,
        }
        points = _branch_change_points(
            body, context, _fed_values(values, context, fact_values),
            stream=idx)
        candidate = min(points) if points else None

        def judge(value):
            trial = dict(fact_values)
            trial[idx] = value
            blocked, _ = clause_blocks(
                body, recipient_hold_inputs(
                    values, hold=hold, context=context, facts=trial),
                pool=pool, timeout=timeout, eval_budget=eval_budget,
            )
            return blocked

        if candidate is not None and _threshold_verified(
            judge, cap=candidate, points=points, unit_max=(1 << 64) - 1,
        ):
            info["cap_kind"] = "threshold"
            info["max_allowance_30d"] = candidate
        else:
            info["cap_kind"] = "rule"
        return info
    if idx == tau_defs.REFUND_DELAY_STREAM_INDEX:
        if measured == 0:
            timing, seconds = "never", None
        elif measured == 1:
            timing, seconds = "at_once", 0
        else:
            timing, seconds = "after_delay", measured - 1
        return {
            "reason": "recipient_refund_delay",
            "code": "RECIPIENT_REFUND_DELAY",
            "refund_delay": measured,
            "refund_timing": timing,
            "refund_delay_seconds": seconds,
            "cap_kind": "rule",
        }
    return {
        "reason": "recipient_expiry",
        "code": "RECIPIENT_EXPIRY",
        "expiry_seconds": measured,
        "cap_kind": "rule",
    }


# An allow-list literal: the sender stream compared for equality against
# a full-width bv[384] key literal, either side of the `=`.
_SENDER_LITERAL_RES = (
    re.compile(
        r"\bi3\s*\[\s*t\s*\]\s*(?::\s*bv\s*\[\s*384\s*\])?\s*=\s*"
        r"\{\s*#x([0-9a-fA-F]+)\s*\}\s*:\s*bv\s*\[\s*384\s*\]"
    ),
    re.compile(
        r"\{\s*#x([0-9a-fA-F]+)\s*\}\s*:\s*bv\s*\[\s*384\s*\]\s*=\s*"
        r"\bi3\s*\[\s*t\s*\]\s*(?::\s*bv\s*\[\s*384\s*\])?"
    ),
)

# Past this many distinct listed senders the allow-list probe stops
# rather than evaluating the clause once per literal on the refusal path.
_MAX_SENDER_LITERALS = 24


def _listed_senders(body) -> list:
    """The distinct bv[384] key literals the clause compares i3 against,
    normalised to bare 96-hex-digit keys, in first-appearance order."""
    if not body:
        return []
    from consensus.rule_offers import strip_clause_comments

    scrubbed = strip_clause_comments(body)
    found = []
    for pattern in _SENDER_LITERAL_RES:
        for match in pattern.finditer(scrubbed):
            key = _padded_key_literal(match.group(1))
            if key not in found:
                found.append(key)
    return found[:_MAX_SENDER_LITERALS]


def recipient_clause_blocks(clause_for, recipient: str, values: dict, *,
                            hold: int, context: int, pool: str,
                            timeout=_SESSION_DEFAULT,
                            facts: dict = None,
                            eval_budget: GateEvaluationBudget = None,
                            judging_budget: GateBlockJudgingBudget = None):
    """(blocked, info) for the recipient's clause on one inbound transfer.

    `values` is the transfer input map BEFORE the gate overlay; the overlay
    is forced in here. `facts` is the payment's condition-fact map
    (`condition_facts`); omitted means the payment carries no terms, so
    every fact stream feeds 0. `info` is None when the recipient has no
    inbound-capable clause (the neutral default — nothing was evaluated).
    On a block, `info` carries the receipt fields:

    - reason "recipient_sender_not_allowed" when re-judging the same
      transfer with the sender replaced by a bv[384] literal the clause
      itself lists on i3 — everything else unchanged — admits it: the
      block was caused by the sender not being listed. An unlisted
      sender whose terms also fail keeps the plain
      "recipient_policy_block" (the probe still refuses), so no code is
      ever attributed on a guess;
    - reason "recipient_max_hold" when re-judging the same transfer at
      hold 0 admits it — the block was caused by the hold alone;
    - for a hold refusal: the measured `hold` and its `unit`, plus the cap
      ONLY when verified against this payer's actual evaluation
      (`cap_kind` "threshold" with `max_hold_seconds`/`max_hold_blocks`),
      else `cap_kind` "rule" and no number;
    - when the block is caused by a condition fact (some value of that
      fact alone admits the payment, everything else unchanged):
      "recipient_allowance_limit", "recipient_refund_delay" or
      "recipient_expiry" — with the measured fact, and for the allowance
      a verified cap under the same rules as the hold — else, when the
      facts only explain the block together, "recipient_condition_block"
      with every measured fact; the same code when hold and facts only
      explain it together (hold 0 alone still refuses, zeroed facts at
      the full hold still refuse, hold 0 with zeroed facts admits),
      carrying the measured hold and unit alongside the facts.
    """
    body = clause_for(recipient, tau_defs.USER_POLICY_STREAM_INDEX)
    if not body or not clause_is_inbound_capable(body):
        return False, None
    if judging_budget is not None:
        # Past the block's judging ceiling this transfer is not judged
        # at all; the caller defers the transaction retryable. Only a
        # gated transfer spends the ceiling -- the neutral default
        # above never does.
        judging_budget.reserve()

    fact_values = {idx: 0 for idx in tau_defs.recipient_fact_indices()}
    for idx, value in (facts or {}).items():
        if idx in fact_values:
            fact_values[idx] = int(value)
    zero_facts = {idx: 0 for idx in fact_values}

    def judge(h, fv, vals=None):
        blocked, _ = clause_blocks(
            body, recipient_hold_inputs(
                values if vals is None else vals,
                hold=h, context=context, facts=fv),
            pool=pool, timeout=timeout, eval_budget=eval_budget,
        )
        return blocked

    if eval_budget is not None:
        eval_budget.spend_judging()
    judged = recipient_hold_inputs(
        values, hold=hold, context=context, facts=fact_values)
    blocked, o5 = clause_blocks(body, judged, pool=pool, timeout=timeout)
    if not blocked:
        return False, {"o5": o5}

    info = {
        "o5": o5,
        "recipient": recipient,
        "reason": "recipient_policy_block",
    }
    if context == tau_defs.CONTEXT_OUTGOING:
        return True, info
    try:

        # Was it the hold that refused, or the allow-list? Re-judge at hold 0 in
        # the same context, facts unchanged: an allow-list block refuses at
        # every hold.
        if int(hold) > 0 and not judge(0, fact_values):
            unit = "seconds" if context == tau_defs.CONTEXT_INCOMING_TIME_PARK \
                else "blocks"
            info.update({
                "reason": "recipient_max_hold",
                # The code the issues name for this refusal, carried alongside
                # the measured hold and its unit so a wallet can always print
                # the sentence ("accepts payments held for up to ...") — with
                # the cap itself present only when verified below.
                "code": "RECIPIENT_MAX_HOLD",
                "hold": int(hold),
                "unit": unit,
            })
            points = _branch_change_points(
                body, context, _fed_values(values, context, fact_values))
            candidate = min(points) if points else None
            if candidate is not None and _cap_verified(
                body, values, cap=candidate, context=context, points=points,
                pool=pool, timeout=timeout, facts=fact_values,
                eval_budget=eval_budget,
            ):
                info["cap_kind"] = "threshold"
                info["max_hold_seconds" if unit == "seconds"
                     else "max_hold_blocks"] = candidate
            else:
                info["cap_kind"] = "rule"
            return True, info

        # Was it a condition fact? A fact caused the block when SOME value of
        # that fact alone admits the payment with everything else unchanged.
        # The probes are 0, 1, the unit maximum, and the branch's change
        # points for that stream and their successors. Zero is probed but
        # not privileged: a clause may refuse a fact's zero value (a
        # recipient who requires refundability refuses "never"), so
        # attribution is the existence of an admitting value, never the
        # assumption that zeroing must admit.
        for idx in tau_defs.recipient_fact_indices():
            points = _branch_change_points(
                body, context, _fed_values(values, context, fact_values),
                stream=idx) or []
            unit_max = (1 << 64) - 1
            probes = {0, 1, unit_max}
            for point in points:
                probes.add(min(point, unit_max))
                probes.add(min(point + 1, unit_max))
            for probe in sorted(probes):
                if probe == fact_values[idx]:
                    continue
                trial = dict(fact_values)
                trial[idx] = probe
                if not judge(int(hold), trial):
                    info.update(_fact_refusal(
                        body, values, idx=idx, fact_values=fact_values,
                        hold=int(hold), context=context, pool=pool,
                        timeout=timeout, eval_budget=eval_budget,
                    ))
                    return True, info

        # No single fact explains it: the facts together may (zeroing every
        # fact admits, zeroing any one does not).
        if any(fact_values.values()) and not judge(int(hold), zero_facts):
            info.update({
                "reason": "recipient_condition_block",
                "code": "RECIPIENT_CONDITION_BLOCK",
                "allowance_30d": fact_values[tau_defs.ALLOWANCE_STREAM_INDEX],
                "refund_delay": fact_values[tau_defs.REFUND_DELAY_STREAM_INDEX],
                "expiry_seconds": fact_values[tau_defs.EXPIRY_STREAM_INDEX],
                "cap_kind": "rule",
            })
            return True, info

        # Hold and facts together may: hold 0 with the facts unchanged
        # refused above, zeroed facts at the full hold refused just above,
        # and neither alone admits — if hold 0 with zeroed facts admits,
        # the two causes are proven jointly and reported together.
        if int(hold) > 0 and any(fact_values.values()) \
                and not judge(0, zero_facts):
            info.update({
                "reason": "recipient_condition_block",
                "code": "RECIPIENT_CONDITION_BLOCK",
                "hold": int(hold),
                "unit": "seconds"
                        if context == tau_defs.CONTEXT_INCOMING_TIME_PARK
                        else "blocks",
                "allowance_30d": fact_values[tau_defs.ALLOWANCE_STREAM_INDEX],
                "refund_delay": fact_values[tau_defs.REFUND_DELAY_STREAM_INDEX],
                "expiry_seconds": fact_values[tau_defs.EXPIRY_STREAM_INDEX],
                "cap_kind": "rule",
            })
            return True, info

        # Was it the allow-list? Replace the sender with a literal the
        # clause itself lists on i3, everything else — hold, context,
        # facts, amount — exactly as judged: if that admits, the sender
        # not being listed caused the block. If every listed literal still
        # refuses (bad terms, an amount floor, anything else), no code is
        # attributed.
        for listed in _listed_senders(body):
            trial = dict(values or {})
            for alias in (3, "3", "i3"):
                trial.pop(alias, None)
            trial[3] = "{ #x" + listed + " }:bv[384]"
            if not judge(int(hold), fact_values, vals=trial):
                sender = None
                for alias in (3, "3", "i3"):
                    raw = (values or {}).get(alias)
                    if raw is not None:
                        match = re.search(r"#x([0-9a-fA-F]+)", str(raw))
                        sender = _padded_key_literal(
                            match.group(1)) if match else str(raw)
                        break
                info.update({
                    "reason": "recipient_sender_not_allowed",
                    "code": "RECIPIENT_SENDER_NOT_ALLOWED",
                    "sender": sender,
                })
                return True, info

        return True, info

    except _GateCeilingReached:
        # The judging evaluation already refused this payment; only the
        # reason attribution ran out of evaluations. Plain block, labelled,
        # never a guessed code and never a changed verdict.
        info["attribution"] = "evaluation_ceiling"
        return True, info

# A guarded unit scopes on its owner by comparing i12 against the owner's
# key as a full-width literal: `i12[t] = { #xKEY }:bv[384]` (the stream
# reference may itself carry a `:bv[N]` annotation). Matching that literal
# inside a unit's GUARD — never a raw substring of the spec — is what makes
# the recipient pass judge only recipients who actually have a unit.
_UNIT_SCOPE_RE = re.compile(
    r"\bi12\s*\[\s*t\s*\]\s*(?::\s*bv\s*\[\s*\d+\s*\])?\s*=\s*"
    r"\{\s*#x([0-9a-fA-F]+)\s*\}\s*:\s*bv\s*\[\s*384\s*\]"
)
_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)


def _padded_key_literal(literal: str) -> str:
    """A spec key literal normalised to the bare, lower-case, 96-hex-digit
    public key the rest of the node compares against. Spec text may carry
    a key in any zero-padded width and either case; a direct string
    compare would then miss its own unit."""
    return (literal or "").strip().lower().rjust(96, "0")[-96:]


def spec_mentions_account(spec_text, pubkey: str) -> bool:
    """Pre-screen for the guarded-mode recipient pass: True only when the
    spec carries a unit whose guard binds i12 to this account's key
    literal — i.e. the account actually has a guarded unit to enforce.

    Units are the top-level `always` statements, comments scrubbed first;
    the binding must sit in the unit's guard (the text before the unit's
    first `?`). A key that appears only in a comment, or only inside
    another unit's body, is not a scope and must not make the pass step
    for a recipient with no unit of her own: whatever the accumulated spec
    resolves to under i12 = recipient would otherwise become her verdict,
    delivered by somebody else's unit. (This is the fix pattern PR #133
    published against PR #126's identical substring prescreen, ported to
    this module; the shapes are pinned in
    tests/test_recipient_guarded_prescreen.py.)"""
    if not spec_text or not pubkey:
        return False
    from consensus.rule_offers import strip_clause_comments

    target = _padded_key_literal(str(pubkey))
    scrubbed = _BLOCK_COMMENT_RE.sub(
        " ", strip_clause_comments(str(spec_text)))
    for chunk in scrubbed.split("always"):
        guard = chunk.partition("?")[0]
        for match in _UNIT_SCOPE_RE.finditer(guard):
            if _padded_key_literal(match.group(1)) == target:
                return True
    return False


def guarded_pass_inputs(values: dict, recipient: str, *, hold: int,
                        context: int, facts: dict = None) -> dict:
    """Input map for the guarded-mode recipient pass: the transfer map with
    i12 set to the RECIPIENT (the 'acting-as / policy owner' reading), plus
    the gate overlay. i3 stays the sender — the counterparty the recipient's
    guard matches on."""
    out = recipient_hold_inputs(values, hold=hold, context=context,
                                facts=facts)
    out[12] = "{ #x" + str(recipient) + " }:bv[384]"
    return out
