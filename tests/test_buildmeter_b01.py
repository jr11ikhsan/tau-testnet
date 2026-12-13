"""B01 build meter: meter the build (normalisation) path, not only steps.

Design-first prototype in this test file only, extending the posted
actual-work meter lane (lane-meter-b01-20261213 @7572149) on main
569b09d. Nothing here is node code and nothing is claimed to run on
main today.

The seam this answers: the previous meter ticks clause nodes visited
while evaluating -- step cost. Build cost (synthesis/normalisation)
happens before the first evaluation tick, is not bounded by any static
schedule on the admissible set as screened, and at block scale can
force minutes of validator work inside one interval. It needs ticks
where the normalisation work actually happens, with the same
abort-and-discard semantics, or a restricted fragment whose
normalisation cost is bounded by construction.

Honest boundary, stated up front: in this repo the engine build is one
opaque native call -- tau_native.TauInterface._build_interpreter_from_spec
calls tau.get_interpreter(prepared), and compile_revisions_isolated
calls get_interpreter(seed) then step(interpreter, i0=revision). The
binding as used here exposes no tick, budget or callback parameter, so
synthesis/normalisation inside that call cannot be ticked from Python.
What exists instead is a wall-clock subprocess timeout for admission
compile (SIGKILL; machine-relative, not a consensus bound) and engine
profile option caps (tau_engine_profile.MANIFEST, e.g.
compile-build-timeout 3600, bv-solve-timeout 60 -- option/wall caps, not
per-block debited consensus ticks). screen_shared_rule_budget is a
static nodes/depth/bytes/width screen, exactly the class of bound that
does not bind build work. Engine-side ticks therefore need a tau-lang
binding change -- ticks inside synthesis/normalisation with abort --
which is a maintainer decision. This lane does not claim them.

What this lane does prove, with its own numbers and no rival design,
text or tests copied:

(a) A meter on a prototype build path that really runs normalisation:
    negation-normal-form rewriting, DNF distribution (cross products
    actually constructed, contradictions actually checked, dedup
    actually inserted) and canonical term ordering, ticking every unit
    of that work as it is performed -- not a static feature count and
    not the sender's declaration. One combined build+eval ceiling per
    block, debited during build and during evaluation alike.
    Deterministic abort mid-build or mid-eval discards all staged
    state (built form and staged payment alike), zero partial publish,
    ticks already spent stay debited and are stated. A text proven to
    exceed the whole ceiling in build is labelled and every retry --
    same id or a fresh id with the same digest -- is refused at zero
    meter before it can burn a ceiling again.
(b) Restricted fragments bounded by construction, measured: DNF-shaped
    texts (no distribution needed) build+eval within a linear bound in
    node count, and choice-capped texts (at most 6 binary choice
    points under conjunction) build within an exact small bound --
    while one binary choice point more per level doubles the term
    count outside the fragment. Fragment coverage/usefulness for the
    real language is a maintainer decision, not claimed here.

Ordering is oldest first, then a parent-hash tiebreak -- never the
declared cost, so lying small buys no rank and fresh churn cannot
starve a deferred honest item.

Queue stability is measured, not assumed: at or below the served
arrival rate the backlog drains and stays bounded; above it the
backlog grows linearly no matter the ceiling -- no ceiling creates
capacity -- so an explicit admission bound labels excess arrivals
QUEUE_FULL at zero meter and caps pending by construction, instead of
deferring without bound. Mid-build abort likewise bounds the work
wasted on one expensive text by the ceiling, not by its full build.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

_CAPSYS = None


@pytest.fixture(autouse=True)
def _bind_capsys(capsys):
    global _CAPSYS
    _CAPSYS = capsys
    yield
    _CAPSYS = None


def emit(msg):
    if _CAPSYS is not None:
        with _CAPSYS.disabled():
            print(msg, flush=True)
    else:
        print(msg, flush=True)


CEILING = 8_000          # combined build+eval meter units per block
PAY = 7                  # staged payment amount per published payload


def _hash(obj) -> str:
    blob = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(blob).hexdigest()


def tiebreak(parent_hash: str, item_id: str, period: int) -> str:
    return hashlib.sha256(
        f"{parent_hash}|{item_id}|{period}".encode()).hexdigest()


def payload_hash(payload) -> str:
    """Iterative digest binding an id to exactly one payload."""
    h = hashlib.sha256()
    stack = [payload]
    while stack:
        node = stack.pop()
        if isinstance(node, tuple):
            h.update(b"(")
            stack.extend(reversed(node))
        else:
            h.update(repr(node).encode())
            h.update(b";")
    return h.hexdigest()


# ------------------------------------------------------------------ meter
class MeterAbort(Exception):
    """Ceiling spent mid-build or mid-eval: abort, discard staged state."""


class InvalidPayload(Exception):
    """Payload is malformed/hostile: abort, discard staged state."""


class Meter:
    """Checked meter: the tick that would pass the ceiling raises before
    incrementing, so `used` never exceeds the ceiling and never wraps.
    Build ticks and eval ticks debit the same meter."""

    def __init__(self, ceiling=CEILING):
        self.ceiling = ceiling
        self.used = 0
        self.build_used = 0
        self.eval_used = 0
        self.phase = "build"

    @property
    def remaining(self):
        return self.ceiling - self.used

    def tick(self, n=1):
        if n < 0 or self.used + n > self.ceiling:
            raise MeterAbort
        self.used += n
        if self.phase == "build":
            self.build_used += n
        else:
            self.eval_used += n


# ------------------------------------------------------- build: normalise
# Formula forms: ("var", name), ("const", bool), ("not", f),
# ("and", (f, ...)), ("or", (f, ...)). Build = NNF rewriting, then DNF
# distribution, then canonical (deduped, sorted) term list. Every tick
# below is charged inside the loop that performs that unit of work.

def _nnf(formula, meter: Meter):
    """Push negations to literals, iteratively (hostile depth cannot
    crash the stack). Ticks once per node actually visited."""
    out = []                       # stack of built NNF nodes
    stack = [(formula, False, False)]
    while stack:
        node, neg, visited = stack.pop()
        if not visited:
            meter.tick()           # visit this node in the rewrite
            if not isinstance(node, tuple) or not node:
                raise InvalidPayload
            kind = node[0]
            if kind == "var":
                out.append(("lit", node[1], not neg))
            elif kind == "const":
                out.append(("const", bool(node[1]) != neg))
            elif kind == "not":
                stack.append((node[1], not neg, False))
            elif kind in ("and", "or"):
                if neg:            # De Morgan: flip the connective
                    kind = "or" if kind == "and" else "and"
                stack.append(((kind, node[1]), False, True))
                for child in reversed(node[1]):
                    stack.append((child, neg, False))
            else:
                raise InvalidPayload
        else:
            kind, children = node
            built = out[len(out) - len(children):]
            del out[len(out) - len(children):]
            out.append((kind, tuple(built)))
    return out[0]


def _dnf(nnf, meter: Meter):
    """Distribute conjunction over disjunction, iteratively. Ticks once
    per node processed and once per cross-product pair actually
    examined (merge + contradiction check + dedup insert). Returns the
    canonical term list: deduped and sorted, one tick per term."""
    results = []                   # stack of DNF term lists
    stack = [(nnf, False)]
    while stack:
        node, visited = stack.pop()
        if not visited:
            kind = node[0]
            if kind == "lit":
                meter.tick()
                results.append([frozenset({(node[1], node[2])})])
            elif kind == "const":
                meter.tick()
                results.append([frozenset()] if node[1] else [])
            elif kind in ("and", "or"):
                stack.append((node, True))
                for child in reversed(node[1]):
                    stack.append((child, False))
            else:                  # pragma: no cover - NNF output only
                raise InvalidPayload
        else:
            kind, children = node
            meter.tick()           # combine this node's children
            child_dnfs = results[len(results) - len(children):]
            del results[len(results) - len(children):]
            if kind == "or":
                merged = []
                for dnf in child_dnfs:
                    merged.extend(dnf)
                results.append(merged)
            else:
                acc = [frozenset()]
                for dnf in child_dnfs:
                    nxt = []
                    seen = set()
                    for left in acc:
                        for right in dnf:
                            meter.tick()   # one pair actually examined
                            if any((name, not pol) in right
                                   for name, pol in left):
                                continue   # contradictory term, dropped
                            term = left | right
                            if term not in seen:
                                seen.add(term)
                                nxt.append(term)
                    acc = nxt
                    if not acc:
                        break
                results.append(acc)
    terms = results[0]
    canonical = sorted(set(terms),
                       key=lambda t: (len(t), sorted(t)))
    for _ in canonical:
        meter.tick()               # canonicalise one surviving term
    return canonical


def build(formula, meter: Meter):
    """The prototype build path: real normalisation, metered as it runs.
    On abort the partially built form is simply discarded by the caller;
    nothing staged is published."""
    meter.phase = "build"
    return _dnf(_nnf(formula, meter), meter)


def evaluate(terms, assignment: dict, meter: Meter) -> bool:
    """Step the built form: tick per literal actually examined,
    short-circuiting a falsified term and stopping at the first
    satisfied term."""
    meter.phase = "eval"
    for term in terms:
        satisfied = True
        for name, pol in sorted(term):
            meter.tick()
            if bool(assignment.get(name, False)) != pol:
                satisfied = False
                break
        if satisfied:
            return True
    return False


# ------------------------------------------------------------- fragments
def static_nodes(formula) -> int:
    """Static feature count of the kind a screen can see (iterative)."""
    n = 0
    stack = [formula]
    while stack:
        node = stack.pop()
        n += 1
        if isinstance(node, tuple) and node:
            if node[0] == "not":
                stack.append(node[1])
            elif node[0] in ("and", "or"):
                stack.extend(node[1])
    return n


def is_dnf_shaped(formula) -> bool:
    """Fragment F1: already DNF-shaped -- an or of ands of literals
    (negation only on variables), so build needs no distribution."""
    def is_lit(f):
        return (isinstance(f, tuple) and bool(f) and
                (f[0] in ("var", "const") or
                 (f[0] == "not" and isinstance(f[1], tuple)
                  and f[1] and f[1][0] == "var")))
    def is_term(f):
        if is_lit(f):
            return True
        return (isinstance(f, tuple) and bool(f) and f[0] == "and"
                and all(is_lit(c) for c in f[1]))
    if is_term(formula):
        return True
    return (isinstance(formula, tuple) and bool(formula)
            and formula[0] == "or" and all(is_term(c) for c in formula[1]))


def choice_points(formula) -> int:
    """Fragment F2 screen: binary `or` nodes under an `and` ancestor --
    the distribution choice points. Each at most doubles the term
    count, so capping them caps build by construction."""
    count = 0
    stack = [(formula, False)]
    while stack:
        node, under_and = stack.pop()
        if not isinstance(node, tuple) or not node:
            continue
        if node[0] == "or" and under_and and len(node[1]) == 2:
            count += 1
        if node[0] == "not":
            stack.append((node[1], under_and))
        elif node[0] in ("and", "or"):
            for child in node[1]:
                stack.append((child, under_and or node[0] == "and"))
    return count


# ------------------------------------------------------------ generators
def flat_or(n_vars, prefix="v"):
    """Or of n distinct variables: build 3n+2 ticks, eval up to n."""
    return ("or", tuple(("var", f"{prefix}{i}") for i in range(n_vars)))


def choice_and(k, prefix="c"):
    """And of k binary ors over fresh variables: static nodes 3k+1,
    DNF terms 2^k. The admissible-looking build-expensive shape."""
    return ("and", tuple(
        ("or", (("var", f"{prefix}{i}a"), ("var", f"{prefix}{i}b")))
        for i in range(k)))


def make_item(formula, account="payee", amount=PAY, assignment=()):
    return (formula, account, amount, tuple(sorted(assignment)))


def flat_item(n_vars, true_at=None, prefix="v", amount=PAY):
    """Flat-or item; assignment makes variable `true_at` (1-based in
    canonical term order) the first satisfied term, so eval ticks
    exactly true_at (default: the last term)."""
    if true_at is None:
        true_at = n_vars
    # Canonical order sorts single-literal terms by variable name; use
    # zero-padded names so name order is numeric order.
    formula = ("or", tuple(("var", f"{prefix}{i:05d}")
                           for i in range(n_vars)))
    assignment = ((f"{prefix}{true_at - 1:05d}", True),)
    return make_item(formula, amount=amount, assignment=assignment)


# ------------------------------------------------------------------ queue
class BuildMeterQueue:
    """Metered admission where build and eval debit one ceiling.

    `declared` is recorded but never consulted. Build and evaluation run
    against staged state only; abort (ceiling or invalid) discards the
    built form and the staged payment, so published state is never
    partial. Ticks spent before an abort stay debited. A digest proven
    to exceed the whole ceiling is labelled forever and refused at zero
    meter on any retry, under any id."""

    def __init__(self, ceiling=CEILING, max_pending=None):
        self.ceiling = ceiling
        # Optional admission bound: pending never exceeds this, excess
        # arrivals are labelled QUEUE_FULL at submit (zero meter)
        # instead of deferring without bound. No ceiling creates
        # capacity; above the served rate the honest choices are
        # explicit rejection or unbounded backlog, and this makes the
        # choice visible and bounded.
        self.max_pending = max_pending
        self.pending = {}
        self.published = {}
        self.rejected = {}
        self.proven_over = {}      # digest -> label
        self.balances = {}
        self.total_meter = 0
        self.total_build = 0
        self.total_eval = 0

    def submit(self, item_id, owner, declared, payload):
        digest = payload_hash(payload)
        for book in (self.pending, self.published, self.rejected):
            if item_id in book:
                known = book[item_id]
                known_digest = (known["digest"] if isinstance(known, dict)
                                else known[1])
                if known_digest != digest:
                    return "ID_PAYLOAD_MISMATCH"
                if book is self.rejected:
                    return known[0]        # same label, zero meter
                return "DUPLICATE"
        if (self.max_pending is not None
                and len(self.pending) >= self.max_pending):
            return "QUEUE_FULL"
        if digest in self.proven_over:
            # Proven over in an earlier block: labelled before it can
            # burn another ceiling, zero meter.
            self.rejected[item_id] = (self.proven_over[digest], digest)
            return self.proven_over[digest]
        self.pending[item_id] = {
            "owner": owner, "declared": declared, "payload": payload,
            "digest": digest, "age": 0,
        }
        return "QUEUED"

    def state_hash(self):
        return _hash({"published": self.published,
                      "balances": self.balances,
                      "pending": sorted(self.pending),
                      "rejected": sorted(self.rejected)})

    def process_block(self, parent_hash, period=0, pre_used=0):
        meter = Meter(self.ceiling)
        if pre_used:
            meter.tick(pre_used)
        order = sorted(
            self.pending,
            key=lambda bid: (-self.pending[bid]["age"],
                             tiebreak(parent_hash, bid, period)))
        detail = {}
        for bid in order:
            item = self.pending[bid]
            if item["digest"] in self.proven_over:
                # Proven over by an identical text earlier: label at
                # zero meter before it can burn any ceiling.
                label = self.proven_over[item["digest"]]
                self.rejected[bid] = (label, item["digest"])
                del self.pending[bid]
                detail[bid] = {"verdict": label, "build": 0,
                               "eval": 0, "phase": None}
                continue
            if meter.remaining == 0:
                detail[bid] = {"verdict": "DEFERRED_RETRYABLE",
                               "build": 0, "eval": 0, "phase": None}
                item["age"] += 1
                continue
            formula, account, amount, assignment = item["payload"]
            staged = dict(self.balances)
            start_build, start_eval = meter.build_used, meter.eval_used
            started_full = meter.used == 0
            try:
                terms = build(formula, meter)
                satisfied = evaluate(terms, dict(assignment), meter)
                if satisfied:
                    if not isinstance(amount, int) or amount <= 0:
                        raise InvalidPayload
                    staged[account] = staged.get(account, 0) + amount
            except MeterAbort:
                phase = meter.phase
                # Staged built form and payment discarded: zero partial
                # publish. Ticks already spent stay debited.
                if started_full:
                    # Started with a full block and still unfinished:
                    # build+eval provably exceeds the ceiling.
                    label = ("EXCEEDS_BUILD_CEILING" if phase == "build"
                             else "EXCEEDS_CEILING")
                    self.proven_over[item["digest"]] = label
                    self.rejected[bid] = (label, item["digest"])
                    del self.pending[bid]
                    verdict = label
                else:
                    item["age"] += 1
                    verdict = "DEFERRED_RETRYABLE"
                detail[bid] = {
                    "verdict": verdict,
                    "build": meter.build_used - start_build,
                    "eval": meter.eval_used - start_eval,
                    "phase": phase}
                continue
            except InvalidPayload:
                self.rejected[bid] = ("INVALID_PAYLOAD", item["digest"])
                del self.pending[bid]
                detail[bid] = {
                    "verdict": "INVALID_PAYLOAD",
                    "build": meter.build_used - start_build,
                    "eval": meter.eval_used - start_eval,
                    "phase": meter.phase}
                continue
            self.balances = staged       # publish only on completion
            self.published[bid] = (item["owner"], item["digest"])
            del self.pending[bid]
            detail[bid] = {
                "verdict": "PUBLISHED",
                "build": meter.build_used - start_build,
                "eval": meter.eval_used - start_eval,
                "phase": None}
        self.total_meter += meter.used
        self.total_build += meter.build_used
        self.total_eval += meter.eval_used
        return {"detail": detail, "meter_used": meter.used,
                "build_used": meter.build_used,
                "eval_used": meter.eval_used}


def _counts(detail):
    out = {}
    for d in detail.values():
        out[d["verdict"]] = out.get(d["verdict"], 0) + 1
    return out


def _measure(formula, assignment=(), ceiling=10 ** 9):
    meter = Meter(ceiling)
    terms = build(formula, meter)
    satisfied = evaluate(terms, dict(assignment), meter)
    return meter, terms, satisfied


# ------------------------------------------- 0. engine path is opaque
def test_engine_build_path_has_no_tick_surface_in_this_repo():
    """Pin the honest boundary in-repo: the build is one opaque native
    call, the only compile bound is a wall-clock subprocess timeout,
    and the shared-rule screen is static. If a tick surface lands in
    the binding, this test should be revisited -- that is the point."""
    root = Path(__file__).resolve().parent.parent
    native = (root / "tau_native.py").read_text()
    assert "self.tau.get_interpreter, prepared" in native
    assert "tau_module.get_interpreter(seed_spec)" in native
    assert "SIGKILL" in native          # wall-clock kill, not ticks
    profile = (root / "tau_engine_profile.py").read_text()
    assert '"compile-build-timeout": "3600"' in profile
    assert '"bv-solve-timeout": "60"' in profile
    admission = (root / "consensus" / "admission.py").read_text()
    assert "def screen_shared_rule_budget" in admission
    emit("engine build in this repo: get_interpreter(prepared) / "
         "get_interpreter(seed)+step(i0) opaque native calls, no tick/"
         "budget/callback parameter in the binding as used; admission "
         "compile bound is a wall-clock SIGKILL timeout; profile caps "
         "compile-build-timeout=3600 bv-solve-timeout=60 are option/"
         "wall caps; screen_shared_rule_budget is static nodes/depth/"
         "bytes/width -- engine-side ticks need a tau-lang binding "
         "change (maintainer decision), not claimed here")


# --------------------------------- 1. static screen cannot bind build
def test_static_features_do_not_bind_build_work():
    """Same static neighbourhood, orders-of-magnitude build work: the
    distribution actually performed is what the meter ticks."""
    rows = []
    for k in (6, 8, 9, 10, 13):
        formula = choice_and(k)
        meter, terms, _ = _measure(formula)
        # Exact build arithmetic of the work performed: NNF nodes +
        # DNF nodes (2*(3k+1)), cross-product pairs (2^(k+1)-2),
        # canonical terms (2^k).
        expected_build = 2 * (3 * k + 1) + (2 ** (k + 1) - 2) + 2 ** k
        assert static_nodes(formula) == 3 * k + 1
        assert len(terms) == 2 ** k
        assert meter.build_used == expected_build
        rows.append((k, static_nodes(formula), len(terms),
                     meter.build_used))
    # A flat text with MORE static nodes builds for far less.
    flat_meter, flat_terms, _ = _measure(flat_or(64))
    assert static_nodes(flat_or(64)) == 65
    assert flat_meter.build_used == 3 * 64 + 2
    assert rows[-1][3] > 100 * flat_meter.build_used
    emit("build work vs static nodes: " + "; ".join(
        f"k={k} nodes={n} terms={t} build_ticks={b}"
        for k, n, t, b in rows)
        + f"; flat or nodes=65 terms=64 build_ticks="
          f"{flat_meter.build_used} -- a nodes/depth/bytes screen "
          f"admits the k=13 text (40 nodes) whose build ticks "
          f"{rows[-1][3]}, {rows[-1][3] // flat_meter.build_used}x the "
          f"65-node flat text; only ticks inside normalisation bind it")


# ------------------------------ 2. synchronised build-heavy, flat block
def test_synchronised_build_heavy_flat():
    """Declared 1, actual build+eval 998: synchronised 18/100/1000
    texts cost a flat ceiling in the first block, not a linear total.
    The one item whose build starts into the remaining 16 ticks aborts
    mid-build, staged form discarded, waste stated; the rest defer at
    zero ticks."""
    item = flat_item(249)          # build 749 + eval 249 = 998
    meter, _, satisfied = _measure(item[0], item[3])
    assert satisfied and meter.build_used == 749
    assert meter.eval_used == 249 and meter.used == 998
    for n, drain_blocks in ((18, 3), (100, 13), (1000, 125)):
        q = BuildMeterQueue()
        for i in range(n):
            assert q.submit(f"b{i}", "owner", 1, item) == "QUEUED"
        first = q.process_block("parent-a", period=0)
        counts = _counts(first["detail"])
        assert first["meter_used"] == CEILING
        assert counts == {"PUBLISHED": 8, "DEFERRED_RETRYABLE": n - 8}
        aborted = [d for d in first["detail"].values()
                   if d["verdict"] == "DEFERRED_RETRYABLE"
                   and d["build"] + d["eval"] > 0]
        assert len(aborted) == 1
        assert aborted[0]["build"] == 16 and aborted[0]["phase"] == "build"
        untouched = [d for d in first["detail"].values()
                     if d["verdict"] == "DEFERRED_RETRYABLE"
                     and d["build"] + d["eval"] == 0]
        assert len(untouched) == n - 9
        assert q.balances == {"payee": 8 * PAY}
        blocks = 1
        while q.pending:
            r = q.process_block("parent-a", period=blocks)
            assert r["meter_used"] <= CEILING
            blocks += 1
        assert blocks == drain_blocks
        assert len(q.published) == n
        assert q.balances == {"payee": n * PAY}
        # Total = completed work + stated abort waste (16 per
        # non-final block); per-block total never exceeds the ceiling.
        assert q.total_meter == n * 998 + 16 * (blocks - 1)
        emit(f"sync n={n} declared=1 actual build749+eval249=998: "
             f"first block meter={first['meter_used']} published=8 "
             f"mid-build abort waste=16 deferred-untouched={n - 9} "
             f"(unbounded would meter {n * 998}), drain {blocks} "
             f"blocks, total meter {q.total_meter} "
             f"(= {n}*998 + 16*{blocks - 1} abort waste)")


def test_declaration_ignored_and_build_eval_split():
    """Declared 0/negative/huge changes nothing in either direction;
    build-heavy/eval-light and build-light/eval-heavy debit the same
    combined ceiling with the split reported."""
    item = flat_item(249)
    outcomes = []
    for declared_of in (lambda i: 1,
                        lambda i: [0, -5, 10 ** 18, 2 ** 64 - 1][i % 4],
                        lambda i: 999_999):
        q = BuildMeterQueue()
        for i in range(18):
            q.submit(f"b{i}", "owner", declared_of(i), item)
        r = q.process_block("parent-a", period=0)
        outcomes.append((r["detail"], r["meter_used"],
                         dict(q.balances), q.state_hash()))
    assert outcomes[0] == outcomes[1] == outcomes[2]

    # Build-heavy: k=9 choice text, build 1590, eval 9 (first term).
    formula = choice_and(9)
    assignment = tuple((f"c{i}a", True) for i in range(9))
    q = BuildMeterQueue()
    q.submit("heavy-build", "owner", 1,
             make_item(formula, assignment=assignment))
    q.submit("heavy-eval", "owner", 10 ** 18, flat_item(249))
    r = q.process_block("parent-a", period=0)
    assert r["detail"]["heavy-build"] == {
        "verdict": "PUBLISHED", "build": 1590, "eval": 9, "phase": None}
    assert r["detail"]["heavy-eval"]["build"] == 749
    assert r["detail"]["heavy-eval"]["eval"] == 249
    assert r["meter_used"] == 1599 + 998
    assert r["build_used"] == 1590 + 749
    assert r["eval_used"] == 9 + 249
    emit("declared 0/-5/1e18/2^64-1/999999: identical verdicts/meter/"
         "balances/state; build-heavy k=9 (28 static nodes) publishes "
         "build=1590 eval=9, eval-heavy flat publishes build=749 "
         "eval=249, one combined ceiling debits both phases "
         f"(block build={r['build_used']} eval={r['eval_used']})")


# --------------------------- 3. exact ceiling, mid-build/eval aborts
def test_exact_odd_and_mid_build_abort():
    # Odd combined costs landing exactly on the ceiling:
    # 3333 + 3333 + 1334 = 8000, next item deferred at zero ticks.
    q = BuildMeterQueue()
    q.submit("o1", "owner", 1, flat_item(1000, true_at=331, prefix="a"))
    q.submit("o2", "owner", 1, flat_item(1000, true_at=331, prefix="b"))
    q.submit("o3", "owner", 1, flat_item(400, true_at=132, prefix="d"))
    r = q.process_block("parent-a", period=0, pre_used=CEILING)
    assert _counts(r["detail"]) == {"DEFERRED_RETRYABLE": 3}
    q.submit("one", "owner", 1, flat_item(1, prefix="z"))
    r = q.process_block("parent-a", period=1)
    assert r["meter_used"] == CEILING
    assert _counts(r["detail"]) == {"PUBLISHED": 3,
                                    "DEFERRED_RETRYABLE": 1}
    assert r["detail"]["one"]["build"] == 0
    assert q.balances == {"payee": 3 * PAY}
    r = q.process_block("parent-a", period=2)
    assert r["detail"]["one"]["verdict"] == "PUBLISHED"
    assert r["meter_used"] == 6        # build 5 + eval 1

    # Mid-build abort: with 6002 ticks pre-spent by other consensus
    # work, a k=11 text (build 6210) starts into the remaining 1998
    # ticks and aborts inside distribution; staged form discarded,
    # balance untouched, retry next block publishes. Waste stated.
    assignment = tuple((f"c{i}a", True) for i in range(11))
    q = BuildMeterQueue()
    q.submit("choice11", "owner", 1,
             make_item(choice_and(11), amount=13,
                       assignment=assignment))
    r = q.process_block("parent-a", period=0, pre_used=6002)
    d = r["detail"]["choice11"]
    assert d == {"verdict": "DEFERRED_RETRYABLE", "build": 1998,
                 "eval": 0, "phase": "build"}
    assert r["meter_used"] == CEILING
    assert q.balances == {}            # staged form discarded
    r = q.process_block("parent-a", period=1)
    d = r["detail"]["choice11"]
    assert d == {"verdict": "PUBLISHED", "build": 6210, "eval": 11,
                 "phase": None}
    assert q.balances == {"payee": 13}

    # Mid-eval abort after a completed build: build 1802 completes,
    # eval aborts 196 ticks in, staged payment discarded, retry
    # rebuilds and publishes (built form is not cached across abort).
    q = BuildMeterQueue()
    q.submit("evalheavy", "owner", 1, flat_item(600, amount=17))
    r = q.process_block("parent-a", period=0, pre_used=6002)
    d = r["detail"]["evalheavy"]
    assert d == {"verdict": "DEFERRED_RETRYABLE", "build": 1802,
                 "eval": 196, "phase": "eval"}
    assert q.balances == {}
    r = q.process_block("parent-a", period=1)
    assert r["detail"]["evalheavy"]["verdict"] == "PUBLISHED"
    assert r["meter_used"] == 2402
    assert q.balances == {"payee": 17}
    emit("odd 3333+3333+1334=8000 exact combined build+eval, next "
         "item deferred 0 ticks; mid-build abort: k=11 build=6210 "
         "started into 1998 remaining, aborted in distribution, "
         "staged form discarded balance empty, retry publishes "
         "build6210+eval11 (waste 1998 stated); mid-eval abort: "
         "build1802 completed + eval196 then abort, staged pay "
         "discarded, retry rebuilds and publishes 2402")


# -------------------------------------- 4. proven-over build, zero retry
def test_proven_over_build_retry_zero():
    """k=11 publishes inside the ceiling; k=12 (37 static nodes,
    declared 1) aborts at exactly the ceiling inside build, is
    labelled EXCEEDS_BUILD_CEILING, and every retry -- same id, fresh
    id same digest, resubmission after other work -- costs zero meter
    instead of burning a ceiling each time."""
    assignment11 = tuple((f"c{i}a", True) for i in range(11))
    q = BuildMeterQueue()
    q.submit("k11", "owner", 1,
             make_item(choice_and(11), assignment=assignment11))
    r = q.process_block("parent-a", period=0)
    assert r["detail"]["k11"]["verdict"] == "PUBLISHED"
    assert r["meter_used"] == 6221
    assert q.submit("k11", "owner", 1,
                    make_item(choice_and(11),
                              assignment=assignment11)) == "DUPLICATE"

    assignment12 = tuple((f"c{i}a", True) for i in range(12))
    over = make_item(choice_and(12), assignment=assignment12)
    q = BuildMeterQueue()
    q.submit("k12", "owner", 1, over)
    r = q.process_block("parent-a", period=0)
    d = r["detail"]["k12"]
    assert d == {"verdict": "EXCEEDS_BUILD_CEILING", "build": CEILING,
                 "eval": 0, "phase": "build"}
    assert q.balances == {}
    # Retry same id: same label, zero meter, no block ceiling burned.
    assert q.submit("k12", "owner", 1, over) == "EXCEEDS_BUILD_CEILING"
    r = q.process_block("parent-a", period=1)
    assert r["meter_used"] == 0 and r["detail"] == {}
    # Fresh id, same digest: refused at submit, zero meter.
    assert q.submit("k12-again", "other", 0, over) == \
        "EXCEEDS_BUILD_CEILING"
    r = q.process_block("parent-a", period=2)
    assert r["meter_used"] == 0
    # A different, admissible text still publishes afterwards.
    q.submit("small", "owner", 1, flat_item(10))
    r = q.process_block("parent-a", period=3)
    assert r["detail"]["small"]["verdict"] == "PUBLISHED"
    assert r["meter_used"] == 42
    # Id bound to a different payload: mismatch at zero meter.
    assert q.submit("small", "owner", 1,
                    flat_item(11)) == "ID_PAYLOAD_MISMATCH"
    emit("k=11 (34 nodes) publishes build6210+eval11=6221; k=12 "
         "(37 nodes, declared 1) aborts at exactly 8000 inside build "
         "EXCEEDS_BUILD_CEILING balance empty; retry same id and fresh "
         "id same digest both refused at 0 meter, later admissible "
         "text publishes 42, replay DUPLICATE 0, id mismatch 0")


# ------------------------------- 5. reversed, owners, split, churn
def test_reversed_owners_split_churn():
    item = flat_item(249)
    outcomes = []
    for ids in (list(range(100)), list(reversed(range(100)))):
        q = BuildMeterQueue()
        for i in ids:
            q.submit(f"b{i}", "owner", 1, item)
        r = q.process_block("parent-a", period=0)
        outcomes.append((r["detail"], r["meter_used"],
                         dict(q.balances), q.state_hash()))
    assert outcomes[0] == outcomes[1]
    assert outcomes[0][1] == CEILING

    # 100 owners, declared 0: the ceiling is shared, not per-owner.
    q = BuildMeterQueue()
    for i in range(100):
        q.submit(f"b{i}", f"owner{i}", 0, item)
    r = q.process_block("parent-a", period=0)
    assert r["meter_used"] == CEILING
    assert _counts(r["detail"]) == {"PUBLISHED": 8,
                                    "DEFERRED_RETRYABLE": 92}

    # Split: 80 texts of combined 100 fill the ceiling exactly; the
    # 81st defers at zero ticks. Splitting buys nothing.
    split_item = flat_item(25, true_at=23)   # build 77 + eval 23
    meter, _, _ = _measure(split_item[0], split_item[3])
    assert meter.used == 100
    q = BuildMeterQueue()
    for i in range(81):
        q.submit(f"s{i}", "owner", 1, split_item)
    r = q.process_block("parent-a", period=0)
    assert r["meter_used"] == CEILING
    assert _counts(r["detail"]) == {"PUBLISHED": 80,
                                    "DEFERRED_RETRYABLE": 1}
    deferred = [d for d in r["detail"].values()
                if d["verdict"] == "DEFERRED_RETRYABLE"][0]
    assert deferred["build"] == 0 and deferred["eval"] == 0

    # Churn: 100 fresh declared-0 texts cannot jump a deferred item.
    q = BuildMeterQueue()
    q.submit("old", "owner", 1, item)
    r = q.process_block("parent-a", period=0, pre_used=CEILING)
    assert r["detail"]["old"]["verdict"] == "DEFERRED_RETRYABLE"
    for i in range(100):
        q.submit(f"fresh{i}", "owner", 0, item)
    r = q.process_block("parent-a", period=1)
    assert r["detail"]["old"]["verdict"] == "PUBLISHED"
    assert _counts(r["detail"])["PUBLISHED"] == 8
    assert r["meter_used"] == CEILING
    emit("reversed 100: identical verdicts/meter/balances/state; "
         "100 owners declared 0: still 8 published / 8000; split "
         "80x100=8000 exact, 81st deferred 0 ticks; churn 100 fresh "
         "declared-0 cannot jump the aged deferred item (publishes "
         "first next block, block still flat 8000)")


# ------------------------------------------------------- 6. hostile
def test_hostile_nesting_invalid_overflow():
    # 100,000-deep negation nesting, declared 1: NNF rewrite ticks per
    # node visited and aborts at the ceiling, no recursion crash,
    # proven-over label, retry zero.
    formula = ("var", "x")
    for _ in range(100_000):
        formula = ("not", formula)
    q = BuildMeterQueue()
    deep = make_item(formula, assignment=(("x", True),))
    q.submit("deep", "owner", 1, deep)
    r = q.process_block("parent-a", period=0)
    d = r["detail"]["deep"]
    assert d["verdict"] == "EXCEEDS_BUILD_CEILING"
    assert d["build"] == CEILING and d["phase"] == "build"
    assert q.balances == {}
    assert q.submit("deep2", "owner", 1, deep) == \
        "EXCEEDS_BUILD_CEILING"

    # Invalid node deep in the build: ticks debited, nothing staged.
    bad = ("and", (("var", "x"), ("bogus", ("var", "y"))))
    q = BuildMeterQueue()
    q.submit("bad", "owner", 1, make_item(bad))
    r = q.process_block("parent-a", period=0)
    assert r["detail"]["bad"]["verdict"] == "INVALID_PAYLOAD"
    assert r["detail"]["bad"]["build"] == 3   # and, var, bogus visited
    assert q.balances == {}

    # Negative payment discovered only after build+eval succeed:
    # build/eval ticks debited, staged payment discarded.
    q = BuildMeterQueue()
    q.submit("negpay", "owner", 1,
             make_item(flat_or(10), amount=-5,
                       assignment=(("v9", True),)))
    r = q.process_block("parent-a", period=0)
    d = r["detail"]["negpay"]
    assert d["verdict"] == "INVALID_PAYLOAD"
    assert d["build"] == 32 and d["eval"] == 10
    assert q.balances == {}

    # Contradictory distribution collapses honestly: (x or y) and
    # (not x) and (not y) builds to zero terms, evaluates false,
    # publishes with no payment.
    contra = ("and", (("or", (("var", "x"), ("var", "y"))),
                      ("not", ("var", "x")),
                      ("not", ("var", "y"))))
    meter, terms, satisfied = _measure(
        contra, (("x", True), ("y", True)))
    assert terms == [] and not satisfied

    # Meter arithmetic itself: checked before increment, no wrap.
    m = Meter(ceiling=2 ** 63 - 1)
    m.tick(2 ** 63 - 2)
    with pytest.raises(MeterAbort):
        m.tick(2)
    assert m.used == 2 ** 63 - 2
    emit("nesting 100000 declared 1: abort EXCEEDS_BUILD_CEILING at "
         "8000 build ticks, no recursion crash, retry 0; invalid node "
         "INVALID_PAYLOAD after 3 build ticks; negative pay INVALID "
         "after build32+eval10 staged discarded; contradictory "
         "distribution builds to 0 terms; meter tick checked before "
         "increment, no wrap at 2^63-1")


# ------------------------------------------- 7. restricted fragments
def test_restricted_fragments_bounded_by_construction():
    """(b) Fragments whose normalisation cost is bounded by
    construction, measured -- the alternative to engine ticks for
    texts inside the fragment. Coverage of the real language by such
    a fragment is a maintainer decision, not claimed."""
    # F1 DNF-shaped: no distribution, build+eval <= 4*nodes measured
    # across shapes including duplicates and contradictions.
    worst = 0.0
    shapes = []
    for n_terms, n_lits in ((1, 1), (4, 3), (16, 4), (64, 2),
                            (200, 1), (40, 8)):
        terms = []
        for t in range(n_terms):
            lits = tuple(("var", f"t{t}v{j}") for j in range(n_lits))
            terms.append(lits[0] if n_lits == 1 else ("and", lits))
        shapes.append(("or", tuple(terms)) if n_terms > 1 else terms[0])
    shapes.append(("or", (("var", "x"), ("var", "x"),
                          ("not", ("var", "x")))))     # dup + contra
    for formula in shapes:
        assert is_dnf_shaped(formula)
        meter, _, _ = _measure(formula)   # all-false: full eval scan
        n = static_nodes(formula)
        assert meter.used <= 4 * n, (meter.used, n)
        worst = max(worst, meter.used / n)
    assert not is_dnf_shaped(choice_and(2))

    # F2 choice-capped: at most 6 binary choice points under
    # conjunction. Exact build bound at the cap, measured k=0..6;
    # k=7 is outside the fragment and already more than doubles it.
    builds = {}
    for k in range(0, 8):
        formula = choice_and(k) if k else ("var", "x")
        assert choice_points(formula) == k
        meter, terms, _ = _measure(formula)
        builds[k] = meter.build_used
    assert builds[6] == 228            # 2*19 + 126 pairs + 64 terms
    assert builds[7] == 426            # outside F2: 44 + 254 + 128
    assert builds[7] > 1.8 * builds[6]
    emit(f"fragment F1 DNF-shaped: build+eval <= 4*nodes on every "
         f"measured shape (worst ratio {worst:.2f} ticks/node, "
         f"incl. duplicates/contradictions); fragment F2 choice-"
         f"capped <=6 binary choice points: build at cap = "
         f"{builds[6]} ticks exact, k=7 outside fragment builds "
         f"{builds[7]} (1.87x), k=10 builds 3132, k=12 exceeds the "
         f"whole 8000 ceiling -- inside a fragment the bound is by "
         f"construction, outside it only build ticks bind")


# --------------------------------- 8. queue stability, admission bound
def test_queue_stability_and_admission_bound():
    """Flat ceiling per block is not enough: arrivals vs drain decides
    whether the deferred queue is stable. Service here is 8 texts of
    combined 998 per block (7,984 ticks; a 9th starts into the
    remaining 16 and aborts). Measured over many blocks at stated
    arrival rates, plus the admission bound for the over-capacity
    case. No ceiling creates capacity, stated plainly."""
    item = flat_item(249)          # build 749 + eval 249 = 998

    # Below capacity: 6 arrivals/block for 50 blocks. Backlog after
    # every block is zero, meter flat, everything publishes once.
    q = BuildMeterQueue()
    max_backlog = 0
    for block in range(50):
        for i in range(6):
            assert q.submit(f"a{block}-{i}", "owner", 1,
                            item) == "QUEUED"
        r = q.process_block("parent-a", period=block)
        assert r["meter_used"] == 6 * 998
        max_backlog = max(max_backlog, len(q.pending))
    assert max_backlog == 0 and len(q.published) == 300
    assert q.balances == {"payee": 300 * PAY}

    # At capacity: 8 arrivals/block for 50 blocks, stable, no abort
    # waste (no 9th text starts), backlog zero throughout.
    q = BuildMeterQueue()
    for block in range(50):
        for i in range(8):
            q.submit(f"c{block}-{i}", "owner", 1, item)
        r = q.process_block("parent-a", period=block)
        assert r["meter_used"] == 8 * 998
        assert len(q.pending) == 0
    assert len(q.published) == 400

    # Burst then below-capacity arrivals: backlog 100 drains by
    # exactly 2 per block (8 served - 6 arriving) and empties.
    q = BuildMeterQueue()
    for i in range(100):
        q.submit(f"burst{i}", "owner", 1, item)
    backlogs = []
    block = 0
    while q.pending:
        if block:
            for i in range(6):
                q.submit(f"d{block}-{i}", "owner", 1, item)
        r = q.process_block("parent-a", period=block)
        assert r["meter_used"] <= CEILING
        backlogs.append(len(q.pending))
        block += 1
        assert block < 200
    assert backlogs[0] == 92
    assert all(backlogs[i] - backlogs[i + 1] == 2
               for i in range(1, 40))
    assert backlogs[-1] == 0

    # Above capacity, no admission bound: 12 arrivals/block, 8 served,
    # backlog grows by exactly 4 per block -- queue-unstable, and no
    # ceiling value changes that arithmetic; it only changes how much
    # work each block does. Stated, not hidden.
    q = BuildMeterQueue()
    for block in range(25):
        for i in range(12):
            q.submit(f"o{block}-{i}", "owner", 1, item)
        r = q.process_block("parent-a", period=block)
        assert r["meter_used"] == CEILING
        assert len(q.pending) == 4 * (block + 1)
    assert len(q.pending) == 100 and len(q.published) == 200

    # Above capacity with an admission bound: pending capped at 32 by
    # construction, excess arrivals labelled QUEUE_FULL at submit at
    # zero meter, service unchanged at 8/block. Explicit rejection
    # instead of unbounded deferral; a QUEUE_FULL text may resubmit
    # later when pending has drained.
    q = BuildMeterQueue(max_pending=32)
    queue_full = 0
    max_backlog = 0
    for block in range(25):
        for i in range(12):
            verdict = q.submit(f"p{block}-{i}", "owner", 1, item)
            if verdict == "QUEUE_FULL":
                queue_full += 1
            else:
                assert verdict == "QUEUED"
        max_backlog = max(max_backlog, len(q.pending))
        r = q.process_block("parent-a", period=block)
        assert r["meter_used"] == CEILING
        assert _counts(r["detail"])["PUBLISHED"] == 8
    assert max_backlog == 32
    assert len(q.pending) <= 32
    assert queue_full > 0
    assert len(q.published) == 200
    # Drain with no arrivals: pending empties, then a previously
    # refused text is admitted and publishes.
    block = 25
    while q.pending:
        q.process_block("parent-a", period=block)
        block += 1
    assert q.submit("refused-earlier", "owner", 1, item) == "QUEUED"
    r = q.process_block("parent-a", period=block)
    assert r["detail"]["refused-earlier"]["verdict"] == "PUBLISHED"

    # Mid-build abort bounds wasted work by the ceiling, not by the
    # full build: a k=13 text builds in 24,654 ticks if run to
    # completion; metered, it aborts at exactly 8,000 and the
    # remaining 16,654 ticks of normalisation never happen. Eighteen
    # synchronised copies of a proven-over text burn one ceiling
    # total, not eighteen: the first proves it, the other seventeen
    # are refused at zero meter by digest.
    full, _, _ = _measure(choice_and(13))
    assert full.build_used == 24_654
    over = make_item(choice_and(12),
                     assignment=tuple((f"c{i}a", True)
                                      for i in range(12)))
    q = BuildMeterQueue()
    verdicts = [q.submit(f"sync{i}", "owner", 1, over)
                for i in range(18)]
    assert verdicts == ["QUEUED"] * 18
    r = q.process_block("parent-a", period=0)
    assert r["meter_used"] == CEILING
    # The first copy proves it at exactly the ceiling; the other 17
    # are labelled proven-over by digest in the same block at zero
    # meter each.
    assert _counts(r["detail"]) == {"EXCEEDS_BUILD_CEILING": 18}
    r = q.process_block("parent-a", period=1)
    assert r["meter_used"] == 0 and r["detail"] == {}
    assert q.total_meter == CEILING
    emit("queue stability, service 8x998/block: arrivals 6/block x50 "
         "backlog 0 every block published 300; arrivals 8/block x50 "
         "stable backlog 0 published 400 meter 7984/block; burst 100 "
         "then 6/block drains exactly 2/block to empty; arrivals "
         "12/block x25 without admission bound backlog grows exactly "
         "4/block to 100 (queue-unstable -- no ceiling creates "
         "capacity); with max_pending=32 pending never exceeds 32, "
         f"excess QUEUE_FULL at submit zero meter ({queue_full} "
         "refused), service still 8/block, refused text admitted "
         "after drain; mid-build abort: k=13 full build 24654 ticks "
         "aborts at 8000, 16654 ticks never happen; 18 synchronised "
         "proven-over copies burn 8000 total, 17 labelled zero meter "
         "in the same block")
