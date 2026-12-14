"""Account rules read over the production command surface (Bounty 02).

`getaccountrules <address> [height]` answers, for one account, the
shared-rule clauses it holds at a canonical height (tip by default)
plus every canonical rule outcome for that account up to that height
-- accepted rows sourced from the committed journal revision written
at apply, and failed-at-apply rows (canonical in the block body, no
journal revision) whose reason is re-derived with main's own
screen_shared_rule_budget, or `not_recorded` when that screen does
not refuse it. No class is invented.

The derivation is the one measured in this fork's B02 record lane:
one deterministic pass over the canonical chain (walked from
canonical_head_hash through previous_hash) and the committed
journal, whose hash chain is verified with tau_journal.verify_entries
before any answer is built. A corrupt, emptied or missing journal
refuses the whole answer with a labelled error (fail-closed).
Answers are cached per (db path, canonical head hash); a moved head
rebuilds. Reads answer under the 57.4 ms design budget or return a
labelled deadline_exceeded with no partial data. An unknown account
is a valid answer (`account_known: false`, no clauses), not an
error; an unknown height is labelled, never a guessed view.

Every accepted clause also carries a three-valued effect label
(proven_effective by differential witness on an isolated engine,
present_entailed only by exhaustive formula check over a bounded
relevant domain, otherwise present_effect_unknown -- never inactive
or replaced; a newer clause writing a shared output stream is only a
partial_replacement_candidate marker). Effect labeling is
asynchronous: labels are cached per (block_hash, unit_id), the
synchronous answer never waits for the witness search -- a unit
whose label is not computed yet answers `pending`, labelled as
such, inside the read budget, and a later read answers the full
label from cache. A moved head is a new block_hash key, so a label
computed for an old head is never served for a new one. Failed
clauses carry no effect label, and a corrupt journal refuses before
any label exists.

Each outcome row also carries provenance (the recorded outcome and
reason and where each came from -- the journal revision for an
accepted clause, main's own budget screen re-derived for a
rejected-in-block row, `not_recorded` when neither records a
reason; the block builder from the header proposer, foreign when
the proposer is not the clause sender) and a presence proof: a
Merkle coverage root over exactly the outcome rows in the answer,
with a per-row inclusion proof a reader can recompute from the
answer fields alone. Coverage gaps are named explicitly by block
hash. Before any answer is built the canonical chain is checked
against its own commitments -- every block hash recomputed from
its header, parent linkage and height sequence, the transaction
merkle root, the header state_hash, and the proposer consensus
proof on the head and on every block carrying a rule outcome. A
mismatch refuses the whole answer with a labelled error and no
clauses (fail-closed), never partial data under a stale head.
"""
import contextlib
import hashlib
import io
import itertools
import json
import logging
import re
import sqlite3
import threading
import time

import api_response
import config

logger = logging.getLogger(__name__)

BUDGET_MS = 57.4
# Bounded effect-label search, stated in every answer: at most this many
# candidate input assignments are tried for a differential witness, and
# an entailment label requires checking every assignment of the relevant
# input domain, which is only attempted at or below this domain size.
CANDIDATE_CAP = 24
EXHAUSTIVE_CAP = 64
_cache = {}
_cache_lock = threading.Lock()
# Single-flight build: concurrent cold reads for one head share one
# derivation instead of each deriving the whole record (measured
# 2026-12-15: 16 concurrent cold reads derived 16 times before
# this lock). Waiters re-check the cache under the lock and answer
# from the one built record; the deadline label still applies to
# a waiter whose total wait exceeds the budget.
_build_lock = threading.Lock()
# Consensus-proof verification memo, keyed by (block hash, digest
# of the proof bytes). The block hash is recomputed from the
# header and the body checked against it on every derivation
# (Block.from_dict); the proof itself is not covered by the header
# hash, so its digest is part of the memo key -- a swapped proof
# is a different key and is verified again. Parent linkage and
# height sequence are likewise re-checked every derivation. Only
# the BLS pairing check -- the measured dominant cost of a cold
# derivation -- is memoised. Bounded: the set is cleared
# wholesale past the cap, which only costs re-verification, never
# correctness.
_verified_proofs = set()
_verified_proofs_lock = threading.Lock()
_VERIFIED_PROOF_CAP = 200000
# Async effect labels, keyed (block_hash, unit_id): block_hash is the
# canonical block at the requested height, so the label is bound to
# exactly the context it was computed in; a moved head misses the
# cache by construction. Bounded, oldest evicted first.
_effect_unit_cache = {}
_effect_jobs = {}
_effect_cold_ms = {}
_effect_lock = threading.Lock()
_effect_compute_lock = threading.Lock()
_EFFECT_UNIT_CAP = 512


class _Refused(Exception):
    def __init__(self, label, detail, extra=None):
        super().__init__(f"{label}: {detail}")
        self.label = label
        self.detail = detail
        self.extra = extra or {}


def _journal_rows(conn):
    try:
        rows = conn.execute(
            "SELECT seq, kind, phase, rule_text, inputs, target, "
            "accumulate, units, outcome, result_fp, identity, prev, link "
            "FROM tau_journal_v1 ORDER BY seq").fetchall()
    except sqlite3.OperationalError as exc:
        raise _Refused("journal_missing", str(exc))
    return [{"seq": int(r[0]), "kind": r[1], "phase": r[2],
             "rule_text": r[3], "inputs": json.loads(r[4] or "{}"),
             "target": r[5], "accumulate": bool(r[6]),
             "units": [tuple(u) for u in json.loads(r[7] or "[]")],
             "outcome": r[8], "result_fingerprint": r[9],
             "identity": json.loads(r[10]) if r[10] else None,
             "prev": r[11], "link": r[12]} for r in rows]


def _verify_authoritative(chain, head_hash):
    """Check the canonical chain against its own commitments before
    any answer is built from it: block hash recomputed from the
    header (Block.from_dict also checks the transaction merkle root
    and tx_ids against the body), parent linkage, height sequence,
    a present header state_hash past genesis, and the proposer
    consensus proof on the head block and on every block carrying a
    rule transaction -- so a builder claim in provenance is the
    signed proposer, not a name anyone wrote into a header. Any
    mismatch refuses the whole answer (fail-closed). Genesis keeps
    main's own exemption (provisioned, all-zero proposer sentinel).
    """
    from block import Block

    def mismatch(block, check, detail):
        raise _Refused(
            "authoritative_mismatch", detail,
            {"mismatch": {"block_hash": block.get("block_hash"),
                          "height": block["header"]["block_number"],
                          "check": check}})

    if chain[-1].get("block_hash") != head_hash:
        mismatch(chain[-1], "head",
                 "walked chain does not end at the canonical head")
    for i, block in enumerate(chain):
        header = block["header"]
        h = int(header["block_number"])
        if h != i:
            mismatch(block, "height_sequence",
                     f"block at chain position {i} claims height {h}")
        if i and header["previous_hash"] != chain[i - 1]["block_hash"]:
            mismatch(block, "parent_linkage",
                     f"block {h} does not link to its parent hash")
        try:
            parsed = Block.from_dict(block)
        except Exception as exc:
            mismatch(block, "block_hash_or_body",
                     f"block {h} fails hash/body verification: {exc}")
        if h == 0:
            continue
        state_hash = str(header.get("state_hash") or "")
        if not state_hash or set(state_hash) == {"0"}:
            mismatch(block, "state_hash",
                     f"block {h} carries no header state_hash")
        carries_rule = any(
            isinstance((tx.get("operations") or {}).get("0"), str)
            and (tx.get("operations") or {})["0"].strip()
            for tx in (block.get("transactions") or []))
        if carries_rule or block.get("block_hash") == head_hash:
            proof_key = (
                block.get("block_hash"),
                hashlib.sha256(str(
                    block.get("consensus_proof") or ""
                ).encode()).hexdigest())
            with _verified_proofs_lock:
                memoised = proof_key in _verified_proofs
            if not memoised:
                if not parsed.verify_consensus_proof():
                    mismatch(block, "consensus_proof",
                             f"block {h} proposer proof does not "
                             f"verify for proposer "
                             f"{str(header.get('proposer_pubkey'))[:16]}")
                with _verified_proofs_lock:
                    if len(_verified_proofs) >= _VERIFIED_PROOF_CAP:
                        _verified_proofs.clear()
                    _verified_proofs.add(proof_key)


def _derive(db_path):
    """One pass: canonical chain + verified journal -> outcome rows."""
    from consensus.admission import (counts_toward_shared_budget,
                                     screen_shared_rule_budget,
                                     shared_rule_shape)
    from consensus.governance import (DEFAULT_SHARED_RULE_LIMITS,
                                      SharedRuleLimits)
    from tau_journal import DivergenceError, journal_from_rows, verify_entries

    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10)
    try:
        head_hash = conn.execute(
            "SELECT value FROM chain_state WHERE key='canonical_head_hash'"
        ).fetchone()[0]
        blocks = {h: json.loads(d) for h, d in conn.execute(
            "SELECT block_hash, block_data FROM blocks")}
        raw_limits = conn.execute(
            "SELECT value FROM chain_state WHERE key='shared_rule_limits'"
        ).fetchone()
        rows = _journal_rows(conn)
    finally:
        conn.close()
    limits = (SharedRuleLimits(**json.loads(raw_limits[0]))
              if raw_limits else DEFAULT_SHARED_RULE_LIMITS)

    # Authoritative walk: start at the committed canonical head and
    # follow previous_hash to genesis. A referenced block that is
    # absent is a coverage gap named by its hash, never a silently
    # truncated chain.
    if head_hash not in blocks:
        raise _Refused(
            "missing_coverage",
            f"canonical head {head_hash} is not in the block store",
            {"missing_coverage": [{"block_hash": head_hash,
                                    "role": "canonical_head"}]})
    chain, cur, seen = [], head_hash, set()
    while True:
        if cur in seen:
            raise _Refused(
                "authoritative_mismatch",
                f"canonical chain cycles at block {cur}",
                {"mismatch": {"block_hash": cur, "check": "cycle"}})
        seen.add(cur)
        block = blocks[cur]
        chain.append(block)
        if int(block["header"]["block_number"]) == 0:
            break
        parent = block["header"]["previous_hash"]
        if parent not in blocks:
            raise _Refused(
                "missing_coverage",
                f"parent {parent} of block {cur} at height "
                f"{block['header']['block_number']} is not in the "
                "block store",
                {"missing_coverage": [{
                    "block_hash": parent, "role": "parent",
                    "referenced_by": cur,
                    "expected_height":
                        int(block["header"]["block_number"]) - 1}]})
        cur = parent
    chain.reverse()
    height = int(chain[-1]["header"]["block_number"])
    _verify_authoritative(chain, head_hash)
    if height > 0 and not rows:
        raise _Refused(
            "journal_empty",
            f"canonical height {height} but the committed journal is empty")
    try:
        entries = journal_from_rows(rows).entries()
        verify_entries(entries)
    except DivergenceError as exc:
        raise _Refused("journal_corrupt", str(exc))
    revisions = [e for e in entries if e.kind == "revision" and e.rule_text]

    shape_cache = {}

    def shape_of(text):
        if text not in shape_cache:
            shape_cache[text] = shared_rule_shape(text)
        return shape_cache[text]

    # Provenance-steal guard: identical text occurring more often
    # in the chain than it has journal revisions, with the excess
    # in a duplicate (sender, sequence_number) group, cannot be
    # attributed from journal + block bodies alone (a revision
    # records no height or tx; there is no receipt table). Greedy
    # text-FIFO would let a rejected occurrence steal a later
    # accepted one's revision. Such groups answer
    # attribution_ambiguous instead -- in either order.
    from collections import Counter
    occ_by_text = Counter()
    group_sizes = Counter()
    for block in chain:
        for tx in block.get("transactions") or []:
            text = (tx.get("operations") or {}).get("0")
            if isinstance(text, str) and text.strip():
                text = text.strip()
                occ_by_text[text] += 1
                group_sizes[(tx.get("sender_pubkey"),
                             tx.get("sequence_number"), text)] += 1
    rev_by_text = Counter(e.rule_text for e in revisions)
    ambiguous_groups = {
        key for key, size in group_sizes.items()
        if size > 1 and occ_by_text[key[2]] > rev_by_text.get(key[2], 0)}
    ambiguous_seen = Counter()

    outcomes = []
    count = nodes = 0
    rev_i = 0
    system_revisions = 0
    for block in chain:
        h = int(block["header"]["block_number"])
        txs = block.get("transactions") or []
        tx_ids = block.get("tx_ids") or []
        for idx, tx in enumerate(txs):
            text = (tx.get("operations") or {}).get("0")
            if not isinstance(text, str) or not text.strip():
                continue
            text = text.strip()
            builder = str(block["header"].get("proposer_pubkey") or "")
            row = {"height": h, "block_hash": block["block_hash"],
                   "tx_index": idx,
                   "tx_id": tx_ids[idx] if idx < len(tx_ids) else None,
                   "sender": tx.get("sender_pubkey"), "rule_text": text,
                   "_builder": builder}
            group = (tx.get("sender_pubkey"),
                     tx.get("sequence_number"), text)
            if group in ambiguous_groups:
                # One revision in the group belongs to exactly one
                # occurrence; consume it unattributed on the first
                # row so later rows keep their alignment, and count
                # the group once toward the shared budget.
                ambiguous_seen[group] += 1
                if ambiguous_seen[group] == 1:
                    match = next(
                        (j for j in range(rev_i, len(revisions))
                         if revisions[j].rule_text == text), None)
                    if match is not None:
                        system_revisions += match - rev_i
                        rev_i = match + 1
                    if counts_toward_shared_budget(text):
                        shape = shape_of(text)
                        count += 1
                        nodes += shape.nodes if shape else 0
                row.update(status="attribution_ambiguous",
                           reason="duplicate_sequence_same_text",
                           journal_seq=None, outcome=None,
                           clause_id=f"h{h}tx{idx}")
                row["_prov"] = (
                    "journal_revision_unattributed",
                    "attribution_ambiguous",
                    "duplicate_sequence_same_text",
                    "not_recorded")
            elif (match := next(
                    (j for j in range(rev_i, len(revisions))
                     if revisions[j].rule_text == text), None)) is not None:
                system_revisions += match - rev_i
                entry = revisions[match]
                rev_i = match + 1
                if entry.outcome in ("REJECTED_RULE",
                                     "REJECTED_NOT_ROUTED",
                                     "INCOMPLETE"):
                    # A journal revision the engine refused is not
                    # an applied clause: never "accepted", never an
                    # effect verdict, and it does not count toward
                    # the shared budget.
                    row.update(status="failed", reason=entry.outcome,
                               journal_seq=entry.seq,
                               outcome=entry.outcome,
                               clause_id=f"j{entry.seq}")
                    row["_prov"] = ("journal_revision",
                                    entry.outcome,
                                    entry.outcome, "journal_revision")
                else:
                    row.update(status="accepted", reason=None,
                               journal_seq=entry.seq,
                               outcome=entry.outcome,
                               clause_id=f"j{entry.seq}")
                    row["_prov"] = ("journal_revision",
                                    entry.outcome or "accepted",
                                    None, "not_recorded")
                    if counts_toward_shared_budget(text):
                        shape = shape_of(text)
                        count += 1
                        nodes += shape.nodes if shape else 0
            else:
                reason = "not_recorded"
                shape = shape_of(text)
                if shape is not None and counts_toward_shared_budget(text):
                    rejection = screen_shared_rule_budget(
                        shape, limits, count, nodes)
                    if rejection is not None:
                        reason = rejection.reason
                row.update(status="failed", reason=reason,
                           journal_seq=None, outcome=None,
                           clause_id=f"h{h}tx{idx}")
                # Rejected in the block body at apply: the outcome is
                # recorded here as rejected_in_block; the reason is
                # re-derived with main's own screen, or honestly
                # not_recorded when that screen does not refuse it.
                row["_prov"] = (
                    "block_body_no_journal_revision",
                    "rejected_in_block",
                    reason if reason != "not_recorded" else None,
                    "rederived_budget_screen"
                    if reason != "not_recorded" else "not_recorded")
            source, outcome, reason, reason_source = row.pop("_prov")
            builder = row.pop("_builder")
            row["provenance"] = {
                "outcome": outcome,
                "outcome_source": source,
                "reason": reason,
                "reason_source": reason_source,
                "journal_seq": row["journal_seq"],
                "in_block": True,
                "builder": builder,
                "builder_basis": "header_proposer_consensus_proof",
                # Foreign = the signed block builder is not the
                # clause sender; stated, not inferred from locality
                # (this read does not know the node's own key).
                "foreign_builder": bool(builder)
                and builder != row["sender"],
            }
            outcomes.append(row)
    system_revisions += len(revisions) - rev_i
    return {"head_hash": head_hash, "height": height,
            "journal_rows": len(rows),
            "system_revisions": system_revisions,
            "blocks": [{"height": int(b["header"]["block_number"]),
                        "block_hash": b["block_hash"],
                        "state_hash": str(
                            b["header"].get("state_hash") or ""),
                        "builder": str(
                            b["header"].get("proposer_pubkey") or "")}
                       for b in chain],
            "outcomes": outcomes}


def _record(db_path):
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10)
    try:
        head_hash = conn.execute(
            "SELECT value FROM chain_state WHERE key='canonical_head_hash'"
        ).fetchone()[0]
    finally:
        conn.close()
    key = (db_path, head_hash)
    with _cache_lock:
        hit = _cache.get(key)
    if hit is not None:
        return hit, True
    with _build_lock:
        with _cache_lock:
            hit = _cache.get(key)
        if hit is not None:
            return hit, True
        built = _derive(db_path)
        # Store under the head the derivation actually read: if the
        # canonical head moved between the head probe and the
        # derivation, the record belongs to its own head, and the
        # next read for either head stays correct.
        with _cache_lock:
            _cache.clear()
            _cache[(db_path, built["head_hash"])] = built
        return built, False


# --- Effect labels -------------------------------------------------------
# Three values, each earned differently, never rendered stronger than the
# evidence behind it:
#   proven_effective      a differential witness exists: an isolated
#                         engine (genesis program, accepted shared-rule
#                         units fed through i0 in chain order -- the same
#                         construction this fork's record lane measured)
#                         stepped with and without this clause occurrence
#                         emits different admissible outputs on a stated
#                         input assignment.
#   present_entailed      no witness, and the clause formula itself was
#                         checked true under the without-clause outputs
#                         for EVERY assignment of the relevant input
#                         domain (bounded; see EXHAUSTIVE_CAP). Only the
#                         decidable fragment parsed below can earn this.
#   present_effect_unknown
#                         the bounded witness search found nothing and
#                         entailment was not established. This is never
#                         rendered inactive or replaced: a newer clause
#                         writing a shared output stream only adds a
#                         partial_replacement_candidate marker (with the
#                         replacement clause id and shared streams); the
#                         effect status itself does not change for it.


class _NotFragment(Exception):
    pass


_STREAM_TOKEN_RE = re.compile(
    r"([io])(\d+)\[t\](?::bv\[(\d+)\])?")
_CONST_TOKEN_RE = re.compile(
    r"\{\s*(#x[0-9a-fA-F]+|#b[01]+|-?\d+)\s*\}(?::bv\[(\d+)\])?")
_TOKEN_RE = re.compile(
    r"\s*(?:(<->|->|\|\||&&|!=|<=|>=|=|<|>|!|\(|\))"
    r"|([io]\d+\[t\](?::bv\[\d+\])?)"
    r"|(\{\s*(?:#x[0-9a-fA-F]+|#b[01]+|-?\d+)\s*\}(?::bv\[\d+\])?)"
    r"|(-?\d+))")


def _const_value(raw):
    raw = raw.strip()
    if raw.startswith("#x"):
        return int(raw[2:], 16)
    if raw.startswith("#b"):
        return int(raw[2:], 2)
    return int(raw)


def _body_ast(text):
    """Parse the decidable fragment: comparisons of stream/constant terms
    combined with !, &&, ||, ->, <-> and parentheses. Anything else
    (arithmetic, quantifiers, temporal refs) raises _NotFragment, and
    such a clause can never earn present_entailed here."""
    s = (text or "").strip()
    if s.endswith("."):
        s = s[:-1].rstrip()
    if not s.startswith("always") or "(" not in s or ")" not in s:
        raise _NotFragment("not one always unit")
    body = s[s.index("(") + 1:s.rindex(")")]
    tokens, pos = [], 0
    while pos < len(body):
        if body[pos].isspace():
            pos += 1
            continue
        m = _TOKEN_RE.match(body, pos)
        if m is None or m.end() == pos:
            raise _NotFragment(f"token at {pos}")
        pos = m.end()
        op, stream, const, num = m.groups()
        if op:
            tokens.append(("op", op))
        elif stream:
            sm = _STREAM_TOKEN_RE.fullmatch(stream)
            tokens.append(("stream", sm.group(1), int(sm.group(2))))
        elif const:
            cm = _CONST_TOKEN_RE.fullmatch(const)
            tokens.append(("const", _const_value(cm.group(1))))
        else:
            tokens.append(("const", int(num)))
    state = {"i": 0}

    def peek():
        i = state["i"]
        return tokens[i] if i < len(tokens) else (None, None)

    def take_op(*ops):
        tok = peek()
        kind, val = tok[0], tok[1]
        if kind == "op" and val in ops:
            state["i"] += 1
            return val
        return None

    def parse_wff():
        left = parse_impl()
        while take_op("<->"):
            left = ("<->", left, parse_impl())
        return left

    def parse_impl():
        left = parse_or()
        if take_op("->"):
            return ("->", left, parse_impl())
        return left

    def parse_or():
        left = parse_and()
        while take_op("||"):
            left = ("||", left, parse_and())
        return left

    def parse_and():
        left = parse_unary()
        while take_op("&&"):
            left = ("&&", left, parse_unary())
        return left

    def parse_unary():
        if take_op("!"):
            return ("!", parse_unary())
        if take_op("("):
            node = parse_wff()
            if not take_op(")"):
                raise _NotFragment("unbalanced")
            return node
        return parse_comparison()

    def parse_term():
        kind = peek()[0]
        if kind in ("stream", "const"):
            state["i"] += 1
            return tokens[state["i"] - 1]
        raise _NotFragment("term")

    def parse_comparison():
        left = parse_term()
        op = take_op("=", "!=", "<", "<=", ">", ">=")
        if op is None:
            raise _NotFragment("comparison")
        return ("cmp", op, left, parse_term())

    ast = parse_wff()
    if state["i"] != len(tokens):
        raise _NotFragment("trailing tokens")
    return ast


def _term_value(term, inputs, outputs):
    if term[0] == "const":
        return term[1]
    _, io_kind, idx = term
    if io_kind == "i":
        return inputs.get(idx)
    raw = outputs.get(idx)
    if raw is None:
        return None
    try:
        return _const_value(str(raw))
    except ValueError:
        return None


def _eval_ast(node, inputs, outputs):
    """True / False / None (unknown: an output the without-clause engine
    did not emit). Kleene logic, so a false antecedent still makes an
    implication true, while an unknown consequent never counts as
    entailed."""
    kind = node[0]
    if kind == "cmp":
        _, op, left, right = node
        a = _term_value(left, inputs, outputs)
        b = _term_value(right, inputs, outputs)
        if a is None or b is None:
            return None
        return {"=": a == b, "!=": a != b, "<": a < b, "<=": a <= b,
                ">": a > b, ">=": a >= b}[op]
    if kind == "!":
        val = _eval_ast(node[1], inputs, outputs)
        return None if val is None else not val
    if kind == "&&":
        a = _eval_ast(node[1], inputs, outputs)
        b = _eval_ast(node[2], inputs, outputs)
        if a is False or b is False:
            return False
        return True if a is True and b is True else None
    if kind == "||":
        a = _eval_ast(node[1], inputs, outputs)
        b = _eval_ast(node[2], inputs, outputs)
        if a is True or b is True:
            return True
        return False if a is False and b is False else None
    if kind == "->":
        a = _eval_ast(node[1], inputs, outputs)
        if a is False:
            return True
        b = _eval_ast(node[2], inputs, outputs)
        if a is True:
            return b
        return True if b is True else None
    if kind == "<->":
        a = _eval_ast(node[1], inputs, outputs)
        b = _eval_ast(node[2], inputs, outputs)
        if a is None or b is None:
            return None
        return a == b
    raise _NotFragment(kind)


def _written_streams(text, shape):
    written = sorted({int(m.group(1)) for m in re.finditer(
        r"\bo(\d+)\[t\](?::bv\[\d+\])?\s*=(?!=)", text or "")})
    if written:
        return written
    if shape is not None:
        return sorted({r.index for r in shape.refs if r.io == "o"})
    return []


def _relevant(context, shapes, target_i):
    """Clause indices that can move the target's output streams, by
    fixpoint over shared written streams and output streams referenced
    in those clauses' bodies."""
    streams = set(_written_streams(context[target_i]["rule_text"],
                                    shapes[target_i]))
    relevant = {target_i}
    changed = True
    while changed:
        changed = False
        for i, row in enumerate(context):
            if i in relevant:
                continue
            if streams & set(_written_streams(row["rule_text"], shapes[i])):
                relevant.add(i)
                changed = True
        for i in list(relevant):
            if shapes[i] is not None:
                for ref in shapes[i].refs:
                    if ref.io == "o" and ref.index not in streams:
                        streams.add(ref.index)
                        changed = True
    return sorted(relevant)


def _candidate_assignments(inputs, constants):
    """Deterministic bounded search: all-zero, then single-input
    variations around every constant the relevant clauses name, then
    the cross product -- capped, and the cap is stated in the answer."""
    per_input = {}
    for idx, width in sorted(inputs.items()):
        limit = 1 << width
        values = [0, 1, 2]
        for c in constants:
            values += [c - 1, c, c + 1]
        seen = []
        for v in values:
            if 0 <= v < limit and v not in seen:
                seen.append(v)
        per_input[idx] = seen[:9]
    ordered, seen_keys = [], set()

    def add(assign):
        key = tuple(sorted(assign.items()))
        if key not in seen_keys and len(ordered) < CANDIDATE_CAP:
            seen_keys.add(key)
            ordered.append(dict(assign))

    base = {idx: 0 for idx in inputs}
    add(base)
    for idx in sorted(inputs):
        for v in per_input[idx]:
            add({**base, idx: v})
    if inputs:
        for combo in itertools.product(
                *(per_input[idx] for idx in sorted(inputs))):
            add(dict(zip(sorted(inputs), combo)))
            if len(ordered) >= CANDIDATE_CAP:
                break
    return ordered


def _engine_with(texts):
    from tau_native import TauInterface
    engine = TauInterface(config.TAU_PROGRAM_FILE)
    for text in texts:
        engine.communicate(rule_text=text, target_output_stream_index=0)
    return engine


def _step(engine, assignment):
    try:
        outputs = engine.communicate_multi(
            input_stream_values={i: f"#x{v:x}" for i, v in assignment.items()})
    except Exception as exc:  # a refused step is an admissible outcome
        return {"refused": type(exc).__name__}
    return {"outputs": {int(k): str(v) for k, v in outputs.items()
                         if int(k) != 0}}


def _witness(assignment, with_res, without_res):
    return {
        "inputs": {f"i{i}": v for i, v in sorted(assignment.items())},
        "with_clause": with_res,
        "without_clause": without_res,
    }


def _label_effects(context):
    """Effect label per accepted clause occurrence in `context` (chain
    order, all senders: the shared spec is global)."""
    from consensus.admission import counts_toward_shared_budget, shared_rule_shape

    shapes = [shared_rule_shape(row["rule_text"]) for row in context]
    shared = [counts_toward_shared_budget(row["rule_text"])
              for row in context]
    labels = {}
    with contextlib.redirect_stdout(io.StringIO()):
        with_engine = None
        for target_i, row in enumerate(context):
            written = _written_streams(row["rule_text"], shapes[target_i])
            replacements = []
            shared_union = set()
            for j in range(target_i + 1, len(context)):
                overlap = sorted(set(written) & set(_written_streams(
                    context[j]["rule_text"], shapes[j])))
                if overlap:
                    replacements.append({
                        "clause_id": context[j]["clause_id"],
                        "shared_output_streams": overlap})
                    shared_union.update(overlap)
            effect = {
                "status": "present_effect_unknown",
                "basis": "bounded_search_no_witness",
                "witness": None,
                "output_streams": written,
                "partial_replacement_candidate": bool(replacements),
                "replacement_scope": (
                    None if not replacements else
                    "total" if shared_union >= set(written) and written
                    else "partial"),
                "replacements": replacements,
                "search": {"candidate_assignments": 0,
                           "candidate_cap": CANDIDATE_CAP,
                           "exhaustive": False, "domain_size": None,
                           "assignments_checked": 0},
            }
            labels[row["clause_id"]] = effect
            if not shared[target_i]:
                effect["basis"] = "registry_clause_not_in_shared_spec"
                continue
            relevant = _relevant(context, shapes, target_i)
            inputs = {}
            constants = []
            for i in relevant:
                if shapes[i] is not None:
                    for ref in shapes[i].refs:
                        if ref.io == "i":
                            inputs[ref.index] = max(
                                inputs.get(ref.index, 0), ref.width or 24)
                constants += [_const_value(m.group(1)) for m in
                              _CONST_TOKEN_RE.finditer(
                                  context[i]["rule_text"])]
            candidates = _candidate_assignments(inputs, constants)
            effect["search"]["candidate_assignments"] = len(candidates)
            try:
                if with_engine is None:
                    with_engine = _engine_with(
                        [context[i]["rule_text"] for i in range(len(context))
                         if shared[i]])
                without_engine = _engine_with(
                    [context[i]["rule_text"] for i in range(len(context))
                     if shared[i] and i != target_i])
            except Exception as exc:
                effect["basis"] = f"evaluator_unavailable:{type(exc).__name__}"
                continue
            checked = 0
            for assignment in candidates:
                checked += 1
                with_res = _step(with_engine, assignment)
                without_res = _step(without_engine, assignment)
                if with_res != without_res:
                    effect["status"] = "proven_effective"
                    effect["basis"] = "differential_witness"
                    effect["witness"] = _witness(
                        assignment, with_res, without_res)
                    break
            effect["search"]["assignments_checked"] = checked
            if effect["status"] == "proven_effective":
                continue
            domain = 1
            for width in inputs.values():
                domain *= 1 << width
                if domain > EXHAUSTIVE_CAP:
                    break
            effect["search"]["domain_size"] = (
                domain if domain <= EXHAUSTIVE_CAP else None)
            if domain > EXHAUSTIVE_CAP:
                continue
            # Entailment is only earned by checking the formula itself
            # over the whole relevant domain against without-clause
            # outputs -- and the full domain is also stepped both ways,
            # so a witness anywhere in it upgrades to proven_effective.
            try:
                ast = _body_ast(row["rule_text"])
            except _NotFragment:
                ast = None
            effect["search"]["exhaustive"] = True
            formula_holds = ast is not None
            witness_found = False
            combos = itertools.product(
                *(range(1 << inputs[idx]) for idx in sorted(inputs))) \
                if inputs else [()]
            for combo in combos:
                assignment = dict(zip(sorted(inputs), combo))
                checked += 1
                with_res = _step(with_engine, assignment)
                without_res = _step(without_engine, assignment)
                if with_res != without_res:
                    effect["status"] = "proven_effective"
                    effect["basis"] = "differential_witness_exhaustive"
                    effect["witness"] = _witness(
                        assignment, with_res, without_res)
                    witness_found = True
                    break
                if formula_holds:
                    outputs = without_res.get("outputs") or {}
                    if _eval_ast(ast, assignment, outputs) is not True:
                        formula_holds = False
            effect["search"]["assignments_checked"] = checked
            if witness_found:
                continue
            if formula_holds:
                effect["status"] = "present_entailed"
                effect["basis"] = "exhaustive_domain_formula"
            else:
                effect["basis"] = (
                    "exhaustive_no_witness_formula_not_entailed"
                    if ast is not None else
                    "exhaustive_no_witness_outside_fragment")
    return labels


# --- Presence ------------------------------------------------------------
# Coverage root over exactly the outcome rows in the answer. A leaf
# binds the row's identity and provenance; the proof is plain Merkle
# inclusion (odd level repeats its last node, as block.py's own
# merkle does), recomputable from the answer fields alone. An empty
# answer set has the defined empty root below, leaf_count 0 -- stated,
# not a missing root.

_LEAF_FIELDS = ("clause_id", "height", "block_hash", "tx_index",
                "tx_id", "sender", "status", "reason", "outcome",
                "journal_seq")
_EMPTY_ROOT = hashlib.sha256(b"getaccountrules:empty-coverage").hexdigest()


def _leaf_hash(row):
    payload = {k: row.get(k) for k in _LEAF_FIELDS}
    payload["rule_text_sha256"] = hashlib.sha256(
        (row.get("rule_text") or "").encode()).hexdigest()
    prov = row.get("provenance") or {}
    payload["provenance"] = {
        k: prov.get(k) for k in
        ("outcome", "outcome_source", "reason", "reason_source",
         "builder", "foreign_builder")}
    return hashlib.sha256(json.dumps(
        payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _bound_root(merkle_root, covered_block_hash):
    """Bind the coverage root to the block it covers, so the same
    row set at two heights (or on two forks) never replays as the
    same coverage claim."""
    if not covered_block_hash:
        return merkle_root
    return hashlib.sha256(
        b"getaccountrules:coverage:" + covered_block_hash.encode()
        + b":" + bytes.fromhex(merkle_root)).hexdigest()


def _presence(rows, covered_block_hash=None):
    """(root, per-row inclusion proofs) for `rows` in answer order,
    root bound to `covered_block_hash` when given."""
    leaves = [_leaf_hash(r) for r in rows]
    if not leaves:
        return _bound_root(_EMPTY_ROOT, covered_block_hash), []
    levels = [leaves]
    while len(levels[-1]) > 1:
        level = levels[-1]
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            nxt.append(hashlib.sha256(
                bytes.fromhex(left) + bytes.fromhex(right)).hexdigest())
        levels.append(nxt)
    proofs = []
    for idx in range(len(leaves)):
        steps, pos = [], idx
        for level in levels[:-1]:
            if pos % 2 == 0:
                sib = level[pos + 1] if pos + 1 < len(level) else level[pos]
                steps.append({"sibling": sib, "side": "right"})
            else:
                steps.append({"sibling": level[pos - 1], "side": "left"})
            pos //= 2
        proofs.append({"leaf_index": idx, "leaf_hash": leaves[idx],
                       "proof": steps})
    return _bound_root(levels[-1][0], covered_block_hash), proofs


def verify_presence(row, presence, root, covered_block_hash=None):
    """Reader-side check, exported for tests/clients: recompute the
    leaf from the row and fold the proof to the coverage root
    (bound to `covered_block_hash` when the answer states one)."""
    if presence is None or _leaf_hash(row) != presence.get("leaf_hash"):
        return False
    cur = presence["leaf_hash"]
    for step in presence.get("proof") or []:
        sib = step["sibling"]
        pair = (sib + cur) if step["side"] == "left" else (cur + sib)
        cur = hashlib.sha256(bytes.fromhex(pair)).hexdigest()
    return _bound_root(cur, covered_block_hash) == root


# --- Async effect labels ---------------------------------------------------
# The witness search is the expensive part (seconds cold, measured in
# the effect lane); the read budget is 57.4 ms. So labeling runs on a
# background thread, serialized, and the synchronous answer carries
# either the cached full label for (block_hash, unit_id) or an honest
# `pending` label -- never a guessed status, never a wait.


def _pending_effect(row):
    return {"status": "pending",
            "basis": "async_labeling_pending",
            "witness": None,
            "output_streams": None,
            "partial_replacement_candidate": None,
            "replacement_scope": None,
            "replacements": None,
            "search": {"candidate_assignments": None,
                       "candidate_cap": CANDIDATE_CAP,
                       "exhaustive": False, "domain_size": None,
                       "assignments_checked": None}}


def _run_effect_job(block_hash, context):
    with _effect_compute_lock:
        t0 = time.perf_counter()
        try:
            labels = _label_effects(context)
        except Exception:
            logger.exception("async effect labeling failed for %s",
                             block_hash[:16])
            labels = {}
        cold_ms = round((time.perf_counter() - t0) * 1000, 3)
        with _effect_lock:
            for unit_id, label in labels.items():
                _effect_unit_cache[(block_hash, unit_id)] = label
            while len(_effect_unit_cache) > _EFFECT_UNIT_CAP:
                _effect_unit_cache.pop(next(iter(_effect_unit_cache)))
            _effect_cold_ms[block_hash] = cold_ms
            _effect_jobs.pop(block_hash, None)


def _effects_async(record, height, unit_ids):
    """Labels for `unit_ids` at `height`, without waiting: cached
    full labels where present, `pending` elsewhere, and a background
    job started if any unit is missing. Returns (labels, info)."""
    block = record["blocks"][height]
    block_hash = block["block_hash"]
    with _effect_lock:
        labels = {u: _effect_unit_cache.get((block_hash, u))
                  for u in unit_ids}
        cold_ms = _effect_cold_ms.get(block_hash)
        job_running = block_hash in _effect_jobs
    missing = [u for u, v in labels.items() if v is None]
    if missing and not job_running:
        context = [r for r in record["outcomes"]
                   if r["status"] == "accepted" and r["height"] <= height]
        thread = threading.Thread(
            target=_run_effect_job, args=(block_hash, context),
            name=f"effect-labels-{block_hash[:12]}", daemon=True)
        with _effect_lock:
            if block_hash not in _effect_jobs:
                _effect_jobs[block_hash] = thread
                thread.start()
    ready = len(unit_ids) - len(missing)
    info = {"mode": "async_cached",
            "cache_key": "(block_hash,unit_id)",
            "block_hash": block_hash,
            "cached": not missing,
            "ready": ready,
            "pending": len(missing),
            "cold_ms": cold_ms,
            "candidate_cap": CANDIDATE_CAP,
            "exhaustive_cap": EXHAUSTIVE_CAP}
    return labels, info


def _wait_effects(timeout=120.0):
    """Test/client helper: join background labeling jobs."""
    deadline = time.perf_counter() + timeout
    while True:
        with _effect_lock:
            threads = list(_effect_jobs.values())
        if not threads:
            return True
        for thread in threads:
            thread.join(max(0.0, deadline - time.perf_counter()))
        if time.perf_counter() >= deadline:
            return False


def execute(raw_command: str, container):
    parts = raw_command.split()
    if len(parts) not in (2, 3):
        return api_response.error_response(
            "getaccountrules",
            "Usage: getaccountrules <address> [height]", "INVALID_PARAMS")
    address = parts[1]
    height = None
    if len(parts) == 3:
        try:
            height = int(parts[2])
        except ValueError:
            return api_response.error_response(
                "getaccountrules", "height must be an integer",
                "INVALID_PARAMS")
        if height < 0:
            return api_response.error_response(
                "getaccountrules", "height must be >= 0", "INVALID_PARAMS")
    t0 = time.perf_counter()
    try:
        record, cached = _record(config.STRING_DB_PATH)
    except _Refused as exc:
        # Fail-closed: a labelled refusal, named gaps/mismatch, and
        # no clauses -- never partial data under a bad head.
        return api_response.success_response("getaccountrules", {
            "status": exc.label, "detail": exc.detail, **exc.extra})
    except Exception as exc:
        logger.exception("getaccountrules failed for %s", address)
        return api_response.error_response(
            "getaccountrules", f"Failed to build account rules: {exc}",
            "INTERNAL_ERROR")
    if height is None:
        height = record["height"]
    if height > record["height"]:
        return api_response.success_response("getaccountrules", {
            "status": "unknown_height",
            "record_height": record["height"],
            "record_head": record["head_hash"][:16]})
    mine = [r for r in record["outcomes"]
            if r["sender"] == address and r["height"] <= height]
    known = any(r["sender"] == address for r in record["outcomes"])
    unit_ids = [r["clause_id"] for r in mine if r["status"] == "accepted"]
    labels, effect_info = _effects_async(record, height, unit_ids)
    root, proofs = _presence(
        mine, record["blocks"][height]["block_hash"])
    proof_by_id = {r["clause_id"]: p for r, p in zip(mine, proofs)}

    def attach(row):
        out = dict(row)
        # A failed-at-apply clause never earns an effect label; an
        # accepted clause whose async label is not computed yet
        # answers pending, labelled as such -- the synchronous read
        # never waits for the witness search.
        if row["status"] != "accepted":
            out["effect"] = None
        else:
            out["effect"] = labels.get(row["clause_id"]) \
                or _pending_effect(row)
        out["presence"] = proof_by_id[row["clause_id"]]
        return out

    clauses = [attach(r) for r in mine if r["status"] == "accepted"]
    mine = [attach(r) for r in mine]
    elapsed_ms = (time.perf_counter() - t0) * 1000
    if elapsed_ms > BUDGET_MS:
        return api_response.success_response("getaccountrules", {
            "status": "deadline_exceeded", "height": height,
            "budget_ms": BUDGET_MS})
    block = record["blocks"][height]
    head_block = record["blocks"][-1]
    return api_response.success_response("getaccountrules", {
        "status": "ok",
        "address": address,
        "account_known": known,
        "height": height,
        "record_height": record["height"],
        "record_head": record["head_hash"][:16],
        "journal_rows": record["journal_rows"],
        "system_revisions": record["system_revisions"],
        "cached": cached and effect_info["cached"],
        "effect_labeling": effect_info,
        "authoritative": {
            "verified": True,
            "head_hash": record["head_hash"],
            "head_height": record["height"],
            "head_state_hash": head_block["state_hash"],
            "height_block_hash": block["block_hash"],
            "height_state_hash": block["state_hash"],
            "checks": ["block_hash_recomputed", "parent_linkage",
                       "height_sequence", "tx_merkle_root",
                       "header_state_hash_present",
                       "consensus_proof_head_and_rule_blocks",
                       "journal_hash_chain"],
        },
        "presence": {
            "coverage_root": root,
            "leaf_count": len(mine),
            "leaf_fields": list(_LEAF_FIELDS)
            + ["rule_text_sha256", "provenance"],
            "covered_heights": [0, height],
            "covered_head_block_hash": block["block_hash"],
            "missing_coverage": [],
        },
        "elapsed_ms": round(elapsed_ms, 3),
        "clauses": clauses,
        "outcomes": mine,
    })
