"""Bounty 02 D1+D2: governance reinit dedup + history distinguish (real engine).

Answers andrei-idni's 4 Dec review points 1-2 (issue #42 comment 7408812323)
as restated in amendment A1 (POST-B02-AMANDEMEN-7POIN-2026-12-04.txt items
1-2), on main 95ad719, pinned engine 6ea436e8, fork jr11ikhsan/tau-testnet.

Mechanisms verified in main BEFORE writing these tests (fp-check gate):
  * Stored units dedup by exact text, first-sent order:
    `consensus/engine.py:2894` -- the staged accumulation appends a unit
    only `if unit not in units`. A text sent again is therefore stored
    ONCE, in first-sent position, whatever the live evaluator did with the
    re-submission. (This is what withdraws the draft SS3/SS4 latest-wins
    rule: live, the latest submission re-wins; stored, first-sent owns it.)
  * Governance activation collapses the evaluator from the stored units:
    `consensus/engine.py:1053` feeds the activation revision with
    `accumulate=False`, then `engine.py:1091` calls `proposal.reset(units)`
    with `units = chain_state.restore_plan_for(next_cons_rules,
    next_app_rules)` (`chain_state.py:2000`: consensus unit first, then
    the stored application units in order, then builtin rules not already
    stored). `tau_proposal.py:382` records the collapse as a RESET entry
    with outcome `RESET:{n}`.
  * A RESET replaces the session on replay (`tau_session.py:573`,
    `replay_entries` docstring): entries before the last RESET cannot
    affect the evaluator -- measured in N4 (run 47135639449).
  * The journal, unlike the stored units, records one REVISION per
    accepted rule tx, in tx order (N2, run 47137858249) -- so the journal
    DOES distinguish histories the stored units collapse.

What is measured here (levels that exist on main):
  D1  A,B,A through the real apply path (engine.apply_block +
      ProposalContext, the test_apply_block_governance_native.py pattern)
      in ONE block that also activates a governance update at the same
      height. Live, the third A re-wins (control session: o26=7 again);
      after the activation collapse the answer is built from the deduped
      stored units [A, B]: o26=3, o27=9, A once, B in force, no new
      transaction. The effective text is read via a child TauInterface
      fed the RESET entry's own units (the _run_spec_child pattern);
      probe rows are read from the post-reset proposal session.
  D2  Two chains, A,B vs A,B,A, each + the same activation: the
      post-activation effective texts are byte-identical (child vs
      child), but the TEST-SIDE answers differ (units[] 2 vs 3 entries;
      the extra entry is the duplicate A, credited to first-sent).
      Plus one text sent by two accounts (ALICE + BOB): two origin rows,
      owners both, mixed: true, survival credited to first-sent (ALICE).

What is TEST-SIDE (labelled as such, NOT a service answer -- the view
service, spec_text(), rule_unit_origin_v1, rule_outcomes_v1 and
clause_history are still NOT built, SS12.4):
  * `units[]`: one entry per journal submission, keyed by journal_seq.
    Per-entry status is computed from the entry's OWN journal position,
    not from the effective text alone: an entry whose exact text already
    appeared at an earlier seq is a DUPLICATE -- status `replaced`,
    `replaced_by` = first seq, effect none, survival credited to the
    first-sent entry. A first-seen entry's status is the SS4 label over
    the final effective text, with `replaced_by` naming the later entry
    that displaced each lost conjunct. `owner` / `effect` /
    `replaced_by` for a pre-activation unit are answered from the
    journal's FIRST entry for that exact text (A1 item 1).
  * Origin rows (sender per REVISION) come from tx order (the N2/N7
    premise: one REVISION per accepted rule tx, in tx order), NOT from
    any service field -- main has no sender on a journal entry.
  * The duplicate label is a TEST-SIDE decision recorded here and in
    the log as OPEN QUESTION O1: the amendment names `replaced_by` for
    the duplicate but the draft SS4 has no `duplicate` status; the
    maintainers may prefer a dedicated status instead of `replaced`.

Premises asserted here (to be confirmed or refuted by CI -- if a
premise fails in CI it is a TEST bug to fix and document, not a
design verdict):
  P1  Re-applying A after B is ACCEPTED_CHANGED live and o26 goes back
      to 7 (pointwise revision: the later unit changes the text at the
      point it applies; the draft's old latest-wins rule only makes
      sense on this premise).
  P2  REFUTED by run 47328817542 (was: re-applying an identical text
      with NOTHING changed in between is ACCEPTED_NOOP). In the block
      path a second tx carrying an identical text is ACCEPTED_CHANGED
      (D2 two-account: ALICE then BOB send R_A, both CHANGED) -- the
      receipt tracks the application event (a new tx was applied), not
      text novelty. ACCEPTED_NOOP is what a rule whose application
      cannot change the spec earns (the identity rule R_NOOP_O26, N2).
      The duplicate labelling in units[] therefore rests on TEXT
      identity + journal position (test-side), never on the receipt.
      OPEN: does a same-sender immediate re-application in the block
      path also report CHANGED, or is the second sender the trigger?
  P3  The activation block applies rule txs first, then the governance
      transition, then the RESET -- journal order [A, B, (A), activation,
      RESET] -- as in test_apply_block_governance_native.py +
      test_policy_collapse_proposal.py. CORRECTION (run 47324551847): the
      journal ALSO records STEP entries -- one REVISION + two STEPs per
      rule tx (fee-query step + apply step; WorkerSession.evaluate
      records by default), the activation revision with none, then the
      RESET. The REVISION/RESET subsequence is the order P3 claims; the
      steps interleave it. The tests below assert the full sequence.

NOT tested here (view service does not exist): a getactiverules
answer, spec_text() as a worker call, VIEW_UNAVAILABLE /
not_canonical as view answers, the holds field (D3), replay outcome
pinning (D4), second-worker width (D5), read-lock cost (D7).
"""
import re
from unittest.mock import MagicMock

import chain_state
import tau_allocator as alloc
import tau_journal as tj
import tau_proposal as tp
import tau_session as ts
from block import Block
from consensus.engine import ActiveConsensusView, TauConsensusEngine
from consensus.governance import ConsensusLifecycleManager, ConsensusRuleUpdate
from consensus.state import TauStateSnapshot

from test_b02_reorg_replay_native import (
    NATIVE_ONLY,
    REPO,
    R_DISPLACE_1,
    R_DISPLACE_2,
    _BlockDriver,
    _env,
    _live_session,
    _oracle_session,
    _plan_for,
    _probe_rows,
    _replay_prefix,
    _router,
    _run_spec_child,
    _spec_state,
    _status_test_side,
)
from test_rule_change_requests import ALICE, BOB, CAROL

# A = R_DISPLACE_1 (o26=7 && o27=9); B = R_DISPLACE_2 (o26=3).
R_A = R_DISPLACE_1
R_B = R_DISPLACE_2
# The activation rule from test_apply_block_governance_native.py (o9=5).
ACTIVATION_RULE = "always ( o9[t]:bv[16] = { #x0005 }:bv[16] )."
PROPOSER = "d4" * 48
HEIGHT = 20
BLOCK_TIMESTAMP = 1700000000


def _ws(text):
    """Collapse whitespace: stored-unit comparison modulo spacing."""
    return " ".join(str(text).split())


def _norm(text):
    """Engine-normalised text: bv hex literals -> decimal (measured run
    47133135645: get_current_spec() renders literals decimal)."""
    return " ".join(
        re.sub(r"#x([0-9a-fA-F]+)",
               lambda m: str(int(m.group(1), 16)), str(text)).split())


_CONJUNCT_RE = re.compile(
    r"o(\d+)\[t\]:bv\[24\] = \{ (\d+) \}:bv\[24\]")


def _conjuncts(unit_text):
    """Top-level `oN = {v}` assignments of a unit, as (stream, value)
    pairs in text order, on normalised text."""
    return [(int(s), int(v)) for s, v in _CONJUNCT_RE.findall(_norm(unit_text))]


def _conjunct_str(stream, value):
    return "o%d[t]:bv[24] = { %d }:bv[24]" % (stream, value)


def _count_conjunct(spec, stream, value, width=24):
    """Occurrences of one conjunct in an effective text."""
    return spec.count(
        "o%d[t]:bv[%d] = { %d }:bv[%d]" % (stream, width, value, width))


def _split_conjuncts(unit_text, effective_text):
    """(surviving, displaced) conjunct strings of a unit against the
    effective text (same normalisation as _status_test_side)."""
    effective = _norm(effective_text)
    surviving, displaced = [], []
    for stream, value in _conjuncts(unit_text):
        text = _conjunct_str(stream, value)
        (surviving if text in effective else displaced).append(text)
    return surviving, displaced


def _view_units_test_side(revisions, senders, effective_spec):
    """TEST-SIDE units[] (labelled: not a service answer).

    `revisions`: [(journal_seq, rule_text, outcome)] for the accumulate=True
    REVISION entries, in journal order. `senders`: the tx sender per
    revision, in the same order (N2/N7 premise: one REVISION per accepted
    rule tx, in tx order). One entry per SUBMISSION, keyed by journal_seq.

    Status rule (A1 items 1-2): the status of an entry is computed from
    its OWN journal position. An entry whose exact text already appeared
    at an earlier seq is a duplicate: status `replaced`, `replaced_by`
    the first seq, effect none -- survival is credited to the first-sent
    entry, which keeps the owner/effect. A first-seen entry takes the
    SS4 label over the final effective text, with `replaced_by` naming
    the later entry that displaced each lost conjunct (OPEN QUESTION O1
    in the log: maintainers may prefer a dedicated `duplicate` status
    over `replaced` for the duplicate entry).
    """
    first_seq = {}
    sender_by_seq = {}
    owners_by_text = {}
    for (seq, text, _outcome), sender in zip(revisions, senders):
        sender_by_seq[seq] = sender
        if text not in first_seq:
            first_seq[text] = seq
        if sender not in owners_by_text.setdefault(text, []):
            owners_by_text[text].append(sender)
    units = []
    for (seq, text, outcome), sender in zip(revisions, senders):
        owners = list(owners_by_text[text])
        if first_seq[text] != seq:
            first = first_seq[text]
            units.append({
                "journal_seq": seq, "sender": sender,
                "owner": sender_by_seq[first], "owners": owners,
                "mixed": len(owners) > 1,
                "status": "replaced", "surviving": [], "displaced": [],
                "effect": [],
                "replaced_by": [first],
                "outcome": outcome,
                "note": ("duplicate submission; survival credited to "
                         "first-sent seq %d" % first),
            })
            continue
        surviving, displaced = _split_conjuncts(text, effective_spec)
        status = _status_test_side(text, effective_spec)
        replaced_by = []
        for stream, value in _conjuncts(text):
            if _conjunct_str(stream, value) in surviving:
                continue
            for seq2, text2, _o2 in revisions:
                # Only a later FIRST-SEEN entry can displace: a later
                # duplicate re-asserts the same text, it displaces
                # nothing of its own.
                if seq2 <= seq or first_seq[text2] != seq2:
                    continue
                if any(s == stream and v != value
                       for s, v in _conjuncts(text2)):
                    replaced_by.append(seq2)
                    break
        units.append({
            "journal_seq": seq, "sender": sender,
            "owner": sender, "owners": owners,
            "mixed": len(owners) > 1,
            "status": status, "surviving": surviving,
            "displaced": displaced, "effect": list(surviving),
            "replaced_by": replaced_by, "outcome": outcome,
            "note": "",
        })
    return units


# --- the activation block (test_apply_block_governance_native.py pattern) ---

def _activation_proposal(candidate_rules):
    """A ProposalContext over the real worker, with respawn + rebuild
    (the governance test's shape -- rebuild replays the proposal
    journal, which understands RESET)."""
    plan = _plan_for(candidate_rules)
    snapshot = alloc.DbMappingSnapshot()

    def respawn(current_plan):
        session = ts.WorkerSession.spawn(_router(), cwd=REPO, env=_env(),
                                         plan=current_plan)
        session.begin_proposal(alloc.Allocator(snapshot, width=current_plan.width))
        return session

    def rebuild(proposal_journal, current_plan):
        # The node's own replay, which understands RESET.
        return ts.replay_entries(None, proposal_journal.entries(),
                                 respawn=lambda: respawn(current_plan))

    return tp.ProposalContext(
        session=respawn(plan),
        journal=tj.Journal(authoritative=False),
        allocator=alloc.Allocator(snapshot, width=plan.width, label="proposal"),
        plan=plan, rebuild=rebuild, respawn=respawn,
    )


def _run_activation_block(proposal, txs):
    """One block at HEIGHT carrying `txs` AND a scheduled governance
    update activating at HEIGHT. Returns (result, update)."""
    engine = TauConsensusEngine(state_store=MagicMock())
    engine._state_store.commit.side_effect = lambda snap: snap
    update = ConsensusRuleUpdate(rule_revisions=[ACTIVATION_RULE],
                                 activate_at_height=HEIGHT,
                                 proposer_pubkey=PROPOSER)
    lm = ConsensusLifecycleManager(active_validators=[PROPOSER])
    lm.update_payloads[update.update_id] = update
    lm.scheduled_updates = [(HEIGHT, update.update_id)]
    parent = TauStateSnapshot(
        state_hash="0" * 64, tau_bytes=b"",
        metadata={"balances": {ALICE: 1000000, BOB: 1000000,
                               CAROL: 1000000, PROPOSER: 1000},
                  "sequence_numbers": {},
                  "last_transfer_ts": {},
                  "lifecycle_manager": lm,
                  "active_consensus_id": ""},
    )
    view = ActiveConsensusView(target_height=HEIGHT, consensus_rules="",
                               active_validators=[bytes.fromhex(PROPOSER)])
    block = Block.create(block_number=HEIGHT, previous_hash="0" * 64,
                         transactions=list(txs), proposer_pubkey=PROPOSER,
                         timestamp=BLOCK_TIMESTAMP)
    result = engine.apply_block(view, block, parent,
                                session=proposal.session, proposal=proposal)
    return result, update


def _run_chain(tmp_path, name, tx_specs):
    """Run one activation chain and extract everything the assertions
    need, then dispose the proposal. `tx_specs`: [(sender, rule)].
    Returns a dict of plain data (journal entries are in-memory
    objects, still readable after dispose)."""
    proposal = _activation_proposal([R_A, R_B, ACTIVATION_RULE])
    try:
        driver = _BlockDriver()
        txs = [driver.rule_tx(sender, rule) for sender, rule in tx_specs]
        tx_ids = [t["tx_id"] for t in txs]
        result, update = _run_activation_block(proposal, txs)
        assert result.accepted_tx_ids == tx_ids, (
            f"{name}: not all rule txs accepted: {result.outcomes!r}")
        assert result.invalid_tx_ids == [], (
            f"{name}: rejected txs: {result.outcomes!r}")
        assert result.governance_changes["activated_updates"] == [
            update.update_id_hex], (
            f"{name}: activation did not fire: "
            f"{result.governance_changes!r}")
        entries = proposal.journal.entries()
        proposal.journal.verify_chain()
        resets = [e for e in entries if e.kind == tj.RESET]
        assert len(resets) == 1, (
            f"{name}: expected exactly one RESET, got "
            f"{[e.kind for e in entries]}")
        reset_entry = resets[0]
        assert reset_entry.outcome == "RESET:%d" % len(reset_entry.units), (
            f"{name}: RESET outcome {reset_entry.outcome!r} does not name "
            f"its unit count {len(reset_entry.units)}")
        # The stored application rules, as the block committed them.
        app_lines = [ln for ln in result.next_snapshot.tau_bytes.decode(
            "utf-8").split("\n") if ln.strip()]
        # The RESET units are exactly the restore plan for the committed
        # state (test_policy_collapse_proposal.py pattern).
        expected_units = [
            (str(u["text"]), bool(u["persist"]))
            for u in chain_state.restore_plan_for(
                result.next_snapshot.metadata["consensus_rules_state"],
                result.next_snapshot.tau_bytes.decode("utf-8"))
            if str(u["text"]).strip()
        ]
        assert list(reset_entry.units) == expected_units, (
            f"{name}: RESET units are not the restore plan:\n"
            f"journal: {list(reset_entry.units)!r}\n"
            f"plan:    {expected_units!r}")
        rows = _probe_rows(proposal.session, (9, 26, 27, 28))
        rev, _tp = _spec_state(proposal.session)
        return {
            "name": name, "entries": list(entries),
            # The ORIGINAL journal (with the fingerprints the live
            # session recorded, results included) -- D1 replays it, so
            # it must not be re-recorded: re-recording drops the
            # per-entry results and the fingerprints stop matching.
            "journal": proposal.journal, "plan": proposal.plan,
            "reset_units": list(reset_entry.units),
            "reset_texts": [t for t, _p in reset_entry.units],
            "app_lines": app_lines, "rows": rows, "rev": rev,
            "result": result,
        }
    finally:
        proposal.dispose()


def _num(value):
    """An engine output value as an int (hex '#x..' or plain decimal)."""
    text = str(value).strip()
    if text.startswith("#x"):
        return int(text[2:], 16)
    return int(text, 0)


# --- D1: governance reinit dedup ----------------------------------------------

@NATIVE_ONLY
def test_b02_governance_reinit_dedup_native(temp_database, tmp_path):
    # 0. Control (premise P1): live, WITHOUT any activation, A,B,A ends
    #    with the third A re-winning -- o26 back to 7. The activation
    #    below is what overturns this, not the re-submission itself.
    journal = tj.Journal(authoritative=False)
    live, _plan = _live_session([R_A, R_B], journal)
    try:
        for rule in (R_A, R_B, R_A):
            live.apply_rule(rule)
            assert (live.last_receipt() or {}).get("outcome") == \
                "ACCEPTED_CHANGED", (
                f"control: re-applying a rule did not change the spec: "
                f"{live.last_receipt()!r}")
        control_entries = journal.entries()
        assert [e.kind for e in control_entries] == [tj.REVISION] * 3
        assert [e.rule_text for e in control_entries] == [R_A, R_B, R_A]
        assert _probe_rows(live) == {26: 7, 27: 9, 28: None}, (
            "control: live A,B,A did not end with A re-winning (o26=7)")
    finally:
        live.dispose()

    # 1. The same history + a governance activation in the same block.
    chain = _run_chain(tmp_path, "b02-d1",
                       [(ALICE, R_A), (BOB, R_B), (ALICE, R_A)])
    entries = chain["entries"]
    # CORRECTION (run 47324551847): the block path journals STEP entries
    # too -- one REVISION + two STEPs per rule tx (the fee-query step and
    # the apply step; WorkerSession.evaluate records by default), the
    # activation revision with none, then the RESET. The REVISION/RESET
    # subsequence is the order P3 claims; the steps interleave it.
    assert [e.kind for e in entries] == [
        tj.REVISION, tj.STEP, tj.STEP,
        tj.REVISION, tj.STEP, tj.STEP,
        tj.REVISION, tj.STEP, tj.STEP,
        tj.REVISION, tj.RESET], (
        f"D1 journal order is not [A, B, A, activation, RESET] with two "
        f"STEPs per rule tx: {[(e.seq, e.kind) for e in entries]}")
    rev_reset = [e for e in entries
                 if e.kind in (tj.REVISION, tj.RESET)]
    assert [e.kind for e in rev_reset] == [
        tj.REVISION, tj.REVISION, tj.REVISION, tj.REVISION, tj.RESET]
    assert [e.seq for e in rev_reset] == [1, 4, 7, 10, 11]
    apply_revs = rev_reset[:3]
    assert [e.rule_text for e in apply_revs] == [R_A, R_B, R_A]
    assert all(e.accumulate for e in apply_revs)
    assert [e.outcome for e in apply_revs] == ["ACCEPTED_CHANGED"] * 3
    assert all(e.phase == tj.PHASE_SPECULATIVE for e in rev_reset), (
        [e.phase for e in rev_reset])
    activation = rev_reset[3]  # 4th REVISION (entries[9]: STEPs interleave)
    assert activation.rule_text == ACTIVATION_RULE
    assert activation.accumulate is False, (
        "an activation revision must not be recorded as part of the "
        "application-rules accumulation (engine.py:1053)")
    assert activation.outcome == "ACCEPTED_CHANGED"

    # 2. The stored units dedup: the committed application rules hold A
    #    ONCE (first-sent) + B -- the duplicate A never entered storage
    #    (engine.py:2894 `if unit not in units`).
    assert [_ws(ln) for ln in chain["app_lines"]] == [_ws(R_A), _ws(R_B)], (
        f"D1 stored application rules are not [A, B]: {chain['app_lines']!r}")
    texts = chain["reset_texts"]
    assert [_ws(t) for t in texts[:3]] == [
        _ws(ACTIVATION_RULE), _ws(R_A), _ws(R_B)], (
        f"D1 RESET units do not start [activation, A, B]: {texts[:3]!r}")
    assert sum(1 for t in texts if _ws(t) == _ws(R_A)) == 1, (
        f"D1 RESET units hold A more than once: {texts!r}")
    assert sum(1 for t in texts if _ws(t) == _ws(R_B)) == 1

    # 3. After the activation the third A is gone: B is in force again
    #    (o26=3, o27=9) with no new transaction, and the activation
    #    rule itself is in force (o9=5).
    assert chain["rows"] == {9: 5, 26: 3, 27: 9, 28: None}, (
        f"D1 post-activation probe rows: {chain['rows']!r}")

    # 4. Effective text, read from a child TauInterface fed the RESET
    #    entry's own units in recorded order: A once (its surviving
    #    conjunct o27=9 appears once; its displaced conjunct o26=7 is
    #    absent), B in force (o26=3 once), activation in force (o9=5).
    child = _run_spec_child(tmp_path, "b02-d1-reset", texts, [{"1": "1"}])
    spec = child["spec"]
    assert _count_conjunct(spec, 27, 9) == 1, (
        f"D1 effective text: o27=9 not exactly once: {spec!r}")
    assert _count_conjunct(spec, 26, 3) == 1, (
        f"D1 effective text: o26=3 not exactly once: {spec!r}")
    assert _count_conjunct(spec, 26, 7) == 0, (
        f"D1 effective text still holds displaced o26=7: {spec!r}")
    assert _count_conjunct(spec, 9, 5, width=16) == 1, (
        f"D1 effective text: activation o9=5 not exactly once: {spec!r}")
    assert _num(child["rows"][0].get("26")) == 3
    assert _num(child["rows"][0].get("27")) == 9
    assert _num(child["rows"][0].get("9")) == 5

    # 5. TEST-SIDE units[]: one entry per submission, keyed by
    #    journal_seq; status from each entry's own journal position.
    senders = [ALICE, BOB, ALICE]
    revisions = [(e.seq, e.rule_text, e.outcome) for e in apply_revs]
    units = _view_units_test_side(revisions, senders, spec)
    assert [u["journal_seq"] for u in units] == [1, 4, 7]
    u1, u2, u3 = units
    # First-sent A: partly_replaced -- o27=9 survives, o26=7 displaced
    # by seq 4 (B); owner/effect/replaced_by from the first entry.
    assert u1["status"] == "partly_replaced", u1
    assert u1["surviving"] == ["o27[t]:bv[24] = { 9 }:bv[24]"], u1
    assert u1["displaced"] == ["o26[t]:bv[24] = { 7 }:bv[24]"], u1
    assert u1["effect"] == ["o27[t]:bv[24] = { 9 }:bv[24]"], u1
    assert u1["replaced_by"] == [4], u1
    assert u1["owner"] == ALICE and u1["sender"] == ALICE, u1
    # B: in force, all of it.
    assert u2["status"] == "in_force", u2
    assert u2["surviving"] == ["o26[t]:bv[24] = { 3 }:bv[24]"], u2
    assert u2["displaced"] == [] and u2["replaced_by"] == [], u2
    assert u2["owner"] == BOB, u2
    # Duplicate A (seq 7): contributes nothing; survival credited to
    # first-sent seq 1; owner from the first entry for that exact text.
    assert u3["status"] == "replaced", u3
    assert u3["replaced_by"] == [1], u3
    assert u3["effect"] == [] and u3["surviving"] == [], u3
    assert u3["owner"] == ALICE and u3["sender"] == ALICE, u3
    assert u3["owners"] == [ALICE] and u3["mixed"] is False, u3

    # 6. Below the last RESET the answer comes from the reset baseline
    #    (N4 pattern): the anchored rebuild starts at the last RESET and
    #    the full replay THROUGH the RESET gives the same answer -- the
    #    pre-RESET third A (o26=7) cannot leak into either.
    assert tj.last_reset_index(entries) == 10  # 0-based index into the
    # 11-entry journal (4th REVISION + 6 STEPs before the RESET).
    journal = chain["journal"]
    plan = chain["plan"]
    rebuilt = _oracle_session(journal, plan, "b02-d1-reset")
    try:
        assert _spec_state(rebuilt)[0] == chain["rev"]
        assert _probe_rows(rebuilt, (9, 26, 27, 28)) == chain["rows"]
    finally:
        rebuilt.dispose()
    full = _replay_prefix(journal.entries(), journal.fingerprints(),
                          plan, start_at_last_reset=False)
    try:
        assert _spec_state(full)[0] == chain["rev"]
        assert _probe_rows(full, (9, 26, 27, 28)) == chain["rows"]
    finally:
        full.dispose()


# --- D2: history distinguish --------------------------------------------------

@NATIVE_ONLY
def test_b02_history_distinguish_native(temp_database, tmp_path):
    # Two chains, same activation, histories A,B vs A,B,A.
    chain_ab = _run_chain(tmp_path, "b02-d2-ab",
                          [(ALICE, R_A), (BOB, R_B)])
    chain_aba = _run_chain(tmp_path, "b02-d2-aba",
                           [(ALICE, R_A), (BOB, R_B), (ALICE, R_A)])
    for chain in (chain_ab, chain_aba):
        # Both chains store the same deduped units [A, B] ...
        assert [_ws(ln) for ln in chain["app_lines"]] == [
            _ws(R_A), _ws(R_B)], (
            f"{chain['name']} stored rules are not [A, B]: "
            f"{chain['app_lines']!r}")
        # ... and collapse through the same RESET units.
        assert [_ws(t) for t in chain["reset_texts"][:3]] == [
            _ws(ACTIVATION_RULE), _ws(R_A), _ws(R_B)]
    assert chain_ab["reset_units"] == chain_aba["reset_units"], (
        "the two chains collapsed through different RESET units")
    assert chain_ab["rows"] == chain_aba["rows"] == \
        {9: 5, 26: 3, 27: 9, 28: None}

    # ... so the effective texts are byte-identical (child vs child,
    # each fed its own chain's RESET units in recorded order).
    child_ab = _run_spec_child(tmp_path, "b02-d2-ab-reset",
                               chain_ab["reset_texts"], [{"1": "1"}])
    child_aba = _run_spec_child(tmp_path, "b02-d2-aba-reset",
                                chain_aba["reset_texts"], [{"1": "1"}])
    assert child_ab["spec"] == child_aba["spec"], (
        f"D2 effective texts differ:\nA,B:   {child_ab['spec']!r}\n"
        f"A,B,A: {child_aba['spec']!r}")

    # ... but the TEST-SIDE answers DIFFER: units[] 2 vs 3 entries, and
    # the per-entry status lists differ -- the stored units cannot tell
    # these histories apart; the journal can.
    def _units(chain, senders):
        revs = [(e.seq, e.rule_text, e.outcome)
                for e in chain["entries"] if e.kind == tj.REVISION
                and e.accumulate]
        return _view_units_test_side(revs, senders, child_ab["spec"])

    units_ab = _units(chain_ab, [ALICE, BOB])
    units_aba = _units(chain_aba, [ALICE, BOB, ALICE])
    # CORRECTION (run 47324551847): journal_seq counts the STEP entries
    # too, so the accumulate REVISIONs sit at seqs 1, 4 (A,B) and 1, 4, 7
    # (A,B,A) -- not 1, 2 / 1, 2, 3. The units are still keyed by their
    # true journal seqs; the count (2 vs 3) is the distinguishing claim.
    assert [u["journal_seq"] for u in units_ab] == [1, 4]
    assert [u["journal_seq"] for u in units_aba] == [1, 4, 7]
    assert [u["status"] for u in units_ab] == [
        "partly_replaced", "in_force"], units_ab
    assert [u["status"] for u in units_aba] == [
        "partly_replaced", "in_force", "replaced"], units_aba
    assert units_aba[2]["replaced_by"] == [1], units_aba[2]
    assert units_aba[2]["effect"] == [], units_aba[2]
    assert units_aba[0]["owner"] == ALICE, units_aba[0]
    # The shared entries agree (same first-sent history); the difference
    # is exactly the duplicate submission the second chain carries.
    assert units_ab[0] == units_aba[0] and units_ab[1] == units_aba[1]

    # One text sent by two accounts (ALICE + BOB): two origin rows,
    # owners both, mixed: true, survival credited to first-sent (ALICE).
    chain_aa = _run_chain(tmp_path, "b02-d2-two-accounts",
                          [(ALICE, R_A), (BOB, R_A)])
    entries_aa = chain_aa["entries"]
    rev_reset_aa = [e for e in entries_aa
                    if e.kind in (tj.REVISION, tj.RESET)]
    assert [e.kind for e in rev_reset_aa] == [
        tj.REVISION, tj.REVISION, tj.REVISION, tj.RESET], (
        f"D2 two-account journal: {[(e.seq, e.kind) for e in entries_aa]}")
    revs_aa = [(e.seq, e.rule_text, e.outcome)
               for e in entries_aa if e.kind == tj.REVISION
               and e.accumulate]
    assert [r[1] for r in revs_aa] == [R_A, R_A]
    # P2 REFUTED (run 47328817542): the second identical submission is
    # ACCEPTED_CHANGED, not ACCEPTED_NOOP -- in the block path the
    # receipt tracks the application event, not text novelty. The
    # duplicate is still a duplicate: the STORED units hold the text
    # once (next assert), and the test-side units[] labels it `replaced`
    # from text identity, not from the receipt.
    assert [r[2] for r in revs_aa] == ["ACCEPTED_CHANGED",
                                      "ACCEPTED_CHANGED"], (
        f"D2 two-account outcomes: {[r[2] for r in revs_aa]!r}")
    # The stored units hold the text once.
    assert [_ws(ln) for ln in chain_aa["app_lines"]] == [_ws(R_A)]
    assert chain_aa["rows"] == {9: 5, 26: 7, 27: 9, 28: None}
    child_aa = _run_spec_child(tmp_path, "b02-d2-aa-reset",
                               chain_aa["reset_texts"], [{"1": "1"}])
    assert _count_conjunct(child_aa["spec"], 26, 7) == 1, (
        f"D2 two-account text: o26=7 not exactly once: "
        f"{child_aa['spec']!r}")
    assert _count_conjunct(child_aa["spec"], 27, 9) == 1
    units_aa = _view_units_test_side(revs_aa, [ALICE, BOB],
                                     child_aa["spec"])
    assert [u["journal_seq"] for u in units_aa] == [1, 4]
    u1, u2 = units_aa
    assert u1["status"] == "in_force", u1
    assert u1["owners"] == [ALICE, BOB] and u1["mixed"] is True, u1
    assert u1["owner"] == ALICE, u1  # survival credited to first-sent
    assert u2["status"] == "replaced" and u2["replaced_by"] == [1], u2
    assert u2["sender"] == BOB and u2["owner"] == ALICE, u2
    assert u2["owners"] == [ALICE, BOB] and u2["mixed"] is True, u2
    assert u2["effect"] == [], u2
