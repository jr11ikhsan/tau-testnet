"""Bounty 02 revision proof: reorg / restart / replay, two nodes (real engine).

Executes the executable part of REVISI-B02-DRAFT.md SS12.3, only at levels
that exist on main 95ad719. What is NOT built (SS12.4) is NOT tested here:
no getactiverules, no spec_text(), no rule_unit_origin_v1, no
rule_outcomes_v1, no clause_history, no VIEW_UNAVAILABLE / not_canonical
view answers, no verified-answer cache. Per-unit statuses
(partly_replaced / in_force) are computed TEST-SIDE from the SS4 rules
over the effective text and are labelled as such -- they are not service
answers. MEASURED (run 47118804924): the worker protocol has NO op that
returns spec text -- WorkerSession._spec is a SpeculationSession exposing
only time_point / spec_revision, so the effective text is read the way
tests/test_stake_switch_spike_native.py does: ONE TauInterface per fresh
child subprocess (two interpreters in one process poison each other),
rules fed through the i0/u route, get_current_spec() read in the child.
Where the text is not readable (worker sessions), identity is proven on
(spec_revision, materialised step outputs) instead.

Levels that ARE measured:
  N1  displacement, on two independent WorkerSessions fed the same
      committed journal + a full replay from block 0.
  N2+N7 sender attribution + journal-to-transaction matching, through
      the real apply path (engine.apply_block + ProposalContext, the
      test_apply_block_abcd_native.py pattern): one REVISION per
      accepted rule tx, in tx order.
  N3  registry and authority, on the Chain harness (the
      test_b02_revision_proof_native.py Driver / checkpoint), read via
      getruleoffers / getapprovalslots over rule_clauses_v1.
  N4  earlier block: prefix replays of the journal + a RESET baseline.
  N5  restart / replay: load_state_from_db reload + reconstruction
      from the journal alone.
  N6  differential: seeded random sequences vs an independent oracle
      session fed the same committed journal.
  M1-M2 reorg harness (mock engine): a displacing registry change on
      the losing fork disappears with it; the displaced unit is
      in_force again on the winner; restart == a fresh node that only
      followed the winner.

Run this file on its own; the full native suite has a known flaky segfault.
"""
import json
import os
import pathlib
import random
import sys
import types

import pytest

import chain_state
import db
import tau_defs
import tau_journal as tj
import tau_policy
import tau_reconstruction as tr
import tau_session as ts
from bls_keys import SK_ALICE, SK_BOB, SK_CAROL, SK_MALLORY, sign_tx
from commands import getapprovalslots, getruleoffers
from consensus import sender_policy
from consensus.approvals import STATUS_EXECUTED, STATUS_FAILED, STATUS_OPEN

from test_b02_revision_proof_native import (
    KIND_SET_R2,
    Driver,
    _authority_key,
    _block,
    _body,
    _checkpoint,
    _data,
    _engine_verdict,
    _guard_key,
    _guard_text,
    _policy_key,
    _policy_text,
    _registry_dict,
    _reload,
    _view_bodies,
)
from test_rule_change_release import Chain, LATE, _vote
from test_rule_change_requests import (
    ALICE, BOB, CAROL, KIND_REVOKE, KIND_REVOKE_GUARD, KIND_SET,
    KIND_SET_GUARD, MALLORY, _lm, _logs, _request, _tx,
)

# --- the mock-engine reorg harness (registry reorg, M1-M2) --------------------
from test_authority_chain_apply import (
    SLOT as AUTH_SLOT,
    SET as AUTH_SET,
    Wired as AuthWired,
    _body as _auth_body,
    _key as _auth_key,
    _req as _auth_req,
    _tx as _auth_tx,
)
from test_reorg_deep_chain import BASE_TS, FUNDED_ACCOUNT, quiet
from test_retractable_reorg import RetractableReorgTestCase


def _native_available():
    try:
        import tau_native
        tau_native.load_tau_module()
        return True
    except Exception:
        return False


NATIVE_ONLY = pytest.mark.skipif(not _native_available(),
                                 reason="native tau module not built")

REPO = str(pathlib.Path(__file__).resolve().parent.parent)
TIMEOUT = 120.0
TIMESTAMP = 1234567890

GUARD_INDEX = tau_defs.RULE_CHANGE_GUARD_INDEX
POLICY_STREAM = tau_defs.USER_POLICY_STREAM_INDEX
SK_BY_ACCOUNT = {ALICE: SK_ALICE, BOB: SK_BOB, CAROL: SK_CAROL, MALLORY: SK_MALLORY}


@pytest.fixture
def real():
    """A real policy worker behind both consensus pools."""
    env = dict(os.environ)
    env["PYTHONPATH"] = REPO + os.pathsep + env.get("PYTHONPATH", "")
    ev = tau_policy.PolicyEvaluator(cwd=REPO, env=env, timeout=TIMEOUT)
    for pool in ("apply", "admission"):
        sender_policy.set_evaluator(pool, ev)
    yield ev
    for pool in ("apply", "admission"):
        sender_policy.set_evaluator(pool, None)
    ev.close()


@pytest.fixture
def chain():
    lm = _lm()
    c = Chain(lm)
    c.balances = {ALICE: 100000, CAROL: 100000, MALLORY: 100000, BOB: 0}
    return c


# --- displacement rules (SS12.3, named probe) ---------------------------------

# Unit 1 writes o26=7 and o27=9; unit 2 rewrites o26 to 3. Pointwise
# revision (SS1): unit 2 displaces unit 1 on o26 only, so the effective
# text must carry 3 and 9, and 7 must be gone.
R_DISPLACE_1 = ("always ( (o26[t]:bv[24] = { #x000007 }:bv[24]) && "
                "(o27[t]:bv[24] = { #x000009 }:bv[24]) ).")
R_DISPLACE_2 = "always ( o26[t]:bv[24] = { #x000003 }:bv[24] )."
R_NOOP_O26 = "always ( o26[t]:bv[24] = o26[t]:bv[24] )."
# A rule the engine must reject (width mismatch on the literal).
R_REJECTED = "always ( o26[t]:bv[24] = { #x000007 }:bv[8] )."
# A pre-RESET rule, used only to prove the reset baseline is what a
# post-RESET replay answers from (N4).
R_PRE_RESET = "always ( o28[t]:bv[24] = { #x000005 }:bv[24] )."
R_BASELINE = "always ( o29[t]:bv[24] = { #x00000b }:bv[24] )."


def _env():
    env = dict(os.environ)
    env["PYTHONPATH"] = REPO + os.pathsep + env.get("PYTHONPATH", "")
    return env


def _router():
    with open(os.path.join(REPO, "genesis.tau")) as fh:
        return f"always ( {fh.read().strip()} )."


def _num(value):
    """An engine output value as an int (hex '#x..' or plain decimal)."""
    text = str(value).strip()
    if text.startswith("#x"):
        return int(text[2:], 16)
    return int(text, 0)


def _probe_rows(session, streams=(26, 27, 28)):
    """Materialised outputs of one plain step, per stream (None when a
    stream does not materialise). The behaviour-level view of a session's
    effective spec -- used wherever the text itself is not readable."""
    out = session.evaluate({"i1": "#x000001"}, multi=True, record=False)
    return {s: (None if out.get(s) is None else _num(out.get(s)))
            for s in streams}


def _spec_state(session):
    """(spec_revision, time_point) of a session, from the worker protocol."""
    state = session._spec.state()
    return state.get("spec_revision"), state.get("time_point")


# --- spec TEXT via a child-process TauInterface (spike-test pattern) ---------
# Measured (run 47118804924): the worker protocol has NO op that returns
# spec text -- WorkerSession._spec is a SpeculationSession exposing only
# time_point / spec_revision. That is exactly the SS2.3 gap the design
# answers with spec_text(). Until that call exists, the text is read the
# way tests/test_stake_switch_spike_native.py does: ONE TauInterface per
# fresh subprocess (two interpreters in one process poison each other),
# rules fed through the i0/u route, get_current_spec() read in the child,
# JSON emitted on stdout, os._exit(0) before native teardown.
_SPEC_CHILD_PREAMBLE = r'''
import json, os, sys, tempfile
os.environ["TAU_ENV"] = "test"
os.environ["TAU_FORCE_TEST"] = "0"
import config
config.set_database_path(os.environ["SPEC_DB"])
import db; db.init_db()
import tau_native

SENTINEL = "SPEC_RESULT "
boot = tempfile.NamedTemporaryFile("w", suffix=".tau", delete=False)
boot.write(ROUTER + "\n"); boot.close()
iface = tau_native.TauInterface(boot.name)

def apply_rule(text):
    return iface.communicate(rule_text=text, target_output_stream_index=0)

def step(inputs):
    return iface.communicate_multi(input_stream_values=inputs)

def emit(obj):
    print("\n" + SENTINEL + json.dumps(obj))
    sys.stdout.flush()
    os._exit(0)
'''


def _run_spec_child(tmp_path, name, rules, probes):
    """Apply `rules` in a fresh child TauInterface and return
    {"spec": effective text, "rows": [probe outputs]}. `probes` is a list
    of input dicts with string keys / bare string values."""
    import subprocess
    body = (
        "RULES = " + json.dumps(list(rules)) + "\n"
        "PROBES = " + json.dumps(probes) + "\n"
        "for _rule in RULES:\n"
        "    apply_rule(_rule)\n"
        "res = {\"spec\": iface.get_current_spec(), \"rows\": []}\n"
        "for _inp in PROBES:\n"
        "    _o = step(_inp)\n"
        "    res[\"rows\"].append({str(k): str(v) for k, v in _o.items()})\n"
        "emit(res)\n"
    )
    script = tmp_path / (name + ".py")
    # ROUTER must be defined BEFORE the preamble: the preamble boots
    # the interpreter from ROUTER at its own top level.
    script.write_text(
        "ROUTER = " + json.dumps(_router()) + "\n"
        + _SPEC_CHILD_PREAMBLE
        + "\n" + body)
    env = dict(os.environ)
    env["SPEC_DB"] = str(tmp_path / (name + ".db"))
    env["PYTHONPATH"] = REPO + os.pathsep + env.get("PYTHONPATH", "")
    proc = subprocess.run(
        [sys.executable, str(script)],
        capture_output=True, text=True, env=env, timeout=180)
    line = next((l for l in proc.stdout.splitlines()
                 if l.startswith("SPEC_RESULT ")), None)
    assert proc.returncode == 0, (
        f"spec child {name} exited {proc.returncode}\n"
        f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
    assert line is not None, (
        f"spec child {name} produced no result line\n"
        f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
    return json.loads(line[len("SPEC_RESULT "):])


def _plan_for(rules):
    return tr.plan_representation(history_rules=list(rules),
                                  candidate_rules=list(rules))


def _live_session(rules, journal):
    """A WorkerSession under the plan for `rules`, recording into `journal`."""
    plan = _plan_for(rules)
    session = ts.WorkerSession.spawn(_router(), cwd=REPO, env=_env(), plan=plan)
    session.journal = journal
    return session, plan


def _oracle_session(journal, plan, tip_id):
    """An independent session reconstructed from `journal` alone, fingerprint
    verified per entry (WorkerSession.reconstruct, verify=True)."""
    import tau_allocator as alloc
    snapshot = alloc.DbMappingSnapshot()
    descriptor = tr.ReconstructionDescriptor.capture(
        journal=journal, tip_id=tip_id, plan=plan)
    return ts.WorkerSession.reconstruct(
        _router(), journal=journal, plan=plan, snapshot=snapshot,
        descriptor=descriptor, cwd=REPO, env=_env(), verify=True)


def _status_test_side(unit_text, effective_text):
    """SS4 per-unit status, TEST-SIDE derivation from the effective text
    (labelled as such: this is not a service answer). A unit's conjuncts
    are its top-level 'oN = {v}' assignments; a conjunct survives if its
    normalised form appears in the effective text."""
    import re

    def _norm(text):
        # MEASURED (run 47133135645): get_current_spec() normalises bv
        # literals to DECIMAL ("{ 3 }:bv[24]"), while rule texts use hex
        # ("{ #x000003 }:bv[24]"). Canonicalise hex literals to decimal
        # before comparing, and match either form when extracting.
        text = re.sub(r"#x([0-9a-fA-F]+)",
                      lambda m: str(int(m.group(1), 16)), str(text))
        return " ".join(text.split())

    conjuncts = re.findall(r"o\d+\[t\]:bv\[24\] = \{ (?:#[x0-9a-f]+|\d+) \}:bv\[24\]",
                           _norm(unit_text))
    if not conjuncts:
        return "unknown"
    effective = _norm(effective_text)
    surviving = [c for c in conjuncts if c in effective]
    if len(surviving) == len(conjuncts):
        return "in_force"
    if surviving:
        return "partly_replaced"
    return "replaced"


# --- N1: displacement probe ---------------------------------------------------

@NATIVE_ONLY
def test_displacement_probe_two_nodes_and_full_replay(temp_database, tmp_path):
    rules = [R_DISPLACE_1, R_DISPLACE_2]
    journal = tj.Journal(authoritative=False)
    live, plan = _live_session(rules, journal)
    try:
        r1 = live.apply_rule(R_DISPLACE_1)
        assert (live.last_receipt() or {}).get("outcome") == "ACCEPTED_CHANGED"
        r2 = live.apply_rule(R_DISPLACE_2)
        assert (live.last_receipt() or {}).get("outcome") == "ACCEPTED_CHANGED"
        assert len(journal.entries()) == 2
        assert [e.kind for e in journal.entries()] == [tj.REVISION, tj.REVISION]
        journal.verify_chain()
        rev_live, _tp = _spec_state(live)

        # Behaviour: the displacement is materialised (o26=3, o27=9).
        assert _probe_rows(live) == {26: 3, 27: 9, 28: None}

        # Journal side: a second node (independent reconstruct, fingerprint
        # verified) and a full replay from block 0 agree on the state.
        oracle = _oracle_session(journal, plan, "b02-n1-oracle")
        try:
            assert _spec_state(oracle)[0] == rev_live
            assert _probe_rows(oracle) == _probe_rows(live)
        finally:
            oracle.dispose()
        replayed = _oracle_session(journal, plan, "b02-n1-replay")
        try:
            assert _spec_state(replayed)[0] == rev_live
            assert _probe_rows(replayed) == _probe_rows(live)
        finally:
            replayed.dispose()
    finally:
        live.dispose()

    # Text side: the effective text is read from a TauInterface in a
    # fresh child process per node (the worker protocol has no spec-text
    # op -- SS2.3). Three children, same history: second node, full
    # replay from block 0 -- all three texts byte-identical.
    probes = [{"1": "1"}]
    child_a = _run_spec_child(tmp_path, "b02-n1-a", rules, probes)
    child_b = _run_spec_child(tmp_path, "b02-n1-b", rules, probes)
    child_c = _run_spec_child(tmp_path, "b02-n1-c", rules, probes)
    spec = child_a["spec"]
    assert child_b["spec"] == spec and child_c["spec"] == spec
    # The engine's get_current_spec() renders bv literals DECIMAL
    # (measured run 47133135645), not the hex of the rule texts.
    assert "{ 3 }:bv[24]" in spec, f"effective text lost o26=3: {spec!r}"
    assert "{ 9 }:bv[24]" in spec, f"effective text lost o27=9: {spec!r}"
    assert "{ 7 }:bv[24]" not in spec, f"displaced o26=7 still in text: {spec!r}"
    # The child's probe rows tie the text to the journal sessions' rows.
    assert _num(child_a["rows"][0].get("26")) == 3
    assert _num(child_a["rows"][0].get("27")) == 9
    # TEST-SIDE SS4 statuses (labelled: derived here, not a service).
    assert _status_test_side(R_DISPLACE_1, spec) == "partly_replaced"
    assert _status_test_side(R_DISPLACE_2, spec) == "in_force"


# --- N2 + N7: sender attribution + journal-to-tx matching ----------------------
# The rule txs go through the real apply path: engine.apply_block with a
# ProposalContext, the test_apply_block_abcd_native.py pattern.

def _proposal(lifecycle, candidate_rules):
    import tau_allocator as alloc
    import tau_proposal as tp
    plan = tr.plan_representation(candidate_rules=list(candidate_rules))
    snapshot = alloc.DbMappingSnapshot()

    def rebuild(proposal_journal, current_plan):
        session = ts.WorkerSession.spawn(_router(), cwd=REPO, env=_env(),
                                         plan=current_plan)
        session.begin_proposal(alloc.Allocator(snapshot, width=current_plan.width))
        for entry in proposal_journal.entries():
            if entry.kind == tj.REVISION:
                session.apply_rule(entry.rule_text, record=False,
                                   accumulate=entry.accumulate)
            else:
                session.evaluate(entry.inputs, multi=True, record=False)
        return session

    return tp.ProposalContext(
        session=rebuild(tj.Journal(authoritative=False), plan),
        journal=tj.Journal(authoritative=False),
        allocator=alloc.Allocator(snapshot, width=plan.width, label="proposal"),
        plan=plan, rebuild=rebuild, lifecycle=lifecycle,
    )


class _BlockDriver:
    """Signed user_tx rule txs with live per-sender sequence numbers."""

    def __init__(self):
        self.sequences = {}
        self.counter = 0

    def rule_tx(self, sender, rule):
        self.counter += 1
        seq = self.sequences.get(sender, 0)
        self.sequences[sender] = seq + 1
        tx = {"tx_id": f"b02-reorg-{self.counter}", "tx_type": "user_tx",
              "sender_pubkey": sender, "sequence_number": seq,
              "fee_limit": "100000", "operations": {"0": rule}}
        return sign_tx(tx, SK_BY_ACCOUNT[sender])


def _run_block(proposal, lifecycle, txs, height):
    from consensus.engine import TauConsensusEngine
    from consensus.state import TauStateSnapshot
    from unittest.mock import MagicMock
    engine = TauConsensusEngine(state_store=MagicMock())
    balances = {ALICE: 1000000, BOB: 1000000, CAROL: 1000000, MALLORY: 1000000}
    sequences = {}
    transfer_ts = {}
    result = engine.apply(
        TauStateSnapshot(b"hash", b"rules", {}),
        list(txs), TIMESTAMP,
        target_balances=balances,
        target_sequences=sequences,
        target_last_transfer_ts=transfer_ts,
        target_lifecycle=lifecycle,
        proposer_pubkey="d4" * 48,
        block_height=height,
        proposal=proposal,
        session=proposal.session,
    )
    if proposal.dirty:
        proposal.reconstruct()
    return result, balances, sequences


@NATIVE_ONLY
def test_sender_attribution_and_one_revision_per_rule_tx(temp_database):
    from consensus.governance import ConsensusLifecycleManager
    # SS1/SS4 direction, as the draft decides it: a LATER guarded unit
    # does not displace an earlier unit outside its guard. Unit 3 is
    # sent by CAROL but its guard names BOB: guard text is not ownership
    # (SS3). A no-op and a rule the engine must reject ride along.
    guard_names_bob = (
        "always ( (i12[t]:bv[384] = { #x%s }:bv[384]) -> "
        "(o26[t]:bv[24] = { #x000005 }:bv[24]) )." % BOB)
    txs_rules = [
        (ALICE, R_DISPLACE_1),
        (BOB, "always ( o27[t]:bv[24] = { #x00000a }:bv[24] )."),
        (CAROL, guard_names_bob),
        (ALICE, R_NOOP_O26),
        (BOB, R_REJECTED),
    ]
    lifecycle = ConsensusLifecycleManager(active_validators=[ALICE])
    lifecycle.approval_slots_active = True
    proposal = _proposal(lifecycle, [r for _s, r in txs_rules])
    driver = _BlockDriver()
    txs = [driver.rule_tx(sender, rule) for sender, rule in txs_rules]
    try:
        result, _balances, _seqs = _run_block(proposal, lifecycle, txs, height=1)
        accepted = [t["tx_id"] for t in result.accepted_transactions]
        rejected = [t["tx_id"] for t in result.rejected_transactions]
        # The rejected rule tx must be the only rejection, with a rule reason.
        assert rejected == [txs[-1]["tx_id"]], (
            f"expected only the width-mismatch tx rejected, got {rejected!r}; "
            f"receipts={result.receipts!r}")
        assert accepted == [t["tx_id"] for t in txs[:-1]], accepted
        reason = (result.receipts[txs[-1]["tx_id"]].get("reason") or "")
        # The screen and the worker refuse at different layers; the
        # claim is the rejection itself (with a rule reason), not which
        # layer named it.
        assert reason and "rule" in reason, (
            f"rejected tx has no rule reason: {reason!r}")

        # N7: one REVISION per accepted rule tx, in tx order (SS3 fallback
        # premise, measured through the real apply path).
        entries = proposal.journal.entries()
        revisions = [e for e in entries if e.kind == tj.REVISION]
        assert len(revisions) == 4, (
            f"expected 1 REVISION per accepted rule tx (4), got {len(revisions)}: "
            f"{[(e.seq, e.kind, (e.rule_text or '')[:40]) for e in entries]}")
        assert [e.rule_text for e in revisions] == [r for _s, r in txs_rules[:-1]], (
            "REVISION order does not match tx order")
        # The proposal journal keeps the phase the worker recorded
        # (SPECULATIVE); the committed journal re-phases to APPLY at
        # commit (Journal._phase_for). What matters here is that the
        # entries are the accepted revisions, in order, with the receipt
        # outcomes.
        assert all(e.phase == tj.PHASE_SPECULATIVE for e in revisions), (
            [e.phase for e in revisions])
        assert all(e.outcome in ("ACCEPTED_CHANGED", "ACCEPTED_NOOP")
                   for e in revisions), [e.outcome for e in revisions]
        # The no-op is the 4th revision and reports ACCEPTED_NOOP (SS4).
        assert revisions[3].outcome == "ACCEPTED_NOOP", revisions[3].outcome
        # The rejected rule left no journal entry at all.
        assert not any(e.rule_text == R_REJECTED for e in entries)
        proposal.journal.verify_chain()

        # N2: attribution rests on tx order, not on text. The guard-names-
        # BOB unit (3rd revision) was sent by CAROL -- the journal carries
        # no sender, so the sender is the tx at the same position.
        senders_in_order = [s for s, _r in txs_rules[:-1]]
        assert senders_in_order[2] == CAROL
        assert "i12" in revisions[2].rule_text and BOB in revisions[2].rule_text
        # Pointwise semantics (SS1/SS4): outside the guard o26=7 (unit 1)
        # still governs and o27=10 (unit 2) displaced o27=9; under the
        # guard (i12=BOB) o26=5 (unit 3) governs. (The o27=10 text itself
        # is read in N1's child; the worker protocol has no spec-text
        # op -- SS2.3.)
        out_bob = proposal.session.evaluate(
            {"i1": "#x000001", "i12": "#x" + BOB}, multi=True, record=False)
        out_carol = proposal.session.evaluate(
            {"i1": "#x000001", "i12": "#x" + CAROL}, multi=True, record=False)
        assert _num(out_bob.get(26)) == 5, out_bob
        assert _num(out_carol.get(26)) == 7, out_carol
        assert _num(out_bob.get(27)) == 10 and _num(out_carol.get(27)) == 10, (
            out_bob, out_carol)
        # TEST-SIDE SS4 statuses (labelled), derived from the OBSERVED
        # steps above: unit 1 still owns o26=7 outside the guard (the
        # CAROL step materialised it) while its o27=9 never materialises
        # (o27=10 under both guards) -> partly_replaced; unit 3's o26=5
        # governs under its guard (the BOB step) -> in_force (conditional).
        def _observed_status(owns, displaced):
            if owns and displaced:
                return "partly_replaced"
            if owns:
                return "in_force"
            return "replaced"

        status_u1 = _observed_status(
            owns=_num(out_carol.get(26)) == 7,
            displaced=_num(out_carol.get(27)) == 10)
        status_u3 = _observed_status(
            owns=_num(out_bob.get(26)) == 5, displaced=False)
        assert status_u1 == "partly_replaced", (out_bob, out_carol)
        assert status_u3 == "in_force", (out_bob, out_carol)
    finally:
        proposal.dispose()

# --- N3: registry and authority (Chain harness, real evaluator) --------------

@NATIVE_ONLY
def test_registry_authority_pending_and_failed(
        real, chain, temp_database, isolated_chain_state):
    d = Driver(chain)
    # 1. R1 "needs BOB" + policy A (BOB votes) + R2 "needs CAROL".
    r1 = d.request(KIND_SET_GUARD, ALICE, text=_guard_text(BOB))
    _block(d, d.tx(r1, SK_ALICE))
    assert chain.entry(r1).status == STATUS_EXECUTED
    r1_body = _body(_guard_text(BOB))
    pa = d.request(KIND_SET, ALICE, text=_policy_text(0), approvers={18: BOB})
    _block(d, d.tx(pa, SK_ALICE))
    _block(d, d.vote(pa, SK_BOB, BOB))
    assert chain.entry(pa).status == STATUS_EXECUTED
    policy_a = _body(_policy_text(0))
    r2 = d.request(KIND_SET_R2, ALICE, text=_guard_text(CAROL),
                   approvers={18: BOB})
    _block(d, d.tx(r2, SK_ALICE))
    _block(d, d.vote(r2, SK_BOB, BOB))
    assert chain.entry(r2).status == STATUS_EXECUTED
    r2_body = _body(_guard_text(CAROL))
    expected = {_guard_key(ALICE): r1_body,
                _policy_key(ALICE): policy_a,
                _authority_key(ALICE, 2): r2_body}
    view = _checkpoint(chain, expected)

    # The lookups report all three at the right levels.
    offers = _data(getruleoffers.execute(
        "getruleoffers " + ALICE, types.SimpleNamespace(db=db)))
    assert _view_bodies(offers) == expected
    slots = _data(getapprovalslots.execute("getapprovalslots " + ALICE, None))
    assert slots["authority_rules"] == [
        {"level": 1, "body": r1_body}, {"level": 2, "body": r2_body}]
    assert slots["has_clause"] is True
    # Judge at each rung (SS1): policy judged by R1 (BOB), set-R2 judged
    # by R2 (CAROL) now that top = 2.
    assert _engine_verdict(chain, view, ALICE, KIND_SET, {18: BOB})[0] is False
    assert _engine_verdict(chain, view, ALICE, KIND_SET, {18: CAROL})[0] is True
    assert _engine_verdict(chain, view, ALICE, KIND_SET_R2, {18: CAROL})[0] is False
    assert _engine_verdict(chain, view, ALICE, KIND_SET_R2, {18: BOB})[0] is True

    # 2. A parked rule-change request: new policy B, judged by R1, parks
    #    open until BOB votes. The book is the existing level for
    #    "pending" (getruleoffers has no pending_rule_changes field).
    pb = d.request(KIND_SET, ALICE, text=_policy_text(8), approvers={18: BOB})
    _block(d, d.tx(pb, SK_ALICE))
    assert chain.entry(pb).status == STATUS_OPEN
    _checkpoint(chain, expected)
    rows = [r for r in db.load_rule_change_requests()
            if r["request_id"] == pb.request_id.hex()
            or r["request_id"] == pb.request_id]
    assert rows, "parked request not in rule_change_requests_v1 after commit"
    assert rows[0]["status"] == STATUS_OPEN
    by_id = _data(getapprovalslots.execute(
        "getapprovalslots " + ALICE + " --request-id " + rows[0]["request_id"],
        None))
    assert by_id["address"] == ALICE
    assert by_id["kind"] == KIND_SET
    assert by_id["judge_level"] == 1  # a policy set is judged by R1

    # 3. Once executed, the entry's body moves. last_change_height has
    #    no column anywhere, so the height is tracked TEST-SIDE here:
    #    the block that executed it.
    _block(d, d.vote(pb, SK_BOB, BOB))
    assert chain.entry(pb).status == STATUS_EXECUTED
    executed_height = chain.height - 1
    policy_b = _body(_policy_text(8))
    expected = {_guard_key(ALICE): r1_body,
                _policy_key(ALICE): policy_b,
                _authority_key(ALICE, 2): r2_body}
    view = _checkpoint(chain, expected)
    assert chain.clause(_policy_key(ALICE)) == policy_b
    assert executed_height >= 1

    # 4. A failed request is named and the registry does not move: an
    #    unbuildable policy, voted for release by BOB, fails at release.
    bad = d.request(KIND_SET, ALICE,
                    text="always ( o5[t]:bv[24] = { #x000000 }:bv[24] ).",
                    approvers={18: BOB})
    _block(d, d.tx(bad, SK_ALICE))
    assert chain.entry(bad).status == STATUS_OPEN
    _block(d, d.vote(bad, SK_BOB, BOB))
    assert chain.entry(bad).status == STATUS_FAILED
    assert "does not build" in chain.entry(bad).failure_reason
    _checkpoint(chain, expected)


# --- N4: earlier block (prefix replay + RESET baseline) ------------------------

def _replay_prefix(entries, fingerprints, plan, start_at_last_reset=False):
    """Replay a journal prefix with per-entry fingerprint verification,
    returning the fresh session (caller disposes it)."""
    session = ts.replay_entries(
        None, list(entries),
        respawn=lambda: ts.WorkerSession.spawn(_router(), cwd=REPO, env=_env(),
                                               plan=plan),
        expected=list(fingerprints), start_at_last_reset=start_at_last_reset)
    return session


@NATIVE_ONLY
def test_earlier_block_prefix_replay_and_reset_baseline(temp_database, tmp_path):
    rules = [R_DISPLACE_1, R_DISPLACE_2]
    journal = tj.Journal(authoritative=False)
    live, plan = _live_session(rules, journal)
    try:
        live.apply_rule(R_DISPLACE_1)
        live.apply_rule(R_DISPLACE_2)
        live.evaluate({"i1": "#x000001"}, multi=True, record=True)  # STEP
        entries = journal.entries()
        fps = journal.fingerprints()
        assert len(entries) == 3
        journal.verify_chain()

        # Height 1 (prefix after R1): 7 and 9, not 3. Anchor = (journal
        # head link of the prefix, seq, spec_revision) -- the
        # block_commits_v1 anchor is a live-node artifact, not produced
        # by this path (see log SS5).
        h1 = _replay_prefix(entries[:1], fps[:1], plan)
        try:
            assert _probe_rows(h1) == {26: 7, 27: 9, 28: None}
            anchor1 = (entries[0].link, entries[0].seq,
                       _spec_state(h1)[0])
        finally:
            h1.dispose()
        # Height 2 (prefix after R2): 3 and 9, not 7. Each height
        # describes its own height. (h2's state is captured BEFORE its
        # dispose: a closed worker refuses state() -- WorkerLost.)
        h2 = _replay_prefix(entries[:2], fps[:2], plan)
        try:
            rows_h2 = _probe_rows(h2)
            assert rows_h2 == {26: 3, 27: 9, 28: None}
            rev_h2, tp_h2 = _spec_state(h2)
            anchor2 = (entries[1].link, entries[1].seq, rev_h2)
        finally:
            h2.dispose()
        assert anchor1 != anchor2
        assert anchor1[0] != anchor2[0] and anchor1[1] == 1 and anchor2[1] == 2
        # Height 3 (after the STEP): same state as height 2, time advanced.
        h3 = _replay_prefix(entries[:3], fps[:3], plan)
        try:
            assert _spec_state(h3)[0] == rev_h2
            assert _probe_rows(h3) == rows_h2
            assert _spec_state(h3)[1] >= tp_h2
        finally:
            h3.dispose()
        # Text half (child TauInterface): height 1 text has 7 and 9,
        # height 2 text has 3 and 9 -- each height's own text.
        # (Decimal literals: get_current_spec() normalises bv literals.)
        text1 = _run_spec_child(tmp_path, "b02-n4-h1", [R_DISPLACE_1],
                                [{"1": "1"}])
        text2 = _run_spec_child(tmp_path, "b02-n4-h2", rules, [{"1": "1"}])
        assert "{ 7 }:bv[24]" in text1["spec"] and "{ 9 }:bv[24]" in text1["spec"]
        assert "{ 3 }:bv[24]" not in text1["spec"]
        assert "{ 3 }:bv[24]" in text2["spec"] and "{ 9 }:bv[24]" in text2["spec"]
        assert "{ 7 }:bv[24]" not in text2["spec"]
    finally:
        live.dispose()

    # Below the last RESET the answer comes from the reset baseline.
    journal2 = tj.Journal(authoritative=False)
    live2, plan2 = _live_session([R_PRE_RESET, R_BASELINE, R_DISPLACE_1], journal2)
    try:
        live2.apply_rule(R_PRE_RESET)  # pre-RESET history: o28=5
        journal2.record(tj.RESET, phase=tj.PHASE_APPLY,
                        units=[(R_BASELINE, True)], outcome="RESET:1")
        # Faithful to the node: a RESET respawns the worker. The new
        # session starts at the baseline, applies the RESET units
        # unrecorded (they are already in the journal as the RESET
        # entry), then records the post-RESET rules.
        live2.dispose()
        live2 = ts.WorkerSession.spawn(_router(), cwd=REPO, env=_env(), plan=plan2)
        live2.journal = journal2
        live2.apply_rule(R_BASELINE, record=False, accumulate=True)
        live2.apply_rule(R_DISPLACE_1)
        # Semantically: o28=5 is gone, baseline o29=11 and post-RESET
        # o26=7 govern. (Text is not readable from a worker session --
        # SS2.3; the displacement text is read in N1/N4's child above.)
        assert _probe_rows(live2, (26, 27, 28, 29)) == \
            {26: 7, 27: 9, 28: None, 29: 11}

        # The anchored replay starts at the last RESET and skips the
        # pre-RESET entry: its state is the reset baseline + post-RESET.
        # (The anchored path begins at the last RESET entry itself.)
        assert tj.last_reset_index(journal2.entries()) == 1
        rebuilt = _oracle_session(journal2, plan2, "b02-n4-reset")
        try:
            assert _probe_rows(rebuilt, (26, 27, 28, 29)) == \
                _probe_rows(live2, (26, 27, 28, 29))
            rev_rebuilt = _spec_state(rebuilt)[0]
        finally:
            rebuilt.dispose()
        # The same journal replayed WITHOUT start-at-last-reset replays
        # THROUGH the RESET entry -- and a RESET replaces the session
        # (replay_entries docstring: pre-RESET entries "cannot affect
        # the evaluator"), so the pre-RESET rule still cannot leak
        # into the answer: both paths answer from the reset baseline.
        full = _replay_prefix(journal2.entries(), journal2.fingerprints(),
                              plan2, start_at_last_reset=False)
        try:
            assert _probe_rows(full, (26, 27, 28, 29)) == \
                {26: 7, 27: 9, 28: None, 29: 11}
            assert _spec_state(full)[0] == rev_rebuilt
        finally:
            full.dispose()
    finally:
        live2.dispose()


# --- N5: restart / replay / reload --------------------------------------------

def _manual_replay(entries, fingerprints):
    """Replay a journal the way test_journal_reconstruction_native does:
    a fresh session, entry by entry, each fingerprint compared. A
    different code path from WorkerSession.reconstruct (the 'restart'
    leg), same result expected."""
    session = ts.WorkerSession.spawn(_router(), cwd=REPO, env=_env())
    try:
        for entry, (seq, expected) in zip(entries, fingerprints):
            if entry.kind == tj.REVISION:
                session.apply_rule(entry.rule_text, record=False,
                                   accumulate=entry.accumulate)
                receipt = session.last_outcome or {}
                tj.compare(expected, receipt.get("outputs"), seq=seq,
                           outcome=receipt.get("outcome"))
            else:
                observed = session.evaluate(entry.inputs, multi=True,
                                            record=False)
                tj.compare(expected, observed, seq=seq)
        return session
    except BaseException:
        session.dispose()
        raise


@NATIVE_ONLY
def test_restart_and_replay_identical_and_reload(
        real, chain, temp_database, isolated_chain_state):
    # Spec side: live vs reconstruction-from-journal-alone vs restart
    # (manual replay on a fresh spawn).
    rules = [R_DISPLACE_1, R_DISPLACE_2]
    journal = tj.Journal(authoritative=False)
    live, plan = _live_session(rules, journal)
    try:
        live.apply_rule(R_DISPLACE_1)
        live.apply_rule(R_DISPLACE_2)
        live.evaluate({"i1": "#x000001"}, multi=True, record=True)
        # The effective text is not readable from a worker session (SS2.3);
        # identity is proven on (spec_revision, materialised outputs).
        rev_live, _tp = _spec_state(live)
        rows_live = _probe_rows(live)
        assert rows_live == {26: 3, 27: 9, 28: None}

        oracle = _oracle_session(journal, plan, "b02-n5-oracle")
        try:
            assert _spec_state(oracle)[0] == rev_live
            assert _probe_rows(oracle) == rows_live
        finally:
            oracle.dispose()

        restarted = _manual_replay(journal.entries(), journal.fingerprints())
        try:
            assert _spec_state(restarted)[0] == rev_live
            assert _probe_rows(restarted) == rows_live
        finally:
            restarted.dispose()
    finally:
        live.dispose()

    # Registry side: commit -> load_state_from_db reload (storage-level
    # restart, the B02 T5/T9 pattern).
    d = Driver(chain)
    r1 = d.request(KIND_SET_GUARD, ALICE, text=_guard_text(BOB))
    _block(d, d.tx(r1, SK_ALICE))
    pa = d.request(KIND_SET, ALICE, text=_policy_text(0), approvers={18: BOB})
    _block(d, d.tx(pa, SK_ALICE))
    _block(d, d.vote(pa, SK_BOB, BOB))
    assert chain.entry(pa).status == STATUS_EXECUTED
    expected = {_guard_key(ALICE): _body(_guard_text(BOB)),
                _policy_key(ALICE): _body(_policy_text(0))}
    _checkpoint(chain, expected)
    reloaded = _reload(chain.height - 1)
    assert _registry_dict(reloaded) == _registry_dict(chain.lm)
    assert reloaded.rule_offers.accepted_clauses._token == db.load_rule_clauses_token()
    view = _data(getruleoffers.execute(
        "getruleoffers " + ALICE, types.SimpleNamespace(db=db)))
    assert _view_bodies(view) == expected


# --- N6: differential ----------------------------------------------------------

def _pool_rules():
    """The differential's rule pool, EXHAUSTIVE over its small shape so
    the representation plan covers every text the generator can pick:
    single assignments (streams o26/o27/o28, values 3/7/9, unguarded or
    guarded on BOB/CAROL) and unguarded pairs."""
    import itertools
    pool = []
    for stream in (26, 27, 28):
        for value in (3, 7, 9):
            body = "(o%d[t]:bv[24] = { #x%06x }:bv[24])" % (stream, value)
            pool.append("always ( %s )." % body)
            for guard in (BOB, CAROL):
                pool.append(
                    "always ( (i12[t]:bv[384] = { #x%s }:bv[384]) -> (%s) )."
                    % (guard, body))
    for s1, s2 in itertools.combinations((26, 27, 28), 2):
        for v1 in (3, 7, 9):
            for v2 in (3, 7, 9):
                pool.append(
                    "always ( (o%d[t]:bv[24] = { #x%06x }:bv[24]) && "
                    "(o%d[t]:bv[24] = { #x%06x }:bv[24]) )." % (s1, v1, s2, v2))
    return sorted(set(pool))


def _attempt_bad_rule(session, journal):
    """Apply the width-mismatch rule. Returns how the engine refused it.
    The state must be unchanged; the journal grows by at most one entry,
    and only with a non-accepted outcome."""
    rev_before, _tp = _spec_state(session)
    rows_before = _probe_rows(session)
    before = len(journal.entries())
    try:
        returned = session.apply_rule(R_REJECTED)
        receipt = session.last_receipt() or {}
        outcome = receipt.get("outcome")
        refused = returned.startswith("error:") or outcome not in (
            "ACCEPTED_CHANGED", "ACCEPTED_NOOP")
        detail = f"returned {returned!r} outcome={outcome!r}"
    except Exception as exc:  # noqa: BLE001 -- a raise IS a refusal here
        refused = True
        detail = f"raised {type(exc).__name__}: {exc}"
    assert refused, f"the 'bad' rule was accepted: {detail}"
    assert _spec_state(session)[0] == rev_before, "rejected rule moved the spec"
    assert _probe_rows(session) == rows_before, "rejected rule moved outputs"
    after = len(journal.entries())
    assert after in (before, before + 1), (before, after)
    if after == before + 1:
        assert journal.entries()[-1].outcome not in (
            "ACCEPTED_CHANGED", "ACCEPTED_NOOP"), journal.entries()[-1].outcome
    return detail


@NATIVE_ONLY
def test_differential_random_sequences_oracle_matches(temp_database):
    # Cause B (run 47118804924): the oracle reconstruct replays guarded
    # rules whose i12 literals were interned only in the live session's
    # overlay allocator -- the committed mapping lacks them and the
    # read-only ReplayAllocator refuses (ReconstructionMismatch). The
    # anchor-test pattern: intern both guard pubkeys into the COMMITTED
    # mapping first, so every replay sees the same ids.
    import tau_shrink as tshrink
    tshrink.intern_value(BOB, 384)
    tshrink.intern_value(CAROL, 384)
    rng = random.Random(20261203)
    pool = _pool_rules()
    sequences_compared = 0
    blocks_compared = 0
    entries_compared = 0
    mismatches = 0
    for seq_no in range(3):
        journal = tj.Journal(authoritative=False)
        live, plan = _live_session(pool, journal)
        try:
            for block_no in range(3):
                batch = [rng.choice(pool) for _ in range(rng.choice([2, 3]))]
                batch.append(R_NOOP_O26)
                for rule in batch:
                    live.apply_rule(rule)
                if rng.random() < 0.5:
                    live.evaluate({"i1": "#x%06x" % rng.choice([1, 5, 9])},
                                  multi=True, record=True)
                # One failed request per sequence, in the last block.
                bad_detail = None
                if block_no == 2:
                    bad_detail = _attempt_bad_rule(live, journal)
                journal.verify_chain()
                blocks_compared += 1
                entries_compared += len(journal.entries())
                oracle = _oracle_session(
                    journal, plan, f"b02-n6-s{seq_no}b{block_no}")
                try:
                    # Identity is (spec_revision, materialised outputs):
                    # the effective text is not readable from a worker
                    # session (SS2.3).
                    rev_o, _tp_o = _spec_state(oracle)
                    rev_l, _tp_l = _spec_state(live)
                    rows_o = _probe_rows(oracle)
                    rows_l = _probe_rows(live)
                    if rev_o != rev_l or rows_o != rows_l:
                        mismatches += 1
                    assert rev_o == rev_l, (
                        f"seq {seq_no} block {block_no}: oracle revision "
                        f"{rev_o} != live {rev_l}; bad={bad_detail!r}")
                    assert rows_o == rows_l, (
                        f"seq {seq_no} block {block_no}: oracle rows "
                        f"{rows_o} != live {rows_l}; bad={bad_detail!r}")
                finally:
                    oracle.dispose()
            sequences_compared += 1
        finally:
            live.dispose()
    assert sequences_compared == 3 and blocks_compared == 9, (
        sequences_compared, blocks_compared)
    assert entries_compared > 0
    assert mismatches == 0, f"{mismatches} differential mismatches"
    print(f"\n[N6] sequences={sequences_compared} blocks={blocks_compared} "
          f"entries={entries_compared} mismatches={mismatches}")


# --- N6b: differential, registry side (two Chain instances) -------------------

@NATIVE_ONLY
def test_differential_registry_two_chains_agree(
        real, temp_database, isolated_chain_state):
    chains = []
    drivers = []
    for _ in range(2):
        lm = _lm()
        c = Chain(lm)
        c.balances = {ALICE: 100000, CAROL: 100000, MALLORY: 100000, BOB: 0}
        chains.append(c)
        drivers.append(Driver(c))
    # Shared script: guard approver alternates BOB/CAROL; policy values
    # rise; one revoke+re-set; one unbuildable failure at the end.
    guard = BOB
    guard_sk = SK_BOB
    blocks_compared = 0
    mismatches = 0
    states = []
    for step in range(6):
        new_guard = new_sk = old_guard = old_sk = None
        if step == 4:
            # The guard flip is computed ONCE per step: judged by the OLD
            # guard, installed as the NEW one, for both chains alike.
            new_guard = CAROL if guard == BOB else BOB
            new_sk = SK_CAROL if new_guard == CAROL else SK_BOB
            old_guard, old_sk = guard, guard_sk
        for c, d in zip(chains, drivers):
            if step == 0:
                r = d.request(KIND_SET_GUARD, ALICE, text=_guard_text(guard))
                _block(d, d.tx(r, SK_ALICE))
                assert c.entry(r).status == STATUS_EXECUTED
            elif step == 5:
                bad = d.request(
                    KIND_SET, ALICE,
                    text="always ( o5[t]:bv[24] = { #x000000 }:bv[24] ).",
                    approvers={18: guard})
                _block(d, d.tx(bad, SK_ALICE))
                _block(d, d.vote(bad, guard_sk, guard))
                assert c.entry(bad).status == STATUS_FAILED
            elif step == 3:
                rev = d.request(KIND_REVOKE, ALICE, approvers={18: guard})
                _block(d, d.tx(rev, SK_ALICE))
                _block(d, d.vote(rev, guard_sk, guard))
                assert c.entry(rev).status == STATUS_EXECUTED
                p = d.request(KIND_SET, ALICE, text=_policy_text(4),
                              approvers={18: guard})
                _block(d, d.tx(p, SK_ALICE))
                _block(d, d.vote(p, guard_sk, guard))
                assert c.entry(p).status == STATUS_EXECUTED
            elif step == 4:
                r = d.request(KIND_SET_GUARD, ALICE, text=_guard_text(new_guard),
                              approvers={18: old_guard})
                _block(d, d.tx(r, SK_ALICE))
                _block(d, d.vote(r, old_sk, old_guard))
                assert c.entry(r).status == STATUS_EXECUTED
            else:
                p = d.request(KIND_SET, ALICE, text=_policy_text(step * 2),
                              approvers={18: guard})
                _block(d, d.tx(p, SK_ALICE))
                _block(d, d.vote(p, guard_sk, guard))
                assert c.entry(p).status == STATUS_EXECUTED
        if step == 4:
            guard, guard_sk = new_guard, new_sk
        # After each shared block: both registries, tables and lookups agree.
        reg0, reg1 = (_registry_dict(c.lm) for c in chains)
        if reg0 != reg1:
            mismatches += 1
        assert reg0 == reg1, f"step {step}: registries differ {reg0!r} != {reg1!r}"
        # Both chains commit to the same temp db; each checkpoint verifies
        # its own chain's registry against the table and the lookups.
        _checkpoint(chains[0], reg0)
        _checkpoint(chains[1], reg1)
        blocks_compared += 1
        states.append(dict(reg0))
    assert blocks_compared == 6
    assert mismatches == 0
    assert len(states[-1]) == 2  # guard + policy survive the revoke+re-set
    print(f"\n[N6b] blocks={blocks_compared} mismatches={mismatches} "
          f"final_keys={sorted(states[-1])}")


# --- M1-M2: reorg harness (mock engine): the displacing change is orphaned ----

class TestB02RegistryReorgReturnsDisplacedUnitToForce(RetractableReorgTestCase):
    """Fork A displaces R1 rev0 with rev1. Fork B is longer and changes
    nothing: after the reorg to B, rev0 is in force again, the orphaned
    rev1 request is gone from the book, and the table == the registry.
    A fresh node that only followed the winner agrees, after a restart."""

    def setUp(self):
        super().setUp()
        self.wired = AuthWired()
        self.enable_slots()
        self.addCleanup(self.clear_evaluators)

    def clear_evaluators(self):
        for pool in self.wired.evs:
            sender_policy.set_evaluator(pool, None)

    @staticmethod
    def enable_slots():
        chain_state._genesis_approval_slots_active = True
        chain_state._lifecycle_manager.activate_approval_slots()

    def fresh_node(self):
        super().fresh_node()
        self.enable_slots()

    def build(self):
        install_r1 = _auth_req(AUTH_SET[1], 1, 0, seq=0)
        common = self.blocks(self.genesis_hash, [(1, [_auth_tx(install_r1)])])
        replace = _auth_req(AUTH_SET[1], 1, 1, seq=1,
                            approvers={AUTH_SLOT[1]: BOB})
        vote = _vote(replace.request_id, sk=SK_BOB, voter=BOB)
        fork_a = self.blocks(common[-1], [(2, [_auth_tx(replace)]),
                                          (3, [vote])])
        fork_b = self.blocks(common[-1], [(2, []), (3, []), (4, [])])
        return common, fork_a, fork_b, install_r1, replace, vote

    @staticmethod
    def state():
        lm = chain_state._lifecycle_manager
        return {
            "clauses": dict(lm.rule_offers.accepted_clauses.items()),
            "clauses_root": lm.rule_offers.clauses_root(),
            "requests": {k: v.status for k, v in
                         lm.approval_requests.rule_change_requests.items()},
            "requests_root": lm.approval_requests.requests_root(),
            "meta": lm.consensus_meta_hash(),
            "sequences": {k: v for k, v in chain_state._sequence_numbers.items()
                          if v},
        }

    @staticmethod
    def disk_clauses():
        return {(r["acceptor_pubkey"], r["target_stream"]): r["clause_body"]
                for r in db.load_rule_clauses()}

    def reorg_to(self, blocks):
        for blk in blocks:
            self.assertIn(chain_state.ingest_block(blk).status, ("added", "known"))
        with quiet():
            assert chain_state.maybe_update_canonical_head()
        self.assertEqual(self.head(), blocks[-1].block_hash)

    def test_orphaning_the_displacing_block_restores_the_unit(self):
        common, fork_a, fork_b, _install, replace, _vote = self.build()
        self.adopt(common + fork_a)
        on_a = self.state()
        self.assertEqual(on_a["clauses"].get(_auth_key(1)), _auth_body(1, 1))
        self.assertEqual(on_a["requests"][replace.request_id], STATUS_EXECUTED)

        self.reorg_to(fork_b)
        on_b = self.state()
        # rev0 is in force again; the orphaned rev1 request is gone.
        self.assertEqual(on_b["clauses"].get(_auth_key(1)), _auth_body(1, 0))
        self.assertNotIn(replace.request_id, on_b["requests"])
        self.assertEqual(self.disk_clauses(), on_b["clauses"])
        self.assertEqual(self.head(), fork_b[-1].block_hash)

        # Restart == the winner's state; a fresh node that only followed
        # the winner agrees too (two harness instances).
        self.restart()
        self.assertEqual(self.state(), on_b)
        self.fresh_node()
        self.adopt(common + fork_b)
        self.assertEqual(self.state(), on_b)

    def test_reorg_back_to_a_longer_a_restores_the_displacement(self):
        common, fork_a, fork_b, _install, replace, _vote = self.build()
        self.adopt(common + fork_a)
        self.reorg_to(fork_b)
        longer_a = fork_a + self.blocks(fork_a[-1], [(20 + i, []) for i in range(4)])
        self.reorg_to(longer_a)
        back = self.state()
        self.assertEqual(back["clauses"].get(_auth_key(1)), _auth_body(1, 1))
        self.assertEqual(back["requests"][replace.request_id], STATUS_EXECUTED)
        self.assertEqual(self.disk_clauses(), back["clauses"])
        self.restart()
        self.assertEqual(self.state(), back)
        self.fresh_node()
        self.adopt(common + longer_a)
        self.assertEqual(self.state(), back)

    def test_orphaned_replace_is_readmitted_and_orphan_hash_refused(self):
        from block import compute_tx_hash
        common, fork_a, fork_b, _install, replace, vote = self.build()
        self.adopt(common + fork_a)
        replace_tx = fork_a[0].transactions[0]
        self.reorg_to(fork_b)
        # The replace tx's sequence is next for its sender on the winner.
        self.assertIsNotNone(db.get_mempool_entry(compute_tx_hash(replace_tx)))
        # Its vote has no request to land on.
        self.assertIsNone(db.get_mempool_entry(compute_tx_hash(vote)))
        # A lookup pinned to a hash whose parent never arrived is refused
        # by the existing command; the head does not move. (The VIEW-level
        # not_canonical answer is still unbuilt -- see log SS5.)
        orphan = self.extend("e" * 64, 40, 1)
        self.ingest(orphan, expect="orphan")
        with quiet():
            self.assertIsNone(chain_state.reorg_to(orphan[-1].block_hash))
        self.assertEqual(self.head(), fork_b[-1].block_hash)
