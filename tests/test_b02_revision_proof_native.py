"""Bounty 02 revision proof: anchor + extension, against the upstream
authority chain on main 95ad719.

T1-T5 are the anchor (B02-ANCHOR-AUTHORITY-CHAIN-LOG.md): two updates in
one block; partial replacement; resubmission; two accounts interleaved;
commit / delta write / reload. T6-T9 extend it for the revised design:
revoke; the R2/R3/R4 judge ladder; failed requests (at release and at
admission); reload after revoke and after the full ladder.

The old anchor (C6:552) measured the ledger of PR #191 -- code the
maintainer rejected and upstream replaced with authority chains. This file
measures the question Bounty 02 actually asks on the code upstream ships:
after a sequence of rule changes, does the view the lookups serve
(getruleoffers / getapprovalslots, both reading the persisted
rule_clauses_v1 table) match the effective rules -- the in-memory clause
registry apply enforces, and the verdicts the real engine reaches from
those rules?

Note on scope (from the audit): the worker journal records spec revisions,
not installed clause bodies -- a rule change is judged by the worker but its
body lives in the node's clause registry, which propagates via blocks and the
state hash (see scripts/e2e_rule_changes.py scenario 6). So the comparison
here is registry-vs-table, not journal-vs-table. A live two-node
reorg/restart run is a test plan after design approval, not part of this
file: the in-process harness cannot reorg.

Run this file on its own; the full native suite has a known flaky segfault.
"""
import json
import os
import pathlib
import types

import pytest

import chain_state
import db
import tau_defs
import tau_policy
from bls_keys import SK_ALICE, SK_BOB, SK_CAROL, SK_MALLORY
from commands import getapprovalslots, getruleoffers
from consensus import sender_policy
from consensus.approvals import STATUS_EXECUTED, STATUS_FAILED, STATUS_OPEN
from consensus.governance import ConsensusLifecycleManager
from consensus.rule_offers import clause_body_v1
from test_rule_change_release import Chain, LATE, _vote
from test_rule_change_requests import (
    ALICE, BOB, CAROL, KIND_REVOKE, KIND_REVOKE_GUARD, KIND_SET,
    KIND_SET_GUARD, MALLORY,
    _lm, _logs, _request, _tx,
)

# Authority kinds: set R(L) = 2L+2, revoke R(L) = 2L+3 (tau_defs).
KIND_SET_R2 = tau_defs.authority_kind("set", 2)
KIND_SET_R3 = tau_defs.authority_kind("set", 3)
KIND_SET_R4 = tau_defs.authority_kind("set", 4)
KIND_REVOKE_R2 = tau_defs.authority_kind("revoke", 2)


def _native_available():
    try:
        import tau_native
        tau_native.load_tau_module()
        return True
    except Exception:
        return False


pytestmark = pytest.mark.skipif(not _native_available(), reason="native tau module not built")

REPO = str(pathlib.Path(__file__).resolve().parent.parent)
TIMEOUT = 120.0
TIMESTAMP = 1234567890

GUARD_INDEX = tau_defs.RULE_CHANGE_GUARD_INDEX
POLICY_STREAM = tau_defs.USER_POLICY_STREAM_INDEX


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


# --- bodies (shapes the real engine is proven to build) -------------------------

_ON = "(o5[t]:bv[24] = { #x000001 }:bv[24])"
_OFF = "(o5[t]:bv[24] = { #x000000 }:bv[24])"


def _guard_text(approver_pubkey, slot=18):
    """'Any change needs <approver>': slot holds the voter's key, o5 is the
    verdict. Same shape as the guard the e2e rig drives on real nodes."""
    return (
        "always ( (i%d[t]:bv[384] = { #x%s }:bv[384]) ? %s : %s )."
        % (slot, approver_pubkey, _ON, _OFF)
    )


def _policy_text(value):
    """An o5 policy, one distinguishable revision per value.

    Reads i1 because the policy worker refuses a clause that reads no input
    stream ("clause cannot be evaluated: it reads no input stream") -- the
    shape is the one upstream's own native lifecycle test uses
    (tests/test_apply_lifecycle_branch_native.py: NEW_BODY). The version
    marker is the i1 threshold, so each revision has a distinct stored text;
    the output is o5=1 (allow) whenever the guard fires and absent
    otherwise, so an installed policy never blocks the sender's later
    transactions (o5=0 is the engine's BLOCK value).
    """
    return (
        "always ( ( i1[t]:bv[24] > { #x%06x }:bv[24] ) -> "
        "( o5[t]:bv[24] = { #x000001 }:bv[24] ) )." % value
    )


def _body(text):
    return clause_body_v1(text)


def _guard_key(account):
    return (account, GUARD_INDEX)


def _policy_key(account):
    return (account, POLICY_STREAM)


def _authority_key(account, level):
    return (account, tau_defs.authority_index(level))


# A policy body the real evaluator refuses to build: it reads no input
# stream. The shape is the one the first anchor run proved fails at
# release on the real engine ("does not build: clause cannot be
# evaluated: it reads no input stream").
_UNBUILDABLE_POLICY = "always ( o5[t]:bv[24] = { #x000000 }:bv[24] )."


# --- driver ---------------------------------------------------------------------

class Driver:
    """Builds signed txs with live per-sender sequence numbers."""

    def __init__(self, chain):
        self.chain = chain
        self.pending = {}
        self.counter = 0

    def _next_id(self, tag):
        self.counter += 1
        return "b02-%s-%d" % (tag, self.counter)

    def seq(self, sender):
        base = (self.chain.sequences or {}).get(sender, 0)
        n = base + self.pending.get(sender, 0)
        self.pending[sender] = self.pending.get(sender, 0) + 1
        return n

    def sync(self):
        self.pending.clear()

    def request(self, kind, sender, text=None, approvers=None):
        return _request(kind, sender=sender, seq=self.seq(sender), text=text,
                        approvers={} if approvers is None else approvers,
                        expire=LATE)

    def tx(self, req, sk):
        return _tx(req, sk=sk, tx_id=self._next_id("rc"))

    def vote(self, req, sk, voter):
        return _vote(req.request_id, sk=sk, voter=voter,
                     seq=self.seq(voter), tx_id=self._next_id("vote"))


def _block(driver, *txs):
    result = driver.chain.block(*txs)
    driver.sync()
    return result


# --- checkpoint: registry vs oracle vs persisted view vs engine -----------------

def _registry_dict(lm):
    return dict(lm.rule_offers.accepted_clauses.items())


def _rows_dict(rows):
    return {(r["acceptor_pubkey"], int(r["target_stream"])): r["clause_body"]
            for r in rows}


def _view_bodies(data):
    out = {}
    address = data["address"]
    for clause in data.get("accepted_clauses", []):
        out[(address, int(clause["target_stream"]))] = clause["clause_body"]
    for rule in data.get("authority_rules", []):
        out[(address, tau_defs.authority_index(int(rule["level"])))] = rule["body"]
    return out


def _data(resp):
    parsed = json.loads(resp)
    assert parsed.get("status") == "ok", parsed
    return parsed["data"]


def _commit(chain):
    """Persist the chain's lifecycle manager the way a block commit does,
    then return the persisted clause rows."""
    chain_state._balances.clear()
    chain_state._balances.update(chain.balances or {})
    chain_state._sequence_numbers.clear()
    chain_state._sequence_numbers.update(chain.sequences or {})
    chain_state._application_rules_state = "app rules"
    chain_state._consensus_rules_state = "consensus rules"
    chain_state._active_consensus_id = ""
    lm = chain.lm
    lm.quorum_policy = "majority"
    lm.eligibility_mode = ""
    lm.recompute_approval_threshold()
    chain_state._lifecycle_manager = lm
    chain_state.commit_state_to_db("head-hash", chain.height - 1)
    return db.load_rule_clauses()


def _checkpoint(chain, expected):
    """Registry (apply's truth) == oracle; committed table == oracle; both
    lookups == oracle per account. Returns the merged view bodies."""
    assert _registry_dict(chain.lm) == expected, (
        "in-memory registry differs from the oracle: "
        f"{_registry_dict(chain.lm)!r} != {expected!r}")
    rows = _commit(chain)
    assert _rows_dict(rows) == expected, (
        "persisted rule_clauses_v1 differs from the oracle: "
        f"{_rows_dict(rows)!r} != {expected!r}")
    merged = {}
    for account in sorted({a for (a, _s) in expected}):
        view = _data(getruleoffers.execute(
            "getruleoffers " + account, types.SimpleNamespace(db=db)))
        got = _view_bodies(view)
        want = {k: v for k, v in expected.items() if k[0] == account}
        assert got == want, (
            f"getruleoffers view for {account[:10]}...: {got!r} != {want!r}")
        slots = _data(getapprovalslots.execute("getapprovalslots " + account, None))
        want_rules = sorted(
            ({"level": tau_defs.authority_level(s), "body": b}
             for (a, s), b in expected.items()
             if a == account and tau_defs.authority_level(s) is not None),
            key=lambda r: r["level"])
        assert slots["authority_rules"] == want_rules, (
            f"getapprovalslots authority_rules for {account[:10]}...: "
            f"{slots['authority_rules']!r} != {want_rules!r}")
        merged.update(got)
    return merged


def _engine_verdict(chain, view, sender, kind, voted):
    """The verdict the real engine reaches from the view's bodies must equal
    the verdict from the registry's bodies -- a stale view would judge
    differently. Returns the (blocked, detail) pair."""
    registry_for = lambda who, idx: chain.lm.rule_offers.clause_for(who, idx)
    view_for = lambda who, idx: view.get((who, idx))
    a = sender_policy.rule_change_blocked(
        registry_for, sender, kind, TIMESTAMP, pool="apply", voted=voted)
    b = sender_policy.rule_change_blocked(
        view_for, sender, kind, TIMESTAMP, pool="apply", voted=voted)
    assert a == b, (
        f"engine verdict differs for kind={kind} voted={voted}: "
        f"registry={a!r} view={b!r}")
    return a


def _reload(height):
    chain_state.commit_state_to_db("head-hash", height)
    chain_state._lifecycle_manager = ConsensusLifecycleManager(
        active_validators=["d" * 96])
    assert chain_state.load_state_from_db() is True
    return chain_state._lifecycle_manager


# --- T1: two updates in one block ----------------------------------------------

def test_two_policy_updates_in_one_block_last_id_wins_in_view(
        real, chain, temp_database, isolated_chain_state):
    d = Driver(chain)
    first = d.request(KIND_SET, ALICE, text=_policy_text(0))
    second = d.request(KIND_SET, ALICE, text=_policy_text(2))
    txa, txb = d.tx(first, SK_ALICE), d.tx(second, SK_ALICE)
    result = _block(d, txa, txb)
    assert txa["tx_id"] in result.accepted_tx_ids, _logs(result)
    assert txb["tx_id"] in result.accepted_tx_ids, _logs(result)
    assert chain.entry(first).status == STATUS_EXECUTED
    assert chain.entry(second).status == STATUS_EXECUTED
    # The release sweep writes ready requests lowest id first, so the final
    # clause is the body of the request with the LARGEST request id.
    winner = max((first, second), key=lambda r: r.request_id)
    expected = {(ALICE, POLICY_STREAM): _body(winner.rule_text)}
    view = _checkpoint(chain, expected)
    assert _engine_verdict(chain, view, ALICE, KIND_SET, {}) == (False, "")


# --- T2: partial replacement + judge handover -----------------------------------

def test_partial_replacement_keeps_the_other_stream(
        real, chain, temp_database, isolated_chain_state):
    d = Driver(chain)
    # 1. Install R1 ("needs BOB") -- no guard yet, executes in its own block.
    r1 = d.request(KIND_SET_GUARD, ALICE, text=_guard_text(BOB))
    _block(d, d.tx(r1, SK_ALICE))
    assert chain.entry(r1).status == STATUS_EXECUTED
    r1_body = _body(_guard_text(BOB))
    assert chain.clause(_guard_key(ALICE)) == r1_body
    view = _checkpoint(chain, {_guard_key(ALICE): r1_body})
    assert _engine_verdict(chain, view, ALICE, KIND_SET, {})[0] is True
    assert _engine_verdict(chain, view, ALICE, KIND_SET, {18: BOB})[0] is False

    # 2. Set policy A -- judged by R1, parks until BOB votes.
    pa = d.request(KIND_SET, ALICE, text=_policy_text(0), approvers={18: BOB})
    _block(d, d.tx(pa, SK_ALICE))
    assert chain.entry(pa).status == STATUS_OPEN
    _block(d, d.vote(pa, SK_BOB, BOB))
    assert chain.entry(pa).status == STATUS_EXECUTED
    policy_a = _body(_policy_text(0))
    assert chain.clause(_policy_key(ALICE)) == policy_a
    view = _checkpoint(chain, {_guard_key(ALICE): r1_body,
                               _policy_key(ALICE): policy_a})

    # 3. Replace ONLY the policy with B -- the guard must be untouched.
    pb = d.request(KIND_SET, ALICE, text=_policy_text(2), approvers={18: BOB})
    _block(d, d.tx(pb, SK_ALICE))
    assert chain.entry(pb).status == STATUS_OPEN
    _block(d, d.vote(pb, SK_BOB, BOB))
    assert chain.entry(pb).status == STATUS_EXECUTED
    policy_b = _body(_policy_text(2))
    assert chain.clause(_guard_key(ALICE)) == r1_body
    assert chain.clause(_policy_key(ALICE)) == policy_b
    view = _checkpoint(chain, {_guard_key(ALICE): r1_body,
                               _policy_key(ALICE): policy_b})

    # 4. Replace ONLY R1 with R1' ("needs CAROL") -- judged by the OLD R1.
    r1p = d.request(KIND_SET_GUARD, ALICE, text=_guard_text(CAROL),
                    approvers={18: BOB})
    _block(d, d.tx(r1p, SK_ALICE))
    assert chain.entry(r1p).status == STATUS_OPEN
    _block(d, d.vote(r1p, SK_BOB, BOB))
    assert chain.entry(r1p).status == STATUS_EXECUTED
    r1p_body = _body(_guard_text(CAROL))
    assert chain.clause(_policy_key(ALICE)) == policy_b
    assert chain.clause(_guard_key(ALICE)) == r1p_body
    view = _checkpoint(chain, {_guard_key(ALICE): r1p_body,
                               _policy_key(ALICE): policy_b})

    # 5. Judge handover: a BOB vote must NOT release a change R1' judges
    #    (BOB fills slot 19, the guard reads slot 18); a CAROL vote must.
    pc = d.request(KIND_SET, ALICE, text=_policy_text(4),
                   approvers={18: CAROL, 19: BOB})
    _block(d, d.tx(pc, SK_ALICE))
    assert chain.entry(pc).status == STATUS_OPEN
    _block(d, d.vote(pc, SK_BOB, BOB))
    assert chain.entry(pc).status == STATUS_OPEN
    _block(d, d.vote(pc, SK_CAROL, CAROL))
    assert chain.entry(pc).status == STATUS_EXECUTED
    policy_c = _body(_policy_text(4))
    assert chain.clause(_policy_key(ALICE)) == policy_c
    view = _checkpoint(chain, {_guard_key(ALICE): r1p_body,
                               _policy_key(ALICE): policy_c})
    assert _engine_verdict(chain, view, ALICE, KIND_SET, {18: BOB})[0] is True
    assert _engine_verdict(chain, view, ALICE, KIND_SET, {18: CAROL})[0] is False


# --- T3: resubmission restores the first text -----------------------------------

def test_resubmission_restores_the_first_text_exactly(
        real, chain, temp_database, isolated_chain_state):
    d = Driver(chain)
    r1 = d.request(KIND_SET_GUARD, ALICE, text=_guard_text(BOB))
    _block(d, d.tx(r1, SK_ALICE))
    assert chain.entry(r1).status == STATUS_EXECUTED
    r1_body = _body(_guard_text(BOB))

    pa = d.request(KIND_SET, ALICE, text=_policy_text(0), approvers={18: BOB})
    _block(d, d.tx(pa, SK_ALICE))
    _block(d, d.vote(pa, SK_BOB, BOB))
    assert chain.entry(pa).status == STATUS_EXECUTED
    policy_a = _body(_policy_text(0))
    _checkpoint(chain, {_guard_key(ALICE): r1_body, _policy_key(ALICE): policy_a})

    # Replace A with B; the view must show B while B is in force.
    pb = d.request(KIND_SET, ALICE, text=_policy_text(2), approvers={18: BOB})
    _block(d, d.tx(pb, SK_ALICE))
    _block(d, d.vote(pb, SK_BOB, BOB))
    assert chain.entry(pb).status == STATUS_EXECUTED
    policy_b = _body(_policy_text(2))
    _checkpoint(chain, {_guard_key(ALICE): r1_body, _policy_key(ALICE): policy_b})

    # Resend A as a NEW request: same text, new sequence, new id.
    pa2 = d.request(KIND_SET, ALICE, text=_policy_text(0), approvers={18: BOB})
    assert pa2.request_id != pa.request_id
    _block(d, d.tx(pa2, SK_ALICE))
    assert chain.entry(pa2).status == STATUS_OPEN
    _block(d, d.vote(pa2, SK_BOB, BOB))
    assert chain.entry(pa2).status == STATUS_EXECUTED
    assert chain.clause(_policy_key(ALICE)) == policy_a
    _checkpoint(chain, {_guard_key(ALICE): r1_body, _policy_key(ALICE): policy_a})


# --- T4: two accounts interleaved ----------------------------------------------

def test_two_accounts_interleaved_keep_separate_views(
        real, chain, temp_database, isolated_chain_state):
    d = Driver(chain)
    # Each account installs its own R1.
    ra = d.request(KIND_SET_GUARD, ALICE, text=_guard_text(BOB))
    _block(d, d.tx(ra, SK_ALICE))
    assert chain.entry(ra).status == STATUS_EXECUTED
    rc = d.request(KIND_SET_GUARD, CAROL, text=_guard_text(MALLORY))
    _block(d, d.tx(rc, SK_CAROL))
    assert chain.entry(rc).status == STATUS_EXECUTED

    # Interleaved policy sets, alternating blocks.
    a1 = d.request(KIND_SET, ALICE, text=_policy_text(0), approvers={18: BOB})
    _block(d, d.tx(a1, SK_ALICE))
    _block(d, d.vote(a1, SK_BOB, BOB))
    assert chain.entry(a1).status == STATUS_EXECUTED
    c1 = d.request(KIND_SET, CAROL, text=_policy_text(10), approvers={18: MALLORY})
    _block(d, d.tx(c1, SK_CAROL))
    _block(d, d.vote(c1, SK_MALLORY, MALLORY))
    assert chain.entry(c1).status == STATUS_EXECUTED
    a2 = d.request(KIND_SET, ALICE, text=_policy_text(2), approvers={18: BOB})
    _block(d, d.tx(a2, SK_ALICE))
    _block(d, d.vote(a2, SK_BOB, BOB))
    assert chain.entry(a2).status == STATUS_EXECUTED
    c2 = d.request(KIND_SET, CAROL, text=_policy_text(12), approvers={18: MALLORY})
    _block(d, d.tx(c2, SK_CAROL))
    _block(d, d.vote(c2, SK_MALLORY, MALLORY))
    assert chain.entry(c2).status == STATUS_EXECUTED

    expected = {
        _guard_key(ALICE): _body(_guard_text(BOB)),
        _policy_key(ALICE): _body(_policy_text(2)),
        _guard_key(CAROL): _body(_guard_text(MALLORY)),
        _policy_key(CAROL): _body(_policy_text(12)),
    }
    view = _checkpoint(chain, expected)
    # The engine judges each account by its own guard only.
    assert _engine_verdict(chain, view, ALICE, KIND_SET, {18: BOB})[0] is False
    assert _engine_verdict(chain, view, ALICE, KIND_SET, {18: MALLORY})[0] is True
    assert _engine_verdict(chain, view, CAROL, KIND_SET, {18: MALLORY})[0] is False
    assert _engine_verdict(chain, view, CAROL, KIND_SET, {18: BOB})[0] is True
    # No cross-contamination between the two served views.
    alice_view = _view_bodies(_data(getruleoffers.execute(
        "getruleoffers " + ALICE, types.SimpleNamespace(db=db))))
    carol_view = _view_bodies(_data(getruleoffers.execute(
        "getruleoffers " + CAROL, types.SimpleNamespace(db=db))))
    assert set(alice_view.values()).isdisjoint(set(carol_view.values()))


# --- T5: persistence (commit, delta write, reload) ------------------------------

def test_view_survives_commit_reload_and_delta_writes(
        real, chain, temp_database, isolated_chain_state):
    d = Driver(chain)
    r1 = d.request(KIND_SET_GUARD, ALICE, text=_guard_text(BOB))
    _block(d, d.tx(r1, SK_ALICE))
    pa = d.request(KIND_SET, ALICE, text=_policy_text(0), approvers={18: BOB})
    _block(d, d.tx(pa, SK_ALICE))
    _block(d, d.vote(pa, SK_BOB, BOB))
    assert chain.entry(pa).status == STATUS_EXECUTED
    first = {_guard_key(ALICE): _body(_guard_text(BOB)),
             _policy_key(ALICE): _body(_policy_text(0))}
    _checkpoint(chain, first)
    assert db.load_rule_clauses_token(), "no clause token after the first commit"

    # Second change, second commit: only the policy key moved (delta path).
    pb = d.request(KIND_SET, ALICE, text=_policy_text(2), approvers={18: BOB})
    _block(d, d.tx(pb, SK_ALICE))
    _block(d, d.vote(pb, SK_BOB, BOB))
    assert chain.entry(pb).status == STATUS_EXECUTED
    second = {_guard_key(ALICE): _body(_guard_text(BOB)),
              _policy_key(ALICE): _body(_policy_text(2))}
    _checkpoint(chain, second)

    # Third change (guard replacement), third commit, then a full reload.
    r1p = d.request(KIND_SET_GUARD, ALICE, text=_guard_text(CAROL),
                    approvers={18: BOB})
    _block(d, d.tx(r1p, SK_ALICE))
    _block(d, d.vote(r1p, SK_BOB, BOB))
    assert chain.entry(r1p).status == STATUS_EXECUTED
    third = {_guard_key(ALICE): _body(_guard_text(CAROL)),
             _policy_key(ALICE): _body(_policy_text(2))}
    _checkpoint(chain, third)

    reloaded = _reload(chain.height - 1)
    assert _registry_dict(reloaded) == _registry_dict(chain.lm), (
        "reloaded registry differs from the in-memory registry: "
        f"{_registry_dict(reloaded)!r} != {_registry_dict(chain.lm)!r}")
    assert reloaded.rule_offers.accepted_clauses._token == db.load_rule_clauses_token()
    view = _data(getruleoffers.execute(
        "getruleoffers " + ALICE, types.SimpleNamespace(db=db)))
    assert _view_bodies(view) == third


# --- T6: revoke removes exactly what it names ---------------------------------

def test_revoke_removes_only_what_it_names(
        real, chain, temp_database, isolated_chain_state):
    d = Driver(chain)
    # Revoking a policy that is not registered is refused at admission:
    # no request is parked, the transaction is not accepted.
    no_policy = d.request(KIND_REVOKE, ALICE)
    tx0 = d.tx(no_policy, SK_ALICE)
    result = _block(d, tx0)
    assert tx0["tx_id"] not in result.accepted_tx_ids

    # Install R1 ("needs BOB") + policy A.
    r1 = d.request(KIND_SET_GUARD, ALICE, text=_guard_text(BOB))
    _block(d, d.tx(r1, SK_ALICE))
    assert chain.entry(r1).status == STATUS_EXECUTED
    r1_body = _body(_guard_text(BOB))
    pa = d.request(KIND_SET, ALICE, text=_policy_text(0), approvers={18: BOB})
    _block(d, d.tx(pa, SK_ALICE))
    _block(d, d.vote(pa, SK_BOB, BOB))
    assert chain.entry(pa).status == STATUS_EXECUTED
    policy_a = _body(_policy_text(0))
    _checkpoint(chain, {_guard_key(ALICE): r1_body,
                        _policy_key(ALICE): policy_a})

    # Revoke ONLY the policy (judged by R1, BOB votes): the guard stays.
    rev = d.request(KIND_REVOKE, ALICE, approvers={18: BOB})
    _block(d, d.tx(rev, SK_ALICE))
    assert chain.entry(rev).status == STATUS_OPEN
    _block(d, d.vote(rev, SK_BOB, BOB))
    assert chain.entry(rev).status == STATUS_EXECUTED
    assert chain.clause(_policy_key(ALICE)) is None
    assert chain.clause(_guard_key(ALICE)) == r1_body
    _checkpoint(chain, {_guard_key(ALICE): r1_body})

    # Revoke R1 itself (judged by R1, BOB votes): the guard key is gone.
    rev_g = d.request(KIND_REVOKE_GUARD, ALICE, approvers={18: BOB})
    _block(d, d.tx(rev_g, SK_ALICE))
    assert chain.entry(rev_g).status == STATUS_OPEN
    _block(d, d.vote(rev_g, SK_BOB, BOB))
    assert chain.entry(rev_g).status == STATUS_EXECUTED
    assert chain.clause(_guard_key(ALICE)) is None
    _checkpoint(chain, {})
    view = _data(getruleoffers.execute(
        "getruleoffers " + ALICE, types.SimpleNamespace(db=db)))
    assert _view_bodies(view) == {}
    slots = _data(getapprovalslots.execute("getapprovalslots " + ALICE, None))
    assert slots["authority_rules"] == []

    # With no guard left, a policy set needs no judge (JUDGE_NONE).
    pn = d.request(KIND_SET, ALICE, text=_policy_text(6))
    _block(d, d.tx(pn, SK_ALICE))
    assert chain.entry(pn).status == STATUS_EXECUTED
    _checkpoint(chain, {_policy_key(ALICE): _body(_policy_text(6))})


# --- T7: the R2/R3/R4 ladder and the judge at each rung ------------------------

def test_authority_ladder_r2_r3_r4_judge_handover(
        real, chain, temp_database, isolated_chain_state):
    d = Driver(chain)
    # R1 "needs BOB".
    r1 = d.request(KIND_SET_GUARD, ALICE, text=_guard_text(BOB))
    _block(d, d.tx(r1, SK_ALICE))
    assert chain.entry(r1).status == STATUS_EXECUTED
    r1_body = _body(_guard_text(BOB))

    # An open policy request, parked awaiting BOB's vote.
    pa = d.request(KIND_SET, ALICE, text=_policy_text(0), approvers={18: BOB})
    _block(d, d.tx(pa, SK_ALICE))
    assert chain.entry(pa).status == STATUS_OPEN

    # Set R2 "needs CAROL", judged by R1: BOB votes.
    r2 = d.request(KIND_SET_R2, ALICE, text=_guard_text(CAROL),
                   approvers={18: BOB})
    _block(d, d.tx(r2, SK_ALICE))
    assert chain.entry(r2).status == STATUS_OPEN
    _block(d, d.vote(r2, SK_BOB, BOB))
    assert chain.entry(r2).status == STATUS_EXECUTED
    # Executing an authority change fails the other open request.
    assert chain.entry(pa).status == STATUS_FAILED
    assert "another authority change" in chain.entry(pa).failure_reason
    r2_body = _body(_guard_text(CAROL))
    view = _checkpoint(chain, {_guard_key(ALICE): r1_body,
                               _authority_key(ALICE, 2): r2_body})

    # Set R3 "needs MALLORY", judged by R2: a BOB vote must not release
    # it (R2 needs CAROL); a CAROL vote must.
    r3 = d.request(KIND_SET_R3, ALICE, text=_guard_text(MALLORY),
                   approvers={18: CAROL})
    _block(d, d.tx(r3, SK_ALICE))
    assert chain.entry(r3).status == STATUS_OPEN
    assert _engine_verdict(chain, view, ALICE, KIND_SET_R3, {18: BOB})[0] is True
    assert _engine_verdict(chain, view, ALICE, KIND_SET_R3, {18: CAROL})[0] is False
    _block(d, d.vote(r3, SK_CAROL, CAROL))
    assert chain.entry(r3).status == STATUS_EXECUTED
    r3_body = _body(_guard_text(MALLORY))
    view = _checkpoint(chain, {_guard_key(ALICE): r1_body,
                               _authority_key(ALICE, 2): r2_body,
                               _authority_key(ALICE, 3): r3_body})

    # Set R4 "needs BOB", judged by R3: MALLORY votes.
    r4 = d.request(KIND_SET_R4, ALICE, text=_guard_text(BOB),
                   approvers={18: MALLORY})
    _block(d, d.tx(r4, SK_ALICE))
    assert chain.entry(r4).status == STATUS_OPEN
    _block(d, d.vote(r4, SK_MALLORY, MALLORY))
    assert chain.entry(r4).status == STATUS_EXECUTED
    r4_body = _body(_guard_text(BOB))
    expected = {_guard_key(ALICE): r1_body,
                _authority_key(ALICE, 2): r2_body,
                _authority_key(ALICE, 3): r3_body,
                _authority_key(ALICE, 4): r4_body}
    view = _checkpoint(chain, expected)

    # Judge probes on the full ladder: judge of a change is
    # R(min(target + 1, top)), top = 4 here.
    assert _engine_verdict(chain, view, ALICE, KIND_SET, {18: BOB})[0] is False
    assert _engine_verdict(chain, view, ALICE, KIND_SET, {18: CAROL})[0] is True
    # Set R2 is judged by R3 (needs MALLORY), not by R1.
    assert _engine_verdict(chain, view, ALICE, KIND_SET_R2, {18: MALLORY})[0] is False
    assert _engine_verdict(chain, view, ALICE, KIND_SET_R2, {18: BOB})[0] is True
    # Set R3 is judged by R4 (needs BOB).
    assert _engine_verdict(chain, view, ALICE, KIND_SET_R3, {18: BOB})[0] is False
    assert _engine_verdict(chain, view, ALICE, KIND_SET_R3, {18: CAROL})[0] is True
    # Set R4 is judged by R4 itself (needs BOB).
    assert _engine_verdict(chain, view, ALICE, KIND_SET_R4, {18: BOB})[0] is False
    assert _engine_verdict(chain, view, ALICE, KIND_SET_R4, {18: MALLORY})[0] is True

    # Revoking R2 while R3/R4 exist is invalid: only the top rule can go.
    rev_r2 = d.request(KIND_REVOKE_R2, ALICE)
    txr = d.tx(rev_r2, SK_ALICE)
    result = _block(d, txr)
    assert txr["tx_id"] not in result.accepted_tx_ids
    _checkpoint(chain, expected)


# --- T8: failed requests are named, and the registry does not move -------------

def test_failed_requests_are_named_and_the_registry_does_not_move(
        real, chain, temp_database, isolated_chain_state):
    d = Driver(chain)
    # (a) A body that cannot build is parked, then fails at release.
    bad = d.request(KIND_SET, ALICE, text=_UNBUILDABLE_POLICY)
    txb = d.tx(bad, SK_ALICE)
    result = _block(d, txb)
    assert txb["tx_id"] in result.accepted_tx_ids, _logs(result)
    entry = chain.entry(bad)
    assert entry.status == STATUS_FAILED
    assert "does not build" in entry.failure_reason
    assert _registry_dict(chain.lm) == {}
    # Commit first: getapprovalslots reads the feature flag from the
    # committed lifecycle manager, and errors FEATURE_INACTIVE before
    # any commit (test bug in the first run, not a design mismatch).
    _checkpoint(chain, {})
    view = _data(getruleoffers.execute(
        "getruleoffers " + ALICE, types.SimpleNamespace(db=db)))
    assert _view_bodies(view) == {}
    slots = _data(getapprovalslots.execute("getapprovalslots " + ALICE, None))
    assert slots["authority_rules"] == []

    # (b) Setting R2 with no R1 is refused at admission: no request parks.
    r2 = d.request(KIND_SET_R2, CAROL, text=_guard_text(BOB))
    txr = d.tx(r2, SK_CAROL)
    result = _block(d, txr)
    assert txr["tx_id"] not in result.accepted_tx_ids
    assert _registry_dict(chain.lm) == {}


# --- T9: reload after revoke and after the full ladder --------------------------

def test_view_survives_reload_after_revoke_and_ladder(
        real, chain, temp_database, isolated_chain_state):
    d = Driver(chain)
    r1 = d.request(KIND_SET_GUARD, ALICE, text=_guard_text(BOB))
    _block(d, d.tx(r1, SK_ALICE))
    assert chain.entry(r1).status == STATUS_EXECUTED
    pa = d.request(KIND_SET, ALICE, text=_policy_text(0), approvers={18: BOB})
    _block(d, d.tx(pa, SK_ALICE))
    _block(d, d.vote(pa, SK_BOB, BOB))
    assert chain.entry(pa).status == STATUS_EXECUTED

    # Revoke the policy; the guard stays.
    rev = d.request(KIND_REVOKE, ALICE, approvers={18: BOB})
    _block(d, d.tx(rev, SK_ALICE))
    _block(d, d.vote(rev, SK_BOB, BOB))
    assert chain.entry(rev).status == STATUS_EXECUTED
    assert chain.clause(_policy_key(ALICE)) is None

    # Set R2 on top of the bare guard.
    r2 = d.request(KIND_SET_R2, ALICE, text=_guard_text(CAROL),
                   approvers={18: BOB})
    _block(d, d.tx(r2, SK_ALICE))
    _block(d, d.vote(r2, SK_BOB, BOB))
    assert chain.entry(r2).status == STATUS_EXECUTED
    expected = {_guard_key(ALICE): _body(_guard_text(BOB)),
                _authority_key(ALICE, 2): _body(_guard_text(CAROL))}
    _checkpoint(chain, expected)

    reloaded = _reload(chain.height - 1)
    assert _registry_dict(reloaded) == _registry_dict(chain.lm), (
        "reloaded registry differs from the in-memory registry: "
        f"{_registry_dict(reloaded)!r} != {_registry_dict(chain.lm)!r}")
    assert reloaded.rule_offers.accepted_clauses._token == db.load_rule_clauses_token()
    view = _data(getruleoffers.execute(
        "getruleoffers " + ALICE, types.SimpleNamespace(db=db)))
    assert _view_bodies(view) == expected
