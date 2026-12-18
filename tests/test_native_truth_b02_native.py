"""B02 native truth: canonical history + native engine + provenance witness.

Presence is replayed from a hash-chained journal and checked against the
clause registry at the canonical head; effect is proven only by a
differential witness on the real Tau engine (verdict with every part vs
verdict with only that part removed, same probes). A missing, duplicated
or corrupt journal entry refuses the whole answer INCOMPLETE/UNAVAILABLE
with no positive rows. RESET A->B->A provenance points at the second A;
identical rules on two accounts keep separate occurrences; parts 1-4 keep
part/owner/approver apart; rebuild from stored blocks reproduces the view
byte-identically. Prototype view in consensus/active_rules.py, fork only,
no upstream PR before maintainer approval.
"""
import copy
import hashlib
import json
import os
import subprocess
import sys

import pytest

import tau_defs
from consensus import active_rules as AR
from test_rule_change_guard_native import (
    REPO, _CHILD_SRC, _env, _native_available, real,
)

OWNER, OTHER = "owner-pk", "other-pk"
CAP = {n: f"cap-{n}" for n in (50, 100, 500, 1000, 2000)}


def _journal(spec):
    entries, prev = [], AR.GENESIS_PREV
    for seq, (owner, part, action, body, occ) in enumerate(spec):
        e = AR.make_entry(seq, seq + 1, f"block-{seq}", owner, part,
                          action, body, occ, [], prev)
        entries.append(e)
        prev = e["entry_hash"]
    return entries


def _clause_for(state):
    return lambda owner, idx: state.get((owner, idx))


def _state(spec):
    state = {}
    for owner, part, action, body, _occ in spec:
        key = (owner, tau_defs.policy_part_index(part))
        if action == "set":
            state[key] = body
        else:
            state.pop(key, None)
    return state


SPEC = [
    (OWNER, 1, "set", CAP[1000], "occ-a1"),
    (OWNER, 1, "set", CAP[100], "occ-b"),
    (OWNER, 1, "set", CAP[1000], "occ-a2"),
    (OTHER, 1, "set", CAP[1000], "occ-other-a"),
    (OWNER, 2, "set", CAP[500], "occ-p2"),
    (OWNER, 3, "set", CAP[2000], "occ-p3"),
    (OWNER, 4, "set", CAP[50], "occ-p4"),
]


def test_reset_provenance_points_at_second_occurrence():
    view = AR.derive_view(OWNER, _journal(SPEC), _clause_for(_state(SPEC)))
    assert view["status"] == "COMPLETE"
    rows = {r["part"]: r for r in view["rows"]}
    assert sorted(rows) == [1, 2, 3, 4]
    assert rows[1]["occurrence"] == "occ-a2"
    assert rows[1]["body_hash"] == AR.body_hash(CAP[1000])
    assert all(r["presence"] == "present_accepted" for r in rows.values())
    assert all(r["effect"] == "effect_unknown" for r in rows.values())


def test_identical_rule_two_accounts_occurrences_not_swapped():
    entries, state = _journal(SPEC), _state(SPEC)
    own = AR.derive_view(OWNER, entries, _clause_for(state))["rows"][0]
    oth = AR.derive_view(OTHER, entries, _clause_for(state))["rows"]
    assert len(oth) == 1 and oth[0]["occurrence"] == "occ-other-a"
    assert own["body_hash"] == oth[0]["body_hash"]
    assert own["occurrence"] != oth[0]["occurrence"]


@pytest.mark.parametrize("mutate,reason", [
    (lambda e: e.pop(3), "journal_gap"),
    (lambda e: e.insert(2, dict(e[1])), "duplicate_sequence"),
    (lambda e: e[2].update(body_hash="f" * 64), "journal_entry_corrupt"),
    (lambda e: e[4].update(prev_hash="e" * 64), "journal_chain_broken"),
])
def test_broken_journal_refuses_without_positive_rows(mutate, reason):
    entries = _journal(SPEC)
    mutate(entries)
    view = AR.derive_view(OWNER, entries, _clause_for(_state(SPEC)))
    assert view["status"] == "INCOMPLETE" and view["reason"] == reason
    assert view["rows"] == []


def test_malformed_journal_entry_is_unavailable():
    entries = _journal(SPEC)
    del entries[0]["occurrence"]
    view = AR.derive_view(OWNER, entries, _clause_for(_state(SPEC)))
    assert view["status"] == "UNAVAILABLE" and view["rows"] == []


def test_replay_head_mismatch_refuses():
    state = _state(SPEC)
    state[(OWNER, tau_defs.policy_part_index(2))] = CAP[100]
    view = AR.derive_view(OWNER, _journal(SPEC), _clause_for(state))
    assert view["status"] == "INCOMPLETE"
    assert view["reason"] == "replay_head_mismatch" and view["rows"] == []


def test_revoke_removes_presence_without_inactive_claim():
    spec = SPEC + [(OWNER, 4, "revoke", "", "occ-revoke-p4")]
    view = AR.derive_view(OWNER, _journal(spec), _clause_for(_state(spec)))
    assert [r["part"] for r in view["rows"]] == [1, 2, 3]
    assert "inactive" not in json.dumps(view)
    assert "replaced" not in json.dumps(view)


def test_canonical_bytes_stable_under_replay_order_of_keys():
    view = AR.derive_view(OWNER, _journal(SPEC), _clause_for(_state(SPEC)))
    shuffled = {k: view[k] for k in reversed(list(view))}
    assert AR.canonical_bytes(view) == AR.canonical_bytes(shuffled)


# --- native differential witness ---------------------------------------------------

def _cap_body(limit):
    return ("always ( (i1[t]:bv[24] > { #x%06x }:bv[24]) ? "
            "(o5[t]:bv[24] = { #x000000 }:bv[24]) : "
            "(o5[t]:bv[24] = { #x000001 }:bv[24]) )." % limit)


@pytest.mark.skipif(not _native_available(),
                    reason="native tau module not built")
def test_differential_witness_separates_effect_from_presence(real):
    from consensus.rule_offers import clause_body_v1
    parts = [(1, clause_body_v1(_cap_body(1000))),
             (2, clause_body_v1(_cap_body(500))),
             (3, clause_body_v1(_cap_body(2000))),
             (4, clause_body_v1(_cap_body(50)))]
    probes = [{1: str(a)} for a in (10, 75, 300, 750, 1500)]
    wit = AR.differential_witness(parts, probes)
    print("B02-TRUTH witness", json.dumps(wit), flush=True)
    assert wit[4]["effect"] == "proven_effective"
    assert wit[4]["witness_probes"] == [1, 2]
    # Part 3 (cap 2000) never changes a verdict on these probes: presence
    # is not effect, so it must stay effect_unknown.
    assert wit[3]["effect"] == "effect_unknown"
    assert wit[3]["witness_probes"] == []
    assert wit[1]["full_blocked"] == [False, True, True, True, True]


# --- booted node: canonical head truth, rebuild byte-identical --------------------

SENTINEL = "NATIVE_TRUTH_B02_RESULT "
_PROLOGUE = _CHILD_SRC.split("GUARD_TEXT = os.environ")[0]
for _old, _new in (
    ('ACTORS = ("miner", "alice", "bob")',
     'ACTORS = ("miner", "owner", "other", "dest")'),
    ('for name in ("alice", "bob"):',
     'for name in ("owner", "other", "dest"):'),
):
    assert _old in _PROLOGUE
    _PROLOGUE = _PROLOGUE.replace(_old, _new)

_TAIL = r'''
SENTINEL = "NATIVE_TRUTH_B02_RESULT "
from consensus import active_rules as AR
from tau_defs import policy_part_index

def cap(limit):
    return ("always ( (i1[t]:bv[24] > { #x%06x }:bv[24]) ? "
            "(o5[t]:bv[24] = { #x000000 }:bv[24]) : "
            "(o5[t]:bv[24] = { #x000001 }:bv[24]) )." % limit)

journal = []
def set_part(who, part, limit):
    p = cli_tx.build_rule_change_request_tx(
        sender_pubkey=PK[who], sequence_number=seq(who),
        expiration_time=int(time.time()) + 3600, expire_at_height=head() + 50,
        kind=1, rule_text=cap(limit), approvers={}, fee_limit="1000", part=part)
    rid = parse_rule_change_request(p).request_id.hex()
    res = submit(sign(who, p))
    blk = seal()
    body = clause(who, policy_part_index(part))
    prev = journal[-1]["entry_hash"] if journal else AR.GENESIS_PREV
    journal.append(AR.make_entry(
        len(journal), head(), blk.get("block_hash", ""), PK[who], part,
        "set", body or "", rid, [], prev))
    return {"ok": bool(res.get("ok")), "rid": rid, "registered": body is not None}

seal()
out = {"pk": PK, "sets": []}
for who, part, limit in [("owner", 1, 1000), ("owner", 1, 100),
                         ("owner", 1, 1000), ("other", 1, 1000),
                         ("owner", 2, 500), ("owner", 3, 2000),
                         ("owner", 4, 50)]:
    out["sets"].append(set_part(who, part, limit))

def clause_for(owner, idx):
    return chain_state._lifecycle_manager.rule_offers.clause_for(owner, idx)

view_owner = AR.derive_view(PK["owner"], journal, clause_for)
view_other = AR.derive_view(PK["other"], journal, clause_for)
out["view_owner"] = view_owner
out["view_other"] = view_other
out["bytes_owner"] = AR.canonical_bytes(view_owner).decode()

parts = [(r["part"], clause_for(PK["owner"], policy_part_index(r["part"])))
         for r in view_owner["rows"]]
probes = [{1: str(a)} for a in (10, 75, 300, 750, 1500)]
out["witness"] = {str(k): v for k, v in
                  AR.differential_witness(parts, probes).items()}

# Rebuild from stored blocks (restart path): view must be byte-identical.
chain_state.rebuild_state_from_blockchain()
view_rebuilt = AR.derive_view(PK["owner"], journal, clause_for)
out["rebuild_identical"] = (
    AR.canonical_bytes(view_rebuilt) == AR.canonical_bytes(view_owner))

# A competing journal branch that disagrees with the canonical head
# refuses; returning to the canonical journal reproduces the same bytes.
branch = [dict(e) for e in journal]
branch[-1] = AR.make_entry(
    branch[-1]["seq"], branch[-1]["height"], branch[-1]["block_hash"],
    PK["owner"], 4, "set", cap(999), "branch-occ", [],
    branch[-2]["entry_hash"])
out["branch_view"] = AR.derive_view(PK["owner"], branch, clause_for)
out["canonical_again_identical"] = (
    AR.canonical_bytes(AR.derive_view(PK["owner"], journal, clause_for))
    == AR.canonical_bytes(view_owner))
emit(out)
'''


@pytest.fixture(scope="module")
def run(tmp_path_factory):
    if not _native_available():
        pytest.skip("native tau module not built")
    work = tmp_path_factory.mktemp("native-truth-b02")
    script = work / "child.py"
    script.write_text(_PROLOGUE + _TAIL)
    env = _env()
    env["RULE_CHANGE_WORK"] = str(work)
    proc = subprocess.run([sys.executable, str(script)], capture_output=True,
                          text=True, env=env, cwd=REPO, timeout=600)
    line = next((l for l in proc.stdout.splitlines()
                 if l.startswith(SENTINEL)), None)
    assert line is not None, (
        f"child produced no verdict\nSTDOUT:\n{proc.stdout[-4000:]}\n"
        f"STDERR:\n{proc.stderr[-2000:]}")
    result = json.loads(line[len(SENTINEL):])
    result["stdout"] = proc.stdout
    print("B02-TRUTH child", json.dumps(
        {k: result[k] for k in ("sets", "rebuild_identical",
                                 "canonical_again_identical")}), flush=True)
    return result


def test_node_sets_all_parts_and_view_matches_canonical_head(run):
    assert all(s["ok"] and s["registered"] for s in run["sets"]), run["sets"]
    view = run["view_owner"]
    assert view["status"] == "COMPLETE" and view["journal_len"] == 7
    rows = {r["part"]: r for r in view["rows"]}
    assert sorted(rows) == [1, 2, 3, 4]
    # RESET A->B->A: provenance is the third set, not the first.
    assert rows[1]["occurrence"] == run["sets"][2]["rid"]
    assert rows[1]["occurrence"] != run["sets"][0]["rid"]
    other = run["view_other"]["rows"]
    assert len(other) == 1
    assert other[0]["occurrence"] == run["sets"][3]["rid"]
    assert other[0]["body_hash"] == rows[1]["body_hash"]


def test_node_witness_and_rebuild_byte_identical(run):
    wit = run["witness"]
    assert wit["4"]["effect"] == "proven_effective"
    assert wit["3"]["effect"] == "effect_unknown"
    assert run["rebuild_identical"] is True
    assert run["canonical_again_identical"] is True
    assert run["branch_view"]["status"] == "INCOMPLETE"
    assert run["branch_view"]["rows"] == []
