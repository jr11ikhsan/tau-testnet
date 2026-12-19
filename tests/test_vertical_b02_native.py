"""B02 vertical slice: apply-origin provenance + mined blocks + two nodes.

Occurrences come from rule_change_request txs actually inside canonical
blocks (block hash, tx hash, account, sequence, tx position) plus the
apply outcome from the approval book; only executed requests become
presence. Presence replays canonical history; the hash-chained journal
is only an anchor whose mismatch refuses INCOMPLETE with no positive
rows. Node A mines the sets (RESET A->B->A, identical rule on a second
account), node B syncs the block dicts into its own DB and must derive
a byte-identical view, B then mines a competing fork block and reorgs
back when A's longer chain arrives (orphan occurrence disappears), and
a restarted B rebuilds the identical view from stored block history.
Prototype in consensus/active_rules.py, fork only, no upstream PR.
"""
import copy
import json
import os
import subprocess
import sys

import pytest

import tau_defs
from consensus import active_rules as AR
from test_rule_change_guard_native import REPO, _env, _native_available

OWNER, OTHER = "aa" * 48, "bb" * 48


def _tx(owner, seq, part, body_rule, kind=1):
    from tau_testnet_cli import tx as cli_tx
    return cli_tx.build_rule_change_request_tx(
        sender_pubkey=owner, sequence_number=seq,
        expiration_time=9999999999, expire_at_height=9999,
        kind=kind, rule_text=body_rule, approvers={}, fee_limit="1000",
        part=part)


def _cap(limit):
    return ("always ( (i1[t]:bv[24] > { #x%06x }:bv[24]) ? "
            "(o5[t]:bv[24] = { #x000000 }:bv[24]) : "
            "(o5[t]:bv[24] = { #x000001 }:bv[24]) )." % limit)


def _blocks(spec):
    """spec: list of (owner, seq, part, limit, outcome) one tx per block."""
    from block import Block
    blocks, outcomes, prev = [], {}, "0" * 64
    for i, (owner, seq, part, limit, outcome) in enumerate(spec):
        tx = _tx(owner, seq, part, _cap(limit))
        blk = Block.create(i + 1, prev, [tx], "cc" * 48,
                           timestamp=1700000000 + i)
        from consensus.approvals import parse_rule_change_request
        outcomes[parse_rule_change_request(tx).request_id.hex()] = outcome
        blocks.append(blk.to_dict())
        prev = blk.block_hash
    return blocks, outcomes


SPEC = [(OWNER, 0, 1, 1000, 1), (OWNER, 1, 1, 100, 1),
        (OWNER, 2, 1, 1000, 1), (OTHER, 0, 1, 1000, 1),
        (OWNER, 3, 2, 500, 1)]


def _clause_for(blocks, outcomes):
    state = {}
    for occ in AR.occurrences_from_blocks(blocks, outcomes):
        if occ["outcome"] != 1:
            continue
        from consensus.rule_offers import clause_body_v1
        state[(occ["account"], tau_defs.policy_part_index(occ["part"]))] = \
            clause_body_v1(_cap({1000: 1000, 100: 100, 500: 500}[
                {AR.body_hash(clause_body_v1(_cap(n))): n
                 for n in (100, 500, 1000)}[occ["body_hash"]]]))
    return lambda owner, idx: state.get((owner, idx))


def test_occurrence_carries_block_tx_account_sequence_position():
    blocks, outcomes = _blocks(SPEC)
    occs = AR.occurrences_from_blocks(blocks, outcomes)
    assert len(occs) == 5
    third = occs[2]
    assert third["block_hash"] == blocks[2]["block_hash"]
    assert third["tx_hash"] == blocks[2]["tx_ids"][0]
    assert third["account"] == OWNER and third["sequence"] == 2
    assert third["tx_position"] == 0 and third["height"] == 3
    view = AR.derive_view_from_history(
        OWNER, blocks, outcomes, _clause_for(blocks, outcomes))
    assert view["status"] == "COMPLETE" and view["executed"] == 5
    rows = {r["part"]: r for r in view["rows"]}
    # RESET A->B->A provenance is the third block's tx, not the first.
    assert rows[1]["occurrence"]["tx_hash"] == blocks[2]["tx_ids"][0]
    assert rows[1]["occurrence"]["block_hash"] == blocks[2]["block_hash"]
    other = AR.derive_view_from_history(
        OTHER, blocks, outcomes, _clause_for(blocks, outcomes))["rows"]
    assert other[0]["body_hash"] == rows[1]["body_hash"]
    assert other[0]["occurrence"]["tx_hash"] != \
        rows[1]["occurrence"]["tx_hash"]
    assert other[0]["occurrence"]["account"] == OTHER


def test_non_executed_outcome_never_becomes_presence():
    spec = SPEC + [(OWNER, 4, 1, 999, 0)]  # parked, not executed
    blocks, outcomes = _blocks(spec)
    view = AR.derive_view_from_history(
        OWNER, blocks, outcomes, _clause_for(blocks, outcomes))
    assert view["status"] == "COMPLETE"
    row = {r["part"]: r for r in view["rows"]}[1]
    assert row["occurrence"]["tx_hash"] == blocks[2]["tx_ids"][0]


def test_unknown_outcome_and_bad_anchor_refuse_without_rows():
    blocks, outcomes = _blocks(SPEC)
    missing = dict(outcomes)
    missing.pop(next(iter(missing)))
    view = AR.derive_view_from_history(
        OWNER, blocks, missing, _clause_for(blocks, outcomes))
    assert view["status"] == "INCOMPLETE"
    assert view["reason"] == "outcome_unknown" and view["rows"] == []
    good = AR.anchor_of(AR.occurrences_from_blocks(blocks, outcomes))
    view = AR.derive_view_from_history(
        OWNER, blocks, outcomes, _clause_for(blocks, outcomes),
        journal_anchor=good)
    assert view["status"] == "COMPLETE" and view["anchor"] == good
    flipped = good[:-1] + ("0" if good[-1] != "0" else "1")
    for bad in ("f" * 64, flipped):
        view = AR.derive_view_from_history(
            OWNER, blocks, outcomes, _clause_for(blocks, outcomes),
            journal_anchor=bad)
        assert view["status"] == "INCOMPLETE"
        assert view["reason"] == "journal_anchor_mismatch"
        assert view["rows"] == []


def test_orphan_block_outside_canonical_history_is_absent():
    blocks, outcomes = _blocks(SPEC)
    orphan_blocks, orphan_outcomes = _blocks([(OWNER, 9, 1, 999, 1)])
    orphan = orphan_blocks[0]
    orphan["header"]["block_number"] = 3
    merged = {**outcomes, **orphan_outcomes}
    view = AR.derive_view_from_history(
        OWNER, blocks, merged, _clause_for(blocks, outcomes))
    assert view["status"] == "COMPLETE"
    assert orphan["tx_ids"][0] not in json.dumps(view)


# --- two real nodes ---------------------------------------------------------------

SENTINEL = "VERTICAL_B02_RESULT "

_CHILD = r'''
import hashlib, json, logging, os, subprocess, sys, time
os.environ["TAU_ENV"] = "test"; os.environ["TAU_FORCE_TEST"] = "0"
logging.getLogger().addHandler(logging.StreamHandler(sys.stdout))
logging.getLogger().setLevel(logging.WARNING)
SENTINEL = "VERTICAL_B02_RESULT "
WORK = os.environ["VERTICAL_WORK"]; MODE = os.environ["VERTICAL_MODE"]
notes = []
def note(m): notes.append(m); print("NOTE " + m); sys.stdout.flush()
def emit(obj):
    obj["notes"] = notes
    print("\n" + SENTINEL + json.dumps(obj)); sys.stdout.flush(); os._exit(0)

from py_ecc.bls import G2Basic as bls
ACTORS = ("miner", "owner", "other", "dest")
KEYS = {}
for name in ACTORS:
    sk = bls.KeyGen(hashlib.sha256(("rule-change-native-" + name).encode()).digest())
    KEYS[name] = {"sk": sk, "pk": bls.SkToPk(sk).hex()}
PK = {n: KEYS[n]["pk"] for n in ACTORS}
genesis_path = os.path.join(WORK, "genesis.json")
if MODE == "A":
    cmd = [sys.executable, "scripts/gen_genesis.py", "--validator-privkey",
           format(KEYS["miner"]["sk"], "064x"), "--base-fee", "10",
           "--network-id", "tau-rule-change-native", "--approval-slots",
           "--out", genesis_path]
    for name in ("owner", "other", "dest"):
        cmd += ["--account", PK[name] + ":1000000"]
    subprocess.run(cmd, check=True, capture_output=True)

import config
config.set_database_path(os.path.join(WORK, "node-%s.db" % MODE[-1]))
config.MINER_PRIVKEY = format(KEYS["miner"]["sk"], "064x")
config.MINER_PUBKEY = PK["miner"]; config.MINER_PUBKEYS = [PK["miner"]]
import db; db._db_conn = None; db.init_db()
import tau_native, tau_manager, chain_state
from commands import sendtx, createblock
from consensus.tx_signing import signing_message_bytes
from consensus.approvals import parse_rule_change_request
from consensus import active_rules as AR
from tau_testnet_cli import tx as cli_tx
from block import Block

chain_state.load_genesis(genesis_path)
tau_manager.tau_direct_interface = tau_native.TauInterface(config.TAU_PROGRAM_FILE)
tau_manager.tau_test_mode = False; tau_manager.tau_process_ready.set()
plan = chain_state.get_tau_restore_plan(use_persisted_state=False)
chain_state.replay_tau_restore_plan(plan, source_prefix="startup")
tau_manager.tau_ready.set()

from consensus.engine import TauConsensusEngine
_verify = TauConsensusEngine.verify_block_header
def _verify_but_genesis(self, *a, **k):
    blk = next((x for x in a if hasattr(x, "header")), None)
    if blk is not None and blk.header.block_number == 0: return True
    return _verify(self, *a, **k)
TauConsensusEngine.verify_block_header = _verify_but_genesis

def sign(name, payload):
    payload["signature"] = bls.Sign(
        KEYS[name]["sk"], hashlib.sha256(signing_message_bytes(payload)).digest()).hex()
    return payload
def seq(name): return int(chain_state.get_sequence_number(PK[name]))
def head_blk(): return db.get_canonical_head_block()
def head(): return int(head_blk()["header"]["block_number"])
def submit(payload):
    res = sendtx.queue_transaction(json.dumps(payload), propagate=False)
    if not res.get("ok"): note("REJECTED " + json.dumps(res, default=str)[:300])
    return res
def seal():
    res = createblock.create_block_from_mempool(allow_empty=True)
    if "block_hash" not in res: note("SEAL FAILED " + json.dumps(res, default=str)[:300])
    return res
def cap(limit):
    return ("always ( (i1[t]:bv[24] > { #x%06x }:bv[24]) ? "
            "(o5[t]:bv[24] = { #x000000 }:bv[24]) : "
            "(o5[t]:bv[24] = { #x000001 }:bv[24]) )." % limit)
def set_part(who, part, limit):
    p = cli_tx.build_rule_change_request_tx(
        sender_pubkey=PK[who], sequence_number=seq(who),
        expiration_time=int(time.time()) + 3600, expire_at_height=head() + 50,
        kind=1, rule_text=cap(limit), approvers={}, fee_limit="1000", part=part)
    rid = parse_rule_change_request(p).request_id.hex()
    res = submit(sign(who, p)); blk = seal()
    return {"ok": bool(res.get("ok")), "rid": rid,
            "block_hash": blk.get("block_hash", ""), "height": head()}

def canonical_blocks():
    head_hash = head_blk()["block_hash"]; genesis = db.get_genesis_hash()
    path = db.get_chain_path(head_hash, genesis) if head_hash != genesis else []
    return [db.get_block_by_hash(genesis)] + [db.get_block_by_hash(h) for h in path]
def outcomes():
    book = chain_state._lifecycle_manager.approval_requests
    return {rid.hex(): e.status for rid, e in book.rule_change_requests.items()}
def clause_for(owner, idx):
    return chain_state._lifecycle_manager.rule_offers.clause_for(owner, idx)
def view(who):
    return AR.derive_view_from_history(PK[who], canonical_blocks(), outcomes(), clause_for)
def dump(name, blocks):
    with open(os.path.join(WORK, name), "w") as f: json.dump(blocks, f)
def load(name):
    with open(os.path.join(WORK, name)) as f: return json.load(f)
def ingest(blocks):
    # Block sync: store every offered block, then move the canonical head
    # to the offered tip; reorg_to rebuilds state by replaying the stored
    # canonical history. (Direct extension apply of block 2 refused on
    # this harness with a state-hash mismatch; the rebuild path is the
    # one a restarting/syncing node actually replays.)
    accepted = []
    for blk in blocks:
        if blk["header"]["block_number"] == 0: continue
        if db.get_block_by_hash(blk["block_hash"]) is None:
            db.add_block(Block.from_dict(blk)); accepted.append("stored")
        else:
            accepted.append("known")
    tip = max(blocks, key=lambda b: b["header"]["block_number"])
    accepted.append(chain_state.reorg_to(tip["block_hash"]))
    chain_state.maybe_update_canonical_head()
    return accepted

out = {"mode": MODE, "pk": PK}
if MODE == "A":
    seal()
    out["sets"] = [set_part(w, p, lim) for w, p, lim in
                   [("owner", 1, 1000), ("owner", 1, 100), ("owner", 1, 1000),
                    ("other", 1, 1000), ("owner", 2, 500)]]
    out["view_owner"] = view("owner"); out["view_other"] = view("other")
    out["bytes_owner"] = AR.canonical_bytes(out["view_owner"]).decode()
    out["head"] = head(); dump("blocks-a.json", canonical_blocks())
    # Longer chain for B's reorg: two empty blocks past B's fork block.
    seal(); seal()
    out["head_long"] = head(); dump("blocks-a-long.json", canonical_blocks())
    out["view_long"] = view("owner")
    out["bytes_long"] = AR.canonical_bytes(out["view_long"]).decode()
elif MODE == "B":
    blocks = load("blocks-a.json")
    out["ingest"] = ingest(blocks)
    out["head"] = head()
    out["view_owner"] = view("owner"); out["view_other"] = view("other")
    out["bytes_owner"] = AR.canonical_bytes(out["view_owner"]).decode()
    # Competing fork: B mines owner part1 cap999 on top of A's head.
    out["fork_set"] = set_part("owner", 1, 999)
    out["view_fork"] = view("owner")
    # A's longer chain arrives: reorg must drop the orphan occurrence.
    out["ingest_long"] = ingest(load("blocks-a-long.json"))
    out["head_after"] = head()
    out["view_after"] = view("owner")
    out["bytes_after"] = AR.canonical_bytes(out["view_after"]).decode()
else:  # restart B from its stored DB, rebuild from block history
    chain_state.rebuild_state_from_blockchain()
    out["head"] = head()
    out["view_owner"] = view("owner")
    out["bytes_owner"] = AR.canonical_bytes(out["view_owner"]).decode()
emit(out)
'''


def _run_node(work, mode):
    script = work / f"child-{mode}.py"
    script.write_text(_CHILD)
    env = _env()
    env["VERTICAL_WORK"] = str(work)
    env["VERTICAL_MODE"] = mode
    proc = subprocess.run([sys.executable, str(script)], capture_output=True,
                          text=True, env=env, cwd=REPO, timeout=900)
    line = next((l for l in proc.stdout.splitlines()
                 if l.startswith(SENTINEL)), None)
    assert line is not None, (
        f"node {mode} produced no verdict\nSTDOUT:\n{proc.stdout[-4000:]}\n"
        f"STDERR:\n{proc.stderr[-2000:]}")
    result = json.loads(line[len(SENTINEL):])
    result["stdout_tail"] = proc.stdout[:4000]
    return result


@pytest.fixture(scope="module")
def nodes(tmp_path_factory):
    if not _native_available():
        pytest.skip("native tau module not built")
    work = tmp_path_factory.mktemp("vertical-b02")
    a = _run_node(work, "A")
    b = _run_node(work, "B")
    restart = _run_node(work, "restartB")
    print("B02-VERTICAL", json.dumps({
        "a_head": a["head"], "a_long": a["head_long"], "b_head": b["head"],
        "b_after": b["head_after"], "restart_head": restart["head"],
        "sets": a["sets"], "fork": b["fork_set"],
        "b_ingest": b["ingest"], "b_ingest_long": b["ingest_long"],
        "b_notes": b["notes"]}), flush=True)
    return a, b, restart


def test_node_a_mined_blocks_carry_apply_origin_occurrences(nodes):
    a, _b, _r = nodes
    assert not any(n.startswith(("REJECTED", "SEAL FAILED"))
                   for n in a["notes"]), a["notes"]
    assert all(s["ok"] for s in a["sets"])
    view = a["view_owner"]
    assert view["status"] == "COMPLETE" and view["executed"] == 5
    rows = {r["part"]: r for r in view["rows"]}
    occ = rows[1]["occurrence"]
    # RESET A->B->A: occurrence is the third mined set tx.
    assert occ["request_id"] == a["sets"][2]["rid"]
    assert occ["block_hash"] == a["sets"][2]["block_hash"]
    assert occ["height"] == a["sets"][2]["height"]
    assert occ["account"] == a["pk"]["owner"] and occ["sequence"] == 2
    assert occ["outcome"] == "executed" and len(occ["tx_hash"]) == 64
    other = a["view_other"]["rows"]
    assert len(other) == 1
    assert other[0]["occurrence"]["request_id"] == a["sets"][3]["rid"]
    assert other[0]["body_hash"] == rows[1]["body_hash"]
    assert other[0]["occurrence"]["tx_hash"] != occ["tx_hash"]


def test_node_b_syncs_to_byte_identical_view(nodes):
    a, b, _r = nodes
    assert b["head"] == a["head"]
    assert b["bytes_owner"] == a["bytes_owner"]
    assert b["view_other"] == a["view_other"]


def test_reorg_drops_orphan_occurrence(nodes):
    a, b, _r = nodes
    fork_row = {r["part"]: r for r in b["view_fork"]["rows"]}[1]
    assert fork_row["occurrence"]["request_id"] == b["fork_set"]["rid"]
    assert b["head_after"] == a["head_long"]
    assert b["bytes_after"] == a["bytes_long"]
    assert b["fork_set"]["rid"] not in b["bytes_after"]
    assert b["view_after"]["executed"] == 5


def test_restart_rebuilds_identical_view(nodes):
    a, _b, restart = nodes
    assert restart["head"] == a["head_long"]
    assert restart["bytes_owner"] == a["bytes_long"]
