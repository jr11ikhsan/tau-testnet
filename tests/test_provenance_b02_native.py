"""Tau B02 provenance, presence and async effect labels, measured.

The effect lane labelled what a held clause still does, but three
questions were left open on getaccountrules: where did each outcome
and reason come from (including a clause rejected inside a block
built by someone else), can a reader verify that the rows in an
answer are exactly the covered set for that block, and must the
synchronous read wait seconds for cold witness search when the read
budget is 57.4 ms. This lane answers all three in the same command:

  provenance  per outcome row: recorded outcome and reason with
              their sources (journal revision for accepted;
              rejected_in_block with the reason re-derived by
              main's own budget screen, or not_recorded when that
              screen does not refuse it), the signed block builder
              from the header proposer, and foreign_builder when
              the builder is not the clause sender (the definition
              is stated in the answer; locality is not inferred).
  presence    a Merkle coverage root over exactly the outcome rows
              in the answer, a per-row inclusion proof recomputable
              from the answer fields alone, and missing_coverage
              named explicitly by block hash. A gap in the canonical
              chain refuses the whole answer, labelled, with the
              missing hash -- never a truncated set presented as
              complete.
  authoritative
              before answering, the canonical chain is checked
              against its own commitments: block hash recomputed
              from the header, parent linkage, height sequence,
              transaction merkle root, header state_hash present,
              proposer consensus proof on the head and every
              rule-carrying block, journal hash chain. Mismatch is
              a labelled refusal with no clauses (fail-closed).
  async       effect labels are cached per (block_hash, unit_id)
              and computed on a background thread; the synchronous
              answer carries the full cached label or an honest
              `pending` label inside the budget, never a wait and
              never a guessed status. A moved head is a new
              block_hash key, so an old head's label is never
              served for a new head.

Scenario, own keys/streams (o241..o251): ten clauses fill the shared
budget of 10 on A (one sent by the miner itself, so builder ==
sender there; the rest are foreign-built), F admitted at count 9 on
B and rejected in the crafted variant tip ingested by fresh D.
Provenance, presence proofs, tamper/swap/drop failures, historical
heights in both orders, unknown account empty coverage, warm
timing, restart identity, and the async pending -> cached-full
transition are measured on D over the production socket. Hostile
cells (stated, in-process on DB copies): a deleted middle block
names the missing hash, a tampered state_hash refuses, and a forged
foreign builder (proposer rewritten to the sender, block rehashed,
head moved, old proof kept) refuses on the consensus proof.
Synthetic scale (stated): presence roots/proofs at 1/101/1001 rows.

Open, stated: fork prototype command, no upstream PR before
maintainer approval; provenance records what the journal and block
body record -- a reason neither records stays not_recorded, it is
not reconstructed from anything else; the coverage root binds the
rows in this answer for this account/height, it is not a commitment
published in a block header; async labeling still costs the same
cold witness search in the background, it is moved off the read
path, not made cheaper; libp2p live sync unmeasured (ingest is the
node's own post-sync entry point).

Skip gate: native tau module must be importable (mock job SKIPs).
"""

import copy
import hashlib
import json
import os
import shutil
import sqlite3
import statistics
import time

import pytest

import test_l2_b02_catchup_native as H
from bls_keys import pubkey_hex, sign_payload

_KEYS = {
    "minerA": 0xB02F0,
    "carol": 0xCA9F1,
    "alice": 0xA13F2,
    "bob": 0xB0DF3,
    "dana": 0xDABF4,
    "erin": 0xE14F5,
}
PUB = {}
KEYS = {}
BUDGET_MS = 57.4


@pytest.fixture(scope="module", autouse=True)
def _rekey_harness():
    global PUB, KEYS
    saved = (H.NETWORK_ID, H.KEYS, H.PUB, H.SK_MINER_A)
    H.NETWORK_ID = "tau-b02-prov"
    H.KEYS = dict(_KEYS)
    H.PUB = {name: pubkey_hex(sk) for name, sk in H.KEYS.items()}
    H.SK_MINER_A = H.KEYS["minerA"]
    PUB = H.PUB
    KEYS = H.KEYS
    yield
    H.NETWORK_ID, H.KEYS, H.PUB, H.SK_MINER_A = saved


def _eq(stream, value):
    return f"o{stream}[t]:bv[24] = {{ #x{value:06x} }}:bv[24]"


E1 = f"always ( ({_eq(241, 7)}) && ({_eq(242, 9)}) )."
SENDERS = ["carol", "alice", "minerA", "carol", "alice",
           "bob", "dana", "carol", "alice", "dana"]
GOOD = [E1,
        f"always ( {_eq(241, 3)} ).",
        f"always ( {_eq(243, 11)} ).",
        f"always ( {_eq(244, 13)} ).",
        f"always ( {_eq(245, 15)} ).",
        f"always ( {_eq(246, 17)} ).",
        f"always ( {_eq(247, 19)} ).",
        f"always ( {_eq(248, 21)} ).",
        f"always ( {_eq(249, 23)} ).",
        f"always ( {_eq(250, 25)} )."]
F = f"always ( {_eq(251, 27)} )."

pytestmark = pytest.mark.skipif(
    not H._native_available(), reason="native tau module not built")


def _log(msg):
    print(f"B02-PROV {msg}", flush=True)


def _p95(values):
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1,
                       int(round(0.95 * (len(ordered) - 1))))]


def _boot(base, name, genesis_from=None):
    tree = os.path.join(base, f"node{name}")
    H._export_tree(H.REPO, tree)
    if genesis_from is None:
        H._make_genesis(tree)
    else:
        os.makedirs(os.path.join(tree, "data"), exist_ok=True)
        shutil.copy2(os.path.join(genesis_from.tree, "data", "genesis.json"),
                     os.path.join(tree, "data", "genesis.json"))
    node = H.LiveNode(name, tree, "minerA", H._bindings_dir())
    node.start()
    assert node.wait_ready(timeout=420), f"node {name} never READY\n{node.log_tail()}"
    _log(f"BOOT {name} height={node.height()}")
    return node


def _send(node, who, text):
    payload = {
        "tx_type": "user_tx",
        "sender_pubkey": PUB[who],
        "sequence_number": node.sequence(who),
        "expiration_time": int(time.time()) + 3600,
        "expire_at_height": node.height() + 1000,
        "fee_limit": "5000",
        "operations": {"0": text},
    }
    sign_payload(payload, KEYS[who])
    res = node.rpc("sendtx '" + json.dumps(payload, separators=(",", ":")) + "'")
    return res, payload


def _mine_rule(node, who, text):
    res, _ = _send(node, who, text)
    assert res.get("status") == "ok", f"sendtx rejected: {res}"
    before = node.height()
    mined, status = H._mine_if_pending(node)
    assert mined is not None and node.height() == before + 1, status
    return H._tx_hash(res)


def _raw_rules(node, who, height=None):
    cmd = f"getaccountrules {PUB[who]}"
    if height is not None:
        cmd += f" {height}"
    t0 = time.perf_counter()
    res = node.rpc(cmd)
    wall_ms = (time.perf_counter() - t0) * 1000
    assert res.get("status") == "ok", res
    return res["data"], wall_ms


def _rules(node, who, height=None):
    for attempt in range(120):
        data, _ = _raw_rules(node, who, height)
        pending = data.get("effect_labeling", {}).get("pending", 0)
        if data.get("status") != "deadline_exceeded" and not pending:
            return data
        _log(f"RULES async wait attempt={attempt} who={who} h={height} "
             f"status={data.get('status')} pending={pending}")
        time.sleep(0.5)
    raise AssertionError(f"getaccountrules stayed pending: {who} {height}")


@pytest.fixture(scope="module")
def base(tmp_path_factory):
    return str(tmp_path_factory.mktemp("b02-prov"))


def test_01_provenance_presence_async_over_production_rpc(base):
    from commands import getaccountrules as gar

    a = _boot(base, "A")
    b = d = None
    try:
        for who, text in zip(SENDERS, GOOD):
            _mine_rule(a, who, text)
        assert a.height() == 10
        a_blocks = H._canonical_chain(a)

        b = _boot(base, "B", genesis_from=a)
        b.probe("ingest", blocks=a_blocks[:9], peer="prov-a9")
        res_f, payload_f = _send(b, "carol", F)
        assert res_f.get("status") == "ok", res_f
        b.probe("ingest", blocks=a_blocks[9:], peer="prov-a10")
        H._mine_if_pending(b)
        assert b.height() == 11
        b_tip = H._canonical_chain(b)[-1]

        import block as block_mod
        from py_ecc.bls import G2Basic
        crafted = copy.deepcopy(b_tip)
        crafted["transactions"] = [payload_f]
        crafted["tx_ids"] = [block_mod.compute_tx_hash(payload_f)]
        crafted["header"]["merkle_root"] = block_mod.compute_merkle_root(
            crafted["tx_ids"])
        header = block_mod.BlockHeader(**crafted["header"])
        crafted["block_hash"] = block_mod.sha256_hex(header.canonical_bytes())
        crafted["consensus_proof"] = G2Basic.Sign(
            KEYS["minerA"],
            hashlib.sha256(header.canonical_bytes()).digest()).hex()

        d = _boot(base, "D", genesis_from=a)
        d.probe("ingest", blocks=a_blocks + [crafted], peer="prov-crafted",
                timeout=600)
        assert d.height() == 11

        # Async: the first reads may answer deadline_exceeded while
        # the record itself is cold (labelled, no partial data);
        # once the record is warm, a cold-label read must answer
        # pending inside the budget instead of waiting for the
        # witness search, then the full label from cache.
        first = None
        for attempt in range(120):
            data, wall = _raw_rules(d, "carol")
            _log(f"ASYNC attempt={attempt} status={data.get('status')} "
                 f"wall_ms={wall:.3f} elapsed_ms={data.get('elapsed_ms')} "
                 f"labeling={data.get('effect_labeling')}")
            if data.get("status") == "ok" and \
                    data["effect_labeling"]["pending"] > 0:
                first = (data, wall)
                break
            if data.get("status") == "ok" and \
                    data["effect_labeling"]["pending"] == 0:
                break
            time.sleep(0.2)
        carol = _rules(d, "carol")
        _log(f"ASYNC first_pending={bool(first)} "
             f"cold_ms={carol['effect_labeling']['cold_ms']} "
             f"labeling={carol['effect_labeling']}")
        assert carol["effect_labeling"]["mode"] == "async_cached"
        assert carol["effect_labeling"]["cache_key"] == "(block_hash,unit_id)"
        assert carol["effect_labeling"]["pending"] == 0
        assert carol["effect_labeling"]["block_hash"] == crafted["block_hash"]
        if first is not None:
            data, wall = first
            assert data["elapsed_ms"] < BUDGET_MS, data["elapsed_ms"]
            pend = [c for c in data["clauses"]
                    if c["effect"]["status"] == "pending"]
            assert pend and all(
                c["effect"]["basis"] == "async_labeling_pending"
                and c["effect"]["witness"] is None for c in pend)
            # Pending is honest: no status is guessed under it.
            blob = json.dumps(pend)
            assert "proven_effective" not in blob
            assert "present_entailed" not in blob

        # Provenance: accepted rows name the journal as outcome
        # source and not_recorded as reason source; the miner's own
        # clause is sender-built, carol's are foreign-built.
        for row in carol["outcomes"]:
            _log(f"PROV carol h{row['height']} id={row['clause_id']} "
                 f"status={row['status']} prov={row['provenance']}")
        accepted = [r for r in carol["outcomes"]
                    if r["status"] == "accepted"]
        assert len(accepted) == 3
        for row in accepted:
            prov = row["provenance"]
            assert prov["outcome_source"] == "journal_revision"
            assert prov["outcome"] == row["outcome"]
            assert prov["reason"] is None
            assert prov["reason_source"] == "not_recorded"
            assert prov["journal_seq"] == row["journal_seq"]
            assert prov["in_block"] is True
            assert prov["builder"] == PUB["minerA"]
            assert prov["foreign_builder"] is True
        miner = _rules(d, "minerA")
        assert len(miner["clauses"]) == 1
        mprov = miner["clauses"][0]["provenance"]
        _log(f"PROV miner own prov={mprov}")
        assert mprov["builder"] == PUB["minerA"] == miner["clauses"][0]["sender"]
        assert mprov["foreign_builder"] is False

        # Rejected-in-block F: outcome and reason recorded, builder
        # foreign, no effect label.
        failed = [r for r in carol["outcomes"] if r["status"] == "failed"]
        assert len(failed) == 1 and failed[0]["height"] == 11
        fprov = failed[0]["provenance"]
        assert fprov["outcome"] == "rejected_in_block"
        assert fprov["outcome_source"] == "block_body_no_journal_revision"
        assert fprov["reason"] == "shared_rule_budget"
        assert fprov["reason_source"] == "rederived_budget_screen"
        assert fprov["journal_seq"] is None
        assert fprov["builder"] == PUB["minerA"]
        assert fprov["foreign_builder"] is True
        assert failed[0]["effect"] is None
        assert failed[0]["block_hash"] == crafted["block_hash"]

        # Presence: root over exactly these rows, every proof
        # verifies from answer fields alone, coverage complete.
        pres = carol["presence"]
        _log(f"PRESENCE root={pres['coverage_root']} "
             f"leaves={pres['leaf_count']} missing={pres['missing_coverage']}")
        assert pres["leaf_count"] == len(carol["outcomes"]) == 4
        assert pres["missing_coverage"] == []
        assert pres["covered_heights"] == [0, 11]
        assert pres["covered_head_block_hash"] == crafted["block_hash"]
        for row in carol["outcomes"]:
            assert gar.verify_presence(
                row, row["presence"], pres["coverage_root"],
                pres["covered_head_block_hash"]), row
        # Replay: the same read answers the identical root/proofs.
        again = _rules(d, "carol")
        assert again["presence"] == pres
        assert [r["presence"] for r in again["outcomes"]] == \
            [r["presence"] for r in carol["outcomes"]]
        # Hostile reader-side: swap two clauses' texts, tamper a
        # proof sibling, drop a row -- each must fail verification.
        swapped = copy.deepcopy(carol["outcomes"])
        swapped[0]["rule_text"], swapped[1]["rule_text"] = \
            swapped[1]["rule_text"], swapped[0]["rule_text"]
        assert not gar.verify_presence(
            swapped[0], swapped[0]["presence"], pres["coverage_root"],
            pres["covered_head_block_hash"])
        tampered = copy.deepcopy(carol["outcomes"][0])
        if tampered["presence"]["proof"]:
            sib = tampered["presence"]["proof"][0]["sibling"]
            tampered["presence"]["proof"][0]["sibling"] = \
                ("0" if sib[0] != "0" else "1") + sib[1:]
            assert not gar.verify_presence(
                tampered, tampered["presence"], pres["coverage_root"],
                pres["covered_head_block_hash"])
        dropped_root, _ = gar._presence(
            carol["outcomes"][:-1], pres["covered_head_block_hash"])
        assert dropped_root != pres["coverage_root"]
        reversed_root, _ = gar._presence(
            list(reversed(carol["outcomes"])),
            pres["covered_head_block_hash"])
        assert reversed_root != pres["coverage_root"]
        assert not gar.verify_presence(
            carol["outcomes"][0], carol["outcomes"][0]["presence"],
            pres["coverage_root"], "f" * 64)
        _log("PRESENCE hostile swap/tamper/drop/reverse/replay all fail")

        # Authoritative anchor stated in the answer.
        auth = carol["authoritative"]
        _log(f"AUTHORITATIVE {auth}")
        assert auth["verified"] is True
        assert auth["head_hash"] == crafted["block_hash"]
        assert auth["head_height"] == 11
        assert auth["height_block_hash"] == crafted["block_hash"]
        assert auth["head_state_hash"] == crafted["header"]["state_hash"]
        assert set(auth["head_state_hash"]) != {"0"}

        # Historical both orders: roots bind the height's set.
        roots = {}
        for h in (1, 2, 2, 1):
            ans = _rules(d, "carol", h)
            roots.setdefault(h, ans["presence"]["coverage_root"])
            assert ans["presence"]["coverage_root"] == roots[h]
            assert ans["presence"]["missing_coverage"] == []
            assert ans["authoritative"]["height_block_hash"] == \
                a_blocks[h - 1]["block_hash"] if h else True
            for row in ans["outcomes"]:
                assert gar.verify_presence(
                    row, row["presence"],
                    ans["presence"]["coverage_root"],
                    ans["presence"]["covered_head_block_hash"])
            _log(f"HIST h{h} leaves={ans['presence']['leaf_count']} "
                 f"root={roots[h][:16]}")
        assert roots[1] != roots[2]

        # Unknown account: empty coverage is a stated root, not an
        # error and not a missing root.
        erin, _ = _raw_rules(d, "erin")
        _log(f"UNKNOWN erin presence={erin['presence']} "
             f"known={erin['account_known']}")
        assert erin["account_known"] is False
        assert erin["clauses"] == [] and erin["outcomes"] == []
        assert erin["presence"]["leaf_count"] == 0
        assert erin["presence"]["coverage_root"] == gar._bound_root(
            gar._EMPTY_ROOT, erin["presence"]["covered_head_block_hash"])
        assert erin["presence"]["missing_coverage"] == []

        # Warm timing, odd count, reversed accounts.
        times = []
        for i in range(25):
            who = ["alice", "carol"][i % 2]
            t0 = time.perf_counter()
            ans = _rules(d, who)
            times.append((time.perf_counter() - t0) * 1000)
            assert ans["cached"] is True
            assert ans["effect_labeling"]["pending"] == 0
        med, p95 = statistics.median(times), _p95(times)
        _log(f"WARM n=25 median_ms={med:.3f} p95_ms={p95:.3f} "
             f"max_ms={max(times):.3f} budget_ms={BUDGET_MS} "
             f"cold_label_ms={carol['effect_labeling']['cold_ms']}")
        assert p95 < BUDGET_MS

        # Restart D: identical answer incl. provenance/presence.
        before = _rules(d, "carol")
        d.stop()
        d.start()
        assert d.wait_ready(timeout=420), d.log_tail()
        after = _rules(d, "carol")
        for key in ("clauses", "outcomes", "presence",
                    "authoritative", "record_head", "journal_rows"):
            assert after[key] == before[key], key
        _log(f"RESTART identical root={after['presence']['coverage_root'][:16]} "
             f"cold_label_ms={after['effect_labeling']['cold_ms']}")

        # Hostile in-process cells on DB copies (stated).
        import config as config_mod
        d_db = os.path.join(d.tree, "data", "node.db")
        saved_path = config_mod.STRING_DB_PATH

        def copy_db(name):
            path = os.path.join(base, name)
            src = sqlite3.connect(f"file:{d_db}?mode=ro", uri=True)
            dst = sqlite3.connect(path)
            src.backup(dst)
            dst.close()
            src.close()
            return path

        def execute_on(path, who="carol", height=None):
            config_mod.STRING_DB_PATH = path
            gar._cache.clear()
            cmd = f"getaccountrules {PUB[who]}"
            if height is not None:
                cmd += f" {height}"
            return json.loads(gar.execute(cmd, None))["data"]

        try:
            # Async unit cell: warm record, cold labels. The sync
            # answer is pending inside the budget; after the job,
            # the same read is the full label from cache, and the
            # cold cost is stated, not hidden.
            execute_on(d_db, "erin")  # warm record, starts no job
            gar._effect_unit_cache.clear()
            gar._effect_cold_ms.clear()
            t0 = time.perf_counter()
            pend = execute_on(d_db, "carol")
            sync_ms = (time.perf_counter() - t0) * 1000
            _log(f"ASYNC-UNIT sync_ms={sync_ms:.3f} "
                 f"elapsed_ms={pend['elapsed_ms']} "
                 f"labeling={pend['effect_labeling']}")
            assert pend["status"] == "ok"
            assert pend["effect_labeling"]["pending"] == 3
            assert pend["elapsed_ms"] < BUDGET_MS
            assert all(c["effect"]["status"] == "pending"
                       for c in pend["clauses"])
            assert gar._wait_effects(timeout=300)
            full = execute_on(d_db, "carol")
            _log(f"ASYNC-UNIT full labeling={full['effect_labeling']} "
                 f"statuses={[c['effect']['status'] for c in full['clauses']]}")
            assert full["effect_labeling"]["pending"] == 0
            assert full["effect_labeling"]["cached"] is True
            assert full["effect_labeling"]["cold_ms"] > sync_ms
            assert all(c["effect"]["status"] != "pending"
                       for c in full["clauses"])
            # Head-move invalidation: a label cached under another
            # block_hash is never served for this height's block.
            unit = full["clauses"][0]["clause_id"]
            gar._effect_unit_cache[("f" * 64, unit)] = {
                "status": "proven_effective", "basis": "planted"}
            hist = execute_on(d_db, "carol", height=1)
            assert hist["effect_labeling"]["block_hash"] != "f" * 64
            assert all(c["effect"].get("basis") != "planted"
                       for c in hist["clauses"])
            gar._wait_effects(timeout=300)
            _log("ASYNC-UNIT planted old-head label never served")

            # Missing coverage: delete the height-5 block; the
            # refusal names its hash, no clauses leak.
            missing_db = copy_db("missing.db")
            conn = sqlite3.connect(missing_db)
            victim = a_blocks[4]["block_hash"]  # height 5
            conn.execute("DELETE FROM blocks WHERE block_hash=?",
                         (victim,))
            conn.commit()
            conn.close()
            res = execute_on(missing_db)
            _log(f"HOSTILE missing={res}")
            assert res["status"] == "missing_coverage", res
            assert res["missing_coverage"][0]["block_hash"] == victim
            assert "clauses" not in res

            # Tampered state_hash: authoritative mismatch, no data.
            state_db = copy_db("state.db")
            conn = sqlite3.connect(state_db)
            row = conn.execute(
                "SELECT block_data FROM blocks WHERE block_hash=?",
                (crafted["block_hash"],)).fetchone()
            blk = json.loads(row[0])
            blk["header"]["state_hash"] = "ab" * 32
            conn.execute(
                "UPDATE blocks SET block_data=? WHERE block_hash=?",
                (json.dumps(blk), crafted["block_hash"]))
            conn.commit()
            conn.close()
            res = execute_on(state_db)
            _log(f"HOSTILE state_tamper={res}")
            assert res["status"] == "authoritative_mismatch", res
            assert "clauses" not in res

            # Forged foreign builder: proposer rewritten to the
            # sender, block rehashed, head moved to the new hash,
            # old consensus proof kept. The proof no longer
            # verifies for the named proposer: refuse, no data.
            forge_db = copy_db("forge.db")
            conn = sqlite3.connect(forge_db)
            row = conn.execute(
                "SELECT block_data FROM blocks WHERE block_hash=?",
                (crafted["block_hash"],)).fetchone()
            blk = json.loads(row[0])
            blk["header"]["proposer_pubkey"] = PUB["carol"]
            hdr = block_mod.BlockHeader(**blk["header"])
            blk["block_hash"] = block_mod.sha256_hex(hdr.canonical_bytes())
            conn.execute("DELETE FROM blocks WHERE block_hash=?",
                         (crafted["block_hash"],))
            conn.execute(
                "INSERT INTO blocks (block_hash, block_number, "
                "previous_hash, timestamp, block_data) "
                "VALUES (?, ?, ?, ?, ?)",
                (blk["block_hash"], blk["header"]["block_number"],
                 blk["header"]["previous_hash"],
                 blk["header"]["timestamp"], json.dumps(blk)))
            conn.execute(
                "UPDATE chain_state SET value=? "
                "WHERE key='canonical_head_hash'", (blk["block_hash"],))
            conn.commit()
            conn.close()
            res = execute_on(forge_db)
            _log(f"HOSTILE forged_builder={res}")
            assert res["status"] == "authoritative_mismatch", res
            assert res["mismatch"]["check"] == "consensus_proof", res
            assert "clauses" not in res
        finally:
            config_mod.STRING_DB_PATH = saved_path
            gar._cache.clear()
            gar._wait_effects(timeout=300)
    finally:
        for node in (a, b, d):
            if node is not None:
                node.stop()


def test_02_presence_scale_odd_counts():
    from commands import getaccountrules as gar

    # Synthetic rows (stated): presence cost and proof length by
    # leaf count, odd counts included; every proof verifies, and a
    # single flipped leaf breaks its own proof.
    scale = {}
    for n in (1, 101, 1001):
        rows = [{
            "clause_id": f"j{i}", "height": i + 1,
            "block_hash": f"{i:064x}", "tx_index": 0,
            "tx_id": f"{i + 7:064x}", "sender": "s" * 96,
            "status": "accepted", "reason": None,
            "outcome": "ACCEPTED_CHANGED", "journal_seq": i,
            "rule_text": f"always ( {_eq(300 + (i % 50), i)} ).",
            "provenance": {
                "outcome": "ACCEPTED_CHANGED",
                "outcome_source": "journal_revision",
                "reason": None, "reason_source": "not_recorded",
                "builder": "b" * 96, "foreign_builder": True},
        } for i in range(n)]
        t0 = time.perf_counter()
        ctx = f"{n:064x}"
        root, proofs = gar._presence(rows, ctx)
        ms = (time.perf_counter() - t0) * 1000
        scale[n] = round(ms, 3)
        assert all(gar.verify_presence(r, p, root, ctx)
                   for r, p in zip(rows, proofs))
        flipped = copy.deepcopy(rows[-1])
        flipped["provenance"]["foreign_builder"] = False
        assert not gar.verify_presence(flipped, proofs[-1], root, ctx)
        _log(f"SCALE leaves={n} root_ms={ms:.3f} "
             f"proof_len={len(proofs[-1]['proof'])} root={root[:16]}")
    _log(f"SCALE presence_ms={scale} (synthetic rows)")
