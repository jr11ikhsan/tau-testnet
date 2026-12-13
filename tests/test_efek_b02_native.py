"""Tau B02 three-valued effect labels on getaccountrules, measured.

The account-rules read (previous lane) said which clauses an account
holds and which failed at apply, but not what a held clause still
does. A held clause can be doing real work, can already be entailed
by the rest, or can be indistinguishable from replaced -- and those
are different answers. This lane labels every accepted clause in the
getaccountrules answer, earning each label differently:

  proven_effective       an isolated engine (genesis program, the
                         accepted shared-rule units fed through i0 in
                         chain order, as this fork's record lane
                         measured) stepped with and without the clause
                         occurrence emits different admissible outputs
                         on a stated input assignment (the witness).
  present_entailed       no witness, and the clause formula itself
                         checked true under the without-clause outputs
                         for every assignment of the relevant input
                         domain (bounded at 64; only the decidable
                         fragment in commands/getaccountrules.py can
                         earn this).
  present_effect_unknown the bounded witness search (cap stated in
                         the answer) found nothing and entailment was
                         not established. Never rendered inactive or
                         replaced: a newer clause writing a shared
                         output stream only adds a
                         partial_replacement_candidate marker with the
                         replacement clause id, shared streams and
                         partial/total scope; the effect status does
                         not change for it. If a witness for the older
                         clause is found, it is proven_effective
                         despite the marker.

Scenario, own keys/streams (o181..o189, i181:bv[6], i182:bv[24]):
E1 carol o181=7 && o182=9; R alice o181=3 (partial replacement
candidate for E1, which stays proven through o182); S carol
i181=5 -> o183=11, then T alice (i181=5 || i181=6) -> o183=11
(S entailed over the 64-assignment i181 domain, T proven at i181=6);
U carol i182+i182=24690 -> o184=13, later overwritten on o184 by an
unconditional alice clause (a conditional clause alone emits 0 when
its guard is false, measured in this lane's first CI run, so an
unknown label needs the overwriter: with and without U the answer
is o184=15 on every searched assignment, the i182 domain is far
past the exhaustive cap, so U is unknown with the bound stated, not
inactive); V carol o185=17 then W alice o185=19
(total replacement candidate; V's formula is false under the rest,
so V is unknown, not entailed and not replaced); two dana fillers
to the shared budget of 10; F carol o189=27 admitted at count 9 on B
and failed at apply on the variant tip ingested by fresh D, where
its row carries no effect label at all. Historical heights, warm
timing against the 57.4 ms budget, restart identity, and a corrupted
journal copy refusing before any label exists are measured on D.
In-process cells (stated): reversed order, an exact duplicate pair
(both entailed), a many-input clause hitting the candidate cap, and
labeling cost at 1/5/10/20 clauses (20 is past the shared budget of
10, labelled synthetic scale for the labeling function only).

Open, stated: fork prototype command, no upstream PR before
maintainer approval; witness search is bounded and entailment is
only checked inside the stated fragment and domain cap, so unknown
is an honest answer, not a verdict of inactivity; o5 registry
clauses are not in the shared spec and label unknown with that
basis; cold labeling per (head, height) can pass the budget and
answers deadline_exceeded with no partial data, the retry reads
warm from cache; libp2p live sync unmeasured (ingest is the node's
own post-sync entry point).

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
    "minerA": 0xB02E0,
    "carol": 0xCA9E1,
    "alice": 0xA13E2,
    "bob": 0xB0DE3,
    "dana": 0xDABE4,
    "erin": 0xE14E5,
}
PUB = {}
KEYS = {}
BUDGET_MS = 57.4
RETRIES = []


@pytest.fixture(scope="module", autouse=True)
def _rekey_harness():
    global PUB, KEYS
    saved = (H.NETWORK_ID, H.KEYS, H.PUB, H.SK_MINER_A)
    H.NETWORK_ID = "tau-b02-efek"
    H.KEYS = dict(_KEYS)
    H.PUB = {name: pubkey_hex(sk) for name, sk in H.KEYS.items()}
    H.SK_MINER_A = H.KEYS["minerA"]
    PUB = H.PUB
    KEYS = H.KEYS
    yield
    H.NETWORK_ID, H.KEYS, H.PUB, H.SK_MINER_A = saved


def _eq(stream, value):
    return f"o{stream}[t]:bv[24] = {{ #x{value:06x} }}:bv[24]"


E1 = f"always ( ({_eq(181, 7)}) && ({_eq(182, 9)}) )."
R = f"always ( {_eq(181, 3)} )."
S = ("always ( (i181[t]:bv[6] = { 5 }:bv[6]) -> "
     f"({_eq(183, 11)}) ).")
T = ("always ( ((i181[t]:bv[6] = { 5 }:bv[6]) || "
     "(i181[t]:bv[6] = { 6 }:bv[6])) -> "
     f"({_eq(183, 11)}) ).")
U = ("always ( (i182[t]:bv[24] + i182[t]:bv[24] = "
     "{ #x006072 }:bv[24]) -> "
     f"({_eq(184, 13)}) ).")
V = f"always ( {_eq(185, 17)} )."
W = f"always ( {_eq(185, 19)} )."
OW = f"always ( {_eq(184, 15)} )."
SENDERS = ["carol", "alice", "carol", "alice", "carol",
           "carol", "alice", "alice", "dana", "dana"]
GOOD = [E1, R, S, T, U, V, W, OW,
        f"always ( {_eq(187, 23)} ).",
        f"always ( {_eq(188, 25)} )."]
F = f"always ( {_eq(189, 27)} )."
FEE = 10
GEN = 100000

pytestmark = pytest.mark.skipif(
    not H._native_available(), reason="native tau module not built")


def _log(msg):
    print(f"B02-EFEK {msg}", flush=True)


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


def _rules(node, who, height=None):
    cmd = f"getaccountrules {PUB[who]}"
    if height is not None:
        cmd += f" {height}"
    for attempt in range(120):
        res = node.rpc(cmd)
        assert res.get("status") == "ok", res
        data = res["data"]
        pending = data.get("effect_labeling", {}).get("pending", 0)
        if data.get("status") != "deadline_exceeded" and not pending:
            return data
        RETRIES.append(cmd)
        _log(f"RULES async wait attempt={attempt} cmd={cmd} "
             f"status={data.get('status')} pending={pending}")
        time.sleep(0.5)
    raise AssertionError(f"getaccountrules stayed pending/deadline: {cmd}")


def _by_text(answer):
    return {c["rule_text"]: c for c in answer["clauses"]}


@pytest.fixture(scope="module")
def base(tmp_path_factory):
    return str(tmp_path_factory.mktemp("b02-efek"))


def test_01_effect_labels_over_production_rpc(base):
    a = _boot(base, "A")
    b = d = None
    try:
        for who, text in zip(SENDERS, GOOD):
            _mine_rule(a, who, text)
        assert a.height() == 10
        a_blocks = H._canonical_chain(a)

        b = _boot(base, "B", genesis_from=a)
        b.probe("ingest", blocks=a_blocks[:9], peer="efek-a9")
        res_f, payload_f = _send(b, "carol", F)
        assert res_f.get("status") == "ok", res_f
        b.probe("ingest", blocks=a_blocks[9:], peer="efek-a10")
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
        d.probe("ingest", blocks=a_blocks + [crafted], peer="efek-crafted",
                timeout=600)
        assert d.height() == 11

        carol = _rules(d, "carol")
        alice = _rules(d, "alice")
        _log(f"D carol effect_labeling={carol['effect_labeling']} "
             f"retries={len(RETRIES)}")
        for name, ans in (("carol", carol), ("alice", alice)):
            for clause in ans["clauses"]:
                _log(f"LABEL {name} h{clause['height']} "
                     f"id={clause['clause_id']} effect={clause['effect']}")
        carol_by = _by_text(carol)
        alice_by = _by_text(alice)
        assert set(carol_by) == {E1, S, U, V}
        assert set(alice_by) == {R, T, W, OW}

        # E1: partial replacement candidate (R took o181), still
        # proven effective through the surviving o182 witness.
        e1 = carol_by[E1]["effect"]
        assert e1["status"] == "proven_effective", e1
        assert e1["basis"] == "differential_witness"
        assert e1["partial_replacement_candidate"] is True
        assert e1["replacement_scope"] == "partial"
        assert e1["replacements"] == [{
            "clause_id": alice_by[R]["clause_id"],
            "shared_output_streams": [181]}]
        wit = e1["witness"]
        assert wit["with_clause"] != wit["without_clause"]
        assert wit["with_clause"]["outputs"]["182"] != \
            wit["without_clause"].get("outputs", {}).get("182")

        # S: entailed by T over the whole 64-assignment i181 domain;
        # total replacement candidate marker, status entailed.
        s_eff = carol_by[S]["effect"]
        assert s_eff["status"] == "present_entailed", s_eff
        assert s_eff["basis"] == "exhaustive_domain_formula"
        assert s_eff["witness"] is None
        assert s_eff["search"]["exhaustive"] is True
        assert s_eff["search"]["domain_size"] == 64
        assert s_eff["partial_replacement_candidate"] is True
        assert s_eff["replacement_scope"] == "total"
        assert s_eff["replacements"] == [{
            "clause_id": alice_by[T]["clause_id"],
            "shared_output_streams": [183]}]

        # U: overwritten on o184 by OW, i182 domain past the
        # exhaustive cap; bounded search finds no witness, unknown
        # with the bound stated, never inactive/replaced.
        u_eff = carol_by[U]["effect"]
        assert u_eff["status"] == "present_effect_unknown", u_eff
        assert u_eff["basis"] == "bounded_search_no_witness"
        assert u_eff["search"]["candidate_cap"] == 24
        assert u_eff["search"]["assignments_checked"] == \
            u_eff["search"]["candidate_assignments"] <= 24
        assert u_eff["search"]["exhaustive"] is False
        assert u_eff["partial_replacement_candidate"] is True
        assert u_eff["replacement_scope"] == "total"
        assert u_eff["replacements"] == [{
            "clause_id": alice_by[OW]["clause_id"],
            "shared_output_streams": [184]}]

        # V: total replacement candidate, formula false under the
        # rest, so unknown -- not entailed, not replaced.
        v_eff = carol_by[V]["effect"]
        assert v_eff["status"] == "present_effect_unknown", v_eff
        assert v_eff["basis"] == \
            "exhaustive_no_witness_formula_not_entailed"
        assert v_eff["search"]["exhaustive"] is True
        assert v_eff["search"]["domain_size"] == 1
        assert v_eff["partial_replacement_candidate"] is True
        assert v_eff["replacement_scope"] == "total"
        assert v_eff["replacements"] == [{
            "clause_id": alice_by[W]["clause_id"],
            "shared_output_streams": [185]}]

        # Alice's clauses are each proven, T at i181=6 exactly.
        for text in (R, T, W, OW):
            eff = alice_by[text]["effect"]
            assert eff["status"] == "proven_effective", (text, eff)
            assert eff["witness"]["with_clause"] != \
                eff["witness"]["without_clause"]
        assert alice_by[T]["effect"]["witness"]["inputs"] == {"i181": 6}

        # No label anywhere claims inactive/replaced.
        for ans in (carol, alice):
            blob = json.dumps(ans["clauses"])
            assert "inactive" not in blob and '"replaced"' not in blob

        # Failed-at-apply F: row present, reason named, no effect.
        failed = [o for o in carol["outcomes"] if o["status"] == "failed"]
        assert len(failed) == 1 and failed[0]["height"] == 11
        assert failed[0]["reason"] == "shared_rule_budget"
        assert failed[0]["effect"] is None
        _log(f"FAILED row={failed[0]}")

        # Historical: at h1 E1 has no replacement yet; at h2 the
        # partial candidate appears and E1 stays proven. Backwards
        # order answers the same.
        for h in (2, 1, 2, 1):
            ans = _rules(d, "carol", h)
            e1_h = _by_text(ans)[E1]["effect"]
            _log(f"HIST h{h} E1 status={e1_h['status']} "
                 f"partial={e1_h['partial_replacement_candidate']} "
                 f"scope={e1_h['replacement_scope']}")
            assert e1_h["status"] == "proven_effective"
            assert e1_h["partial_replacement_candidate"] is (h == 2)

        # Warm timing over the socket, odd count, reversed accounts.
        times = []
        for i in range(25):
            who = ["alice", "carol"][i % 2]
            t0 = time.perf_counter()
            ans = _rules(d, who)
            times.append((time.perf_counter() - t0) * 1000)
            assert ans["cached"] is True
            assert ans["effect_labeling"]["cached"] is True
        med, p95 = statistics.median(times), _p95(times)
        _log(f"WARM n=25 median_ms={med:.3f} p95_ms={p95:.3f} "
             f"max_ms={max(times):.3f} budget_ms={BUDGET_MS} "
             f"cold_label_ms={carol['effect_labeling']['cold_ms']}")
        assert p95 < BUDGET_MS

        # Restart D: identical clauses including effect labels.
        before = _rules(d, "carol")
        d.stop()
        d.start()
        assert d.wait_ready(timeout=420), d.log_tail()
        after = _rules(d, "carol")
        for key in ("clauses", "outcomes", "record_head", "journal_rows"):
            assert after[key] == before[key], key
        _log(f"RESTART identical clauses={len(after['clauses'])} "
             f"cold_label_ms={after['effect_labeling']['cold_ms']}")

        # Hostile, in-process cells (stated): forced deadline returns
        # no clauses and no labels; a corrupted-journal DB copy
        # refuses fail-closed before any label exists.
        import config as config_mod
        from commands import getaccountrules as gar
        d_db = os.path.join(d.tree, "data", "node.db")
        saved_path, saved_budget = config_mod.STRING_DB_PATH, gar.BUDGET_MS
        try:
            config_mod.STRING_DB_PATH = d_db
            gar._cache.clear()
            gar._effect_unit_cache.clear()
            gar.BUDGET_MS = -1.0
            res = json.loads(gar.execute(
                f"getaccountrules {PUB['carol']}", None))
            assert res["data"]["status"] == "deadline_exceeded", res
            assert "clauses" not in res["data"]
            gar.BUDGET_MS = saved_budget
            # Async labels: the read after a forced deadline may
            # answer pending; after the background job it is cached.
            assert gar._wait_effects(timeout=300)
            res = json.loads(gar.execute(
                f"getaccountrules {PUB['carol']}", None))
            assert res["data"]["status"] == "ok", res
            assert res["data"]["effect_labeling"]["cached"] is True
            corrupt = os.path.join(base, "corrupt.db")
            src = sqlite3.connect(f"file:{d_db}?mode=ro", uri=True)
            dst = sqlite3.connect(corrupt)
            src.backup(dst)
            dst.close()
            src.close()
            conn = sqlite3.connect(corrupt)
            conn.execute("UPDATE tau_journal_v1 SET rule_text='tampered' "
                         "WHERE seq=(SELECT MAX(seq) FROM tau_journal_v1 "
                         "WHERE rule_text IS NOT NULL)")
            conn.commit()
            conn.close()
            config_mod.STRING_DB_PATH = corrupt
            gar._cache.clear()
            gar._effect_unit_cache.clear()
            res = json.loads(gar.execute(
                f"getaccountrules {PUB['carol']}", None))
            _log(f"HOSTILE deadline=deadline_exceeded corrupt={res['data']}")
            assert res["data"]["status"] in (
                "journal_corrupt", "journal_empty", "journal_missing"), res
            assert "clauses" not in res["data"]
        finally:
            config_mod.STRING_DB_PATH = saved_path
            gar.BUDGET_MS = saved_budget
            gar._cache.clear()
            gar._effect_unit_cache.clear()
    finally:
        for node in (a, b, d):
            if node is not None:
                node.stop()


def _context(texts):
    return [{"clause_id": f"c{i}", "rule_text": text,
             "status": "accepted", "height": i + 1}
            for i, text in enumerate(texts)]


def test_02_labeling_units_reversed_duplicate_cap_scale():
    from commands import getaccountrules as gar

    # Reversed order: R first, then E1 takes o181 back. R is a total
    # replacement candidate and unknown (its formula is false under
    # E1); E1 is proven. Order changes the label, honestly.
    labels = gar._label_effects(_context([R, E1]))
    _log(f"REVERSED R={labels['c0']} E1={labels['c1']}")
    assert labels["c0"]["status"] == "present_effect_unknown"
    assert labels["c0"]["partial_replacement_candidate"] is True
    assert labels["c0"]["replacement_scope"] == "total"
    assert labels["c0"]["replacements"] == [{
        "clause_id": "c1", "shared_output_streams": [181]}]
    assert labels["c1"]["status"] == "proven_effective"

    # Exact duplicate pair: each occurrence is entailed by the other
    # over the single-assignment domain; neither is proven, neither
    # is called replaced.
    dup = f"always ( {_eq(190, 21)} )."
    labels = gar._label_effects(_context([dup, dup]))
    _log(f"DUPLICATE first={labels['c0']} second={labels['c1']}")
    assert labels["c0"]["status"] == "present_entailed"
    assert labels["c1"]["status"] == "present_entailed"
    assert labels["c0"]["search"]["domain_size"] == 1

    # Many-input guard: candidate search hits its stated cap and the
    # clause stays unknown; the cap is in the answer, not silent.
    guards = " && ".join(
        f"(i{201 + i}[t]:bv[8] = {{ {c} }}:bv[8])"
        for i, c in enumerate((41, 43, 47, 53, 59, 61, 67, 71)))
    many = f"always ( ({guards}) -> ({_eq(230, 1)}) )."
    over = f"always ( {_eq(230, 3)} )."
    labels = gar._label_effects(_context([many, over]))
    _log(f"MANY-INPUT effect={labels['c0']}")
    assert labels["c0"]["status"] == "present_effect_unknown"
    assert labels["c0"]["search"]["candidate_assignments"] == \
        gar.CANDIDATE_CAP
    assert labels["c0"]["search"]["assignments_checked"] == \
        gar.CANDIDATE_CAP
    assert labels["c0"]["search"]["domain_size"] is None
    assert labels["c0"]["partial_replacement_candidate"] is True
    assert labels["c1"]["status"] == "proven_effective"

    # Scale: labeling cost by clause count. 20 is past the shared
    # budget of 10 -- synthetic scale for the labeling function only,
    # stated as such; the budget binds warm cached reads.
    scale = {}
    for n in (1, 5, 10, 20):
        texts = [f"always ( {_eq(201 + i, 2 * i + 1)} )."
                 for i in range(n)]
        t0 = time.perf_counter()
        labels = gar._label_effects(_context(texts))
        ms = (time.perf_counter() - t0) * 1000
        scale[n] = round(ms, 3)
        assert all(labels[f"c{i}"]["status"] == "proven_effective"
                   for i in range(n)), (n, labels)
    _log(f"SCALE cold_label_ms={scale} budget_ms={BUDGET_MS} "
         f"(20 synthetic, past shared budget 10)")
