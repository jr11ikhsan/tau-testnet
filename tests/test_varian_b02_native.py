"""Tau B02 variant re-test (9 Dec 2026) — matrix VARIAN-2026-12-09 SS2.2.

Own texts/keys/network (o51/o52, values 9/17 then 5), reusing this
team's own catch-up harness by import and re-keying it. No rival body.

Pre-registered expectations (written before running):
- T1 reorg, numbers changed: losing-branch marker bob->erin 777 (odd),
  payment in flight erin->alice 253, ingest order reversed (fork
  partial first, then main partial/full, then full fork). Losing unit
  V2 never Active after the final reorg; payment exactly once; final
  balances computed below before the run and matched exactly.
  Atomicity of view text vs journal during the rebuild is re-measured
  with heights (old finding: state text pre-reorg while journal read
  0 then 6 rows). Replay of the mined payment payload after the reorg:
  exactly 1x canonical, second-send verdict measured.
- T2 governance A,B,A with different actors + identical text from
  three accounts: attribution exact, fold returns exactly, RESET row,
  payment after activation exactly once, replay after activation
  measured. Two fresh nodes catch up the same chain twice:
  head/view/journal content identical across both runs.

Skip gate: native tau module must be importable (mock job SKIPs).
"""

import hashlib
import json
import os
import re
import shutil
import threading
import time

import pytest

import test_l2_b02_catchup_native as H
from bls_keys import pubkey_hex, sign_payload

# Re-keying is deferred to a module fixture: mutating the shared
# harness at import/collection time would break the lane/l2 tests
# that run earlier in the same CI process.
_VARIAN_KEYS = {
    "minerA": 0xB02F0,
    "carol": 0xCA7F1,
    "alice": 0xA11F2,
    "bob": 0xB0BF3,
    "dana": 0xDA9F4,
    "erin": 0xE12F5,
}
PUB = {}
KEYS = {}


@pytest.fixture(scope="module", autouse=True)
def _rekey_harness():
    global PUB, KEYS
    saved = (H.NETWORK_ID, H.KEYS, H.PUB, H.SK_MINER_A)
    H.NETWORK_ID = "tau-b02-varian"
    H.KEYS = dict(_VARIAN_KEYS)
    H.PUB = {name: pubkey_hex(sk) for name, sk in H.KEYS.items()}
    H.SK_MINER_A = H.KEYS["minerA"]
    PUB = H.PUB
    KEYS = H.KEYS
    yield
    H.NETWORK_ID, H.KEYS, H.PUB, H.SK_MINER_A = saved

V1 = ("always ( (o51[t]:bv[24] = { #x000009 }:bv[24]) && "
      "(o52[t]:bv[24] = { #x000011 }:bv[24]) ).")
V2 = "always ( o51[t]:bv[24] = { #x000005 }:bv[24] )."
TEXTS = {V1: "V1", V2: "V2"}
UNIT_STREAMS = {"V1": {51: 9, 52: 17}, "V2": {51: 5}}
FEE = 10
GEN = 100000

pytestmark = pytest.mark.skipif(
    not H._native_available(), reason="native tau module not built")


def _log(msg):
    print(f"B02-VARIAN {msg}", flush=True)


def _view(node):
    state = node.rules_state()
    revisions = [TEXTS[r[2]] for r in node.journal()
                 if r[1].lower() == "revision" and r[2] in TEXTS]
    fold = {}
    for label in revisions:
        fold.update(UNIT_STREAMS.get(label, {}))
    occurrences = []
    for i, label in enumerate(revisions):
        holds = {}
        for stream, value in UNIT_STREAMS[label].items():
            later = [UNIT_STREAMS[l] for l in revisions[i + 1:]
                     if stream in UNIT_STREAMS[l]]
            if not later:
                holds[stream] = value
        status = ("Active" if len(holds) == len(UNIT_STREAMS[label])
                  else "PartiallyReplaced" if holds else "Replaced")
        occurrences.append({"unit": label, "occurrence": i,
                            "status": status, "holds": holds})
    attribution = []
    for block in H._canonical_chain(node):
        for tx in block.get("transactions") or []:
            if not isinstance(tx, dict):
                continue
            text = (tx.get("operations") or {}).get("0")
            if text in TEXTS:
                sender = tx.get("sender_pubkey")
                name = next((n for n, p in PUB.items() if p == sender),
                            str(sender)[:12])
                attribution.append({
                    "height": int(block["header"]["block_number"]),
                    "sender": name, "unit": TEXTS[text]})
    journal = node.journal()
    return {
        "height": node.height(),
        "head": node.head()["block_hash"][:16],
        "sha": hashlib.sha256(state.encode()).hexdigest()[:16],
        "fold": {51: fold.get(51), 52: fold.get(52)},
        "revisions": revisions,
        "occurrences": occurrences,
        "attribution": attribution,
        "journal_rows": len(journal),
        "reset_rows": [r[5] for r in journal if r[1].lower() == "reset"],
    }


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
    t0 = time.time()
    node.start()
    assert node.wait_ready(timeout=420), f"node {name} never READY\n{node.log_tail()}"
    _log(f"BOOT {name} ready in {round(time.time()-t0,1)}s height={node.height()}")
    return node


def _send_payload(node, who, ops):
    payload = {
        "tx_type": "user_tx",
        "sender_pubkey": PUB[who],
        "sequence_number": node.sequence(who),
        "expiration_time": int(time.time()) + 3600,
        "expire_at_height": node.height() + 1000,
        "fee_limit": "5000",
        "operations": ops,
    }
    sign_payload(payload, KEYS[who])
    res = node.rpc("sendtx '" + json.dumps(payload, separators=(",", ":")) + "'")
    return res, payload


def _replay(node, payload):
    return node.rpc("sendtx '" + json.dumps(payload, separators=(",", ":")) + "'")


def _mine_rule(node, who, text):
    res = H._send_rule(node, who, text)
    assert res.get("status") == "ok", f"rule sendtx rejected: {res}"
    before = node.height()
    mined, status = H._mine_if_pending(node)
    assert mined is not None and node.height() == before + 1, (
        f"rule mine failed: {status}")
    return H._tx_hash(res)


def _mine_transfer(node, who, to, amount):
    res, payload = _send_payload(
        node, who, {"1": [[PUB[who], PUB[to], str(amount)]]})
    assert res.get("status") == "ok", f"transfer rejected: {res}"
    before = node.height()
    mined, status = H._mine_if_pending(node)
    assert mined is not None and node.height() == before + 1, (
        f"transfer mine failed: {status}")
    return H._tx_hash(res), payload


def _count_canon(node, tx):
    return sum(1 for b in H._canonical_chain(node)
               if tx in (b.get("tx_ids") or []))


@pytest.fixture(scope="module")
def base(tmp_path_factory):
    return str(tmp_path_factory.mktemp("b02-varian"))


def test_01_reorg_variant_numbers_reversed_ingest_atomicity_replay(base):
    # Pre-registered balances, computed before any node runs.
    main_bal = {
        "carol": GEN - FEE,
        "alice": GEN + 137 + 61,
        "bob": GEN - (137 + FEE) - (777 + FEE),
        "dana": GEN - FEE - (61 + FEE),
        "erin": GEN + 777,
        "minerA": 5 * FEE,
    }
    fork_amounts = [111, 113, 117, 119, 123, 127]  # bob,dana alternating
    fork_bal = {
        "carol": GEN - FEE,
        "alice": GEN + sum(fork_amounts),
        "bob": GEN - sum(a + FEE for a in fork_amounts[0::2]),
        "dana": GEN - sum(a + FEE for a in fork_amounts[1::2]),
        "erin": GEN,
        "minerA": 7 * FEE,
    }
    final_bal = dict(fork_bal)
    final_bal["erin"] -= 253 + FEE
    final_bal["alice"] += 253
    final_bal["minerA"] += FEE
    _log(f"T1 pre-registered main={main_bal} fork={fork_bal} final={final_bal}")

    a = _boot(base, "A")
    g = c = None
    try:
        _mine_rule(a, "carol", V1)                    # h1
        _mine_rule(a, "dana", V2)                     # h2 losing unit
        _mine_transfer(a, "bob", "alice", 137)        # h3
        tx_marker, _ = _mine_transfer(a, "bob", "erin", 777)  # h4 marker
        _mine_transfer(a, "dana", "alice", 61)        # h5
        assert a.height() == 5 and a.balances() == main_bal
        va = _view(a)
        _log(f"T1 A main view={va}")
        assert va["fold"] == {51: 5, 52: 17}
        main_blocks = H._canonical_chain(a)

        c = _boot(base, "C", genesis_from=a)
        _mine_rule(c, "carol", V1)
        for who, amount in zip(
                ("bob", "dana", "bob", "dana", "bob", "dana"), fork_amounts):
            _mine_transfer(c, who, "alice", amount)
        assert c.height() == 7 and c.balances() == fork_bal
        vc = _view(c)
        _log(f"T1 C fork view={vc}")
        assert vc["fold"] == {51: 9, 52: 17}
        fork_blocks = H._canonical_chain(c)

        # Reversed ingest order on fresh G: fork partial first (h4),
        # then main (h5, reorgs G onto main), then full fork (h7).
        g = _boot(base, "G", genesis_from=a)
        res = g.probe("ingest", blocks=fork_blocks[:4], peer="varian-fork-part")
        vg = _view(g)
        _log(f"T1 G fork-partial ingest={res} view={vg} bal={g.balances()}")
        assert g.height() == 4 and vg["revisions"] == ["V1"]
        res = g.probe("ingest", blocks=main_blocks, peer="varian-main")
        vg = _view(g)
        _log(f"T1 G main-after-fork ingest={res} view={vg} bal={g.balances()}")
        assert g.height() == 5 and vg["revisions"] == ["V1", "V2"]
        assert vg["sha"] == va["sha"] and g.balances() == main_bal

        # Final reorg to fork, payment in flight, atomicity snapshots.
        outcome = {}

        def _ingest():
            outcome["res"] = g.probe("ingest", blocks=fork_blocks,
                                     peer="varian-fork-full", timeout=600)

        def _pay():
            time.sleep(0.3)
            try:
                outcome["pay"] = H._send_transfer(g, "erin", "alice", 253)
            except Exception as exc:
                outcome["pay_error"] = repr(exc)

        t_ing = threading.Thread(target=_ingest)
        t_pay = threading.Thread(target=_pay)
        t_ing.start(); t_pay.start()
        snaps = []
        while t_ing.is_alive():
            try:
                journal = g.journal()
                revs = [TEXTS[r[2]] for r in journal
                        if r[1].lower() == "revision" and r[2] in TEXTS]
                state = g.rules_state()
                sha = hashlib.sha256(state.encode()).hexdigest()[:16]
                snaps.append({
                    "height": g.height(),
                    "journal_rows": len(journal),
                    "revisions": revs,
                    "sha_kind": ("main" if sha == va["sha"] else
                                 "fork" if sha == vc["sha"] else "other"),
                })
            except Exception as exc:
                snaps.append({"error": repr(exc)[:120]})
            time.sleep(0.2)
        t_ing.join(); t_pay.join()
        # Non-atomic: served text still main while journal already
        # truncated/rebuilt (rows below either settled count), or text
        # fork while journal revisions are not yet the fork's.
        settled_rows = {va["journal_rows"], vc["journal_rows"]}
        non_atomic = [s for s in snaps if "sha_kind" in s and (
            (s["sha_kind"] == "main" and s["journal_rows"] not in settled_rows)
            or (s["sha_kind"] == "fork" and s["revisions"] != ["V1"])
            or (s["sha_kind"] == "main" and s["revisions"] != ["V1", "V2"]))]
        verdict = ("NON-ATOMIC" if non_atomic else
                   "ATOMIC-OBSERVED" if snaps else "NOT-OBSERVED")
        _log(f"T1 ATOMICITY verdict={verdict} snapshots={len(snaps)} "
             f"settled_journal_rows={sorted(settled_rows)} "
             f"non_atomic={non_atomic} all={snaps}")
        _log(f"T1 G reorg ingest={outcome.get('res')} "
             f"payment_verdict={outcome.get('pay')} "
             f"pay_error={outcome.get('pay_error')}")
        assert g.height() == 7
        assert g.head()["block_hash"] == c.head()["block_hash"]
        vg = _view(g)
        _log(f"T1 G after-reorg view={vg} balances={g.balances()}")
        assert vg["revisions"] == ["V1"]  # V2 gone, never Active after
        assert vg["occurrences"] == [
            {"unit": "V1", "occurrence": 0, "status": "Active",
             "holds": {51: 9, 52: 17}}]
        assert vg["sha"] == vc["sha"] and g.balances() == fork_bal
        assert tx_marker not in H._canonical_tx_ids(g)

        # Payment lands exactly once (mine in-flight or resend once).
        mined, status = H._mine_if_pending(g)
        _log(f"T1 G payment mine attempt mined={bool(mined)} status={status}")
        tx_pay = None
        pay_payload = None
        if mined is None:
            tx_pay, pay_payload = _mine_transfer(g, "erin", "alice", 253)
        else:
            tx_pay = (g.head().get("tx_ids") or [None])[0]
        assert g.height() == 8 and g.balances() == final_bal, (
            f"final balances {g.balances()} != pre-registered {final_bal}")
        assert _count_canon(g, tx_pay) == 1
        _log(f"T1 G final height={g.height()} balances={g.balances()} "
             f"tx_pay={str(tx_pay)[:16]} canon_count=1")

        # Double-claim/replay after reorg: identical signed payload if
        # we sent it post-reorg; otherwise a fresh identical-amount
        # resend is a new payment, so replay the in-flight shape via
        # sequence-stale payload built from the mined tx's sender seq.
        if pay_payload is None:
            pay_payload = {
                "tx_type": "user_tx", "sender_pubkey": PUB["erin"],
                "sequence_number": g.sequence("erin") - 1,
                "expiration_time": int(time.time()) + 3600,
                "expire_at_height": g.height() + 1000,
                "fee_limit": "5000",
                "operations": {"1": [[PUB["erin"], PUB["alice"], "253"]]},
            }
            sign_payload(pay_payload, KEYS["erin"])
        res = _replay(g, pay_payload)
        mined2, status2 = (None, "not-sent")
        if res.get("status") == "ok":
            mined2, status2 = H._mine_if_pending(g)
        _log(f"T1 REPLAY-AFTER-REORG verdict={res} "
             f"mine mined={bool(mined2)} status={status2} "
             f"height={g.height()} balances={g.balances()} "
             f"canon_count={_count_canon(g, tx_pay)}")
        assert _count_canon(g, tx_pay) == 1
        assert g.balances() == final_bal, (
            f"replay changed balances: {g.balances()} != {final_bal}")
    finally:
        for node in (c, g, a):
            if node is not None:
                node.stop()


def _send_gov(node, payload):
    payload = dict(payload)
    payload.setdefault("sender_pubkey", PUB["minerA"])
    payload.setdefault("sequence_number", node.sequence("minerA"))
    payload.setdefault("expiration_time", int(time.time()) + 3600)
    payload.setdefault("expire_at_height", node.height() + 1000)
    payload.setdefault("fee_limit", "0")
    sign_payload(payload, KEYS["minerA"])
    return node.rpc("sendtx '" + json.dumps(payload, separators=(",", ":")) + "'")


def test_02_governance_aba_other_actors_three_accounts_replay_fresh_twice(base):
    j = _boot(base, "J")
    k1 = k2 = None
    try:
        _mine_rule(j, "erin", V1)    # A, actor 1
        _mine_rule(j, "bob", V2)     # B
        _mine_rule(j, "alice", V1)   # A again, different actor
        _mine_rule(j, "carol", V1)   # identical text, third account
        v = _view(j)
        _log(f"T2 J A,B,A+3acct view={v} balances={j.balances()}")
        assert v["attribution"] == [
            {"height": 1, "sender": "erin", "unit": "V1"},
            {"height": 2, "sender": "bob", "unit": "V2"},
            {"height": 3, "sender": "alice", "unit": "V1"},
            {"height": 4, "sender": "carol", "unit": "V1"}]
        assert v["fold"] == {51: 9, 52: 17}
        fold_before = v["fold"]

        with open(os.path.join(j.tree, "data", "genesis.json")) as fh:
            consensus_text = json.load(fh)["consensus_rules"]
        activate_at = j.height() + 4
        res = _send_gov(j, {
            "tx_type": "consensus_rule_update",
            "rule_revisions": [consensus_text],
            "activate_at_height": activate_at,
            "host_contract_patch": {},
        })
        _log(f"T2 J gov proposal activate_at={activate_at} verdict={res}")
        assert res.get("status") == "ok", f"gov proposal rejected: {res}"
        mined, status = H._mine_if_pending(j)
        assert mined is not None, f"gov proposal mine failed: {status}"
        gov = j.rpc("getgovernance")["data"]
        pending = gov.get("pending_updates") or []
        assert pending, "proposal not pending after mining"
        res = _send_gov(j, {
            "tx_type": "consensus_rule_vote",
            "update_id": pending[0]["update_id"], "approve": True,
        })
        _log(f"T2 J gov vote verdict={res}")
        assert res.get("status") == "ok", f"gov vote rejected: {res}"
        mined, status = H._mine_if_pending(j)
        assert mined is not None, f"gov vote mine failed: {status}"
        fillers = 0
        while j.height() < activate_at:
            _mine_transfer(j, "bob", "alice", 3)
            fillers += 1
            assert fillers <= 6
        v_act = _view(j)
        _log(f"T2 J after activation height={j.height()} fillers={fillers} "
             f"view={v_act} balances={j.balances()}")
        assert v_act["reset_rows"], "no RESET journal row at activation"
        assert v_act["fold"] == fold_before
        assert v_act["attribution"] == v["attribution"]
        assert v_act["revisions"] == v["revisions"]

        # Payment after activation exactly once; expected computed first.
        expected = j.balances()
        expected["dana"] -= 431 + FEE
        expected["erin"] += 431
        expected["minerA"] += FEE
        _log(f"T2 pre-registered post-activation balances={expected}")
        tx_pay, pay_payload = _mine_transfer(j, "dana", "erin", 431)
        _log(f"T2 J payment tx={str(tx_pay)[:16]} balances={j.balances()}")
        assert j.balances() == expected
        assert _count_canon(j, tx_pay) == 1

        # Replay identical payload after activation.
        res = _replay(j, pay_payload)
        mined2, status2 = (None, "not-sent")
        if res.get("status") == "ok":
            mined2, status2 = H._mine_if_pending(j)
        _log(f"T2 REPLAY-AFTER-ACTIVATION verdict={res} "
             f"mine mined={bool(mined2)} status={status2} "
             f"height={j.height()} balances={j.balances()} "
             f"canon_count={_count_canon(j, tx_pay)}")
        assert _count_canon(j, tx_pay) == 1
        assert j.balances() == expected, (
            f"replay changed balances: {j.balances()} != {expected}")

        # Fresh node catch-up, same chain, twice: identical results.
        blocks = H._canonical_chain(j)
        views = []
        for name in ("K1", "K2"):
            node = _boot(base, name, genesis_from=j)
            if name == "K1":
                k1 = node
            else:
                k2 = node
            res = node.probe("ingest", blocks=blocks,
                             peer=f"varian-gov-{name}", timeout=600)
            view = _view(node)
            views.append((node, view))
            _log(f"T2 {name} catch-up ingest={res} view={view} "
                 f"balances={node.balances()}")
            assert node.head()["block_hash"] == j.head()["block_hash"]
            assert view["sha"] == _view(j)["sha"]
            assert node.balances() == j.balances()
        (n1, v1), (n2, v2) = views
        links_equal = [r[7] for r in n1.journal()] == [r[7] for r in n2.journal()]
        _log(f"T2 FRESH-TWICE head1={v1['head']} head2={v2['head']} "
             f"sha1={v1['sha']} sha2={v2['sha']} "
             f"journal_rows={v1['journal_rows']}/{v2['journal_rows']} "
             f"journal_links_equal={links_equal}")
        assert v1 == v2
        assert [r[:7] for r in n1.journal()] == [r[:7] for r in n2.journal()]
    finally:
        for node in (k2, k1, j):
            if node is not None:
                node.stop()
