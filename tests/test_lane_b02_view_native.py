"""Lane B02 view-level — status per unit through reorg, partial
replacement, and governance activation (8 Dec 2026, reset-juara lane).

Fresh test, own texts/keys/network. Reuses this team's own catch-up
harness (tests/test_l2_b02_catchup_native.py LiveNode/probe/relay) by
import and re-keys it; no rival test body is copied.

The view read here is the committed view the node itself serves:
`gettaustate` (get_committed_rules_state) + the committed journal
(tau_journal_v1) + canonical transactions (sender attribution). Main has
no per-unit status service, so per-unit status/holds are derived
test-side from the journal revision order and labelled as such.

Texts: U1 always ((o41=7) && (o42=13)); U2 always (o41=3) — U2
partially replaces U1 (U1 holds o42). NEUTRAL is the o5 revoke text.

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

# Re-key the shared harness for this lane (fresh keys / network id).
H.NETWORK_ID = "tau-b02-view"
H.KEYS = {
    "minerA": 0xB02E0,
    "carol": 0xCA7E1,
    "alice": 0xA11E2,
    "bob": 0xB0BE3,
    "dana": 0xDA9E4,
    "erin": 0xE12E5,
}
H.PUB = {name: pubkey_hex(sk) for name, sk in H.KEYS.items()}
H.SK_MINER_A = H.KEYS["minerA"]  # _make_genesis reads this constant
PUB = H.PUB
KEYS = H.KEYS

U1 = ("always ( (o41[t]:bv[24] = { #x000007 }:bv[24]) && "
      "(o42[t]:bv[24] = { #x00000d }:bv[24]) ).")
U2 = "always ( o41[t]:bv[24] = { #x000003 }:bv[24] )."
NEUTRAL = "always ( (o5[t]:bv[24] = { #x000001 }:bv[24]) )."
TEXTS = {U1: "U1", U2: "U2", NEUTRAL: "NEUTRAL"}
UNIT_STREAMS = {"U1": {41: 7, 42: 13}, "U2": {41: 3}}

pytestmark = pytest.mark.skipif(
    not H._native_available(), reason="native tau module not built")


def _log(msg):
    print(f"B02-VIEW {msg}", flush=True)


_ASSIGN_RE = re.compile(
    r"o(\d+)\[t\]:bv\[24\] = \{\s*(#x[0-9a-fA-F]+|\d+)\s*\}:bv\[24\]")


def _view(node):
    """Committed view snapshot: accumulation + fold + journal revisions
    + canonical rule-tx attribution + derived per-occurrence status."""
    state = node.rules_state()
    found = {}
    for stream, raw in _ASSIGN_RE.findall(state):
        value = int(raw[2:], 16) if raw.startswith("#x") else int(raw)
        found.setdefault(int(stream), set()).add(value)
    revisions = [TEXTS[r[2]] for r in node.journal()
                 if r[1].lower() == "revision" and r[2] in TEXTS]
    # Fold + holds from journal revision order (test-side derivation).
    fold = {}
    for label in revisions:
        fold.update(UNIT_STREAMS.get(label, {}))
    occurrences = []
    for i, label in enumerate(revisions):
        if label not in UNIT_STREAMS:
            continue
        holds = {}
        for stream, value in UNIT_STREAMS[label].items():
            later = [UNIT_STREAMS[l] for l in revisions[i + 1:]
                     if l in UNIT_STREAMS and stream in UNIT_STREAMS[l]]
            if not later:
                holds[stream] = value
        if len(holds) == len(UNIT_STREAMS[label]):
            status = "Active"
        elif holds:
            status = "PartiallyReplaced"
        else:
            status = "Replaced"
        occurrences.append({"unit": label, "occurrence": i,
                            "status": status, "holds": holds})
    attribution = []
    for block in H._canonical_chain(node):
        for tx in block.get("transactions") or []:
            if not isinstance(tx, dict):
                continue
            ops = tx.get("operations") or {}
            text = ops.get("0")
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
        "o41": sorted(found.get(41, set())),
        "o42": sorted(found.get(42, set())),
        "always": state.count("always"),
        "fold": {41: fold.get(41), 42: fold.get(42)},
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


def _mine_rule(node, who, text):
    res = H._send_rule(node, who, text)
    assert res.get("status") == "ok", f"rule sendtx rejected: {res}"
    before = node.height()
    mined, status = H._mine_if_pending(node)
    assert mined is not None and node.height() == before + 1, (
        f"rule mine failed: {status} height {before}->{node.height()}")
    return H._tx_hash(res)


def _mine_transfer(node, who, to, amount):
    res = H._send_transfer(node, who, to, amount)
    assert res.get("status") == "ok", f"transfer rejected: {res}"
    before = node.height()
    mined, status = H._mine_if_pending(node)
    assert mined is not None and node.height() == before + 1, (
        f"transfer mine failed: {status} height {before}->{node.height()}")
    return H._tx_hash(res)


@pytest.fixture(scope="module")
def base(tmp_path_factory):
    return str(tmp_path_factory.mktemp("b02-view"))


def test_01_view_reorg_during_catchup_payment_in_flight(base):
    a = _boot(base, "A")
    g = c = None
    try:
        _mine_rule(a, "carol", U1)          # h1
        # U2/marker senders (dana/bob) spend the same sequence numbers on
        # the fork, so orphan readmission after the reorg must drop them
        # as sequence conflicts rather than re-landing them on the tip.
        _mine_rule(a, "dana", U2)           # h2
        _mine_transfer(a, "bob", "alice", 100)    # h3
        tx_marker = _mine_transfer(a, "bob", "erin", 500)  # h4 losing only
        _mine_transfer(a, "dana", "alice", 100)   # h5
        assert a.height() == 5
        main_blocks = H._canonical_chain(a)
        va = _view(a)
        _log(f"T1 A main view={va} balances={a.balances()}")
        assert va["fold"] == {41: 3, 42: 13}
        assert va["occurrences"] == [
            {"unit": "U1", "occurrence": 0, "status": "PartiallyReplaced",
             "holds": {42: 13}},
            {"unit": "U2", "occurrence": 1, "status": "Active",
             "holds": {41: 3}}]
        assert a.balances()["erin"] == 100500

        # Fresh G catches up in two chunks; view read at partial height.
        g = _boot(base, "G", genesis_from=a)
        res = g.probe("ingest", blocks=main_blocks[:3], peer="view-main-1")
        vg1 = _view(g)
        _log(f"T1 G partial height={g.height()} ingest={res} view={vg1}")
        assert g.height() == 3 and vg1["fold"] == {41: 3, 42: 13}
        res = g.probe("ingest", blocks=main_blocks[3:], peer="view-main-2")
        vg2 = _view(g)
        _log(f"T1 G caught-up height={g.height()} view={vg2} bal={g.balances()}")
        assert g.height() == 5 and g.head()["block_hash"] == a.head()["block_hash"]
        assert vg2["sha"] == va["sha"] and g.balances()["erin"] == 100500

        # Fork C from genesis: U1 + 6 transfers, height 7 > main 5.
        c = _boot(base, "C", genesis_from=a)
        _mine_rule(c, "carol", U1)
        for who in ("bob", "dana", "bob", "dana", "bob", "dana"):
            _mine_transfer(c, who, "alice", 100)
        assert c.height() == 7
        vc = _view(c)
        _log(f"T1 C fork view={vc} balances={c.balances()}")
        assert vc["fold"] == {41: 7, 42: 13}
        assert vc["occurrences"] == [
            {"unit": "U1", "occurrence": 0, "status": "Active",
             "holds": {41: 7, 42: 13}}]
        assert c.balances() == {"carol": 99990, "alice": 100600,
                                "bob": 99670, "dana": 99670,
                                "erin": 100000, "minerA": 70}
        fork_blocks = H._canonical_chain(c)

        # Reorg G onto the fork with a payment in flight during ingest.
        outcome = {}

        def _ingest():
            outcome["res"] = g.probe("ingest", blocks=fork_blocks,
                                     peer="view-fork-C", timeout=600)

        def _pay():
            time.sleep(0.3)
            try:
                outcome["pay"] = H._send_transfer(g, "erin", "alice", 100)
            except Exception as exc:  # verdict recorded, not hidden
                outcome["pay_error"] = repr(exc)

        t_ing = threading.Thread(target=_ingest)
        t_pay = threading.Thread(target=_pay)
        t_ing.start(); t_pay.start()
        during = []
        while t_ing.is_alive():
            try:
                during.append(_view(g))
            except Exception as exc:
                during.append({"error": repr(exc)[:120]})
            time.sleep(0.5)
        t_ing.join(); t_pay.join()
        _log(f"T1 G reorg ingest={outcome.get('res')} "
             f"payment_verdict={outcome.get('pay')} "
             f"pay_error={outcome.get('pay_error')} "
             f"during_snapshots={len(during)} during={during[:4]}")
        assert g.height() == 7
        assert g.head()["block_hash"] == c.head()["block_hash"]
        vg3 = _view(g)
        _log(f"T1 G after-reorg view={vg3} balances={g.balances()}")
        # Losing-branch unit U2 is gone from the view, never Active after.
        assert vg3["revisions"] == ["U1"]
        assert vg3["fold"] == {41: 7, 42: 13}
        assert vg3["sha"] == vc["sha"]
        assert g.balances()["erin"] == 100000  # marker 500 not applied
        assert tx_marker not in H._canonical_tx_ids(g)

        _log(f"T1 G mempool after reorg={g.mempool()}")
        # Payment lands exactly once: mine if it reached the mempool,
        # otherwise resend once after the reorg.
        mined, status = H._mine_if_pending(g)
        _log(f"T1 G payment mine attempt mined={bool(mined)} status={status}")
        if mined is None:
            tx_pay = _mine_transfer(g, "erin", "alice", 100)
            _log(f"T1 G payment resent tx={str(tx_pay)[:16]}")
        assert g.height() == 8
        bal = g.balances()
        _log(f"T1 G final height={g.height()} balances={bal} view={_view(g)}")
        assert bal == {"carol": 99990, "alice": 100700, "bob": 99670,
                       "dana": 99670, "erin": 99890, "minerA": 80}

        # Source node A reorgs too and its view matches the fork view.
        res = a.probe("ingest", blocks=fork_blocks, peer="view-fork-C")
        va2 = _view(a)
        _log(f"T1 A reorg ingest={res} view={va2}")
        assert a.height() == 7 and va2["revisions"] == ["U1"]
        assert va2["sha"] == vc["sha"]
    finally:
        for node in (c, g, a):
            if node is not None:
                node.stop()


def test_02_holds_partial_replacement_and_revoke_attempt(base):
    h = _boot(base, "H")
    try:
        _mine_rule(h, "carol", U1)
        v1 = _view(h)
        _log(f"T2 H after U1 view={v1}")
        assert v1["occurrences"] == [
            {"unit": "U1", "occurrence": 0, "status": "Active",
             "holds": {41: 7, 42: 13}}]
        _mine_rule(h, "carol", U2)
        v2 = _view(h)
        _log(f"T2 H after U2 view={v2} balances={h.balances()}")
        assert v2["fold"] == {41: 3, 42: 13}
        assert v2["occurrences"] == [
            {"unit": "U1", "occurrence": 0, "status": "PartiallyReplaced",
             "holds": {42: 13}},
            {"unit": "U2", "occurrence": 1, "status": "Active",
             "holds": {41: 3}}]
        assert v2["attribution"] == [
            {"height": 1, "sender": "carol", "unit": "U1"},
            {"height": 2, "sender": "carol", "unit": "U2"}]

        # Owner revoke attempt: the neutral o5 revoke text is the only
        # revoke shape main exposes (o5 clause / authority guard). Record
        # the verdict exactly; the application units must not vanish.
        res = H._send_rule(h, "carol", NEUTRAL)
        _log(f"T2 H neutral-revoke verdict={res}")
        mined, status = (None, "not-sent")
        if res.get("status") == "ok":
            mined, status = H._mine_if_pending(h)
        _log(f"T2 H neutral-revoke mine mined={bool(mined)} status={status} "
             f"height={h.height()}")
        v3 = _view(h)
        _log(f"T2 H after revoke attempt view={v3} balances={h.balances()}")
        assert v3["fold"] == {41: 3, 42: 13}, (
            "application units vanished after neutral o5 revoke: "
            f"{v3}")
        assert [o for o in v3["occurrences"]] == v2["occurrences"]
    finally:
        h.stop()


def _send_gov(node, payload):
    payload = dict(payload)
    payload.setdefault("sender_pubkey", PUB["minerA"])
    payload.setdefault("sequence_number", node.sequence("minerA"))
    payload.setdefault("expiration_time", int(time.time()) + 3600)
    payload.setdefault("expire_at_height", node.height() + 1000)
    payload.setdefault("fee_limit", "0")
    sign_payload(payload, KEYS["minerA"])
    return node.rpc("sendtx '" + json.dumps(payload, separators=(",", ":")) + "'")


def test_03_governance_aba_same_text_two_accounts(base):
    j = _boot(base, "J")
    k = None
    try:
        _mine_rule(j, "carol", U1)   # A
        _mine_rule(j, "dana", U2)    # B, different sender
        v_ab = _view(j)
        _log(f"T3 J A,B view={v_ab}")
        assert v_ab["fold"] == {41: 3, 42: 13}
        _mine_rule(j, "carol", U1)   # A again
        v_aba = _view(j)
        _log(f"T3 J A,B,A view={v_aba} balances={j.balances()}")
        _mine_rule(j, "erin", U1)    # identical text, second account
        v_two = _view(j)
        _log(f"T3 J A,B,A + erin-U1 view={v_two} balances={j.balances()}")
        assert v_two["attribution"] == [
            {"height": 1, "sender": "carol", "unit": "U1"},
            {"height": 2, "sender": "dana", "unit": "U2"},
            {"height": 3, "sender": "carol", "unit": "U1"},
            {"height": 4, "sender": "erin", "unit": "U1"}]
        fold_before = v_two["fold"]
        bal_before = j.balances()

        # Real governance activation: propose the genesis consensus text
        # as a revision, vote with the sole validator, fill to height.
        with open(os.path.join(j.tree, "data", "genesis.json")) as fh:
            genesis = json.load(fh)
        consensus_text = genesis["consensus_rules"]
        activate_at = j.height() + 4
        res = _send_gov(j, {
            "tx_type": "consensus_rule_update",
            "rule_revisions": [consensus_text],
            "activate_at_height": activate_at,
            "host_contract_patch": {},
        })
        _log(f"T3 J gov proposal activate_at={activate_at} verdict={res}")
        assert res.get("status") == "ok", f"gov proposal rejected: {res}"
        mined, status = H._mine_if_pending(j)
        assert mined is not None, f"gov proposal mine failed: {status}"
        gov = j.rpc("getgovernance")["data"]
        _log(f"T3 J governance after proposal pending={gov.get('pending_updates')} "
             f"scheduled={gov.get('scheduled_updates')} "
             f"lifecycle={gov.get('lifecycle')}")
        pending = gov.get("pending_updates") or []
        assert pending, "proposal not pending after mining"
        update_id = pending[0]["update_id"]
        res = _send_gov(j, {
            "tx_type": "consensus_rule_vote",
            "update_id": update_id, "approve": True,
        })
        _log(f"T3 J gov vote verdict={res}")
        assert res.get("status") == "ok", f"gov vote rejected: {res}"
        mined, status = H._mine_if_pending(j)
        assert mined is not None, f"gov vote mine failed: {status}"
        # Fill with small transfers until activation height is reached.
        fillers = 0
        while j.height() < activate_at:
            _mine_transfer(j, "bob", "alice", 1)
            fillers += 1
            assert fillers <= 6
        gov = j.rpc("getgovernance")["data"]
        v_act = _view(j)
        _log(f"T3 J after activation height={j.height()} fillers={fillers} "
             f"lifecycle={gov.get('lifecycle')} "
             f"active_consensus_id={gov.get('active_consensus_id')} "
             f"view={v_act} balances={j.balances()}")
        assert v_act["reset_rows"], "no RESET journal row at activation"
        assert v_act["fold"] == fold_before
        assert v_act["attribution"] == v_two["attribution"]
        assert v_act["revisions"] == v_two["revisions"]

        # One payment after activation: exactly once, alice +100.
        alice_before = j.balance("alice")
        bob_before = j.balance("bob")
        _mine_transfer(j, "bob", "alice", 100)
        alice_after = j.balance("alice")
        bob_after = j.balance("bob")
        _log(f"T3 J post-activation payment alice {alice_before}->{alice_after} "
             f"bob {bob_before}->{bob_after} view={_view(j)}")
        assert alice_after - alice_before == 100
        assert bob_before - bob_after in (110, 120)  # amount + fee 10 or 20

        # Fresh node K relays the whole chain; view + journal content match.
        k = _boot(base, "K", genesis_from=j)
        blocks = H._canonical_chain(j)
        res = k.probe("ingest", blocks=blocks, peer="view-gov-J", timeout=600)
        vk, vj = _view(k), _view(j)
        _log(f"T3 K relay ingest={res} view={vk}")
        assert k.head()["block_hash"] == j.head()["block_hash"]
        assert vk["sha"] == vj["sha"] and vk["fold"] == vj["fold"]
        assert vk["attribution"] == vj["attribution"]
        assert [r[:7] for r in k.journal()] == [r[:7] for r in j.journal()]
        assert k.balances() == j.balances()
    finally:
        for node in (k, j):
            if node is not None:
                node.stop()
