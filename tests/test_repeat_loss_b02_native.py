"""Tau B02 repeat-loss regression, measured end to end.

The variant proposed in issue #42 (losing a repeat while keeping
the original) had not been run by its proposer. This lane runs it
against this fork's getaccountrules on live local nodes with the
real engine: common rule_tx(0, 12) at height 1, the identical text
again as rule_tx(1, 12) only on branch A at height 2, branch B
carrying no rule after the split (filler transfers only -- a live
node refuses empty blocks) and longer, so B wins the switch.

Precondition first: the native run must confirm both occurrences
on A as distinct evidence (tx_id, journal_seq, clause_id, height,
block_hash) under identical text, with the shared-rule counter at
2 independently of the read. If that fails the fixture is
inconclusive and the test says so by failing there, before any
switch claim.

Then: a tampered B block (failed switch) and the real switch are
both polled over the socket while they run -- every complete
answer must describe A completely (both occurrences, A head) or B
completely (only the common occurrence, B head), or be a labelled
unavailable/deadline answer; an ok answer that is empty, drops
both, keeps both under B, or mixes heads fails. After the switch
the retained row must be the common occurrence's evidence, not
merely the same displayed text; presence proofs verify, and a
row with the repeat's evidence spliced in does not. A fresh node
that only followed B and a restart of the switched node answer
identically. Reversed: a node that followed B first and then
receives a longer A gets both occurrences back, evidence intact.

Open, stated: fork prototype command, no upstream PR before
maintainer approval; the failed-switch cell tampers a block body
(ingest-level failure), it does not force main's internal
restore probe; libp2p live sync unmeasured (ingest is the node's
own post-sync entry point).

Skip gate: native tau module must be importable (mock job SKIPs).
"""

import copy
import json
import os
import shutil
import threading
import time

import pytest

import test_l2_b02_catchup_native as H
from bls_keys import pubkey_hex, sign_payload
from commands import getaccountrules as gar

_KEYS = {
    "minerA": 0xB02A1,
    "carol": 0xCA12E,
    "alice": 0xA11CE,
    "bob": 0xB0B12,
    "dana": 0xDA12A,
    "erin": 0xE12E1,
}
PUB = {}
KEYS = {}

TEXT = "always ( o12[t]:bv[24] = i1[t]:bv[24] )."

pytestmark = pytest.mark.skipif(
    not H._native_available(), reason="native tau module not built")


@pytest.fixture(scope="module", autouse=True)
def _rekey_harness():
    global PUB, KEYS
    saved = (H.NETWORK_ID, H.KEYS, H.PUB, H.SK_MINER_A)
    H.NETWORK_ID = "tau-b02-repeat-loss"
    H.KEYS = dict(_KEYS)
    H.PUB = {name: pubkey_hex(sk) for name, sk in H.KEYS.items()}
    H.SK_MINER_A = H.KEYS["minerA"]
    PUB = H.PUB
    KEYS = H.KEYS
    yield
    H.NETWORK_ID, H.KEYS, H.PUB, H.SK_MINER_A = saved


def _log(msg):
    print(f"B02-REPEAT {msg}", flush=True)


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


def _send(node, who, ops):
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
    assert res.get("status") == "ok", f"sendtx rejected: {res}"
    return H._tx_hash(res)


def _mine(node):
    before = node.height()
    mined, status = H._mine_if_pending(node)
    assert mined is not None and node.height() == before + 1, status


def _mine_rule(node, who):
    tx = _send(node, who, {"0": TEXT})
    _mine(node)
    return tx


def _mine_transfer(node, who, to, amount=1):
    _send(node, who, {"1": [[PUB[who], PUB[to], str(amount)]]})
    _mine(node)


def _rules_raw(node, who="carol"):
    return node.rpc(f"getaccountrules {PUB[who]}")


def _rules(node, who="carol"):
    for _ in range(120):
        res = _rules_raw(node, who)
        assert res.get("status") == "ok", res
        data = res["data"]
        pending = data.get("effect_labeling", {}).get("pending", 0)
        if data.get("status") != "deadline_exceeded" and not pending:
            return data
        time.sleep(0.5)
    raise AssertionError("getaccountrules stayed pending/deadline")


def _evidence(row):
    return {k: row[k] for k in
            ("clause_id", "height", "block_hash", "tx_index", "tx_id",
             "journal_seq", "status")}


def _shared_count(node):
    with node.db() as c:
        row = c.execute(
            "SELECT value FROM chain_state WHERE key='shared_rule_count'"
        ).fetchone()
    return int(row[0]) if row else None


def _classify(data, a_head16, b_head16, common_tx, repeat_tx):
    """One complete answer during a switch: A-complete, B-complete,
    or labelled unavailable. Anything else is a failure string."""
    status = data.get("status")
    if status != "ok":
        return f"labelled:{status}"
    clauses = data.get("clauses") or []
    txs = [c["tx_id"] for c in clauses]
    if data.get("record_head") == a_head16 and txs == [common_tx, repeat_tx]:
        return "A-complete"
    if data.get("record_head") == b_head16 and txs == [common_tx]:
        return "B-complete"
    return (f"BAD head={data.get('record_head')} height="
            f"{data.get('record_height')} txs={txs}")


def _poll_during(node, fn, a_head16, b_head16, common_tx, repeat_tx):
    """Run fn() (an ingest) in a thread; poll the read meanwhile."""
    outcome = {}

    def run():
        try:
            outcome["result"] = fn()
        except Exception as exc:  # ingest refusal is a valid cell
            outcome["error"] = f"{type(exc).__name__}: {exc}"

    thread = threading.Thread(target=run)
    thread.start()
    seen = []
    while thread.is_alive():
        try:
            res = _rules_raw(node)
            if res.get("status") == "ok":
                seen.append(_classify(res["data"], a_head16, b_head16,
                                      common_tx, repeat_tx))
            else:
                seen.append(f"labelled:rpc-{(res.get('error') or {}).get('code')}")
        except Exception as exc:
            seen.append(f"labelled:transport:{type(exc).__name__}")
        time.sleep(0.05)
    thread.join(timeout=600)
    return outcome, seen


@pytest.fixture(scope="module")
def base(tmp_path_factory):
    return str(tmp_path_factory.mktemp("b02-repeat-loss"))


def test_01_repeat_loss_across_switch(base):
    s = _boot(base, "S")          # branch A source
    t = x = y = z = None
    try:
        # Common occurrence, then the identical repeat on A only.
        common_tx = _mine_rule(s, "carol")     # seq 0, height 1
        repeat_tx = _mine_rule(s, "carol")     # seq 1, height 2
        assert s.height() == 2
        a_chain = H._canonical_chain(s)
        common_block, a_tip = a_chain[0], a_chain[1]

        # Branch B source: common only, then filler transfers.
        t = _boot(base, "T", genesis_from=s)
        t.probe("ingest", blocks=[common_block], peer="repeat-common")
        for _ in range(3):
            _mine_transfer(t, "alice", "bob")
        assert t.height() == 4
        b_chain = H._canonical_chain(t)
        b_tip = b_chain[-1]
        assert all(not (tx.get("operations") or {}).get("0")
                   for b in b_chain[1:] for tx in b["transactions"])

        # Subject X follows A first.
        x = _boot(base, "X", genesis_from=s)
        x.probe("ingest", blocks=a_chain, peer="repeat-a")
        assert x.height() == 2

        # Precondition: both occurrences, distinct evidence, one text.
        ans_a = _rules(x)
        assert ans_a["status"] == "ok" and ans_a["record_height"] == 2
        assert ans_a["record_head"] == a_tip["block_hash"][:16]
        clauses = ans_a["clauses"]
        assert len(clauses) == 2, clauses
        assert [c["rule_text"] for c in clauses] == [TEXT, TEXT]
        assert [c["tx_id"] for c in clauses] == [common_tx, repeat_tx]
        assert [c["height"] for c in clauses] == [1, 2]
        assert clauses[0]["journal_seq"] != clauses[1]["journal_seq"]
        assert clauses[0]["clause_id"] != clauses[1]["clause_id"]
        assert all(c["status"] == "accepted" for c in clauses)
        assert all(c["effect"] and c["effect"]["status"] != "pending"
                   for c in clauses)
        # Independent of the read: the node's own counter holds 2.
        assert _shared_count(x) == 2
        common_ev, repeat_ev = _evidence(clauses[0]), _evidence(clauses[1])
        _log(f"PRECONDITION A clauses=2 common={common_ev} "
             f"repeat={repeat_ev} shared_count=2 "
             f"effects={[c['effect']['status'] for c in clauses]}")

        a16, b16 = a_tip["block_hash"][:16], b_tip["block_hash"][:16]

        # Failed switch: tampered B block body, polled while ingesting.
        bad = copy.deepcopy(b_chain[1])
        bad["transactions"][0]["operations"]["1"][0][2] = "999"
        outcome, seen = _poll_during(
            x, lambda: x.probe("ingest", blocks=[bad], peer="repeat-bad"),
            a16, b16, common_tx, repeat_tx)
        _log(f"FAILED-SWITCH outcome={outcome} polls={seen}")
        assert all(v in ("A-complete",) or v.startswith("labelled:")
                   for v in seen), seen
        assert x.height() == 2
        ans_still_a = _rules(x)
        assert [c["tx_id"] for c in ans_still_a["clauses"]] == \
            [common_tx, repeat_tx]
        assert ans_still_a["record_head"] == a16

        # Real switch to B, polled while it runs.
        outcome, seen = _poll_during(
            x, lambda: x.probe("ingest", blocks=b_chain[1:],
                               peer="repeat-b", timeout=600),
            a16, b16, common_tx, repeat_tx)
        _log(f"SWITCH outcome={outcome} polls={seen}")
        assert "error" not in outcome, outcome
        assert seen, "no poll landed during the switch"
        assert all(v in ("A-complete", "B-complete")
                   or v.startswith("labelled:") for v in seen), seen
        assert x.height() == 4

        # After: B named, common retained, only the repeat lost --
        # by evidence, not by displayed text.
        ans_b = _rules(x)
        assert ans_b["record_height"] == 4 and ans_b["record_head"] == b16
        assert len(ans_b["clauses"]) == 1, ans_b["clauses"]
        kept = ans_b["clauses"][0]
        assert kept["rule_text"] == TEXT
        assert _evidence(kept) == common_ev
        assert kept["tx_id"] != repeat_tx
        assert _shared_count(x) == 1
        root = ans_b["presence"]["coverage_root"]
        covered = ans_b["presence"]["covered_head_block_hash"]
        assert covered == b_tip["block_hash"]
        assert gar.verify_presence(kept, kept["presence"], root, covered)
        spliced = dict(kept, tx_id=repeat_tx,
                       journal_seq=repeat_ev["journal_seq"],
                       clause_id=repeat_ev["clause_id"], height=2,
                       block_hash=repeat_ev["block_hash"])
        assert not gar.verify_presence(spliced, kept["presence"],
                                       root, covered)
        _log(f"AFTER B clauses=1 kept={_evidence(kept)} "
             f"shared_count=1 root={root[:16]} splice_verify=False")

        # Fresh node that only followed B: identical answer evidence.
        y = _boot(base, "Y", genesis_from=s)
        y.probe("ingest", blocks=b_chain, peer="repeat-fresh-b",
                timeout=600)
        ans_y = _rules(y)
        assert [_evidence(c) for c in ans_y["clauses"]] == [common_ev]
        assert ans_y["record_head"] == b16 and _shared_count(y) == 1
        _log("FRESH-B identical evidence, shared_count=1")

        # Restart of the switched node: identical.
        x.stop()
        x.start()
        assert x.wait_ready(timeout=420), x.log_tail()
        ans_x2 = _rules(x)
        assert [_evidence(c) for c in ans_x2["clauses"]] == [common_ev]
        assert ans_x2["record_head"] == b16
        _log("RESTART identical evidence")

        # Reversed: B first, then a longer A wins both back.
        for _ in range(3):
            _mine_transfer(s, "alice", "bob")
        assert s.height() == 5
        a_long = H._canonical_chain(s)
        z = _boot(base, "Z", genesis_from=s)
        z.probe("ingest", blocks=b_chain, peer="repeat-z-b", timeout=600)
        assert [_evidence(c) for c in _rules(z)["clauses"]] == [common_ev]
        z.probe("ingest", blocks=a_long[1:], peer="repeat-z-a",
                timeout=600)
        assert z.height() == 5
        ans_z = _rules(z)
        assert [c["tx_id"] for c in ans_z["clauses"]] == \
            [common_tx, repeat_tx]
        assert [_evidence(c) for c in ans_z["clauses"]] == \
            [common_ev, repeat_ev]
        assert _shared_count(z) == 2
        _log("REVERSED B->A both occurrences back, evidence intact, "
             "shared_count=2")
    finally:
        for node in (s, t, x, y, z):
            if node is not None:
                node.stop()
