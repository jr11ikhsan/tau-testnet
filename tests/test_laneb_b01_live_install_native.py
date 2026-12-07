"""Lane B — live install of the restructured B01 texts S1/A1 on two
production servers (local genesis, real engine).

Reuses the L2 harness (branch l2-b01-live-eb292, commit c632040): the same
LiveNode/boot/relay/send helpers, the same genesis and keys — only the
rule texts differ (S1 30 nodes / A1 32 nodes instead of S 70 / A 72).

What is measured (pre-registered in JARAK-B-RULEBUDGET-2026-12-07.md §5):
  1. Boot: two live nodes READY; arrival Carol -> Alice 1,000 lands whole
     before any install.
  2. Install: S1, then A1, each as an op-0 rule tx from Carol. The
     admission verdict is RECORDED as measured (ok / rejected + code),
     never assumed green. After each install, gettaustate rules_state,
     the committed journal (REVISION rows carrying the exact text) and
     the full gettaustate payload are recorded on A and B.
  3. Arrival AFTER install: Carol -> Alice 600 lands whole on A and B;
     its journal step rows again contain no i200/i202 keys.
  4. Restart round-trip: B stops and restarts, then A; head, balances
     and rules_state identical afterwards.

What is NOT claimed: settlement (hold / royalty / draw / refund) on a
live node — there is no production code path that feeds payment-band
inputs or consumes o200+ outputs. A whole landing is the honest live
result; a split would be a new finding, reported as such.

Skip gate: native tau module must be importable (same gate as the other
*_native.py files). In the mock job this file SKIPs.
"""

import hashlib
import json
import os
import shutil
import time

import pytest

from laneb_b01_texts import A1, S1  # noqa: E402
from test_l2_b01_live_composition_native import (  # noqa: E402
    REPO,
    LiveNode,
    _bindings_dir,
    _export_tree,
    _log,
    _make_genesis,
    _mine_and_relay,
    _mine_if_pending,
    _relay,
    _send_rule,
    _send_transfer,
    _step_input_keys,
)

S1_SHA256 = "d1a8b26adf434ab8"  # hardcoded pin: sha256(S1)[:16], verified
A1_SHA256 = "6d1509cc214a14a8"  # hardcoded pin: sha256(A1)[:16], verified

ARRIVAL_1 = 1000
ARRIVAL_2 = 600


def _bindings():
    b = _bindings_dir()
    assert b is not None
    return b


pytestmark = pytest.mark.skipif(
    _bindings_dir() is None, reason="native tau module not built")


def _rules_digest(node, *texts):
    state = node.rules_state()
    return {
        "always_count": state.count("always"),
        "sha256": hashlib.sha256(state.encode()).hexdigest()[:16],
        "chars": len(state),
        "has": [t[:80] in state for t in texts],
    }


def _taustate_keys(node):
    try:
        data = node.rpc("gettaustate")["data"]
        return {k: (str(v)[:120]) for k, v in sorted(data.items())}
    except Exception as exc:  # noqa: BLE001 - diagnostic only
        return {"error": repr(exc)}


@pytest.fixture(scope="module")
def two_nodes(tmp_path_factory):
    """Boot two live production servers (A validator, B follower)."""
    assert S1_SHA256 == hashlib.sha256(S1.encode()).hexdigest()[:16]
    assert A1_SHA256 == hashlib.sha256(A1.encode()).hexdigest()[:16]
    bindings = _bindings()
    base = tmp_path_factory.mktemp("laneb-b01")
    tree_a = str(base / "nodeA")
    tree_b = str(base / "nodeB")
    _export_tree(REPO, tree_a)
    _export_tree(REPO, tree_b)
    _make_genesis(tree_a)
    os.makedirs(os.path.join(tree_b, "data"), exist_ok=True)
    shutil.copy2(os.path.join(tree_a, "data", "genesis.json"),
                 os.path.join(tree_b, "data", "genesis.json"))
    a = LiveNode("A", tree_a, "minerA", bindings)
    b = LiveNode("B", tree_b, "minerB", bindings)
    t0 = time.time()
    a.start()
    assert a.wait_ready(timeout=420), (
        "node A never READY\n" + a.log_tail())
    boot_a = round(time.time() - t0, 1)
    t1 = time.time()
    b.start()
    assert b.wait_ready(timeout=420), (
        "node B never READY\n" + b.log_tail())
    boot_b = round(time.time() - t1, 1)
    _log(f"LANEB-BOOT A ready in {boot_a}s peer={a.peer_id()} rpc={a.rpc_port} "
         f"p2p={a.p2p_port}")
    _log(f"LANEB-BOOT B ready in {boot_b}s peer={b.peer_id()} rpc={b.rpc_port} "
         f"p2p={b.p2p_port}")
    _log(f"LANEB-BOOT heights A={a.height()} B={b.height()} "
         f"genesis_balances carol={a.balance('carol')} "
         f"alice={a.balance('alice')}")
    ctx = {"a": a, "b": b, "boot_a": boot_a, "boot_b": boot_b}
    yield ctx
    for node in (b, a):
        try:
            node.stop()
        except Exception:
            pass


def test_01_laneb_live_boot_and_arrival_whole(two_nodes):
    """Arrival Carol -> Alice 1,000 on two live nodes, before any install."""
    a, b = two_nodes["a"], two_nodes["b"]
    _log(f"LANEB-START heights A={a.height()} B={b.height()} "
         f"head={str(a.head()['block_hash'])[:16]}")
    carol_before = a.balance("carol")
    alice_before = a.balance("alice")
    assert a.balance("carol") == b.balance("carol")
    assert a.balance("alice") == b.balance("alice")
    seq_before = max(r[0] for r in a.journal())
    res = _send_transfer(a, "carol", "alice", ARRIVAL_1)
    assert res.get("status") == "ok", f"arrival sendtx rejected: {res}"
    tx_hash = (res.get("data") or {}).get("tx_hash")
    _log(f"LANEB-ARRIVAL1 sendtx ok tx={str(tx_hash)[:16]} "
         f"seq_carol={a.sequence('carol')}")
    _mine_and_relay(a, b, "arrival 1000")
    alice_delta_a = a.balance("alice") - alice_before
    alice_delta_b = b.balance("alice") - alice_before
    carol_delta_a = a.balance("carol") - carol_before
    fee_paid = -(carol_delta_a + ARRIVAL_1)
    _log(f"LANEB-ARRIVAL1 settled A alice_delta={alice_delta_a} "
         f"B alice_delta={alice_delta_b} carol_delta={carol_delta_a} "
         f"fee={fee_paid} height={a.height()}")
    assert alice_delta_a == ARRIVAL_1
    assert alice_delta_b == ARRIVAL_1
    assert fee_paid >= 0
    n_steps, keys, has_i200, has_i202 = _step_input_keys(a, seq_before)
    _log(f"LANEB-ARRIVAL1 journal step_rows={n_steps} input_keys={keys} "
         f"has_i200={has_i200} has_i202={has_i202}")
    assert n_steps >= 1, "no step rows for the live transfer in the journal"
    assert not has_i200 and not has_i202, (
        f"live transfer fed payment-band inputs: keys={keys}")
    rules = _rules_digest(a)
    _log(f"LANEB-ARRIVAL1 rules_state A always={rules['always_count']} "
         f"sha={rules['sha256']} chars={rules['chars']} "
         f"taustate={_taustate_keys(a)}")
    assert rules["always_count"] >= 1


def test_02_laneb_live_install_s1_then_a1(two_nodes):
    """Install S1 then A1 as rule txs; measure the verdicts live."""
    a, b = two_nodes["a"], two_nodes["b"]
    for label, text, sha in (("S1", S1, S1_SHA256),
                             ("A1", A1, A1_SHA256)):
        rules_before = _rules_digest(a)
        seq_before = max(r[0] for r in a.journal())
        res = _send_rule(a, "carol", text)
        verdict = res.get("status")
        detail = res if verdict != "ok" else (res.get("data") or {})
        _log(f"LANEB-INSTALL-{label} sendtx status={verdict} "
             f"detail={str(detail)[:300]}")
        # The verdict is RECORDED, not assumed: a rejection is a measured
        # live-install fact, not a test failure. What must hold either way
        # is that the chain keeps moving afterwards.
        if verdict == "ok":
            mined, status = _mine_if_pending(a)
            assert mined is not None, (
                f"rule {label} admitted but no block produced: {status}")
            _relay(a, b)
            assert a.head()["block_hash"] == b.head()["block_hash"]
        else:
            _, status = _mine_if_pending(a)
            _log(f"LANEB-INSTALL-{label} no block (rejected at admission): "
                 f"mine_status={status}")
            assert status == "MEMPOOL_EMPTY", (
                f"rejected rule {label} left something mineable: {status}")
        # Journal kind is lowercase 'revision' (tau_journal.py:32:
        # REVISION = "revision") — the uppercase filter never matched.
        rev_rows = [r for r in a.journal()
                    if r[0] > seq_before and r[1] == "revision"]
        _log(f"LANEB-INSTALL-{label} revision rows after seq {seq_before}: "
             + "; ".join(
                 f"seq={r[0]} kind={r[1]} text={str(r[2])[:100]}"
                 for r in rev_rows))
        rev_match = [r for r in rev_rows
                     if r[2] == text or text[:80] in str(r[2])]
        rules_a = _rules_digest(a, text)
        rules_b = _rules_digest(b, text)
        _log(f"LANEB-INSTALL-{label} mined height={a.height()} "
             f"revision_rows={len(rev_rows)} rules A always={rules_a['always_count']} "
             f"sha={rules_a['sha256']} has_text={rules_a['has'][0]} "
             f"| B always={rules_b['always_count']} sha={rules_b['sha256']} "
             f"taustate={_taustate_keys(a)}")
        if verdict == "ok":
            assert len(rev_rows) >= 1, (
                f"accepted rule {label} left {len(rev_rows)} revision rows, "
                f"expected at least 1")
            assert len(rev_match) >= 1, (
                f"accepted rule {label} left {len(rev_rows)} revision rows "
                f"but none carries its text")
            assert rules_a["sha256"] != rules_before["sha256"], (
                f"accepted rule {label} did not change rules_state")
            assert rules_a["has"][0], (
                f"accepted rule {label} text not in rules_state")
            assert rules_a["sha256"] == rules_b["sha256"], (
                "rules_state diverged between live nodes after install")
        else:
            assert len(rev_rows) == 0, (
                f"rejected rule {label} still left {len(rev_rows)} "
                f"revision rows")
            assert rules_a["sha256"] == rules_before["sha256"], (
                f"rejected rule {label} changed rules_state")
    # Arrival AFTER install: Carol -> Alice 600 (the §8 Text-A arrival).
    carol_before = a.balance("carol")
    alice_before = a.balance("alice")
    seq_before = max(r[0] for r in a.journal())
    res = _send_transfer(a, "carol", "alice", ARRIVAL_2)
    assert res.get("status") == "ok", (
        f"arrival sendtx rejected AFTER install: {res}")
    _mine_and_relay(a, b, "arrival 600 after install")
    alice_delta_a = a.balance("alice") - alice_before
    alice_delta_b = b.balance("alice") - alice_before
    fee_paid = -((a.balance("carol") - carol_before) + ARRIVAL_2)
    _log(f"LANEB-ARRIVAL2 settled A alice_delta={alice_delta_a} "
         f"B alice_delta={alice_delta_b} fee={fee_paid} height={a.height()}")
    assert alice_delta_a == ARRIVAL_2, (
        f"Alice gained {alice_delta_a} after install, not {ARRIVAL_2}")
    assert alice_delta_b == ARRIVAL_2
    assert fee_paid >= 0
    n_steps, keys, has_i200, has_i202 = _step_input_keys(a, seq_before)
    _log(f"LANEB-ARRIVAL2 journal step_rows={n_steps} input_keys={keys} "
         f"has_i200={has_i200} has_i202={has_i202}")
    assert n_steps >= 1
    assert not has_i200 and not has_i202, (
        f"live transfer fed payment-band inputs after install: keys={keys}")


def test_03_laneb_live_restart_roundtrip(two_nodes):
    """Restart B, then A; head, balances and rules_state must be identical."""
    a, b = two_nodes["a"], two_nodes["b"]
    head_before = a.head()["block_hash"]
    height_before = a.height()
    bal_before = {w: a.balance(w) for w in ("carol", "alice", "bob", "dana")}
    rules_before = _rules_digest(a)
    _log(f"LANEB-RESTART before head={head_before[:16]} height={height_before} "
         f"rules sha={rules_before['sha256']} always={rules_before['always_count']}")
    t0 = time.time()
    b.stop()
    b.start()
    assert b.wait_ready(timeout=420), "node B never READY after restart\n" + b.log_tail()
    boot_b2 = round(time.time() - t0, 1)
    assert b.head()["block_hash"] == head_before, (
        f"B head moved across restart: {b.head()['block_hash'][:16]} vs "
        f"{head_before[:16]}")
    assert b.height() == height_before
    for w, bal in bal_before.items():
        assert b.balance(w) == bal, f"B {w} balance changed across restart"
    _log(f"LANEB-RESTART B ready in {boot_b2}s head={b.head()['block_hash'][:16]} "
         f"height={b.height()} balances_match=True")
    t0 = time.time()
    a.stop()
    a.start()
    assert a.wait_ready(timeout=420), "node A never READY after restart\n" + a.log_tail()
    boot_a2 = round(time.time() - t0, 1)
    assert a.head()["block_hash"] == head_before
    assert a.height() == height_before
    rules_after = _rules_digest(a)
    rules_b = _rules_digest(b)
    _log(f"LANEB-RESTART A ready in {boot_a2}s head={a.head()['block_hash'][:16]} "
         f"height={a.height()} rules sha={rules_after['sha256']} "
         f"always={rules_after['always_count']} B sha={rules_b['sha256']}")
    assert rules_after["sha256"] == rules_before["sha256"], (
        "rules_state changed across restart")
    assert rules_b["sha256"] == rules_after["sha256"]
    for w, bal in bal_before.items():
        assert a.balance(w) == bal, f"A {w} balance changed across restart"
