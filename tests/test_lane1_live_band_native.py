"""Lane 1 — live band-feed: what the shared spec DOES when the payment
band is fed (the step-time half of the UNSAT question).

Reuses the L2 harness (branch l2-b01-live-eb292, commit c632040): the same
LiveNode/boot/relay/send helpers, the same genesis and keys. Custom inputs
are ordinary user_tx operations with digit keys above the reserved ones
(Q2: today anyone can feed i200; MAX_CUSTOM_INPUT_STREAMS is 16,
admission.py:92; RESERVED_STREAMS is 0..11, tau_defs.py:269).

Two separate two-node chains (fresh genesis each — the pairs must not
share a budget):
  Chain S3+A3 (the SAT candidate): install S3 then A3 as op-0 rules
    (19+21=40 nodes total), then feed the band three ways. Each feed
    MUST confirm: S-fire (i200=5) with the S packet's inputs, A-fire
    (i200=1, i205>=1) with the A packet's inputs, and neither (i200=0).
    A confirmation is the per-step joint-satisfiability proof for the
    pair — the single-formula probe in test_lane1_sat_probes_native.py
    is only a build-time proxy for this.
  Chain S1+A1 (the fallback measurement): install S1 then A1 (already
    proven live), then feed i200=5. The outcome is RECORDED as measured
    — confirmed or rejected with reason/detail — never assumed. What the
    test pins is that the outcome is DECISIVE (confirmed, or rejected
    with a recorded reason) and that the chain keeps moving afterwards
    (arrival 600 lands whole). The recorded outcome is what states the
    build/step limit of the separate-units path (Q3's open point for the
    shared-spec model).

Observation limits, stated plainly: the observable step outcome is
gettxstatus (confirmed / rejected + reason + detail), the journal step
rows (inputs, outcome, result fingerprint) and the node log tail. Raw
step OUTPUT values are not exposed by any RPC — only fingerprints — so
no claim is made here about which o200/o201/o202 values a confirmed
band-fed step produced; that is recorded as a limit, not claimed.

Skip gate: native tau module must be importable (same gate as the other
*_native.py files). In the mock job this file SKIPs.
"""

import hashlib
import os
import shutil
import time

import pytest

from lane1_b01_texts import A1, A3, S1, S3  # noqa: E402
from test_l2_b01_live_composition_native import (  # noqa: E402
    PUB,
    REPO,
    LiveNode,
    _bindings_dir,
    _export_tree,
    _log,
    _make_genesis,
    _mine_if_pending,
    _relay,
    _send,
    _send_rule,
    _send_transfer,
    _step_input_keys,
)

S3_SHA256 = "a86e9e7683f5f291"  # hardcoded pin: sha256(S3)[:16], verified
A3_SHA256 = "7956ec21f17c6a61"  # hardcoded pin: sha256(A3)[:16], verified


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


def _boot_two_nodes(tmp_path_factory, tag):
    """Boot two live production servers (A validator, B follower)."""
    bindings = _bindings()
    base = tmp_path_factory.mktemp(tag)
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
    _log(f"LANE1BAND-BOOT[{tag}] A ready in {boot_a}s B ready in {boot_b}s "
         f"heights A={a.height()} B={b.height()} "
         f"carol={a.balance('carol')} alice={a.balance('alice')}")
    return {"a": a, "b": b}


def _stop_nodes(ctx):
    for node in (ctx["b"], ctx["a"]):
        try:
            node.stop()
        except Exception:
            pass


@pytest.fixture(scope="module")
def chain_s3a3(tmp_path_factory):
    ctx = _boot_two_nodes(tmp_path_factory, "lane1band-s3a3")
    yield ctx
    _stop_nodes(ctx)


@pytest.fixture(scope="module")
def chain_s1a1(tmp_path_factory):
    ctx = _boot_two_nodes(tmp_path_factory, "lane1band-s1a1")
    yield ctx
    _stop_nodes(ctx)


def _install(a, b, label, text):
    """Install one rule live; assert acceptance + journal + rules_state."""
    rules_before = _rules_digest(a)
    seq_before = max(r[0] for r in a.journal())
    res = _send_rule(a, "carol", text)
    verdict = res.get("status")
    _log(f"LANE1BAND-INSTALL-{label} sendtx status={verdict} "
         f"detail={str(res if verdict != 'ok' else (res.get('data') or {}))[:300]}")
    assert verdict == "ok", f"live install of {label} rejected: {res}"
    mined, status = _mine_if_pending(a)
    assert mined is not None, (
        f"rule {label} admitted but no block produced: {status}")
    _relay(a, b)
    assert a.head()["block_hash"] == b.head()["block_hash"]
    rev_rows = [r for r in a.journal()
                if r[0] > seq_before and r[1] == "revision"]
    rev_match = [r for r in rev_rows
                 if r[2] == text or text[:80] in str(r[2])]
    rules_a = _rules_digest(a, text)
    rules_b = _rules_digest(b, text)
    _log(f"LANE1BAND-INSTALL-{label} height={a.height()} "
         f"revision_rows={len(rev_rows)} rules A always={rules_a['always_count']} "
         f"sha={rules_a['sha256']} has_text={rules_a['has'][0]} "
         f"B sha={rules_b['sha256']}")
    assert len(rev_rows) >= 1 and len(rev_match) >= 1
    assert rules_a["sha256"] != rules_before["sha256"]
    assert rules_a["has"][0]
    assert rules_a["sha256"] == rules_b["sha256"]


def _send_custom(node, who, inputs):
    """A transfer-less user_tx carrying custom inputs (digit keys)."""
    return _send(node, who, dict(inputs))


def _feed_and_record(a, b, label, inputs):
    """Feed band inputs; mine if possible; record the decisive outcome.

    Returns (status, detail_dict, n_step_rows, step_keys). Status is the
    gettxstatus verdict: 'confirmed', 'rejected', or the sendtx verdict
    when the tx never queued ('error' at admission)."""
    seq_before = max(r[0] for r in a.journal())
    res = _send_custom(a, "carol", inputs)
    verdict = res.get("status")
    _log(f"LANE1BAND-FEED-{label} sendtx status={verdict} "
         f"detail={str(res if verdict != 'ok' else (res.get('data') or {}))[:400]}")
    if verdict != "ok":
        return ("sendtx-error", {"sendtx": res}, 0, [])
    tx_hash = (res.get("data") or {}).get("tx_hash")
    mined, status = _mine_if_pending(a)
    _log(f"LANE1BAND-FEED-{label} mine={status} mined={bool(mined)}")
    if mined is not None:
        _relay(a, b)
        assert a.head()["block_hash"] == b.head()["block_hash"]
    st = a.rpc(f"gettxstatus {tx_hash}")["data"]
    _log(f"LANE1BAND-FEED-{label} gettxstatus={st}")
    n_steps, keys, has_i200, has_i202 = _step_input_keys(a, seq_before)
    rows = [r for r in a.journal() if r[0] > seq_before and r[1] == "step"]
    _log(f"LANE1BAND-FEED-{label} step_rows={n_steps} input_keys={keys} "
         f"has_i200={has_i200} has_i202={has_i202} "
         f"outcomes={[r[5] for r in rows][:6]} "
         f"result_fp={[str(r[6])[:16] for r in rows][:6]}")
    return (st.get("status"), st, n_steps, keys)


def _arrival_whole(a, b, amount):
    carol_before = a.balance("carol")
    alice_before = a.balance("alice")
    seq_before = max(r[0] for r in a.journal())
    res = _send_transfer(a, "carol", "alice", amount)
    assert res.get("status") == "ok", f"arrival sendtx rejected: {res}"
    mined, status = _mine_if_pending(a)
    assert mined is not None, f"arrival admitted but no block: {status}"
    _relay(a, b)
    assert a.balance("alice") - alice_before == amount
    assert b.balance("alice") - alice_before == amount
    n_steps, keys, has_i200, has_i202 = _step_input_keys(a, seq_before)
    _log(f"LANE1BAND-ARRIVAL amount={amount} height={a.height()} "
         f"step_rows={n_steps} has_i200={has_i200} has_i202={has_i202}")
    assert n_steps >= 1 and not has_i200 and not has_i202
    return True


# Band vectors: bv[384] addresses in the engine's own literal spelling —
# "{ #x<hex> }:bv[384]" (consensus/engine.py:1848-1849 _transfer_input_map
# i3/i4, and :1851/:3015 i12). A bare hex pubkey is NOT a valid Tau value:
# run 3 fed PUB["alice"] raw and admission refused the step at sendtx
# ("Syntax Error: Unexpected 'd' at 1:3 (3): 86d") — the parser read "86"
# as a decimal, then choked on 'd'. Small widths stay decimal strings.
_ADDR = lambda hexkey: "{ #x%s }:bv[384]" % PUB[hexkey]
S_FIRE = {"200": "5", "202": "7", "233": _ADDR("alice")}
A_FIRE = {"200": "1", "205": "1", "202": "7", "213": _ADDR("alice")}
NEITHER = {"200": "0"}


def test_01_lane1band_install_s3_a3(chain_s3a3):
    a, b = chain_s3a3["a"], chain_s3a3["b"]
    assert S3_SHA256 == hashlib.sha256(S3.encode()).hexdigest()[:16]
    assert A3_SHA256 == hashlib.sha256(A3.encode()).hexdigest()[:16]
    _install(a, b, "S3", S3)
    _install(a, b, "A3", A3)


def test_02_lane1band_s3_a3_band_feeds_confirm(chain_s3a3):
    """Each band feed against S3+A3 MUST confirm: S-fire, A-fire, neither.
    A confirmation is the per-step joint-satisfiability proof for the pair."""
    a, b = chain_s3a3["a"], chain_s3a3["b"]
    for label, inputs in (("S-FIRE", S_FIRE), ("A-FIRE", A_FIRE),
                          ("NEITHER", NEITHER)):
        status, detail, n_steps, keys = _feed_and_record(a, b, label, inputs)
        assert status == "confirmed", (
            f"band feed {label} against S3+A3 did not confirm: "
            f"status={status} detail={detail}")
        assert n_steps >= 1, f"band feed {label} left no step rows"
        assert "i200" in keys, (
            f"band feed {label} step rows carry no i200: keys={keys}")
    _arrival_whole(a, b, 600)


def test_03_lane1band_install_s1_a1(chain_s1a1):
    a, b = chain_s1a1["a"], chain_s1a1["b"]
    _install(a, b, "S1", S1)
    _install(a, b, "A1", A1)


def test_04_lane1band_s1_a1_band_feed_recorded(chain_s1a1):
    """Feed i200=5 against installed S1+A1; RECORD the outcome as measured.
    The test pins only that the outcome is decisive and the chain keeps
    moving — the recorded outcome itself states the separate-units path's
    step limit (Q3's open point for the shared-spec model)."""
    a, b = chain_s1a1["a"], chain_s1a1["b"]
    status, detail, n_steps, keys = _feed_and_record(a, b, "S-FIRE-S1A1", S_FIRE)
    _log(f"LANE1BAND-S1A1-OUTCOME status={status} detail={detail} "
         f"step_rows={n_steps} keys={keys} log_tail={a.log_tail(25)[:2000]}")
    assert status in ("confirmed", "rejected", "sendtx-error"), (
        f"S1+A1 band feed ended non-decisively: status={status} detail={detail}")
    if status == "rejected":
        assert detail.get("reason"), (
            f"S1+A1 band feed rejected without a recorded reason: {detail}")
    if status == "confirmed":
        assert n_steps >= 1, "confirmed band feed left no step rows"
    _arrival_whole(a, b, 600)
