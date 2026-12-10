"""Tau B02 measured answers to the architecture review of 2026-12-10.

Own texts/keys/network (i111/o111), reusing this team's own harness.
The review points, and what this test measures for each:

1. "The view is still a fold by the harness... Say which engine call
   gives the text and which answers holds."
   Measured: on a live node, gettaustate text/sha after each of
   A, B, A (same input guard i111=5, same output o111, values 1
   then 2 then 1 again); the journal revision rows in order; and,
   in an isolated engine fed the same units through i0 in the same
   orders, get_current_spec() (the accumulated text the engine
   holds) and the o111 step output at i111=5 for orders [A],
   [A,B], [A,B,A] and the re-initialized stored-unit order [A,B]
   (each exact text once, first-sent order). A last-writer fold
   would read A replaced by B and then A in force again; the step
   outputs are the engine's own answer and are logged as measured,
   whatever they are.
2. "After the activation... Show a step's outputs before and after."
   The [A,B,A] vs [A,B] step outputs above, plus the live node
   restarted on its own tree (evaluator re-initialized from the
   stored units): gettaustate sha, height, balances and journal
   rows before vs after restart.
3. "At the block asked... Clauses at an earlier block."
   gettaustate text length/sha recorded at h1, h2, h3 on the live
   node; whether the h2 text (B displacing A on the fold reading)
   differs from h1/h3 in length and content is logged exactly.
   No historical query exists on main (measured in the histcost
   lane); this test does not invent one.
4. "During a rebuild... Say what the view answers there."
   A stopped copy restarted with TAU_REBUILD_JOURNAL=discard is
   polled with gettaustate every 0.2 s from process start until
   ready; every answer is classified: connection refused/error,
   ok with the pre-rebuild tip sha, ok with a different sha, or
   ok with empty state. Counts and the sequence of distinct
   classes are logged. The final sha/height/balances are compared
   with the pre-rebuild tip.
5. "A failed rule... Say where the view takes it from."
   The journal rows written at apply (kind/outcome per revision)
   are logged from the live node: that row, replicated with the
   block, is the only reason source a non-builder node can serve;
   where no such row exists the honest label is not_recorded.
   (The rejected-at-apply case itself was measured in the rerun
   lane: builder knows shared_rule_budget, fresh node reads
   confirmed with no reason.)

Skip gate: native tau module must be importable (mock job SKIPs).
"""

import contextlib
import hashlib
import io
import json
import os
import shutil
import time

import pytest

import test_l2_b02_catchup_native as H
from bls_keys import pubkey_hex, sign_payload

_KEYS = {
    "minerA": 0xB02D0,
    "carol": 0xCA7D1,
    "alice": 0xA11D2,
    "bob": 0xB0BD3,
    "dana": 0xDA9D4,
    "erin": 0xE12D5,
}
PUB = {}
KEYS = {}


@pytest.fixture(scope="module", autouse=True)
def _rekey_harness():
    global PUB, KEYS
    saved = (H.NETWORK_ID, H.KEYS, H.PUB, H.SK_MINER_A)
    H.NETWORK_ID = "tau-b02-verdict"
    H.KEYS = dict(_KEYS)
    H.PUB = {name: pubkey_hex(sk) for name, sk in H.KEYS.items()}
    H.SK_MINER_A = H.KEYS["minerA"]
    PUB = H.PUB
    KEYS = H.KEYS
    yield
    H.NETWORK_ID, H.KEYS, H.PUB, H.SK_MINER_A = saved


A = ("always ( i111[t]:bv[8] = { 5 }:bv[8] -> "
     "o111[t]:bv[24] = { #x000001 }:bv[24] ).")
B = ("always ( i111[t]:bv[8] = { 5 }:bv[8] -> "
     "o111[t]:bv[24] = { #x000002 }:bv[24] ).")
TEXTS = {A: "A", B: "B"}
FEE = 10
GEN = 100000

pytestmark = pytest.mark.skipif(
    not H._native_available(), reason="native tau module not built")


def _log(msg):
    print(f"B02-VERDICT {msg}", flush=True)


def _sha(state):
    return hashlib.sha256(state.encode()).hexdigest()[:16]


def _boot(base, name):
    tree = os.path.join(base, f"node{name}")
    H._export_tree(H.REPO, tree)
    H._make_genesis(tree)
    node = H.LiveNode(name, tree, "minerA", H._bindings_dir())
    node.start()
    assert node.wait_ready(timeout=420), (
        f"node {name} never READY\n{node.log_tail()}")
    _log(f"BOOT {name} height={node.height()}")
    return node


def _mine_one(node, who, text):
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
    res = node.rpc(
        "sendtx '" + json.dumps(payload, separators=(",", ":")) + "'")
    assert res.get("status") == "ok", f"sendtx rejected: {res}"
    before = node.height()
    mined, status = H._mine_if_pending(node)
    assert mined is not None and node.height() == before + 1, (
        f"mine failed: {status}")


def _snap(node, label):
    state = node.rules_state()
    revisions = [(r[0], TEXTS.get(r[2], "?"), r[5])
                 for r in node.journal() if r[1].lower() == "revision"]
    snap = {"label": label, "height": node.height(),
            "sha": _sha(state), "chars": len(state),
            "revisions": revisions,
            "journal_rows": len(node.journal())}
    _log(f"SNAP {snap}")
    return snap


def _engine_order(order, label):
    """Isolated engine: deliver units through i0, then step i111=5."""
    from tau_native import TauInterface

    genesis = os.path.join(H.REPO, "genesis.tau")
    with contextlib.redirect_stdout(io.StringIO()):
        interface = TauInterface(genesis)
        delivered = []
        for unit in order:
            delivered.append(interface.communicate(
                rule_text=unit, target_output_stream_index=111,
                input_stream_values={111: ["5"]}))
        step = interface.communicate(
            target_output_stream_index=111,
            input_stream_values={111: ["5"]})
        step_other = interface.communicate(
            target_output_stream_index=111,
            input_stream_values={111: ["6"]})
        spec = interface.get_current_spec()
    result = {"label": label,
              "order": [TEXTS[u] for u in order],
              "delivered_o111": delivered,
              "step_o111_at_i111_5": step,
              "step_o111_at_i111_6": step_other,
              "engine_spec_chars": len(spec),
              "engine_spec_sha": _sha(spec)}
    _log(f"ENGINE {result}")
    return result


@pytest.fixture(scope="module")
def base(tmp_path_factory):
    return str(tmp_path_factory.mktemp("b02-verdict"))


def test_01_engine_text_holds_activation_rebuild(base):
    # --- isolated engine: fold reading vs engine step outputs ---
    e_a = _engine_order([A], "live-order-A")
    e_ab = _engine_order([A, B], "live-order-A-B")
    e_aba = _engine_order([A, B, A], "live-order-A-B-A")
    e_reinit = _engine_order([A, B], "reinitialized-stored-units-A-B")
    _log(f"ENGINE-SUMMARY step o111 at i111=5: [A]={e_a['step_o111_at_i111_5']} "
         f"[A,B]={e_ab['step_o111_at_i111_5']} "
         f"[A,B,A]={e_aba['step_o111_at_i111_5']} "
         f"reinit[A,B]={e_reinit['step_o111_at_i111_5']}; "
         f"engine spec chars [A]={e_a['engine_spec_chars']} "
         f"[A,B]={e_ab['engine_spec_chars']} "
         f"[A,B,A]={e_aba['engine_spec_chars']}")

    # --- live node A, B, A ---
    a = _boot(base, "A")
    try:
        _mine_one(a, "carol", A)
        snap1 = _snap(a, "h1-A")
        _mine_one(a, "dana", B)
        snap2 = _snap(a, "h2-B")
        _mine_one(a, "erin", A)
        snap3 = _snap(a, "h3-A-again")
        balances = a.balances()
        _log(f"LIVE balances={balances}")
        assert balances == {"carol": GEN - FEE, "alice": GEN,
                            "bob": GEN, "dana": GEN - FEE,
                            "erin": GEN - FEE, "minerA": 3 * FEE}
        _log(f"LIVE text growth h1={snap1['chars']} h2={snap2['chars']} "
             f"h3={snap3['chars']} sha h1={snap1['sha']} "
             f"h2={snap2['sha']} h3={snap3['sha']}")
    finally:
        a.stop()

    # --- restart on own tree: evaluator re-initialized ---
    a.start()
    try:
        assert a.wait_ready(timeout=420), a.log_tail()
        snap_r = _snap(a, "after-restart")
        _log(f"RESTART height={a.height()} sha={snap_r['sha']} "
             f"pre_restart_sha={snap3['sha']} balances={a.balances()}")
        assert a.height() == 3
        assert a.balances() == balances
    finally:
        a.stop()

    # --- rebuild: poll the view while the journal is discarded ---
    tree = os.path.join(base, "nodeRebuild")
    shutil.copytree(a.tree, tree)
    for junk in ("node.log", "e2e-control"):
        path = os.path.join(tree, junk)
        if os.path.isdir(path):
            shutil.rmtree(path)
        elif os.path.exists(path):
            os.remove(path)
    node = H.LiveNode("Rebuild", tree, "minerA", H._bindings_dir())
    node.start(TAU_REBUILD_JOURNAL="discard")
    classes = []
    try:
        deadline = time.time() + 420
        ready = False
        while time.time() < deadline:
            if not node.alive():
                classes.append("process-exited")
                break
            try:
                res = node.rpc("gettaustate", timeout=5)
                state = (res.get("data") or {}).get("rules_state")
                if res.get("status") != "ok":
                    cls = f"error/{(res.get('error') or {}).get('code')}"
                elif not state:
                    cls = "ok-empty-state"
                elif _sha(state) == snap3["sha"]:
                    cls = "ok-tip-sha"
                else:
                    cls = f"ok-other-sha/{_sha(state)}"
                if cls.startswith("ok-"):
                    ready = True
            except Exception as exc:
                cls = f"unreachable/{type(exc).__name__}"
            if not classes or classes[-1] != cls:
                classes.append(cls)
            if ready and node.rpc("gettimestamp").get("status") == "ok":
                break
            time.sleep(0.2)
        counts = {}
        _log(f"REBUILD answer classes in order={classes}")
        if node.alive():
            snap_b = _snap(node, "after-rebuild")
            _log(f"REBUILD final height={node.height()} "
                 f"sha={snap_b['sha']} tip_sha={snap3['sha']} "
                 f"balances={node.balances()}")
            assert node.height() == 3
            assert node.balances() == balances
        else:
            _log(f"REBUILD node exited; log_tail={node.log_tail(15)!r}")
    finally:
        node.stop()
