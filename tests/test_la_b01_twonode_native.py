"""Lane A — B01 two-node live composition trace, DEEPER than the L2 lane.

Fresh test, written for Lane A (7 Dec 2026, Ikhsan: "buat jaraknya melebar
sejauh mungkin"). It does NOT copy any rival test body (forkproven /
nikifers85 / TheDarkLightX / clHODL). It reuses OUR OWN team's L2 harness
(tests/test_l2_b01_live_composition_native.py, branch l2-b01-live-eb292,
commit c632040) and the repo's own primitives, read firsthand on main
eb29225258bf, and extends it in six measured directions:

1. Node B is a SECOND INSTANCE of the same validator (minerA), the repo's
   own e2e pattern (also used by our B-B02 lane) — so B can PROPOSE blocks,
   not only follow. Relay runs in BOTH directions (A->B and B->A).
2. The journal (tau_journal_v1) is read on BOTH nodes and the step rows are
   compared across nodes (count, input keys, outcome, result_fp) — L2 read
   the journal only from A.
3. Control install: a SMALL rule from the repo's own budget fixtures,
   `always ( o12[t]:bv[24] = i1[t]:bv[24] ).` (tests/test_shared_rule_budget.py
   rule(0); independently recounted with the node's own counter:
   shared_rule_shape -> nodes=3, depth=2, comparisons=1, unit_bytes=40,
   max_width=24; counts toward the shared budget). If the install path is
   healthy, this rule is ADMITTED live (3 <= 32 nodes) and leaves exactly
   one REVISION row on A AND on B, with rules_state changing identically on
   both — proving the S/A rejections are about the budget, not a broken
   install path. (Variant-analysis of the same RULE_BUDGET root cause:
   S 70 / A 72 / C 347 / C-min 105 refused, small rule 3 accepted.)
4. Install attempts of Text S then Text A are re-measured (L2: RULE_BUDGET
   70 / 72 vs 32) and the 0-REVISION fact is now checked on BOTH nodes.
5. FULL cold restart: BOTH processes are stopped (no node running at all),
   then B is started first, then A. Head, height, balances and rules_state
   must be identical afterwards. L2 restarted B then A one at a time with
   the other node still running; no transfer followed.
6. Continuation AFTER the cold restart, MINED BY B and relayed B->A:
   Bob -> Dana 250 lands whole on both nodes, with final balances for all
   four accounts verified equal on A and B.

What is measured (pre-registered in
tau-bounty/JARAK-A-TWONODE-B01-2026-12-07.md §1 BEFORE running):

1. Boot: two live nodes READY (RPC ok), both minerA instances.
2. Arrival BEFORE any install: Carol -> Alice 1,000 mined on A, relayed to
   B; lands whole (+1,000 exactly) on A and on B; journal step rows on A
   AND B contain NO i200 / i202 input keys.
3. Install Text S, then Text A, each as a rule tx (op 0) from Carol.
   Expected (L2 measured twice at this pin): refused live with RULE_BUDGET
   ("rule has 70 nodes; the limit is 32 per rule" / 72 nodes). The test
   asserts the refusal code + node count and 0 REVISION rows on A and B.
4. Control rule install (see 3 above): admitted, 1 REVISION row on A and B,
   rules_state always 4 -> 5, same new sha on both nodes.
5. Arrival AFTER installs: Carol -> Alice 600 lands whole (+600 exactly) on
   A and on B; step rows on both nodes again contain no i200/i202.
6. Full cold restart (both down, B first, then A): head hash, height,
   balances, rules_state identical.
7. Continuation mined by B: Bob -> Dana 250 submitted to B, mined on B,
   relayed B->A; lands whole on both; final balances equal on A and B.

What is NOT claimed: settlement (hold / royalty / draw / refund) on a live
node. There is no production code path that feeds payment-band inputs or
consumes o200+ outputs (no payment worker, §5 of the B01 design — design
first, implementation after maintainer approval). A whole landing is the
honest live result; a split would be a new finding, reported as such.

Skip gate: native tau module must be importable (same gate as the other
*_native.py files). In the mock job this file SKIPs. Locally without a
built tau-lang it SKIPs. The deciding run is the fork CI native job.
"""

import hashlib
import json
import os
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import time

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

from bls_keys import pubkey_hex, sign_payload  # noqa: E402
from la_b01_texts import TEXT_A, TEXT_S  # noqa: E402

# Pinned identity of our own design texts (sha256 of the exact strings in
# tests/la_b01_texts.py, byte-identical copies of tests/l2_b01_texts.py).
TEXT_S_SHA256 = "8e640ae8d2e75ced"
TEXT_A_SHA256 = "602487e4511e21b2"

# Small control rule: the repo's own budget fixture
# (tests/test_shared_rule_budget.py rule(0)). Recounted offline with the
# node's own counter: nodes=3, depth=2, comparisons=1, unit_bytes=40,
# max_width=24 — inside every per-rule limit (32 nodes / 8 depth /
# 1024 bytes / width 384).
CONTROL_RULE = "always ( o12[t]:bv[24] = i1[t]:bv[24] )."

NETWORK_ID = "tau-la-b01"
BASE_FEE = 10
GENESIS_BALANCE = 100000
ARRIVAL_1 = 1000  # §8 step 1: Carol -> Alice 1,000 (Text S send)
ARRIVAL_2 = 600   # §8 step 2: Carol -> Alice 600 (Text A arrival)
CONTINUATION = 250  # Bob -> Dana 250, mined by B after the cold restart

# Small distinct BLS secret keys for this lane only. Both nodes mine as
# minerA (the repo's own e2e pattern: B is a second instance of the same
# validator key, which is what lets B propose a block at all).
SK_MINER_A = 0x1A01A
SK_CAROL = 0xCA411
SK_ALICE = 0xA11C1
SK_BOB = 0xB0B1
SK_DANA = 0xDA91

KEYS = {
    "minerA": SK_MINER_A,
    "carol": SK_CAROL,
    "alice": SK_ALICE,
    "bob": SK_BOB,
    "dana": SK_DANA,
}
PUB = {name: pubkey_hex(sk) for name, sk in KEYS.items()}
ACCOUNTS = ("carol", "alice", "bob", "dana")


def _bindings_dir():
    """Sibling tau-lang native bindings dir, or None (=> SKIP)."""
    candidates = (
        "build-Release/bindings/python/nanobind",
        "build/release/bindings/python/nanobind",
        "build/bindings/python/nanobind",
    )
    for rel in candidates:
        path = os.path.join(os.path.dirname(REPO), "tau-lang", rel)
        if os.path.isdir(path):
            return path
    return None


def _native_available():
    if _bindings_dir() is None:
        return False
    try:
        import tau_native

        tau_native.load_tau_module()
        return True
    except Exception:
        return False


pytestmark = pytest.mark.skipif(
    not _native_available(), reason="native tau module not built")


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _log(msg):
    print(f"LA-B01 {msg}", flush=True)


def _export_tree(src, dst):
    """Copy the working tree (tracked files) to a per-node tree."""
    shutil.copytree(
        src, dst,
        ignore=shutil.ignore_patterns(
            ".git", "__pycache__", "data", "logs", "*.egg-info",
            "*.pyc", ".venv", "node_modules"),
    )


def _make_genesis(tree):
    """Genesis with minerA as sole validator + funded Carol/Alice/Bob/Dana."""
    cmd = [sys.executable, "scripts/gen_genesis.py",
           "--base-fee", str(BASE_FEE),
           "--network-id", NETWORK_ID,
           "--validator-privkey", format(SK_MINER_A, "064x"),
           "--out", "data/genesis.json"]
    for name in ACCOUNTS:
        cmd += ["--account", f"{PUB[name]}:{GENESIS_BALANCE}"]
    os.makedirs(os.path.join(tree, "data"), exist_ok=True)
    env = dict(os.environ)
    env["PYTHONPATH"] = tree + os.pathsep + env.get("PYTHONPATH", "")
    subprocess.run(cmd, cwd=tree, env=env, check=True, capture_output=True)


class LiveNode:
    """One production server process (e2e_authority_node.py entry)."""

    def __init__(self, name, tree, miner, bindings, bootstrap=()):
        self.name = name
        self.tree = tree
        self.miner = miner
        self.bindings = bindings
        self.bootstrap = list(bootstrap)
        self.rpc_port = _free_port()
        self.p2p_port = _free_port()
        self.control = os.path.join(tree, "e2e-control")
        os.makedirs(self.control, exist_ok=True)
        self.log_path = os.path.join(tree, "node.log")
        self.proc = None
        self._rid = 0

    def env(self):
        env = dict(os.environ)
        env.update({
            "TAU_ENV": "production",
            "TAU_FORCE_TEST": "0",
            "TAU_MINER_PRIVKEY": format(KEYS[self.miner], "064x"),
            "TAU_MINER_PUBKEY": PUB[self.miner],
            "TAU_MINING_ENABLED": "false",
            "TAU_NETWORK_ID": NETWORK_ID,
            "TAU_NETWORK_LISTEN": f"/ip4/127.0.0.1/tcp/{self.p2p_port}",
            "TAU_BOOTSTRAP_PEERS": json.dumps(self.bootstrap),
            "TAU_DHT_BOOTSTRAP": "[]",
            "TAU_PORT": str(self.rpc_port),
            "TAU_DB_PATH": os.path.join(self.tree, "data", "node.db"),
            "TAU_LOG_LEVEL": "INFO",
            "TAU_E2E_CONTROL": self.control,
            "PYTHONPATH": self.bindings + os.pathsep + self.tree,
            "PYTHONUNBUFFERED": "1",
        })
        env.pop("TAU_REBUILD_JOURNAL", None)
        return env

    def start(self, **extra_env):
        self._log = open(self.log_path, "a")
        self._log.write(
            f"\n===== LA start {time.strftime('%H:%M:%S')} "
            f"extra={extra_env} =====\n")
        self._log.flush()
        env = self.env()
        env.update(extra_env)
        self.proc = subprocess.Popen(
            [sys.executable, "scripts/e2e_authority_node.py"],
            cwd=self.tree, env=env,
            stdout=self._log, stderr=subprocess.STDOUT,
            start_new_session=True)
        return self

    def stop(self, timeout=30):
        if self.proc is None:
            return None
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                os.killpg(self.proc.pid, signal.SIGKILL)
                self.proc.wait(timeout=10)
        code = self.proc.returncode
        self.proc = None
        self._log.close()
        return code

    def alive(self):
        return self.proc is not None and self.proc.poll() is None

    def log(self):
        try:
            return open(self.log_path, errors="replace").read()
        except FileNotFoundError:
            return ""

    def log_tail(self, lines=60):
        return "\n".join(self.log().splitlines()[-lines:])

    def peer_id(self):
        for line in reversed(self.log().splitlines()):
            if "Network identity ready peer_id=" in line:
                return line.split("peer_id=")[1].split()[0]
        return None

    def wait_ready(self, timeout=420):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if not self.alive():
                return False
            try:
                if self.rpc("gettimestamp", timeout=5).get("status") == "ok":
                    return True
            except Exception:
                pass
            time.sleep(1.0)
        return False

    def rpc(self, cmd, timeout=180):
        s = socket.create_connection(("127.0.0.1", self.rpc_port), timeout=timeout)
        try:
            s.sendall((cmd + "\r\n").encode())
            s.shutdown(socket.SHUT_WR)
            chunks = []
            while True:
                b = s.recv(65536)
                if not b:
                    break
                chunks.append(b)
            return json.loads(b"".join(chunks).decode(errors="replace").strip())
        finally:
            s.close()

    def probe(self, name, timeout=120, **args):
        self._rid += 1
        rid = f"{int(time.time() * 1000)}-{self._rid}"
        tmp = os.path.join(self.control, f".cmd-{rid}")
        with open(tmp, "w") as fh:
            json.dump({"probe": name, "args": args}, fh)
        os.replace(tmp, os.path.join(self.control, f"cmd-{rid}.json"))
        res = os.path.join(self.control, f"res-{rid}.json")
        deadline = time.time() + timeout
        while time.time() < deadline:
            if os.path.exists(res):
                with open(res) as fh:
                    out = json.load(fh)
                os.remove(res)
                if not out.get("ok"):
                    raise RuntimeError(out.get("trace") or out.get("error"))
                return out["result"]
            time.sleep(0.2)
        raise TimeoutError(f"probe {name} on {self.name} timed out")

    def db(self):
        path = os.path.join(self.tree, "data", "node.db")
        return sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=10)

    def head(self):
        with self.db() as c:
            row = c.execute(
                "SELECT value FROM chain_state WHERE key = "
                "'canonical_head_hash'").fetchone()
            data = c.execute(
                "SELECT block_data FROM blocks WHERE block_hash = ?",
                (row[0],)).fetchone() if row else None
        return json.loads(data[0]) if data else {"block_hash": None, "header": {}}

    def height(self):
        return int(self.head()["header"]["block_number"])

    def journal(self):
        with self.db() as c:
            return c.execute(
                "SELECT seq, kind, rule_text, inputs, target, outcome, "
                "result_fp, link FROM tau_journal_v1 ORDER BY seq").fetchall()

    def balance(self, who):
        return int(self.rpc(f"getbalance {PUB[who]}")["data"]["balance"])

    def sequence(self, who):
        data = self.rpc(f"getsequence {PUB[who]}")["data"]
        return int(data["sequence_number"])

    def rules_state(self):
        return self.rpc("gettaustate")["data"]["rules_state"]

    def mine(self, attempts=30):
        for _ in range(attempts):
            res = self.rpc("createblock")
            if res.get("status") == "ok":
                return res["data"]
            code = (res.get("error") or {}).get("code")
            if code != "MINING_BUSY":
                return res
            time.sleep(1.0)
        return res


def _canonical_chain(node):
    """Canonical blocks, genesis excluded, oldest first (read from DB)."""
    with node.db() as c:
        row = c.execute(
            "SELECT value FROM chain_state WHERE key = "
            "'canonical_head_hash'").fetchone()
        blocks = {h: json.loads(d) for h, d in c.execute(
            "SELECT block_hash, block_data FROM blocks").fetchall()}
    chain, cur = [], row[0] if row else None
    while cur in blocks and int(blocks[cur]["header"]["block_number"]) > 0:
        chain.append(blocks[cur])
        cur = blocks[cur]["header"]["previous_hash"]
    return list(reversed(chain))


def _relay(src, dst):
    """Deliver src's blocks dst lacks, via dst's own network ingestion probe."""
    have = {b["block_hash"] for b in _canonical_chain(dst)}
    missing = [b for b in _canonical_chain(src) if b["block_hash"] not in have]
    if not missing:
        return {"ingested": 0, "seconds": 0.0}
    return dst.probe("ingest", blocks=missing, peer=f"la-relay-{src.name}",
                     timeout=600)


def _send(node, who, ops, fee_limit="5000"):
    """Sign + submit one user_tx; returns the raw sendtx verdict."""
    seq = node.sequence(who)
    payload = {
        "tx_type": "user_tx",
        "sender_pubkey": PUB[who],
        "sequence_number": seq,
        "expiration_time": int(time.time()) + 3600,
        "expire_at_height": node.height() + 1000,
        "fee_limit": fee_limit,
        "operations": ops,
    }
    sign_payload(payload, KEYS[who])
    return node.rpc("sendtx '" + json.dumps(payload, separators=(",", ":")) + "'")


def _send_transfer(node, who, to, amount):
    return _send(node, who, {"1": [[PUB[who], PUB[to], str(amount)]]})


def _send_rule(node, who, rule_text):
    assert "'" not in rule_text, "rule text must not break the RPC quoting"
    return _send(node, who, {"0": rule_text})


def _mine_if_pending(node):
    """Mine one block if the mempool is non-empty.

    Returns (mined_dict_or_None, status_str). A live node refuses to
    produce an empty block (MEMPOOL_EMPTY) -- that is node behaviour, not
    a failure, so callers that expect an empty mine must handle it.
    """
    res = node.mine()
    if isinstance(res, dict) and res.get("block_hash"):
        return res, "mined"
    code = (res.get("error") or {}).get("code") if isinstance(res, dict) else None
    if code == "MEMPOOL_EMPTY":
        return None, "MEMPOOL_EMPTY"
    return res, f"UNEXPECTED:{res}"


def _mine_and_relay(miner, other, what):
    """Mine one block on `miner` and relay it to `other` (either direction).

    Returns (mine_res, relay_res). Both nodes must agree on head + height
    afterwards.
    """
    mined = miner.mine()
    assert mined.get("block_hash"), f"mine failed during {what}: {mined}"
    relayed = _relay(miner, other)
    assert miner.head()["block_hash"] == other.head()["block_hash"], (
        f"head mismatch after {what}: {miner.name}="
        f"{miner.head()['block_hash']} {other.name}="
        f"{other.head()['block_hash']}")
    assert miner.height() == other.height(), (
        f"height mismatch after {what}: {miner.name}={miner.height()} "
        f"{other.name}={other.height()}")
    return mined, relayed


def _step_rows(node, seq_after):
    """Step rows committed after journal seq `seq_after`, as dicts."""
    rows = []
    for r in node.journal():
        if r[0] > seq_after and r[1] == "step":
            try:
                keys = sorted(json.loads(r[3] or "{}").keys())
            except Exception:
                keys = []
            rows.append({"seq": r[0], "keys": keys, "outcome": r[5],
                         "result_fp": r[6], "link": r[7]})
    return rows


def _step_input_keys(node, seq_after):
    """(n_step_rows, sorted input-key set, has_i200, has_i202)."""
    rows = _step_rows(node, seq_after)
    keys = set()
    for r in rows:
        keys.update(r["keys"])
    return len(rows), sorted(keys), ("i200" in keys), ("i202" in keys)


def _compare_step_rows(a_rows, b_rows, what):
    """Cross-node journal agreement for one transfer's step rows."""
    _log(f"{what} journal A step_rows={len(a_rows)} "
         f"B step_rows={len(b_rows)}")
    assert len(a_rows) == len(b_rows), (
        f"{what}: step-row count differs across live nodes: "
        f"A={len(a_rows)} B={len(b_rows)}")
    for ra, rb in zip(a_rows, b_rows):
        assert ra["keys"] == rb["keys"], (
            f"{what}: step input keys differ across nodes: "
            f"A={ra['keys']} B={rb['keys']}")
        assert ra["outcome"] == rb["outcome"], (
            f"{what}: step outcome differs across nodes: "
            f"A={ra['outcome']} B={rb['outcome']}")
        assert ra["result_fp"] == rb["result_fp"], (
            f"{what}: step result_fp differs across nodes: "
            f"A={ra['result_fp']} B={rb['result_fp']}")
    _log(f"{what} journal AGREE keys={a_rows[0]['keys'] if a_rows else []} "
         f"result_fp={[r['result_fp'] for r in a_rows]}")


def _rules_digest(node):
    state = node.rules_state()
    return {
        "always_count": state.count("always"),
        "sha256": hashlib.sha256(state.encode()).hexdigest()[:16],
        "has_text_s": TEXT_S[:80] in state,
        "has_text_a": TEXT_A[:80] in state,
        "has_control": CONTROL_RULE in state,
        "chars": len(state),
    }


def _revision_rows(node, seq_after, rule_text):
    # NOTE (Lane A, found 7 Des 2026): the stored journal kind is lowercase
    # 'revision', not 'REVISION'. Filtering on 'REVISION' matches nothing and
    # makes a "0 rows" assertion vacuous -- the L2 lane's check had exactly
    # this bug (its substance still held: no S/A text row exists in the
    # journal, verified from a full journal dump in local run 2). Match the
    # stored kind so the assertions below are real.
    return [r for r in node.journal()
            if r[0] > seq_after and r[1] == "revision" and r[2] == rule_text]


@pytest.fixture(scope="module")
def two_nodes(tmp_path_factory):
    """Boot two live production servers (A and B, both minerA instances)."""
    assert hashlib.sha256(TEXT_S.encode()).hexdigest()[:16] == TEXT_S_SHA256
    assert hashlib.sha256(TEXT_A.encode()).hexdigest()[:16] == TEXT_A_SHA256
    bindings = _bindings_dir()
    assert bindings is not None
    base = tmp_path_factory.mktemp("la-b01")
    tree_a = str(base / "nodeA")
    tree_b = str(base / "nodeB")
    _export_tree(REPO, tree_a)
    _export_tree(REPO, tree_b)
    _make_genesis(tree_a)
    os.makedirs(os.path.join(tree_b, "data"), exist_ok=True)
    shutil.copy2(os.path.join(tree_a, "data", "genesis.json"),
                 os.path.join(tree_b, "data", "genesis.json"))
    a = LiveNode("A", tree_a, "minerA", bindings)
    b = LiveNode("B", tree_b, "minerA", bindings)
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
    _log(f"BOOT A ready in {boot_a}s peer={a.peer_id()} rpc={a.rpc_port} "
         f"p2p={a.p2p_port}")
    _log(f"BOOT B ready in {boot_b}s peer={b.peer_id()} rpc={b.rpc_port} "
         f"p2p={b.p2p_port}")
    _log(f"BOOT heights A={a.height()} B={b.height()} "
         f"genesis_balances carol={a.balance('carol')} "
         f"alice={a.balance('alice')}")
    ctx = {"a": a, "b": b, "boot_a": boot_a, "boot_b": boot_b}
    yield ctx
    for node in (b, a):
        try:
            node.stop()
        except Exception:
            pass


def test_01_la_b01_live_boot_arrival_and_install_refusals(two_nodes):
    """Arrival 1,000 whole on both nodes; S/A install refused RULE_BUDGET."""
    a, b = two_nodes["a"], two_nodes["b"]
    _log(f"START heights A={a.height()} B={b.height()} "
         f"head={str(a.head()['block_hash'])[:16]}")
    carol_before = a.balance("carol")
    alice_before = a.balance("alice")
    assert a.balance("carol") == b.balance("carol")
    assert a.balance("alice") == b.balance("alice")
    seq_a_before = max(r[0] for r in a.journal())
    seq_b_before = max(r[0] for r in b.journal())
    res = _send_transfer(a, "carol", "alice", ARRIVAL_1)
    assert res.get("status") == "ok", f"arrival sendtx rejected: {res}"
    tx_hash = (res.get("data") or {}).get("tx_hash")
    _log(f"ARRIVAL1 sendtx ok tx={str(tx_hash)[:16]} seq_carol={a.sequence('carol')}")
    _mine_and_relay(a, b, "arrival 1000")
    alice_delta_a = a.balance("alice") - alice_before
    alice_delta_b = b.balance("alice") - alice_before
    carol_delta_a = a.balance("carol") - carol_before
    fee_paid = -(carol_delta_a + ARRIVAL_1)
    _log(f"ARRIVAL1 settled A alice_delta={alice_delta_a} "
         f"B alice_delta={alice_delta_b} carol_delta={carol_delta_a} "
         f"fee={fee_paid} height={a.height()}")
    # The live composition fact #1: the arrival lands WHOLE on both nodes.
    assert alice_delta_a == ARRIVAL_1, (
        f"Alice gained {alice_delta_a}, not {ARRIVAL_1} -- a live split "
        f"would be a new finding, not this assertion passing")
    assert alice_delta_b == ARRIVAL_1
    assert fee_paid >= 0
    # The live composition fact #2: no payment-band input was ever fed,
    # on EITHER node's journal (new vs L2: cross-node journal agreement).
    rows_a = _step_rows(a, seq_a_before)
    rows_b = _step_rows(b, seq_b_before)
    _compare_step_rows(rows_a, rows_b, "ARRIVAL1")
    assert len(rows_a) >= 1, "no step rows for the live transfer in the journal"
    keys = rows_a[0]["keys"]
    assert "i200" not in keys and "i202" not in keys, (
        f"live transfer fed payment-band inputs: keys={keys}")
    rules = _rules_digest(a)
    _log(f"ARRIVAL1 rules_state A always={rules['always_count']} "
         f"sha={rules['sha256']} chars={rules['chars']}")
    assert rules["always_count"] >= 1
    # Install Text S then Text A; the verdicts are RECORDED as measured.
    # L2 measured both refused live with RULE_BUDGET at this pin (local +
    # CI run 47590612054); this lane re-measures and asserts the same
    # refusal code + node count on the live nodes.
    for label, text, nodes in (("S", TEXT_S, 70), ("A", TEXT_A, 72)):
        seq_a = max(r[0] for r in a.journal())
        seq_b = max(r[0] for r in b.journal())
        res = _send_rule(a, "carol", text)
        verdict = res.get("status")
        detail = str(res if verdict != "ok" else (res.get("data") or {}))
        _log(f"INSTALL-{label} sendtx status={verdict} detail={detail[:300]}")
        assert verdict != "ok", (
            f"rule {label} was ADMITTED live -- the L2 RULE_BUDGET "
            f"measurement did not reproduce; detail={detail[:300]}")
        assert "RULE_BUDGET" in detail, (
            f"rule {label} refused without RULE_BUDGET: {detail[:300]}")
        assert f"{nodes} nodes" in detail, (
            f"rule {label} refusal does not name {nodes} nodes: "
            f"{detail[:300]}")
        _, status = _mine_if_pending(a)
        _log(f"INSTALL-{label} no block (rejected at admission): "
             f"mine_status={status}")
        assert status == "MEMPOOL_EMPTY", (
            f"rejected rule {label} left something mineable: {status}")
        rev_a = _revision_rows(a, seq_a, text)
        rev_b = _revision_rows(b, seq_b, text)
        rules_a = _rules_digest(a)
        rules_b = _rules_digest(b)
        _log(f"INSTALL-{label} mined height={a.height()} "
             f"revision_rows A={len(rev_a)} B={len(rev_b)} "
             f"rules A always={rules_a['always_count']} sha={rules_a['sha256']} "
             f"| B always={rules_b['always_count']} sha={rules_b['sha256']}")
        assert len(rev_a) == 0 and len(rev_b) == 0, (
            f"rejected rule {label} left REVISION rows: "
            f"A={len(rev_a)} B={len(rev_b)}")
        assert rules_a["sha256"] == rules_b["sha256"], (
            "rules_state diverged between live nodes after install attempt")


def test_02_la_b01_live_control_rule_install_and_arrival(two_nodes):
    """Small repo-fixture rule installs live; arrival 600 lands whole after."""
    a, b = two_nodes["a"], two_nodes["b"]
    rules_before = _rules_digest(a)
    assert rules_before["always_count"] == 4, (
        f"genesis rules_state changed before the control install: {rules_before}")
    carol_before_rule = a.balance("carol")
    seq_a = max(r[0] for r in a.journal())
    seq_b = max(r[0] for r in b.journal())
    res = _send_rule(a, "carol", CONTROL_RULE)
    verdict = res.get("status")
    detail = str(res if verdict != "ok" else (res.get("data") or {}))
    _log(f"CONTROL sendtx status={verdict} detail={detail[:300]}")
    # The control verdict is RECORDED as measured: the rule fits every
    # per-rule limit (3 nodes / depth 2 / 40 bytes / width 24 vs 32 / 8 /
    # 1024 / 384), so admission is expected to accept it. If it were
    # refused for another reason, that refusal itself would be the finding
    # and the assertions below would need rewriting -- not silent passing.
    assert verdict == "ok", (
        f"control rule (3 nodes, inside every limit) refused live: {detail[:300]}")
    tx_hash = (res.get("data") or {}).get("tx_hash")
    _log(f"CONTROL sendtx ok tx={str(tx_hash)[:16]}")
    _mine_and_relay(a, b, "control rule install")
    rule_fee = carol_before_rule - a.balance("carol")
    rev_a = _revision_rows(a, seq_a, CONTROL_RULE)
    rev_b = _revision_rows(b, seq_b, CONTROL_RULE)
    rules_a = _rules_digest(a)
    rules_b = _rules_digest(b)
    _log(f"CONTROL mined height={a.height()} rule_fee_carol={rule_fee} "
         f"revision_rows A={len(rev_a)} B={len(rev_b)} "
         f"rules A always={rules_a['always_count']} sha={rules_a['sha256']} "
         f"has_control={rules_a['has_control']} "
         f"| B always={rules_b['always_count']} sha={rules_b['sha256']} "
         f"has_control={rules_b['has_control']}")
    assert len(rev_a) == 1, (
        f"accepted control rule left {len(rev_a)} REVISION rows on A, expected 1")
    assert len(rev_b) == 1, (
        f"accepted control rule left {len(rev_b)} REVISION rows on B, expected 1")
    assert rules_a["always_count"] == 5 and rules_b["always_count"] == 5, (
        f"rules_state did not gain the control rule: A={rules_a} B={rules_b}")
    assert rules_a["sha256"] == rules_b["sha256"], (
        "rules_state diverged between live nodes after control install")
    assert rules_a["sha256"] != rules_before["sha256"], (
        "rules_state sha did not change after the control install")
    assert rules_a["has_control"] and rules_b["has_control"]
    # Arrival AFTER installs: Carol -> Alice 600 (the §8 Text-A arrival).
    carol_before = a.balance("carol")
    alice_before = a.balance("alice")
    seq_a2 = max(r[0] for r in a.journal())
    seq_b2 = max(r[0] for r in b.journal())
    res = _send_transfer(a, "carol", "alice", ARRIVAL_2)
    assert res.get("status") == "ok", (
        f"arrival sendtx rejected AFTER installs: {res}")
    _mine_and_relay(a, b, "arrival 600 after installs")
    alice_delta_a = a.balance("alice") - alice_before
    alice_delta_b = b.balance("alice") - alice_before
    fee_paid = -((a.balance("carol") - carol_before) + ARRIVAL_2)
    _log(f"ARRIVAL2 settled A alice_delta={alice_delta_a} "
         f"B alice_delta={alice_delta_b} fee={fee_paid} height={a.height()}")
    assert alice_delta_a == ARRIVAL_2, (
        f"Alice gained {alice_delta_a} after installs, not {ARRIVAL_2}")
    assert alice_delta_b == ARRIVAL_2
    assert fee_paid >= 0
    rows_a = _step_rows(a, seq_a2)
    rows_b = _step_rows(b, seq_b2)
    _compare_step_rows(rows_a, rows_b, "ARRIVAL2")
    assert len(rows_a) >= 1
    keys = rows_a[0]["keys"]
    assert "i200" not in keys and "i202" not in keys, (
        f"live transfer fed payment-band inputs after installs: keys={keys}")


def test_03_la_b01_live_full_cold_restart_and_b_mined_continuation(two_nodes):
    """Both nodes down, B first then A; continuation Bob->Dana 250 mined by B."""
    a, b = two_nodes["a"], two_nodes["b"]
    head_before = a.head()["block_hash"]
    height_before = a.height()
    bal_before = {w: a.balance(w) for w in ACCOUNTS}
    bal_before["minerA"] = a.balance("minerA")
    rules_before = _rules_digest(a)
    _log(f"COLD-RESTART before head={head_before[:16]} height={height_before} "
         f"rules sha={rules_before['sha256']} always={rules_before['always_count']} "
         f"balances={bal_before}")
    # FULL cold restart: both processes down at the same time (L2 restarted
    # one node at a time with the other still running).
    b.stop()
    a.stop()
    assert not a.alive() and not b.alive(), "a node survived the full stop"
    _log("COLD-RESTART both nodes down (no node running)")
    t0 = time.time()
    b.start()
    assert b.wait_ready(timeout=420), "node B never READY after cold restart\n" + b.log_tail()
    boot_b2 = round(time.time() - t0, 1)
    assert b.head()["block_hash"] == head_before, (
        f"B head moved across cold restart: {b.head()['block_hash'][:16]} vs "
        f"{head_before[:16]}")
    assert b.height() == height_before
    for w, bal in bal_before.items():
        assert b.balance(w) == bal, f"B {w} balance changed across cold restart"
    _log(f"COLD-RESTART B ready in {boot_b2}s head={b.head()['block_hash'][:16]} "
         f"height={b.height()} balances_match=True")
    t0 = time.time()
    a.start()
    assert a.wait_ready(timeout=420), "node A never READY after cold restart\n" + a.log_tail()
    boot_a2 = round(time.time() - t0, 1)
    assert a.head()["block_hash"] == head_before
    assert a.height() == height_before
    rules_after = _rules_digest(a)
    rules_b = _rules_digest(b)
    _log(f"COLD-RESTART A ready in {boot_a2}s head={a.head()['block_hash'][:16]} "
         f"height={a.height()} rules sha={rules_after['sha256']} "
         f"always={rules_after['always_count']} B sha={rules_b['sha256']}")
    assert rules_after["sha256"] == rules_before["sha256"], (
        "rules_state changed across cold restart")
    assert rules_b["sha256"] == rules_after["sha256"]
    for w, bal in bal_before.items():
        assert a.balance(w) == bal, f"A {w} balance changed across cold restart"
    # Continuation AFTER the cold restart, mined by B (the second minerA
    # instance), relayed B -> A. New vs L2: no transfer followed L2's
    # restart, and L2's B could not mine at all.
    bob_before = b.balance("bob")
    dana_before = b.balance("dana")
    seq_a = max(r[0] for r in a.journal())
    seq_b = max(r[0] for r in b.journal())
    res = _send_transfer(b, "bob", "dana", CONTINUATION)
    assert res.get("status") == "ok", (
        f"continuation sendtx to B rejected after cold restart: {res}")
    tx_hash = (res.get("data") or {}).get("tx_hash")
    _log(f"CONTINUATION sendtx ok tx={str(tx_hash)[:16]} seq_bob={b.sequence('bob')}")
    _mine_and_relay(b, a, "continuation 250 mined by B")
    dana_delta_a = a.balance("dana") - dana_before
    dana_delta_b = b.balance("dana") - dana_before
    bob_delta_b = b.balance("bob") - bob_before
    fee_paid = -(bob_delta_b + CONTINUATION)
    _log(f"CONTINUATION settled B bob_delta={bob_delta_b} "
         f"A dana_delta={dana_delta_a} B dana_delta={dana_delta_b} "
         f"fee={fee_paid} height={b.height()} head={b.head()['block_hash'][:16]}")
    assert dana_delta_a == CONTINUATION, (
        f"Dana gained {dana_delta_a} on A, not {CONTINUATION}")
    assert dana_delta_b == CONTINUATION
    assert fee_paid >= 0
    rows_a = _step_rows(a, seq_a)
    rows_b = _step_rows(b, seq_b)
    _compare_step_rows(rows_a, rows_b, "CONTINUATION")
    assert len(rows_a) >= 1
    keys = rows_a[0]["keys"]
    assert "i200" not in keys and "i202" not in keys, (
        f"continuation transfer fed payment-band inputs: keys={keys}")
    final_a = {w: a.balance(w) for w in ACCOUNTS}
    final_b = {w: b.balance(w) for w in ACCOUNTS}
    final_a["minerA"] = a.balance("minerA")
    final_b["minerA"] = b.balance("minerA")
    _log(f"FINAL balances A={final_a} B={final_b} "
         f"head={a.head()['block_hash'][:16]} height={a.height()}")
    assert final_a == final_b, (
        f"final balances differ across live nodes: A={final_a} B={final_b}")
    assert a.head()["block_hash"] == b.head()["block_hash"]
