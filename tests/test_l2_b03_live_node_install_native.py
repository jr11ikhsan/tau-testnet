"""L2 — B03 live node install on two production server processes.

Fresh test, written for the perbaikan-juara lanjutan B-B03 lane (6 Dec 2026).
It does NOT copy any rival test body (forkproven / nikifers85 / TheDarkLightX
/ jimb000o). It uses only the repo's own primitives, read firsthand on main
eb29225258bf — the same harness as the L2 B01 lane
(tests/test_l2_b01_live_composition_native.py, branch l2-b01-live-eb292):

- scripts/e2e_authority.py Node pattern: two production servers
  (scripts/e2e_authority_node.py entry), each in its own exported tree with
  its own data/, database, identity, ports and logs; genesis made locally;
  wait_ready via RPC `gettimestamp`; mine via RPC `createblock`; submit via
  RPC `sendtx '<json>'`; relay via the `ingest` probe, because the libp2p
  transport between two local node processes does not complete a security
  handshake on this host (e2e_authority.py relay docstring).
- Rule-tx format from our own lane: user_tx with operations {"0": rule_text};
  transfer op {"1": [[from, to, amount]]}; BLS-signed with bls_keys.sign_payload.
- Arrival texts TEXT_C / TEXT_C_MIN from our own design
  (tests/revisi_b03_texts.py, byte-identical, sha256 pinned in the test).

What is measured (pre-registered in
perbaikan-juara-lanjutan-2026-12-06/work/b03-node-install.md §1 BEFORE running):

1. Boot: two live nodes READY (RPC ok), head advances with the first tx,
   follower follows the proposer via relay ingest. (The README
   `--test` mock path is measured separately in §3 of that file: it boots
   but can NEVER mine — mock o7 always 0 — so the live install below runs
   on real-engine production servers, the only path that moves a head.)
2. Arrival BEFORE any install: Carol -> Alice 1,000 lands whole (+1,000
   exactly) on A and on B; the journal step rows for that transfer contain
   NO i200 / i202 input keys (the live transfer input map,
   consensus/engine.py::_transfer_input_map, feeds only i1/i2/i3/i4/i5/i12/
   i16 + approval slots -- 0 hits for i200/i202 in the live apply path);
   the live shared-rule budget meter reads count=0, nodes=0 from the
   chain_state table.
3. Install: Text C, then Text C-min, each as a rule tx (op 0) from Carol.
   The admission verdict is PRE-REGISTERED from the node's own counter
   (consensus/admission.py::shared_rule_shape, engine pin 6ea436e8):
   C = 347 nodes / depth 15 / 3,194 bytes, C-min = 105 nodes / depth 11 /
   969 bytes, against limits rule_nodes 32 / rule_depth 8 / rule_bytes
   1,024 / total 80 — so BOTH are expected to be refused live with
   RULE_BUDGET ("rule has 347 nodes; the limit is 32 per rule." /
   "rule has 105 nodes; the limit is 32 per rule."). The test asserts the
   exact node counts in the rejection AND that the chain keeps moving
   afterwards. After each install attempt, gettaustate rules_state and the
   committed journal (REVISION rows) are recorded on A and B, and the
   budget meter must still read count=0, nodes=0.
4. Arrival AFTER install: Carol -> Alice 600 lands whole (+600 exactly) on
   A and B; its journal step rows again contain no i200/i202 keys.
5. Restart round-trip: B stops and restarts (same tree/DB), then A stops
   and restarts; head hash, balances, rules_state AND the budget meter are
   identical afterwards.

What is NOT claimed: recipient control (allow-list / floor / hold /
refuse) on a live node. There is no production code path that feeds
payment-band inputs (i200+) or consumes o200+ outputs — 0 hits for
o200/i200/o201/i201/o207/i207 and for "arrival" in consensus/,
chain_state.py, server.py and commands/, and no per-account rule-book /
slot-0 install entry point exists (the only per-account registry is the
o5 clause registry, which admits exactly one output, o5). A whole
landing after a refused install is the honest live result; a live hold
or a live refusal would be a new finding, reported as such.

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
from l2_b03_texts import TEXT_C, TEXT_C_MIN  # noqa: E402

# Pinned identity of our own design texts (sha256 of the exact strings in
# tests/revisi_b03_texts.py, branch l1-reverif-b03-eb29225).
TEXT_C_SHA256 = "2654683a66d2ac9e"
TEXT_C_MIN_SHA256 = "5cad82167ff11812"

# Pre-registered from the node's own counter (shared_rule_shape, §1.1).
# C: 347 nodes / depth 15 / 3,194 bytes; C-min: 105 nodes / depth 11 / 969 bytes.
# Limits: rule_nodes 32 / rule_depth 8 / rule_bytes 1024 / total_nodes 80.
TEXT_C_NODES = 347
TEXT_C_MIN_NODES = 105
RULE_NODES_LIMIT = 32

NETWORK_ID = "tau-b03-live"
BASE_FEE = 10
GENESIS_BALANCE = 100000
ARRIVAL_1 = 1000  # Carol -> Alice 1,000, before any install
ARRIVAL_2 = 600   # Carol -> Alice 600, after the install attempts

# Small distinct BLS secret keys for this lane only.
SK_MINER_A = 0xB03AA
SK_MINER_B = 0xB03BB
SK_CAROL = 0xCA401
SK_ALICE = 0xA11CE
SK_BOB = 0xB0B
SK_DANA = 0xDA9A

KEYS = {
    "minerA": SK_MINER_A,
    "minerB": SK_MINER_B,
    "carol": SK_CAROL,
    "alice": SK_ALICE,
    "bob": SK_BOB,
    "dana": SK_DANA,
}
PUB = {name: pubkey_hex(sk) for name, sk in KEYS.items()}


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
    print(f"L2-B03 {msg}", flush=True)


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
    for name in ("carol", "alice", "bob", "dana"):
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
            f"\n===== L2-B03 start {time.strftime('%H:%M:%S')} "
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

    def budget_meter(self):
        """Live shared-rule budget meter (count, nodes) from chain_state.

        Written by db.save_canonical_state_atomically on every committed
        block (chain_state.py:598-604, db.py:2670). (None, None) before the
        first committed block.
        """
        with self.db() as c:
            rows = dict(c.execute(
                "SELECT key, value FROM chain_state WHERE key IN "
                "('shared_rule_count', 'shared_rule_nodes')").fetchall())
        count = rows.get("shared_rule_count")
        nodes = rows.get("shared_rule_nodes")
        return (int(count) if count is not None else None,
                int(nodes) if nodes is not None else None)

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
    return dst.probe("ingest", blocks=missing, peer=f"l2-b03-relay-{src.name}",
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


def _mine_if_pending(a):
    """Mine one block if the mempool is non-empty.

    Returns (mined_dict_or_None, status_str). A live node refuses to
    produce an empty block (MEMPOOL_EMPTY) -- that is node behaviour, not
    a failure, so callers that expect an empty mine must handle it.
    """
    res = a.mine()
    if isinstance(res, dict) and res.get("block_hash"):
        return res, "mined"
    code = (res.get("error") or {}).get("code") if isinstance(res, dict) else None
    if code == "MEMPOOL_EMPTY":
        return None, "MEMPOOL_EMPTY"
    return res, f"UNEXPECTED:{res}"


def _mine_and_relay(a, b, what):
    """Mine one block on A and relay it to B; returns (mine_res, relay_res)."""
    mined = a.mine()
    assert mined.get("block_hash"), f"mine failed during {what}: {mined}"
    relayed = _relay(a, b)
    assert a.head()["block_hash"] == b.head()["block_hash"], (
        f"head mismatch after {what}: A={a.head()['block_hash']} "
        f"B={b.head()['block_hash']}")
    assert a.height() == b.height(), (
        f"height mismatch after {what}: A={a.height()} B={b.height()}")
    return mined, relayed


def _step_input_keys(node, seq_after):
    """(n_step_rows, sorted input-key set, has_i200, has_i202) for step rows
    committed after journal seq `seq_after`."""
    rows = [r for r in node.journal() if r[0] > seq_after and r[1] == "step"]
    keys = set()
    for r in rows:
        try:
            keys.update(json.loads(r[3] or "{}").keys())
        except Exception:
            pass
    return len(rows), sorted(keys), ("i200" in keys), ("i202" in keys)


def _rules_digest(node):
    state = node.rules_state()
    return {
        "always_count": state.count("always"),
        "sha256": hashlib.sha256(state.encode()).hexdigest()[:16],
        "has_text_c": TEXT_C[:80] in state,
        "has_text_c_min": TEXT_C_MIN[:80] in state,
        "chars": len(state),
    }


@pytest.fixture(scope="module")
def two_nodes(tmp_path_factory):
    """Boot two live production servers (A validator, B follower)."""
    assert hashlib.sha256(TEXT_C.encode()).hexdigest()[:16] == TEXT_C_SHA256
    assert hashlib.sha256(TEXT_C_MIN.encode()).hexdigest()[:16] == TEXT_C_MIN_SHA256
    bindings = _bindings_dir()
    assert bindings is not None
    base = tmp_path_factory.mktemp("l2-b03")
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
    _log(f"BOOT A ready in {boot_a}s peer={a.peer_id()} rpc={a.rpc_port} "
         f"p2p={a.p2p_port}")
    _log(f"BOOT B ready in {boot_b}s peer={b.peer_id()} rpc={b.rpc_port} "
         f"p2p={b.p2p_port}")
    _log(f"BOOT heights A={a.height()} B={b.height()} "
         f"genesis_balances carol={a.balance('carol')} "
         f"alice={a.balance('alice')} budget_meter={a.budget_meter()}")
    ctx = {"a": a, "b": b, "boot_a": boot_a, "boot_b": boot_b}
    yield ctx
    for node in (b, a):
        try:
            node.stop()
        except Exception:
            pass


def test_01_l2_b03_live_boot_and_arrival_whole(two_nodes):
    """Arrival Carol -> Alice 1,000 on two live nodes, before any install."""
    a, b = two_nodes["a"], two_nodes["b"]
    # No empty warmup block: a live node refuses to produce one
    # (MEMPOOL_EMPTY). The chain starts moving with the first tx.
    _log(f"START heights A={a.height()} B={b.height()} "
         f"head={str(a.head()['block_hash'])[:16]} "
         f"budget_meter={a.budget_meter()}")
    carol_before = a.balance("carol")
    alice_before = a.balance("alice")
    assert a.balance("carol") == b.balance("carol")
    assert a.balance("alice") == b.balance("alice")
    seq_before = max(r[0] for r in a.journal())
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
    # The live install fact #1: the arrival lands WHOLE (no recipient
    # control exists live to split, hold or refuse it).
    assert alice_delta_a == ARRIVAL_1, (
        f"Alice gained {alice_delta_a}, not {ARRIVAL_1} -- a live split "
        f"would be a new finding, not this assertion passing")
    assert alice_delta_b == ARRIVAL_1
    assert fee_paid >= 0
    # The live install fact #2: no payment-band input was ever fed.
    n_steps, keys, has_i200, has_i202 = _step_input_keys(a, seq_before)
    _log(f"ARRIVAL1 journal step_rows={n_steps} input_keys={keys} "
         f"has_i200={has_i200} has_i202={has_i202}")
    assert n_steps >= 1, "no step rows for the live transfer in the journal"
    assert not has_i200 and not has_i202, (
        f"live transfer fed payment-band inputs: keys={keys}")
    rules = _rules_digest(a)
    _log(f"ARRIVAL1 rules_state A always={rules['always_count']} "
         f"sha={rules['sha256']} chars={rules['chars']} "
         f"budget_meter={a.budget_meter()}")
    assert rules["always_count"] >= 1
    # The budget meter starts at 0/0 and is readable live.
    assert a.budget_meter() == (0, 0), (
        f"budget meter not 0/0 after first block: {a.budget_meter()}")


def test_02_l2_b03_live_install_text_c_then_c_min(two_nodes):
    """Install Text C then Text C-min as rule txs; measure the verdicts live.

    Pre-registered (§1.1): BOTH are refused with RULE_BUDGET — C at
    347 nodes, C-min at 105 nodes, against the 32-node per-rule limit.
    The exact node counts in the rejection are asserted, not just the
    refusal: they are the measured live-install fact. What must hold
    either way is that the chain keeps moving afterwards.
    """
    a, b = two_nodes["a"], two_nodes["b"]
    rules_before = _rules_digest(a)
    for label, text, sha, nodes in (
            ("C", TEXT_C, TEXT_C_SHA256, TEXT_C_NODES),
            ("C-MIN", TEXT_C_MIN, TEXT_C_MIN_SHA256, TEXT_C_MIN_NODES)):
        seq_before = max(r[0] for r in a.journal())
        res = _send_rule(a, "carol", text)
        verdict = res.get("status")
        blob = json.dumps(res, sort_keys=True)
        _log(f"INSTALL-{label} sendtx status={verdict} "
             f"detail={blob[:400]}")
        # Pre-registered verdict: RULE_BUDGET refusal naming the exact
        # node count from the node's own counter. If the live verdict
        # differs, THIS assertion fails loudly — the pre-registration,
        # not the measurement, would be wrong.
        assert verdict != "ok", (
            f"rule {label} was ADMITTED live, against the pre-registered "
            f"RULE_BUDGET refusal ({nodes} nodes > {RULE_NODES_LIMIT}): {blob[:300]}")
        assert "RULE_BUDGET" in blob, (
            f"rule {label} refused without the RULE_BUDGET code: {blob[:300]}")
        assert f"{nodes} nodes" in blob, (
            f"rule {label} refused but without the pre-registered node "
            f"count {nodes}: {blob[:300]}")
        _, status = _mine_if_pending(a)
        _log(f"INSTALL-{label} no block (rejected at admission): "
             f"mine_status={status}")
        assert status == "MEMPOOL_EMPTY", (
            f"rejected rule {label} left something mineable: {status}")
        rev_rows = [r for r in a.journal()
                    if r[0] > seq_before and r[1] == "REVISION"
                    and r[2] == text]
        rules_a = _rules_digest(a)
        rules_b = _rules_digest(b)
        meter = a.budget_meter()
        _log(f"INSTALL-{label} mined height={a.height()} "
             f"revision_rows={len(rev_rows)} rules A always={rules_a['always_count']} "
             f"sha={rules_a['sha256']} has_text={rules_a['has_text_c' if label == 'C' else 'has_text_c_min']} "
             f"| B always={rules_b['always_count']} sha={rules_b['sha256']} "
             f"budget_meter={meter}")
        assert len(rev_rows) == 0, (
            f"rejected rule {label} still left {len(rev_rows)} "
            f"REVISION rows")
        assert rules_a["sha256"] == rules_before["sha256"], (
            f"rules_state changed after refused install {label}")
        assert rules_a["sha256"] == rules_b["sha256"], (
            "rules_state diverged between live nodes after install")
        assert meter == (0, 0), (
            f"budget meter moved after refused install {label}: {meter}")
    # Arrival AFTER install: Carol -> Alice 600 (the §10 Text-C arrival).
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
    _log(f"ARRIVAL2 settled A alice_delta={alice_delta_a} "
         f"B alice_delta={alice_delta_b} fee={fee_paid} height={a.height()}")
    assert alice_delta_a == ARRIVAL_2, (
        f"Alice gained {alice_delta_a} after install, not {ARRIVAL_2}")
    assert alice_delta_b == ARRIVAL_2
    assert fee_paid >= 0
    n_steps, keys, has_i200, has_i202 = _step_input_keys(a, seq_before)
    _log(f"ARRIVAL2 journal step_rows={n_steps} input_keys={keys} "
         f"has_i200={has_i200} has_i202={has_i202}")
    assert n_steps >= 1
    assert not has_i200 and not has_i202, (
        f"live transfer fed payment-band inputs after install: keys={keys}")


def test_03_l2_b03_live_restart_roundtrip(two_nodes):
    """Restart B, then A; head, balances, rules_state, meter identical."""
    a, b = two_nodes["a"], two_nodes["b"]
    head_before = a.head()["block_hash"]
    height_before = a.height()
    bal_before = {w: a.balance(w) for w in ("carol", "alice", "bob", "dana")}
    rules_before = _rules_digest(a)
    meter_before = a.budget_meter()
    _log(f"RESTART before head={head_before[:16]} height={height_before} "
         f"rules sha={rules_before['sha256']} always={rules_before['always_count']} "
         f"budget_meter={meter_before}")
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
    assert b.budget_meter() == meter_before, (
        f"B budget meter changed across restart: {b.budget_meter()}")
    _log(f"RESTART B ready in {boot_b2}s head={b.head()['block_hash'][:16]} "
         f"height={b.height()} balances_match=True "
         f"budget_meter={b.budget_meter()}")
    t0 = time.time()
    a.stop()
    a.start()
    assert a.wait_ready(timeout=420), "node A never READY after restart\n" + a.log_tail()
    boot_a2 = round(time.time() - t0, 1)
    assert a.head()["block_hash"] == head_before
    assert a.height() == height_before
    rules_after = _rules_digest(a)
    rules_b = _rules_digest(b)
    _log(f"RESTART A ready in {boot_a2}s head={a.head()['block_hash'][:16]} "
         f"height={a.height()} rules sha={rules_after['sha256']} "
         f"always={rules_after['always_count']} B sha={rules_b['sha256']} "
         f"budget_meter={a.budget_meter()}")
    assert rules_after["sha256"] == rules_before["sha256"], (
        "rules_state changed across restart")
    assert rules_b["sha256"] == rules_after["sha256"]
    assert a.budget_meter() == meter_before
    for w, bal in bal_before.items():
        assert a.balance(w) == bal, f"A {w} balance changed across restart"
