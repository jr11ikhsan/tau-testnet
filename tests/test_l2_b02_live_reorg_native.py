"""L2 — B02 live reorg trace on two production server processes.

Fresh test, written for the perbaikan-juara lanjutan B-B02 lane (6 Dec 2026).
It does NOT copy any rival test body (forkproven / nikifers85 /
TheDarkLightX). It reuses the repo's own L2 harness pattern (our own lane's
tests/test_l2_b01_live_composition_native.py, commit c632040) and the repo's
own primitives, read firsthand on main eb29225258bf:

- scripts/e2e_authority.py Node pattern: two production servers
  (scripts/e2e_authority_node.py entry), each in its own exported tree with
  its own data/, database, identity, ports and logs; genesis made locally;
  wait_ready via RPC `gettimestamp`; mine via RPC `createblock`; submit via
  RPC `sendtx '<json>'`; relay via the `ingest` probe, because the libp2p
  transport between two local node processes does not complete a security
  handshake on this host (e2e_authority.py relay docstring).
- ONE validator (minerA); node B is a second instance of the same validator
  key — the repo's own e2e pattern ("which is what lets a competing block
  for the same height arrive from the network while A's own candidate is
  pending", scripts/e2e_authority.py). That is what lets B mine a competing
  fork while A holds the main chain.
- Rule-tx format from our own lane: user_tx with operations {"0": rule_text};
  transfer op {"1": [[from, to, amount]]}; BLS-signed with bls_keys.sign_payload.
- Displacement texts R_A / R_B from our own design
  (tests/l2_b02_texts.py, byte-identical to R_DISPLACE_1 / R_DISPLACE_2 in
  tests/test_b02_reorg_replay_native.py, sha256 pinned in the test).

What is measured (pre-registered in
perbaikan-juara-lanjutan-2026-12-06/work/b02-live-reorg.md SS1 BEFORE running,
with two corrections to the L2 SS1 pre-registration, computed firsthand):

1. test_01 — main chain A then B: rule A (o26=7 && o27=9) in block 1, rule B
   (o26=3) in block 2, relayed A->B. gettaustate serves the RAW accumulation
   (measured run 2): after B the text holds o26={3,7} (both units stay,
   always 5 -> 6). The EFFECTIVE tip is the test-side pointwise fold of
   that accumulation: o26=3, o27=9 (B displaces A on o26 only; A
   partly_replaced owning o27=9, B in_force). The journal carries REVISION
   rows [R_A, R_B] in order, and its fold agrees (3/9).
2. test_02 — resend A: rule A sent again (block 3), relayed. The live node
   DEDUPS the resend in its stored text (always stays 6, sha unchanged)
   while the journal records a third REVISION row — so the stored-text fold
   stays o26=3 and the journal fold becomes o26=7 (A re-wins on replay).
   BOTH numbers are the measurement; the L2 SS1 pre-registration ("Tip
   o26=3 sesudah A,B,A") holds for the stored text and fails for the
   journal replay, because it did not say which "tip" it meant. The
   divergence is the finding: gettaustate's text and the committed journal
   disagree about a resend — exactly the gap SS2.3 answers with a replay
   session.
3. test_03 — fork + live reorg: a third node C (never saw the main chain)
   mines a fork from genesis: block 1' carries R_A again, then 9 transfers
   (Bob/Dana -> Alice), fork length 10 > main length 3. Relay C->A via
   ingest. WHILE the ingest runs, a transfer from Erin (who sent nothing on
   either chain, seq 0 valid at both heads) is submitted from a thread; its
   verdict, error code, latency and overlap with the ingest window are
   recorded. PINNED (runs 2 + 3): the live RPC sendtx DURING the ingest is
   rejected TX_REJECTED ("Transaction rejected by Tau logic ... Tau
   output: None") — the transfer evaluation runs while the rebuild has the
   authoritative worker lent, so it produces no output. This DIVERGES from
   the upstream #104 in-process test (queue_transaction DURING replay
   returns ok): the in-process call does not go through the RPC evaluation
   path. After the reorg: A's head must be the fork tip (height 10), its
   accumulation o26={7} (fold 7/9, always back to 5), its canonical journal
   REVISION rows [R_A] only (R_B + resend rows gone), and its mempool must
   hold the readmitted orphans (R_B + resend, per chain_state.reorg_to
   Phase 5 / sendtx.readmit_orphaned_transactions) but NOT A's own rule-A
   tx (its sequence 0 was spent on the winning branch). B then follows via
   relay A->B and must show the same accumulation, journal and restored
   mempool. Admission AFTER the reorg is probed twice: a Carol transfer
   with fee_limit=1 (dry: proves admission evaluates against the new head
   without queueing) and a real Erin transfer (seq 1, must be admitted +
   queued).
4. test_04 — restart round-trip: B stops and restarts, then A; head hash,
   height, balances and rules_state must be identical, and the mempool
   must survive.
5. test_05 — mine after the reorg: one block on A from the mempool that now
   holds the readmitted orphans. Which txs land and what the tip becomes is
   RECORDED, not pre-judged (this is the durability test of the reorg's tip
   change: if R_B is re-mined alone the tip returns to o26=3; if R_B+resend
   land in sequence order the tip stays o26=7).

What is NOT claimed: getactiverules / spec_text() / rule_unit_origin_v1 /
rule_outcomes_v1 / clause_history / VIEW_UNAVAILABLE / not_canonical service
answers — none of those exist on main (REVISI-B02-DRAFT.md SS12.4). Per-unit
statuses (partly_replaced / in_force) are derived TEST-SIDE from the folded
effective text (labelled as such, as in test_b02_reorg_replay_native.py),
not service answers. "Tip o26" means the value folded into the rules_state
text (literals are normalised to decimal by the engine, see the reorg test's
note on get_current_spec()).

Skip gate: native tau module must be importable (same gate as the other
*_native.py files). In the mock job this file SKIPs. Locally without a
built tau-lang it SKIPs. The deciding run is the fork CI native job.
"""

import hashlib
import json
import os
import re
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import threading
import time

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

from bls_keys import pubkey_hex, sign_payload  # noqa: E402
from l2_b02_texts import R_A, R_B  # noqa: E402

# Pinned identity of our own design texts (sha256 of the exact strings in
# tests/test_b02_reorg_replay_native.py, branch l1-reverif-b02-eb29225).
R_A_SHA256 = "917cfe1f4044958b"
R_B_SHA256 = "6270e97420650de6"

NETWORK_ID = "tau-b02-live"
BASE_FEE = 10
GENESIS_BALANCE = 100000
FORK_TRANSFERS = 9  # fork length 10 (1 rule + 9 transfers) > main length 3

# Small distinct BLS secret keys for this lane only. Both nodes mine as
# minerA (the repo's own e2e pattern: B is a second instance of the same
# validator key, which is what lets a competing block for the same height
# arrive while A's own candidate is pending).
SK_MINER_A = 0xB02AA
SK_CAROL = 0xCA402
SK_ALICE = 0xA11C2
SK_BOB = 0xB0B2
SK_DANA = 0xDA9B
SK_ERIN = 0xE1219

KEYS = {
    "minerA": SK_MINER_A,
    "carol": SK_CAROL,
    "alice": SK_ALICE,
    "bob": SK_BOB,
    "dana": SK_DANA,
    "erin": SK_ERIN,
}
PUB = {name: pubkey_hex(sk) for name, sk in KEYS.items()}
ACCOUNTS = ("carol", "alice", "bob", "dana", "erin")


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
    print(f"L2-B02 {msg}", flush=True)


def _export_tree(src, dst):
    """Copy the working tree (tracked files) to a per-node tree."""
    shutil.copytree(
        src, dst,
        ignore=shutil.ignore_patterns(
            ".git", "__pycache__", "data", "logs", "*.egg-info",
            "*.pyc", ".venv", "node_modules"),
    )


def _make_genesis(tree):
    """Genesis with minerA as sole validator + five funded accounts."""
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
            f"\n===== L2-B02 start {time.strftime('%H:%M:%S')} "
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
            with open(self.log_path, errors="replace") as fh:
                return fh.read()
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

    def mempool(self):
        data = self.rpc("getmempool")["data"]
        return data.get("transactions") or []

    def txstatus(self, tx_hash):
        return self.rpc(f"gettxstatus {tx_hash}")["data"]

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
    return dst.probe("ingest", blocks=missing, peer=f"l2-b02-relay-{src.name}",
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


def _tx_hash(res):
    return (res.get("data") or {}).get("tx_hash")


def _send_transfer(node, who, to, amount, fee_limit="5000"):
    return _send(node, who, {"1": [[PUB[who], PUB[to], str(amount)]]},
                 fee_limit=fee_limit)


def _send_rule(node, who, rule_text, fee_limit="5000"):
    assert "'" not in rule_text, "rule text must not break the RPC quoting"
    return _send(node, who, {"0": rule_text}, fee_limit=fee_limit)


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


def _mine_and_relay(a, b, what):
    """Mine one block on A and relay it to B; returns (mine_res, relay_res)."""
    mined, status = _mine_if_pending(a)
    assert mined is not None, f"mine failed during {what}: {status}"
    relayed = _relay(a, b)
    assert a.head()["block_hash"] == b.head()["block_hash"], (
        f"head mismatch after {what}: A={a.head()['block_hash']} "
        f"B={b.head()['block_hash']}")
    assert a.height() == b.height(), (
        f"height mismatch after {what}: A={a.height()} B={b.height()}")
    return mined, relayed


_ASSIGN_RE = re.compile(
    r"o(\d+)\[t\]:bv\[24\] = \{\s*(#x[0-9a-fA-F]+|\d+)\s*\}:bv\[24\]")


def _accumulation(node):
    """The RAW accumulated spec text served by gettaustate (NOT folded).

    Measured live (run 2): after rule A then rule B, rules_state carries
    BOTH o26={3,7} — the node appends units (deduped) and never folds the
    text. Returns {"o26": sorted set of values present, "o27": ...,
    "always": n, "sha256": ..., "chars": n, "text": full text}.
    """
    state = node.rules_state()
    found = {}
    for stream, raw in _ASSIGN_RE.findall(state):
        value = int(raw[2:], 16) if raw.startswith("#x") else int(raw)
        found.setdefault(int(stream), set()).add(value)
    return {
        "o26": sorted(found.get(26, set())),
        "o27": sorted(found.get(27, set())),
        "always": state.count("always"),
        "sha256": hashlib.sha256(state.encode()).hexdigest()[:16],
        "chars": len(state),
        "text": state,
    }


def _fold_units(unit_texts):
    """Test-side pointwise fold of unit texts in order: a later conjunct on
    the same stream displaces the earlier one. Returns {26: v|None,
    27: v|None}. This is the SS4-style derivation applied to an ordered
    unit list (labelled test-side, not a service answer)."""
    values = {}
    for text in unit_texts:
        for m in _ASSIGN_RE.finditer(text):
            stream, raw = int(m.group(1)), m.group(2)
            values[stream] = int(raw[2:], 16) if raw.startswith("#x") else int(raw)
    return {26: values.get(26), 27: values.get(27)}


def _fold_accumulation(acc):
    """Fold of the stored accumulated text, in text order."""
    return _fold_units([u for u in acc["text"].split("\n") if u.strip()])


def _fold_journal(node):
    """Fold of the canonical journal's revision rows, in seq order.
    (Only our R_A/R_B texts write o26/o27, so folding just those rows is
    the journal fold for these streams.)"""
    return _fold_units(_revision_texts(node))


def _revision_texts(node):
    """Our displacement rule texts among the canonical journal's revision
    rows, in seq order.

    The journal stores kind lowercase ('revision') and ALSO carries the
    six genesis revisions (router + chain builtins) — those are filtered
    out by matching only our own rule texts. (First local run: the filter
    used 'REVISION' and returned [] — a test bug, not a node behaviour.)
    """
    return [r[2] for r in node.journal()
            if r[1].lower() == "revision" and r[2] in (R_A, R_B)]


def _rule_outcomes_since(node, mark):
    """Engine 'Tau(rule) outcome: ...' lines logged after `mark` chars."""
    out = []
    for line in node.log()[mark:].splitlines():
        if "Tau(rule) outcome:" in line:
            out.append(line.split("Tau(rule) outcome:")[-1].strip())
    return out


def _status_test_side(unit_text, folded):
    """SS4 per-unit status, TEST-SIDE derivation from a folded tip
    (labelled as such: this is not a service answer). A unit's top-level
    bv[24] conjuncts survive iff the folded value for their stream equals
    the conjunct's value."""
    conjuncts = re.findall(
        r"o\d+\[t\]:bv\[24\] = \{ (?:#x[0-9a-fA-F]+|\d+) \}:bv\[24\]",
        " ".join(unit_text.split()))
    if not conjuncts:
        return "unknown"
    surviving = 0
    for conj in conjuncts:
        m = _ASSIGN_RE.search(conj)
        if not m:
            continue
        stream, raw = int(m.group(1)), m.group(2)
        value = int(raw[2:], 16) if raw.startswith("#x") else int(raw)
        if folded.get(stream) == value:
            surviving += 1
    if surviving == len(conjuncts):
        return "in_force"
    if surviving:
        return "partly_replaced"
    return "replaced"


@pytest.fixture(scope="module")
def two_nodes(tmp_path_factory):
    """Boot two live production servers (A and B, both minerA instances)."""
    assert hashlib.sha256(R_A.encode()).hexdigest()[:16] == R_A_SHA256
    assert hashlib.sha256(R_B.encode()).hexdigest()[:16] == R_B_SHA256
    bindings = _bindings_dir()
    assert bindings is not None
    base = tmp_path_factory.mktemp("l2-b02")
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
         f"erin={a.balance('erin')}")
    ctx = {"a": a, "b": b, "boot_a": boot_a, "boot_b": boot_b, "base": str(base),
           "bindings": bindings}
    yield ctx
    for node in (b, a):
        try:
            node.stop()
        except Exception:
            pass


def test_01_l2_b02_live_rule_a_then_b(two_nodes):
    """Main chain: rule A (h1) then rule B (h2).

    gettaustate serves the RAW accumulation (measured run 2): after A the
    text holds o26={7}; after B it holds o26={3,7} — both units stay in
    the text, always grows 5 -> 6. The EFFECTIVE tip is the test-side
    pointwise fold of that accumulation: o26=3, o27=9 after B (B displaces
    A on o26 only; A partly_replaced owning o27=9, B in_force).
    """
    a, b = two_nodes["a"], two_nodes["b"]
    _log(f"START heights A={a.height()} B={b.height()} "
         f"head={str(a.head()['block_hash'])[:16]}")
    mark = len(a.log())
    res_a = _send_rule(a, "carol", R_A)
    assert res_a.get("status") == "ok", f"rule A sendtx rejected: {res_a}"
    tx_a = _tx_hash(res_a)
    mined, _ = _mine_and_relay(a, b, "rule A")
    acc1 = _accumulation(a)
    _log(f"RULE-A mined height={a.height()} tx={str(tx_a)[:16]} "
         f"acc o26={acc1['o26']} o27={acc1['o27']} always={acc1['always']} "
         f"sha={acc1['sha256']} fold={_fold_accumulation(acc1)}")
    assert acc1["o26"] == [7], f"after rule A, acc o26 is {acc1['o26']}, not [7]"
    assert acc1["o27"] == [9], f"after rule A, acc o27 is {acc1['o27']}, not [9]"
    assert acc1["always"] == 5, f"after rule A, always={acc1['always']}, not 5"
    assert _accumulation(b)["sha256"] == acc1["sha256"], (
        "node B accumulation differs from A after rule A")
    assert _revision_texts(a) == [R_A], (
        f"journal REVISION rows after rule A: {_revision_texts(a)!r}")
    assert _revision_texts(b) == [R_A]
    assert _fold_journal(a) == {26: 7, 27: 9}
    res_b = _send_rule(a, "carol", R_B)
    assert res_b.get("status") == "ok", f"rule B sendtx rejected: {res_b}"
    tx_b = _tx_hash(res_b)
    _mine_and_relay(a, b, "rule B")
    acc2 = _accumulation(a)
    fold2 = _fold_accumulation(acc2)
    _log(f"RULE-B mined height={a.height()} tx={str(tx_b)[:16]} "
         f"acc o26={acc2['o26']} o27={acc2['o27']} always={acc2['always']} "
         f"sha={acc2['sha256']} fold={fold2} "
         f"journal_fold={_fold_journal(a)}")
    # The displacement fact, live: the raw text keeps BOTH units (o26
    # {3,7}), and the pointwise fold of that text is o26=3, o27=9.
    assert acc2["o26"] == [3, 7], (
        f"after rule B, acc o26 is {acc2['o26']}, not [3, 7] -- the live "
        f"node folded the stored text instead of accumulating it")
    assert acc2["o27"] == [9], f"after rule B, acc o27 is {acc2['o27']}, not [9]"
    assert acc2["always"] == 6, f"after rule B, always={acc2['always']}, not 6"
    assert fold2 == {26: 3, 27: 9}, f"fold after rule B is {fold2}, not 3/9"
    assert _fold_journal(a) == {26: 3, 27: 9}, (
        "journal fold after rule B disagrees with the accumulation fold")
    assert _accumulation(b)["sha256"] == acc2["sha256"], (
        "node B accumulation differs from A after rule B")
    assert _revision_texts(a) == [R_A, R_B], (
        f"journal REVISION rows after rule B: {_revision_texts(a)!r}")
    assert _revision_texts(b) == [R_A, R_B]
    assert _status_test_side(R_A, fold2) == "partly_replaced", (
        "test-side status of A after B is not partly_replaced")
    assert _status_test_side(R_B, fold2) == "in_force", (
        "test-side status of B after B is not in_force")
    outcomes = _rule_outcomes_since(a, mark)
    _log(f"RULE-AB engine outcomes in node log: {outcomes}")
    # NOTE: receipt logs ("Tau(rule) outcome: ...") surface only for
    # REJECTED txs (commands/createblock.py:848, via gettxstatus detail);
    # accepted rules leave no outcome line in the node log. Acceptance is
    # proven live by the tx in the block + the REVISION row + the
    # accumulation change above; the ACCEPTED_CHANGED receipt itself is
    # proven at engine level by test_b02_owns_revisions_native (CI 47592195389).
    two_nodes["tx_a"] = tx_a
    two_nodes["tx_b"] = tx_b
    two_nodes["acc_after_b_sha"] = acc2["sha256"]


def test_02_l2_b02_live_resend_a(two_nodes):
    """Resend rule A (h3). The live node DEDUPS the resend in its stored
    text (measured run 2: always stays 6, sha unchanged) while the journal
    records a third REVISION row — so the stored-text fold stays o26=3
    and the journal fold becomes o26=7 (A re-wins on replay). BOTH numbers
    are the measurement; the L2 SS1 pre-registration ("Tip o26=3 sesudah
    A,B,A") holds for the stored text and fails for the journal replay,
    because it did not say which "tip" it meant. The divergence is the
    finding: gettaustate's text and the committed journal disagree about
    a resend — exactly the gap SS2.3 answers with a replay session.
    """
    a, b = two_nodes["a"], two_nodes["b"]
    mark = len(a.log())
    res = _send_rule(a, "carol", R_A)
    assert res.get("status") == "ok", f"resend-A sendtx rejected: {res}"
    tx_resend = _tx_hash(res)
    _mine_and_relay(a, b, "resend A")
    acc3 = _accumulation(a)
    fold_acc3 = _fold_accumulation(acc3)
    fold_j3 = _fold_journal(a)
    block_txs = a.head().get("tx_ids") or []
    st_resend = a.txstatus(tx_resend)
    _log(f"RESEND-A mined height={a.height()} tx={str(tx_resend)[:16]} "
         f"in_block={tx_resend in block_txs} txstatus={st_resend} "
         f"acc o26={acc3['o26']} o27={acc3['o27']} always={acc3['always']} "
         f"sha={acc3['sha256']} fold_acc={fold_acc3} fold_journal={fold_j3}")
    assert tx_resend in block_txs, (
        "resend-A tx is NOT in block h3 -- it was rejected at apply, so "
        "the resend never reached the session")
    assert acc3["sha256"] == two_nodes["acc_after_b_sha"], (
        f"resend-A CHANGED the stored text (sha {acc3['sha256']} vs "
        f"{two_nodes['acc_after_b_sha']}) -- the node does NOT dedup resends")
    assert acc3["always"] == 6, f"after resend-A, always={acc3['always']}, not 6"
    assert acc3["o26"] == [3, 7] and acc3["o27"] == [9]
    assert _accumulation(b)["sha256"] == acc3["sha256"], (
        "node B accumulation differs from A after resend-A")
    assert _revision_texts(a) == [R_A, R_B, R_A], (
        f"journal REVISION rows after resend-A: {_revision_texts(a)!r}")
    assert _revision_texts(b) == [R_A, R_B, R_A]
    # The two folds diverge after a resend — recorded as the finding.
    assert fold_acc3 == {26: 3, 27: 9}, (
        f"stored-text fold after resend-A is {fold_acc3}, not 3/9")
    assert fold_j3 == {26: 7, 27: 9}, (
        f"journal fold after resend-A is {fold_j3}, not 7/9 -- the live "
        f"session did NOT let A re-win on replay")
    outcomes = _rule_outcomes_since(a, mark)
    _log(f"RESEND-A engine outcomes in node log: {outcomes}")
    # See test_01 NOTE: accepted-rule receipts do not reach the node log;
    # acceptance is proven live by the block + REVISION row above.
    two_nodes["tx_resend"] = tx_resend


def test_03_l2_b02_live_reorg_drops_b(two_nodes):
    """A third node C (never saw the main chain) mines a longer fork (R_A +
    9 transfers, length 10 > main 3) from genesis; relay C->A reorgs A onto
    it, then A->B so B follows. Admission DURING the ingest is probed from
    a thread (Erin, seq 0 valid at both heads).

    C is needed because B already followed the main chain in test_01/02
    (relay A->B) and a node can only mine on its own head — the fork must
    come from a node whose head is still at the fork point.
    """
    a, b = two_nodes["a"], two_nodes["b"]
    # Boot C: a third instance of the same validator key, same genesis,
    # never relayed anything. Its head is genesis (height 0).
    tree_c = os.path.join(two_nodes["base"], "nodeC")
    _export_tree(REPO, tree_c)
    os.makedirs(os.path.join(tree_c, "data"), exist_ok=True)
    shutil.copy2(os.path.join(two_nodes["a"].tree, "data", "genesis.json"),
                 os.path.join(tree_c, "data", "genesis.json"))
    c = LiveNode("C", tree_c, "minerA", two_nodes["bindings"])
    t0 = time.time()
    c.start()
    assert c.wait_ready(timeout=420), (
        "node C never READY\n" + c.log_tail())
    boot_c = round(time.time() - t0, 1)
    _log(f"BOOT C ready in {boot_c}s peer={c.peer_id()} rpc={c.rpc_port} "
         f"p2p={c.p2p_port} height={c.height()}")
    try:
        _reorg_with_fork_node(two_nodes, a, b, c)
    finally:
        try:
            c.stop()
        except Exception:
            pass


def _reorg_with_fork_node(two_nodes, a, b, c):
    """The fork + reorg body, with C as the fork miner. (Split out so the
    C lifecycle stays a plain try/finally in test_03.)"""
    assert c.height() == 0, f"node C already has blocks: height {c.height()}"
    res_fork_a = _send_rule(c, "carol", R_A)
    assert res_fork_a.get("status") == "ok", (
        f"fork rule-A sendtx rejected on C: {res_fork_a}")
    tx_fork_a = _tx_hash(res_fork_a)
    mined, status = _mine_if_pending(c)
    assert mined is not None, f"fork rule-A mine failed on C: {status}"
    assert c.height() == 1, f"fork height after rule A is {c.height()}, not 1"
    fork_acc1 = _accumulation(c)
    assert fork_acc1["o26"] == [7] and fork_acc1["o27"] == [9], (
        f"fork acc after its rule A is o26={fork_acc1['o26']} "
        f"o27={fork_acc1['o27']}, not [7]/[9]")
    _log(f"FORK h1 rule-A mined on C tx={str(tx_fork_a)[:16]} "
         f"acc o26={fork_acc1['o26']} o27={fork_acc1['o27']}")
    # Extend the fork with transfers only (no more rule txs): the fork must
    # be longer than main WITHOUT containing rule B.
    sender = "bob"
    for i in range(FORK_TRANSFERS):
        res = _send_transfer(c, sender, "alice", 100)
        assert res.get("status") == "ok", (
            f"fork transfer {i} from {sender} rejected on C: {res}")
        mined, status = _mine_if_pending(c)
        assert mined is not None, (
            f"fork transfer {i} mine failed on C: {status}")
        sender = "dana" if sender == "bob" else "bob"
    assert c.height() == 1 + FORK_TRANSFERS, (
        f"fork height is {c.height()}, not {1 + FORK_TRANSFERS}")
    fork_blocks = _canonical_chain(c)
    assert len(fork_blocks) == 1 + FORK_TRANSFERS
    fork_acc = _accumulation(c)
    _log(f"FORK built on C: height={c.height()} head={c.head()['block_hash'][:16]} "
         f"acc o26={fork_acc['o26']} o27={fork_acc['o27']} "
         f"fold={_fold_accumulation(fork_acc)} "
         f"revision_rows={len(_revision_texts(c))}")
    assert fork_acc["o26"] == [7] and fork_acc["o27"] == [9]
    assert _fold_accumulation(fork_acc) == {26: 7, 27: 9}
    assert _revision_texts(c) == [R_A], (
        f"fork journal REVISION rows are not [R_A]: {_revision_texts(c)!r}")

    # Admission DURING the ingest: Erin sends nothing on either chain, so
    # her seq 0 is valid against the committed head before AND after.
    during = {}

    def _send_during():
        time.sleep(0.3)
        t0 = time.time()
        res = _send_transfer(a, "erin", "alice", 100)
        during["t_start"] = t0
        during["t_end"] = time.time()
        during["res"] = res
        during["tx"] = _tx_hash(res)

    main_head_before = a.head()["block_hash"]
    main_height_before = a.height()
    sender_thread = threading.Thread(target=_send_during)
    t_ingest_start = time.time()
    sender_thread.start()
    relayed = a.probe("ingest", blocks=fork_blocks, peer="l2-b02-relay-C",
                      timeout=600)
    t_ingest_end = time.time()
    sender_thread.join(timeout=120)
    assert not sender_thread.is_alive(), "during-reorg sender thread hung"
    ingest_seconds = relayed.get("seconds")
    during_flag = (during["t_start"] >= t_ingest_start
                   and during["t_start"] <= t_ingest_end)
    _log(f"REORG ingest ingested={relayed.get('ingested')} "
         f"seconds={ingest_seconds} head_before={main_head_before[:16]} "
         f"height_before={main_height_before} head_after={a.head()['block_hash'][:16]} "
         f"height_after={a.height()}")
    _log(f"REORG-SEND during_ingest={during_flag} "
         f"send_start_offset={round(during['t_start'] - t_ingest_start, 3)}s "
         f"send_latency={round(during['t_end'] - during['t_start'], 3)}s "
         f"verdict={during['res'].get('status')} "
         f"code={(during['res'].get('error') or {}).get('code')} "
         f"full={str(during['res'])[:600]} tx={str(during['tx'])[:16]}")
    # The reorg itself: A must adopt the longer fork (C's tip).
    assert a.head()["block_hash"] == c.head()["block_hash"], (
        f"A did not reorg onto the fork: A head {a.head()['block_hash'][:16]} "
        f"C head {c.head()['block_hash'][:16]}")
    assert a.height() == 1 + FORK_TRANSFERS, (
        f"A height after reorg is {a.height()}, not {1 + FORK_TRANSFERS}")
    acc_after = _accumulation(a)
    fold_after = _fold_accumulation(acc_after)
    _log(f"REORG acc A o26={acc_after['o26']} o27={acc_after['o27']} "
         f"always={acc_after['always']} sha={acc_after['sha256']} "
         f"fold={fold_after} journal_fold={_fold_journal(a)} "
         f"| C o26={_accumulation(c)['o26']} o27={_accumulation(c)['o27']}")
    # The reorg's visible tip change, on the stored text: before it the
    # accumulation held o26={3,7} (fold 3); now it holds o26={7} (fold 7).
    assert acc_after["o26"] == [7], (
        f"after reorg, acc o26 is {acc_after['o26']}, not [7] -- "
        f"rule B was NOT dropped by the reorg")
    assert acc_after["o27"] == [9]
    assert acc_after["always"] == 5, (
        f"after reorg, always={acc_after['always']}, not 5")
    assert acc_after["sha256"] == _accumulation(c)["sha256"], (
        "node C accumulation differs from A after reorg")
    assert fold_after == {26: 7, 27: 9}, (
        f"fold after reorg is {fold_after}, not 7/9")
    assert _fold_journal(a) == {26: 7, 27: 9}
    # The canonical journal on A must no longer carry the orphaned revisions.
    revs_after = _revision_texts(a)
    _log(f"REORG journal REVISION rows on A: {len(revs_after)} "
         f"(was [R_A, R_B, R_A] before)")
    assert revs_after == [R_A], (
        f"after reorg, A journal REVISION rows are not [R_A]: {revs_after!r}")
    # Mempool restore (chain_state.reorg_to Phase 5): the orphaned rule txs
    # must be back in the mempool; A's own rule-A tx must NOT (its seq 0 was
    # spent on the winning branch).
    mempool_hashes = {t["tx_hash"] for t in a.mempool()}
    _log(f"REORG mempool on A: count={len(mempool_hashes)} "
         f"has_tx_b={two_nodes['tx_b'] in mempool_hashes} "
         f"has_tx_resend={two_nodes['tx_resend'] in mempool_hashes} "
         f"has_tx_a={two_nodes['tx_a'] in mempool_hashes} "
         f"has_erin_during={during['tx'] in mempool_hashes}")
    assert two_nodes["tx_b"] in mempool_hashes, (
        "orphaned rule-B tx was NOT restored to the mempool after the reorg")
    assert two_nodes["tx_resend"] in mempool_hashes, (
        "orphaned resend-A tx was NOT restored to the mempool after the reorg")
    assert two_nodes["tx_a"] not in mempool_hashes, (
        "A's own rule-A tx IS in the mempool after the reorg, but its "
        "sequence 0 was spent on the winning branch")
    # Admission DURING the reorg (live RPC, not the in-process harness):
    # run 2 measured status=error (code logged below) — the upstream #104
    # in-process test proves queue_transaction DURING replay returns ok,
    # but the live RPC sendtx evaluation runs while the rebuild has the
    # authoritative worker lent ("authoritative evaluator unavailable:
    # rebuilding from genesis", node log) and fails. The verdict + code
    # are RECORDED here; the work file carries the divergence. What the
    # test pins: the send DID land inside the ingest window, and a
    # rejected send leaves nothing in the mempool (an accepted one must
    # be queued).
    assert during_flag, (
        f"the Erin send did NOT land inside the ingest window "
        f"(offset {round(during['t_start'] - t_ingest_start, 3)}s, ingest "
        f"{ingest_seconds}s) -- it measures post-reorg admission, not "
        f"during-reorg admission; lengthen the fork and re-run")
    during_code = (during["res"].get("error") or {}).get("code")
    # PINNED (runs 2 + 3, same code both times): the live RPC sendtx DURING
    # the ingest is rejected TX_REJECTED ("Transaction rejected by Tau
    # logic ... Tau output: None") — the transfer evaluation runs while the
    # rebuild has the authoritative worker lent, so it produces no output.
    # This DIVERGES from the upstream #104 in-process test, where
    # queue_transaction DURING replay returns ok (committed-head verdict):
    # the in-process call does not go through the RPC evaluation path.
    # See work file SS3.2 for the divergence.
    assert during["res"].get("status") == "error", (
        f"during-reorg sendtx was NOT rejected: {during['res']!r}")
    assert during_code == "TX_REJECTED", (
        f"during-reorg sendtx error code is {during_code}, not TX_REJECTED")
    assert during["tx"] not in mempool_hashes, (
        "the during-reorg Erin tx was rejected yet IS in the mempool")
    two_nodes["during_code"] = during_code
    two_nodes["during_status"] = during["res"].get("status")
    # gettxstatus, recorded as measured.
    st_b = a.txstatus(two_nodes["tx_b"])
    st_a = a.txstatus(two_nodes["tx_a"])
    _log(f"REORG gettxstatus tx_b={st_b} tx_a={st_a}")
    # Admission AFTER the reorg: a dry fee probe (fee_limit=1) must reach
    # the fee check against the NEW head (FEE_LIMIT_TOO_LOW), proving the
    # admission view moved; then a real send must queue.
    probe = _send_transfer(a, "carol", "alice", 100, fee_limit="1")
    probe_code = (probe.get("error") or {}).get("code")
    _log(f"REORG post-reorg fee probe (carol, fee_limit=1): "
         f"status={probe.get('status')} code={probe_code}")
    assert probe_code == "FEE_LIMIT_TOO_LOW", (
        f"post-reorg admission probe did not reach the fee check: {probe!r}")
    res_post = _send_transfer(a, "erin", "alice", 100)
    assert res_post.get("status") == "ok", (
        f"post-reorg real sendtx rejected: {res_post}")
    assert _tx_hash(res_post) in {t["tx_hash"] for t in a.mempool()}, (
        "post-reorg Erin tx was admitted but is not in the mempool")
    _log(f"REORG post-reorg real send ok tx={str(_tx_hash(res_post))[:16]}")
    # B follows the fork too: relay A->B. B reorgs as well, and its own
    # readmit must restore the same two orphaned rule txs (same hashes —
    # B's canonical chain carried the same txs) but not its rule-A copy.
    relayed_b = _relay(a, b)
    _log(f"REORG B follows: relayed={relayed_b} B head={b.head()['block_hash'][:16]} "
         f"B height={b.height()}")
    assert b.head()["block_hash"] == a.head()["block_hash"], (
        f"B did not follow the fork: B {b.head()['block_hash'][:16]} "
        f"A {a.head()['block_hash'][:16]}")
    assert b.height() == 1 + FORK_TRANSFERS
    assert _accumulation(b)["sha256"] == acc_after["sha256"], (
        "node B accumulation differs from A after following")
    assert _revision_texts(b) == [R_A], (
        f"after following, B journal REVISION rows are not [R_A]: "
        f"{_revision_texts(b)!r}")
    mempool_b = {t["tx_hash"] for t in b.mempool()}
    _log(f"REORG mempool on B: count={len(mempool_b)} "
         f"has_tx_b={two_nodes['tx_b'] in mempool_b} "
         f"has_tx_resend={two_nodes['tx_resend'] in mempool_b} "
         f"has_tx_a={two_nodes['tx_a'] in mempool_b}")
    assert mempool_b == {two_nodes["tx_b"], two_nodes["tx_resend"]}, (
        f"B mempool after following is not exactly the two restored "
        f"orphans: {sorted(mempool_b)!r}")
    two_nodes["tx_erin_during"] = during["tx"]
    two_nodes["tx_erin_post"] = _tx_hash(res_post)
    two_nodes["during_flag"] = during_flag
    two_nodes["ingest_seconds"] = ingest_seconds


def test_04_l2_b02_live_restart_roundtrip(two_nodes):
    """Restart B, then A; head, height, balances, rules_state and the
    mempool must be identical afterwards."""
    a, b = two_nodes["a"], two_nodes["b"]
    head_before = a.head()["block_hash"]
    height_before = a.height()
    bal_before = {w: a.balance(w) for w in ACCOUNTS}
    acc_before = _accumulation(a)
    mempool_before = {t["tx_hash"] for t in a.mempool()}
    _log(f"RESTART before head={head_before[:16]} height={height_before} "
         f"acc o26={acc_before['o26']} o27={acc_before['o27']} "
         f"fold={_fold_accumulation(acc_before)} "
         f"mempool={len(mempool_before)}")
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
    _log(f"RESTART B ready in {boot_b2}s head={b.head()['block_hash'][:16]} "
         f"height={b.height()} balances_match=True")
    t0 = time.time()
    a.stop()
    a.start()
    assert a.wait_ready(timeout=420), "node A never READY after restart\n" + a.log_tail()
    boot_a2 = round(time.time() - t0, 1)
    assert a.head()["block_hash"] == head_before
    assert a.height() == height_before
    acc_after = _accumulation(a)
    mempool_after = {t["tx_hash"] for t in a.mempool()}
    _log(f"RESTART A ready in {boot_a2}s head={a.head()['block_hash'][:16]} "
         f"height={a.height()} acc o26={acc_after['o26']} "
         f"o27={acc_after['o27']} sha={acc_after['sha256']} "
         f"B sha={_accumulation(b)['sha256']} mempool={len(mempool_after)}")
    assert acc_after["sha256"] == acc_before["sha256"], (
        "rules_state changed across restart")
    assert _accumulation(b)["sha256"] == acc_after["sha256"]
    assert mempool_after == mempool_before, (
        f"mempool changed across restart: before {sorted(mempool_before)} "
        f"after {sorted(mempool_after)}")
    for w, bal in bal_before.items():
        assert a.balance(w) == bal, f"A {w} balance changed across restart"


def test_05_l2_b02_live_mine_after_reorg(two_nodes):
    """Mine one block on A from the post-reorg mempool (readmitted orphans
    + Erin txs). Which txs land and what the tip becomes is RECORDED, not
    pre-judged: this is the durability test of the reorg's tip change."""
    a, b = two_nodes["a"], two_nodes["b"]
    mempool_before = {t["tx_hash"] for t in a.mempool()}
    _log(f"REMINE mempool before: count={len(mempool_before)} "
         f"tx_b={two_nodes['tx_b'] in mempool_before} "
         f"tx_resend={two_nodes['tx_resend'] in mempool_before}")
    mined, status = _mine_if_pending(a)
    assert mined is not None, f"post-reorg mine failed: {status}"
    relayed = _relay(a, b)
    assert a.head()["block_hash"] == b.head()["block_hash"]
    assert a.height() == b.height()
    block_txs = a.head().get("tx_ids") or []
    acc_after = _accumulation(a)
    _log(f"REMINE mined height={a.height()} block_tx_ids="
         f"{[str(t)[:16] for t in block_txs]} "
         f"tx_b_landed={two_nodes['tx_b'] in block_txs} "
         f"tx_resend_landed={two_nodes['tx_resend'] in block_txs} "
         f"acc o26={acc_after['o26']} o27={acc_after['o27']} "
         f"always={acc_after['always']} sha={acc_after['sha256']} "
         f"fold={_fold_accumulation(acc_after)} "
         f"journal_fold={_fold_journal(a)} "
         f"revision_rows={_revision_texts(a)}")
    assert a.height() == 11, f"height after remine is {a.height()}, not 11"
    # The accumulation / folds after the remine are MEASUREMENTS, recorded
    # in the log above and in the work file — deliberately not asserted to
    # a value here.
    assert _accumulation(b)["sha256"] == acc_after["sha256"], (
        "node B accumulation differs from A after remine")
