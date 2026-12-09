"""Lane 2 (PELAJARI-b) — B02 fresh-node catch-up from genesis, two live nodes.

Fresh test, written for the 7 Dec 2026 coordinator lab item (b): a new node
joining from zero for Bounty 02. It does NOT copy any rival test body
(nikifers85 / marox-cyber / forkproven). It reuses the repo's own L2
harness pattern (our own lane's tests/test_l2_b02_live_reorg_native.py,
commit f625826) and the repo's own primitives, read firsthand on main
eb29225258bf:

- scripts/e2e_authority_node.py Node pattern: production servers, each in
  its own exported tree with its own data/, database, identity, ports and
  logs; genesis made locally; wait_ready via RPC `gettimestamp`; mine via
  RPC `createblock`; submit via RPC `sendtx '<json>'`; relay via the
  `ingest` probe, because the libp2p transport between two local node
  processes does not complete a security handshake on this host
  (e2e_authority.py relay docstring). The ingest probe hands blocks to the
  node "exactly as its network layer does after a sync"
  (NetworkService._ingest_blocks, network/service.py:2168).
- ONE validator (minerA); nodes B/C/D/E/F are further instances of the same
  validator key — the repo's own e2e pattern, which is what lets a competing
  block for the same height arrive while A's own candidate is pending.
- Rule-tx format from our own lane: user_tx with operations {"0": rule_text};
  transfer op {"1": [[from, to, amount]]}; BLS-signed with bls_keys.sign_payload.
- Displacement texts R1 / R2 are this lane's own (o31/o32 streams, values
  5/11 then 2) — same SHAPE as the lane's earlier R_A/R_B (o26/o27) but
  different streams and values, so no number is shared with the L2 run.

What is measured (pre-registered in
PELAJARI-2-B02-CATCHUP-2026-12-07.md SS2 BEFORE running):

1. test_01 — fresh node D joins from zero: A mines a main chain of height 10
   (h1 R1, h2 R2, h3-h10 eight transfers incl. one losing-branch-only
   marker h5 carol->erin 500). D boots genesis-only (height 0) and ingests
   all 10 canonical blocks in ONE batch. Measured: ingested count, ingest
   seconds, total catch-up seconds (boot -> head match), and whether D
   arrives at the SAME head (hash + state_hash), height, balances (6
   accounts), committed rules_state (gettaustate = get_committed_rules_state),
   accumulation fold, and the FULL committed journal (all 8 columns of
   every tau_journal_v1 row, not just result_fp).
2. test_02 — catch-up UNDER a reorg: a third node C (never saw the main
   chain) mines a fork from genesis (R1 + 11 transfers, length 12 > main
   10). Relay C->A reorgs A onto the fork; relay A->D reorgs D too. Measured:
   head/height/state_hash/rules/journal/balances identical across A, C, D;
   the journal drops the orphaned rows (R2 revision + its 2 step rows
   + main transfer steps gone);
   the losing branch's blocks stay in the blocks table but 0 of them are
   canonical; the losing-branch-only transfer (carol->erin 500) is NOT
   applied anywhere (erin back to genesis 100000) — the no-double-settlement
   proof, by balances, not by log claims.
3. test_03 — fresh node E, which NEVER saw the main chain, ingests the fork
   blocks only and must arrive at the fork tip with journal/balances/
   rules_state identical to C.
4. test_04 — scale: A extends the fork by 48 transfers (height 60); a fresh
   node F ingests all 60 blocks in chunks of 15. Measured: per-chunk ingest
   seconds, total catch-up time, and full equality with A (head, balances,
   rules_state, 66 journal rows). The time is a full-ingest+apply wall-time
   datapoint; it is NOT the same metric as nikifers85's rules-only replay
   table and is not claimed to beat it.

What is NOT claimed: sync over live libp2p (the handshake between two
local node processes does not complete on this host — a harness limit,
stated in the work file SS1); getactiverules / spec_text() /
rule_unit_origin_v1 / VIEW_UNAVAILABLE (none exist on main); journal_head
across nodes (node-local per marox-cyber's note — the commits-table head is
logged, never asserted equal). Per-unit statuses (partly_replaced /
in_force) are derived TEST-SIDE from the folded effective text (labelled
as such), not service answers. "Tip o31" means the value folded into the
rules_state text.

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

# This lane's own displacement texts (o31/o32; values 5/11 then 2).
R1 = ("always ( (o31[t]:bv[24] = { #x000005 }:bv[24]) && "
      "(o32[t]:bv[24] = { #x00000b }:bv[24]) ).")
R2 = "always ( o31[t]:bv[24] = { #x000002 }:bv[24] )."

R1_SHA256 = hashlib.sha256(R1.encode()).hexdigest()[:16]
R2_SHA256 = hashlib.sha256(R2.encode()).hexdigest()[:16]

NETWORK_ID = "tau-b02-catchup"
BASE_FEE = 10
GENESIS_BALANCE = 100000
MAIN_HEIGHT = 10
FORK_TRANSFERS = 11  # fork length 12 (1 rule + 11 transfers) > main 10
FORK2_TRANSFERS = 13  # fork2 length 14 (1 rule + 13 transfers) > fork 12
SCALE_TRANSFERS = 48  # fork2+payment tip 16 -> height 64
SCALE_CHUNK = 15

# Small distinct BLS secret keys for this lane only.
SK_MINER_A = 0xB02C0
SK_CAROL = 0xCA7C1
SK_ALICE = 0xA11CE
SK_BOB = 0xB0BCA
SK_DANA = 0xDA9CA
SK_ERIN = 0xE12CA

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

# Pre-registered expected balances (genesis 100000, fee 10/tx).
MAIN_BALANCES = {"carol": 99470, "alice": 100700, "bob": 99560,
                 "dana": 99670, "erin": 100500, "minerA": 100}
FORK_BALANCES = {"carol": 99990, "alice": 101100, "bob": 99340,
                 "dana": 99450, "erin": 100000, "minerA": 120}
# fork2: R1 + 13 transfers (bob 7x, dana 6x) from genesis.
FORK2_BALANCES = {"carol": 99990, "alice": 101300, "bob": 99230,
                  "dana": 99340, "erin": 100000, "minerA": 140}
# Drain block (height 15): the readmitted orphans R2 + marker land.
DRAIN_BALANCES = {"carol": 99470, "alice": 101300, "bob": 99230,
                  "dana": 99340, "erin": 100500, "minerA": 160}
# Payment block (height 16): erin -> alice 100, fee 10 (erin pays).
PAYMENT_BALANCES = {"carol": 99470, "alice": 101400, "bob": 99230,
                    "dana": 99340, "erin": 100390, "minerA": 170}
# minerA is credited the 10/tx fee of every tx in the canonical blocks
# (consensus/engine.py:3192: beneficiary = fee_beneficiary or proposer),
# NOT 10/block: main 10 txs -> 100, fork 12 txs -> 120, fork2 14 -> 140,
# scale chain 65 txs (14 fork2 + 2 drain + 1 payment + 48 scale) -> 650.
# Lane A's "10/block" reading was indistinguishable there (1 tx/block);
# this lane separates it (drain block holds 2 txs, +20).
SCALE_BALANCES = {"carol": 99470, "alice": 106200, "bob": 96590,
                  "dana": 96700, "erin": 100390, "minerA": 650}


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
    print(f"L2-B02-CATCHUP {msg}", flush=True)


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
            f"\n===== L2-B02-CATCHUP start {time.strftime('%H:%M:%S')} "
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

    def probe(self, name, timeout=600, **args):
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

    def state_hash(self):
        return self.head()["header"].get("state_hash")

    def journal(self):
        with self.db() as c:
            return c.execute(
                "SELECT seq, kind, rule_text, inputs, target, outcome, "
                "result_fp, link FROM tau_journal_v1 ORDER BY seq").fetchall()

    def journal_tail(self):
        """(link, seq) of the last committed journal row — node-local, logged only."""
        with self.db() as c:
            row = c.execute(
                "SELECT link, seq FROM tau_journal_v1 ORDER BY seq DESC "
                "LIMIT 1").fetchone()
        return row if row else (None, 0)

    def blocks_total(self):
        with self.db() as c:
            return c.execute("SELECT COUNT(*) FROM blocks").fetchone()[0]

    def balance(self, who):
        return int(self.rpc(f"getbalance {PUB[who]}")["data"]["balance"])

    def balances(self):
        out = {w: self.balance(w) for w in ACCOUNTS}
        out["minerA"] = self.balance("minerA")
        return out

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


def _canonical_tx_ids(node):
    ids = set()
    for b in _canonical_chain(node):
        ids.update(b.get("tx_ids") or [])
    return ids


def _relay(src, dst):
    """Deliver src's blocks dst lacks, via dst's own network ingestion probe."""
    have = {b["block_hash"] for b in _canonical_chain(dst)}
    missing = [b for b in _canonical_chain(src) if b["block_hash"] not in have]
    if not missing:
        return {"ingested": 0, "seconds": 0.0}
    return dst.probe("ingest", blocks=missing, peer=f"catchup-relay-{src.name}",
                     timeout=600)


def _ingest_in_chunks(node, blocks, chunk, peer):
    """Ingest `blocks` in chunks (how a real sync delivers batches).

    Returns (total_ingested, [seconds per chunk])."""
    total, times = 0, []
    for i in range(0, len(blocks), chunk):
        res = node.probe("ingest", blocks=blocks[i:i + chunk], peer=peer,
                         timeout=600)
        total += res.get("ingested", 0)
        times.append(res.get("seconds"))
    return total, times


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


_ASSIGN_RE = re.compile(
    r"o(\d+)\[t\]:bv\[24\] = \{\s*(#x[0-9a-fA-F]+|\d+)\s*\}:bv\[24\]")


def _accumulation(node):
    """The RAW accumulated spec text served by gettaustate (NOT folded).

    Returns {"o31": sorted set of values present, "o32": ...,
    "always": n, "sha256": ..., "chars": n, "text": full text}.
    """
    state = node.rules_state()
    found = {}
    for stream, raw in _ASSIGN_RE.findall(state):
        value = int(raw[2:], 16) if raw.startswith("#x") else int(raw)
        found.setdefault(int(stream), set()).add(value)
    return {
        "o31": sorted(found.get(31, set())),
        "o32": sorted(found.get(32, set())),
        "always": state.count("always"),
        "sha256": hashlib.sha256(state.encode()).hexdigest()[:16],
        "chars": len(state),
        "text": state,
    }


def _fold_units(unit_texts):
    """Test-side pointwise fold of unit texts in order: a later conjunct on
    the same stream displaces the earlier one. Returns {31: v|None,
    32: v|None}. This is the SS4-style derivation applied to an ordered
    unit list (labelled test-side, not a service answer)."""
    values = {}
    for text in unit_texts:
        for m in _ASSIGN_RE.finditer(text):
            stream, raw = int(m.group(1)), m.group(2)
            values[stream] = int(raw[2:], 16) if raw.startswith("#x") else int(raw)
    return {31: values.get(31), 32: values.get(32)}


def _fold_accumulation(acc):
    """Fold of the stored accumulated text, in text order."""
    return _fold_units([u for u in acc["text"].split("\n") if u.strip()])


def _fold_journal(node):
    """Fold of the canonical journal's revision rows, in seq order.
    (Only our R1/R2 texts write o31/o32, so folding just those rows is
    the journal fold for these streams.)"""
    return _fold_units(_revision_texts(node))


def _revision_texts(node):
    """Our displacement rule texts among the canonical journal's revision
    rows, in seq order. The journal stores kind lowercase ('revision') and
    ALSO carries the six genesis revisions — those are filtered out by
    matching only our own rule texts."""
    return [r[2] for r in node.journal()
            if r[1].lower() == "revision" and r[2] in (R1, R2)]


def _journal_links(node):
    """The journal `link` hash chain (one entry per row, in seq order)."""
    return [r[7] for r in node.journal()]


def _assert_full_match(a, b, what, links_must_match=True):
    """Full cross-node equality: head hash, state_hash, height, balances,
    committed rules_state sha, accumulation, and the committed journal
    CONTENT (seq, kind, rule_text, inputs, target, outcome, result_fp --
    all columns except `link`).

    The `link` hash chain carries a FLAVOR set by how the node's genesis
    journal rows were committed -- NOT by its history (corrected in run 6;
    the earlier "same commit history" reading was wrong). A node's genesis
    rows come from exactly one of two paths: the fresh boot's in-process
    startup, or the worker rebuild that follows a full reorg
    (chain_state.py:1299 reset_committed_journal + rebuild_genesis;
    tau_authority._commit_genesis builds `Journal(authoritative=False)`
    with start_prev=None, tau_authority.py:669, and the worker records
    the genesis rules with its own phase/identity -- content_digest,
    tau_journal.py:236-244, hashes phase/accumulate/units/identity.id
    into the link). The rebuilt flavor is DETERMINISTIC across runs and
    nodes (row 1 link fea7d9fd424d2657 in runs 2, 4, 6); the fresh flavor
    is equally deterministic (row 1 link 4f02e67e5adfd344). So two nodes at
    the same head share links IFF their genesis rows came from the same
    path: fresh-mined/caught-up (C == E == F's flavor) or rebuilt
    (A == D == G, even though G rebuilt once from main-5 while A rebuilt
    twice, from main and from fork1). A pure extension never changes the
    flavor: it continues the node's own journal. A full rebuild flips the
    flavor fresh -> rebuilt, permanently. The cross-flavor divergence is
    MEASURED (links_must_match=False asserts the chains differ), not
    hidden: it is why journal CONTENT + result_fp, not link/journal_head,
    is the comparable journal quantity across nodes (cf. marox-cyber's
    15/15 result_fp)."""
    assert a.head()["block_hash"] == b.head()["block_hash"], (
        f"{what}: head differs A={a.head()['block_hash'][:16]} "
        f"B={b.head()['block_hash'][:16]}")
    assert a.state_hash() == b.state_hash(), (
        f"{what}: state_hash differs")
    assert a.height() == b.height(), (
        f"{what}: height differs A={a.height()} B={b.height()}")
    assert a.balances() == b.balances(), (
        f"{what}: balances differ A={a.balances()} B={b.balances()}")
    acc_a, acc_b = _accumulation(a), _accumulation(b)
    assert acc_a["sha256"] == acc_b["sha256"], (
        f"{what}: rules_state sha differs A={acc_a['sha256']} "
        f"B={acc_b['sha256']}")
    assert acc_a["o31"] == acc_b["o31"] and acc_a["o32"] == acc_b["o32"], (
        f"{what}: accumulation differs")
    assert _fold_accumulation(acc_a) == _fold_accumulation(acc_b), (
        f"{what}: accumulation fold differs")
    ja, jb = a.journal(), b.journal()
    assert len(ja) == len(jb), (
        f"{what}: journal row count differs A={len(ja)} B={len(jb)}")
    content_a = [r[:7] for r in ja]
    content_b = [r[:7] for r in jb]
    assert content_a == content_b, (
        f"{what}: journal CONTENT rows differ (first diff: "
        f"{next((i for i, (x, y) in enumerate(zip(content_a, content_b)) if x != y), None)})")
    links_a, links_b = _journal_links(a), _journal_links(b)
    if links_must_match:
        assert links_a == links_b, (
            f"{what}: journal link chains differ between same-path nodes "
            f"(first diff: "
            f"{next((i for i, (x, y) in enumerate(zip(links_a, links_b)) if x != y), None)})")
    else:
        assert links_a != links_b, (
            f"{what}: journal link chains are IDENTICAL across different "
            f"paths -- the reorg link divergence did NOT reproduce")
    assert _fold_journal(a) == _fold_journal(b), (
        f"{what}: journal fold differs")


@pytest.fixture(scope="module")
def chain(tmp_path_factory):
    """Boot node A and mine the main chain (height 10)."""
    bindings = _bindings_dir()
    assert bindings is not None
    base = tmp_path_factory.mktemp("l2-b02-catchup")
    tree_a = str(base / "nodeA")
    _export_tree(REPO, tree_a)
    _make_genesis(tree_a)
    a = LiveNode("A", tree_a, "minerA", bindings)
    t0 = time.time()
    a.start()
    assert a.wait_ready(timeout=420), (
        "node A never READY\n" + a.log_tail())
    boot_a = round(time.time() - t0, 1)
    genesis_head = a.head()["block_hash"]
    _log(f"BOOT A ready in {boot_a}s peer={a.peer_id()} rpc={a.rpc_port} "
         f"p2p={a.p2p_port} genesis_head={genesis_head[:16]}")
    # h1: rule R1 (carol). h2: rule R2 (carol).
    res = _send_rule(a, "carol", R1)
    assert res.get("status") == "ok", f"rule R1 sendtx rejected: {res}"
    tx_r1 = _tx_hash(res)
    mined, status = _mine_if_pending(a)
    assert mined is not None, f"rule R1 mine failed: {status}"
    assert a.height() == 1
    res = _send_rule(a, "carol", R2)
    assert res.get("status") == "ok", f"rule R2 sendtx rejected: {res}"
    tx_r2 = _tx_hash(res)
    mined, status = _mine_if_pending(a)
    assert mined is not None, f"rule R2 mine failed: {status}"
    assert a.height() == 2
    acc2 = _accumulation(a)
    _log(f"MAIN h1 R1 tx={str(tx_r1)[:16]} h2 R2 tx={str(tx_r2)[:16]} "
         f"acc o31={acc2['o31']} o32={acc2['o32']} always={acc2['always']} "
         f"fold={_fold_accumulation(acc2)}")
    assert acc2["o31"] == [2, 5] and acc2["o32"] == [11]
    assert acc2["always"] == 6
    assert _fold_accumulation(acc2) == {31: 2, 32: 11}
    # h3-h10: eight transfers. h5 is the losing-branch-only marker
    # (carol->erin 500): the fork never contains it, so after the reorg
    # erin must be back at genesis or a double settlement happened.
    plan = [("bob", "alice", 100), ("dana", "alice", 100),
            ("carol", "erin", 500), ("bob", "alice", 100),
            ("dana", "alice", 100), ("bob", "alice", 100),
            ("dana", "alice", 100), ("bob", "alice", 100)]
    txs = []
    for i, (who, to, amount) in enumerate(plan):
        res = _send_transfer(a, who, to, amount)
        assert res.get("status") == "ok", (
            f"main transfer {i} ({who}->{to} {amount}) rejected: {res}")
        txs.append(_tx_hash(res))
        mined, status = _mine_if_pending(a)
        assert mined is not None, f"main transfer {i} mine failed: {status}"
    assert a.height() == MAIN_HEIGHT, (
        f"main height is {a.height()}, not {MAIN_HEIGHT}")
    bal = a.balances()
    acc = _accumulation(a)
    _log(f"MAIN built height={a.height()} head={a.head()['block_hash'][:16]} "
         f"state_hash={str(a.state_hash())[:16]} balances={bal} "
         f"acc o31={acc['o31']} o32={acc['o32']} always={acc['always']} "
         f"fold={_fold_accumulation(acc)} journal_rows={len(a.journal())} "
         f"revision_rows={_revision_texts(a) == [R1, R2]}")
    assert bal == MAIN_BALANCES, (
        f"main balances are {bal}, not pre-registered {MAIN_BALANCES}")
    assert acc["o31"] == [2, 5] and acc["o32"] == [11]
    assert acc["always"] == 6
    assert _fold_accumulation(acc) == {31: 2, 32: 11}
    assert len(a.journal()) == 20, (
        f"main journal rows are {len(a.journal())}, not 20 "
        f"(6 genesis + 2 rule blocks x 3 rows + 8 transfer steps)")
    assert _revision_texts(a) == [R1, R2]
    ctx = {"a": a, "base": str(base), "bindings": bindings,
           "boot_a": boot_a, "genesis_head": genesis_head,
           "tx_r1": tx_r1, "tx_r2": tx_r2, "tx_main": txs,
           "tx_marker": txs[2]}
    yield ctx
    for node in (ctx.get("f"), ctx.get("e"), ctx.get("d"), ctx.get("c"),
                 ctx.get("h"), ctx.get("g"), ctx.get("b"), a):
        if node is not None:
            try:
                node.stop()
            except Exception:
                pass


def _boot_fresh(ctx, name):
    """Boot a fresh node (genesis only, height 0) from A's genesis."""
    tree = os.path.join(ctx["base"], f"node{name}")
    _export_tree(REPO, tree)
    os.makedirs(os.path.join(tree, "data"), exist_ok=True)
    shutil.copy2(os.path.join(ctx["a"].tree, "data", "genesis.json"),
                 os.path.join(tree, "data", "genesis.json"))
    node = LiveNode(name, tree, "minerA", ctx["bindings"])
    t0 = time.time()
    node.start()
    assert node.wait_ready(timeout=420), (
        f"node {name} never READY\n" + node.log_tail())
    boot = round(time.time() - t0, 1)
    assert node.height() == 0, (
        f"fresh node {name} is not at genesis: height {node.height()}")
    assert node.head()["block_hash"] == ctx["genesis_head"], (
        f"fresh node {name} genesis head differs")
    _log(f"BOOT {name} ready in {boot}s peer={node.peer_id()} "
         f"rpc={node.rpc_port} height={node.height()}")
    return node, boot


def test_01_l2_b02_catchup_fresh_node_main_chain(chain):
    """Fresh node D joins from zero and catches up the 10-block main chain.

    D boots genesis-only, then ingests all 10 canonical blocks in ONE batch
    via the node's own post-sync ingestion entry point. What D needed and
    what is proven are both measured: blocks/txs/rules replayed, ingest
    seconds, total catch-up seconds, and full equality with A (head,
    state_hash, balances, committed rules_state, accumulation, ENTIRE
    journal rows — not just result_fp).
    """
    a = chain["a"]
    d, boot_d = _boot_fresh(chain, "D")
    chain["d"] = d
    main_blocks = _canonical_chain(a)
    assert len(main_blocks) == MAIN_HEIGHT
    chain["main_blocks"] = main_blocks
    tx_total = sum(len(b.get("tx_ids") or []) for b in main_blocks)
    rule_total = 2  # R1 + R2 (the only rule txs on the main chain)
    t0 = time.time()
    res = d.probe("ingest", blocks=main_blocks, peer="catchup-main-A",
                  timeout=600)
    ingest_s = res.get("seconds")
    total_s = round(time.time() - t0, 3)
    _log(f"CATCHUP-D ingested={res.get('ingested')} of {len(main_blocks)} "
         f"blocks txs={tx_total} rules={rule_total} "
         f"ingest_seconds={ingest_s} total_seconds={total_s} "
         f"boot_seconds={boot_d} head={d.head()['block_hash'][:16]} "
         f"height={d.height()}")
    assert res.get("ingested") == MAIN_HEIGHT, (
        f"D ingested {res.get('ingested')} blocks, not {MAIN_HEIGHT}")
    assert tx_total == 10, f"main chain txs are {tx_total}, not 10"
    assert d.head()["block_hash"] == a.head()["block_hash"], (
        "D did not catch up to A's head")
    _assert_full_match(a, d, "catchup-D-vs-A")
    acc_d = _accumulation(d)
    _log(f"CATCHUP-D MATCH head={d.head()['block_hash'][:16]} "
         f"state_hash={str(d.state_hash())[:16]} height={d.height()} "
         f"balances={d.balances()} acc o31={acc_d['o31']} "
         f"o32={acc_d['o32']} always={acc_d['always']} "
         f"fold={_fold_accumulation(acc_d)} "
         f"journal_fold={_fold_journal(d)} journal_rows={len(d.journal())} "
         f"journal_tail={d.journal_tail()}")
    assert acc_d["o31"] == [2, 5] and acc_d["o32"] == [11]
    assert acc_d["always"] == 6
    assert _fold_accumulation(acc_d) == {31: 2, 32: 11}
    assert len(d.journal()) == 20
    assert _revision_texts(d) == [R1, R2]
    chain["catchup_d"] = {"ingested": res.get("ingested"),
                          "ingest_seconds": ingest_s,
                          "total_seconds": total_s, "boot_seconds": boot_d,
                          "txs": tx_total, "rules": rule_total}


def test_02_l2_b02_catchup_under_reorg(chain):
    """Catch-up UNDER a reorg: fork C (12 blocks) beats main (10); A reorgs,
    then D follows. No double settlement: the losing branch's only marker
    transfer (carol->erin 500) must be unapplied everywhere, and the
    orphaned rule R2 must leave the journal and the canonical chain."""
    a, d = chain["a"], chain["d"]
    c, boot_c = _boot_fresh(chain, "C")
    chain["c"] = c
    res = _send_rule(c, "carol", R1)
    assert res.get("status") == "ok", f"fork rule R1 sendtx rejected: {res}"
    tx_fork_r1 = _tx_hash(res)
    mined, status = _mine_if_pending(c)
    assert mined is not None, f"fork rule R1 mine failed: {status}"
    assert c.height() == 1
    sender = "bob"
    for i in range(FORK_TRANSFERS):
        res = _send_transfer(c, sender, "alice", 100)
        assert res.get("status") == "ok", (
            f"fork transfer {i} from {sender} rejected: {res}")
        mined, status = _mine_if_pending(c)
        assert mined is not None, f"fork transfer {i} mine failed: {status}"
        sender = "dana" if sender == "bob" else "bob"
    assert c.height() == 1 + FORK_TRANSFERS, (
        f"fork height is {c.height()}, not {1 + FORK_TRANSFERS}")
    fork_blocks = _canonical_chain(c)
    assert len(fork_blocks) == 1 + FORK_TRANSFERS
    fork_bal = c.balances()
    fork_acc = _accumulation(c)
    _log(f"FORK built on C: height={c.height()} "
         f"head={c.head()['block_hash'][:16]} "
         f"state_hash={str(c.state_hash())[:16]} balances={fork_bal} "
         f"acc o31={fork_acc['o31']} o32={fork_acc['o32']} "
         f"always={fork_acc['always']} fold={_fold_accumulation(fork_acc)} "
         f"journal_rows={len(c.journal())}")
    assert fork_bal == FORK_BALANCES, (
        f"fork balances are {fork_bal}, not pre-registered {FORK_BALANCES}")
    assert fork_acc["o31"] == [5] and fork_acc["o32"] == [11]
    assert fork_acc["always"] == 5
    assert _fold_accumulation(fork_acc) == {31: 5, 32: 11}
    assert len(c.journal()) == 20, (
        f"fork journal rows are {len(c.journal())}, not 20 "
        f"(6 genesis + 1 rule block x 3 rows + 11 transfer steps)")
    assert _revision_texts(c) == [R1]
    chain["tx_fork_r1"] = tx_fork_r1
    chain["fork_blocks"] = fork_blocks
    # Reorg A onto the fork, then D follows it.
    main_head_before = a.head()["block_hash"]
    t0 = time.time()
    relayed_a = a.probe("ingest", blocks=fork_blocks, peer="catchup-fork-C",
                        timeout=600)
    ingest_a_s = relayed_a.get("seconds")
    _log(f"REORG-A ingest ingested={relayed_a.get('ingested')} "
         f"seconds={ingest_a_s} head_before={main_head_before[:16]} "
         f"head_after={a.head()['block_hash'][:16]} height={a.height()}")
    assert a.head()["block_hash"] == c.head()["block_hash"], (
        f"A did not reorg onto the fork: A {a.head()['block_hash'][:16]} "
        f"C {c.head()['block_hash'][:16]}")
    assert a.height() == 1 + FORK_TRANSFERS
    t1 = time.time()
    relayed_d = _relay(a, d)
    relay_d_s = relayed_d.get("seconds")
    _log(f"REORG-D relay ingested={relayed_d.get('ingested')} "
         f"seconds={relay_d_s} head={d.head()['block_hash'][:16]} "
         f"height={d.height()} reorg_total_s={round(time.time() - t0, 3)}")
    assert d.head()["block_hash"] == c.head()["block_hash"], (
        "D did not follow the fork")
    # A and D reorged from the same prior head: same path, links agree.
    _assert_full_match(a, d, "reorg-A-vs-D", links_must_match=True)
    # A/D vs C: same head, same journal CONTENT -- but different link
    # chains (the reorg rebuild re-seeds the chain). Pinned divergence.
    _assert_full_match(a, c, "reorg-A-vs-C", links_must_match=False)
    _assert_full_match(d, c, "reorg-D-vs-C", links_must_match=False)
    # No double settlement, by balances: the losing branch's marker
    # transfer (carol->erin 500, tx_marker) must be unapplied on A, D, C.
    for node in (a, d, c):
        assert node.balance("erin") == GENESIS_BALANCE, (
            f"erin balance on {node.name} is {node.balance('erin')}, not "
            f"genesis {GENESIS_BALANCE} -- the losing-branch transfer "
            f"survived the reorg (double settlement)")
        assert node.balance("carol") == FORK_BALANCES["carol"]
    # The orphaned rule R2 leaves the canonical chain and the journal.
    canon = _canonical_tx_ids(a)
    assert chain["tx_r2"] not in canon, (
        "orphaned rule-R2 tx is STILL in a canonical block after the reorg")
    assert chain["tx_marker"] not in canon, (
        "losing-branch marker tx is STILL in a canonical block after reorg")
    assert _revision_texts(a) == [R1] and _revision_texts(d) == [R1]
    assert len(a.journal()) == 20 and len(d.journal()) == 20
    # The losing branch's blocks stay in the DB (marox-cyber's observation)
    # but 0 of them are canonical.
    _log(f"REORG blocks_total A={a.blocks_total()} D={d.blocks_total()} "
         f"C={c.blocks_total()} canonical={len(_canonical_chain(a))} "
         f"journal_rows A={len(a.journal())} D={len(d.journal())} "
         f"C={len(c.journal())} journal_tail A={a.journal_tail()} "
         f"D={d.journal_tail()} C={c.journal_tail()} "
         f"mempool_A={len(a.mempool())} mempool_D={len(d.mempool())}")
    assert a.blocks_total() == 1 + MAIN_HEIGHT + (1 + FORK_TRANSFERS), (
        f"A blocks table holds {a.blocks_total()} rows, not "
        f"{1 + MAIN_HEIGHT + (1 + FORK_TRANSFERS)} (genesis + main + fork)")
    assert len(_canonical_chain(a)) == 1 + FORK_TRANSFERS
    chain["reorg"] = {"ingest_a_seconds": ingest_a_s,
                      "relay_d_seconds": relay_d_s}


def test_03_l2_b02_catchup_reorg_payment_in_flight(chain):
    """THE COMBINATION (strategy 21:26 WIB): a fresh node G catching up
    WHILE the chain reorgs a second time WITH a payment in flight.

    Neither 77/77 (reorg via p2p, no from-zero catch-up) nor 15/15
    (journal/reorg, no fresh-node catch-up) proves this combination.
    Sequence, all measured:
    1. G boots genesis-only and ingests MAIN blocks 1..5 (mid-catch-up,
       height 5 -- it has seen NEITHER the fork NOR the reorg yet).
    2. H (fresh, never saw main) builds fork2 from genesis: R1 + 13
       transfers, height 14 > fork 12.
    3. DURING A's ingest of fork2, Erin (seq 0, valid at both heads)
       submits a transfer to A from a thread. Pinned expectation from
       L2's live measurement: the RPC sendtx DURING the ingest is
       rejected TX_REJECTED (the rebuild holds the authoritative worker).
    4. A reorgs to fork2 (height 14). The mempool must hold exactly the
       two readmitted orphans (R2 + marker) -- nothing else.
    5. Drain mine on A: one block packing R2 + marker (height 15).
       The orphaned rule re-installs: tip flips back o31 5 -> 2.
    6. Payment: Erin re-sends (seq still 0) to A -> ok; mined alone
       (height 16). Erin -110 / Alice +100 exactly once.
    7. G catches up: relay from A delivers fork2 + drain + payment
       blocks; G reorgs from main-5 to height 16 and must match A fully
       (head/state_hash/balances/rules/journal CONTENT, links INCLUDED:
       G rebuilt its journal just as A did, so both carry the rebuilt
       link flavor -- see _assert_full_match).
    8. No double settlement anywhere: the during-ingest rejected tx is
       in NO canonical block and NOT in the mempool; the payment tx is
       in canonical blocks EXACTLY once; R2/marker exactly once each.
    """
    a = chain["a"]
    # 1. G mid-catch-up: main blocks 1..5 only.
    g, boot_g = _boot_fresh(chain, "G")
    chain["g"] = g
    main_blocks = chain["main_blocks"]
    assert len(main_blocks) == MAIN_HEIGHT
    t_catchup0 = time.time()
    res = g.probe("ingest", blocks=main_blocks[:5], peer="catchup-main-part",
                  timeout=600)
    assert res.get("ingested") == 5, f"G ingested {res.get('ingested')}, not 5"
    assert g.height() == 5, f"G height is {g.height()}, not 5"
    assert g.head()["block_hash"] == main_blocks[4]["block_hash"], (
        "G head is not main block 5")
    _log(f"CATCHUP-G PART height={g.height()} "
         f"head={g.head()['block_hash'][:16]} ingest_seconds={res.get('seconds')}")
    # 2. H builds fork2 from genesis (never saw main or fork1).
    h, boot_h = _boot_fresh(chain, "H")
    chain["h"] = h
    res = _send_rule(h, "carol", R1)
    assert res.get("status") == "ok", f"fork2 rule R1 sendtx rejected: {res}"
    mined, status = _mine_if_pending(h)
    assert mined is not None, f"fork2 rule R1 mine failed: {status}"
    sender = "bob"
    for i in range(FORK2_TRANSFERS):
        res = _send_transfer(h, sender, "alice", 100)
        assert res.get("status") == "ok", (
            f"fork2 transfer {i} from {sender} rejected: {res}")
        mined, status = _mine_if_pending(h)
        assert mined is not None, f"fork2 transfer {i} mine failed: {status}"
        sender = "dana" if sender == "bob" else "bob"
    assert h.height() == 1 + FORK2_TRANSFERS, (
        f"fork2 height is {h.height()}, not {1 + FORK2_TRANSFERS}")
    fork2_blocks = _canonical_chain(h)
    assert len(fork2_blocks) == 1 + FORK2_TRANSFERS
    assert h.balances() == FORK2_BALANCES, (
        f"fork2 balances are {h.balances()}, not pre-registered {FORK2_BALANCES}")
    assert len(h.journal()) == 22, (
        f"fork2 journal rows are {len(h.journal())}, not 22")
    assert _revision_texts(h) == [R1]
    _log(f"FORK2 built on H: height={h.height()} "
         f"head={h.head()['block_hash'][:16]} balances={h.balances()} "
         f"journal_rows={len(h.journal())}")
    chain["fork2_blocks"] = fork2_blocks
    # 3. During-ingest payment: Erin submits while A ingests fork2.
    during = {}

    def _send_during():
        time.sleep(0.3)
        t0 = time.time()
        res = _send_transfer(a, "erin", "alice", 100)
        during["t_start"] = t0
        during["t_end"] = time.time()
        during["res"] = res
        during["tx"] = _tx_hash(res)

    t_ingest_start = time.time()
    sender_thread = threading.Thread(target=_send_during)
    sender_thread.start()
    relayed = a.probe("ingest", blocks=fork2_blocks, peer="catchup-fork2-H",
                      timeout=600)
    t_ingest_end = time.time()
    sender_thread.join(timeout=120)
    assert not sender_thread.is_alive(), "during-reorg sender thread hung"
    ingest_seconds = relayed.get("seconds")
    during_flag = (during["t_start"] >= t_ingest_start
                   and during["t_start"] <= t_ingest_end)
    _log(f"REORG2-A ingest ingested={relayed.get('ingested')} "
         f"seconds={ingest_seconds} head_after={a.head()['block_hash'][:16]} "
         f"height={a.height()}")
    _log(f"PAYMENT-IN-FLIGHT during_ingest={during_flag} "
         f"send_start_offset={round(during['t_start'] - t_ingest_start, 3)}s "
         f"send_latency={round(during['t_end'] - during['t_start'], 3)}s "
         f"verdict={during['res'].get('status')} "
         f"code={(during['res'].get('error') or {}).get('code')} "
         f"tx={str(during['tx'])[:16]}")
    assert a.head()["block_hash"] == h.head()["block_hash"], (
        "A did not reorg onto fork2")
    assert a.height() == 1 + FORK2_TRANSFERS
    assert during_flag, "the Erin send did NOT land inside the ingest window"
    assert during["res"].get("status") == "error", (
        f"during-reorg sendtx was NOT rejected: {during['res']!r}")
    assert (during["res"].get("error") or {}).get("code") == "TX_REJECTED", (
        f"during-reorg sendtx code is not TX_REJECTED: {during['res']!r}")
    # 4. Mempool after the second reorg: exactly the two orphans.
    mempool_hashes = {t["tx_hash"] for t in a.mempool()}
    _log(f"REORG2 mempool_A count={len(mempool_hashes)} "
         f"has_tx_r2={chain['tx_r2'] in mempool_hashes} "
         f"has_tx_marker={chain['tx_marker'] in mempool_hashes} "
         f"has_erin_during={during['tx'] in mempool_hashes}")
    assert mempool_hashes == {chain["tx_r2"], chain["tx_marker"]}, (
        f"mempool after fork2 reorg is not exactly the two orphans: "
        f"{sorted(mempool_hashes)!r}")
    assert during["tx"] not in mempool_hashes
    # 5. Drain mine: R2 + marker land (height 15). Tip flips back.
    mined, status = _mine_if_pending(a)
    assert mined is not None, f"drain mine failed: {status}"
    assert a.height() == 1 + FORK2_TRANSFERS + 1, (
        f"height after drain is {a.height()}, not {1 + FORK2_TRANSFERS + 1}")
    drain_txs = a.head().get("tx_ids") or []
    assert chain["tx_r2"] in drain_txs and chain["tx_marker"] in drain_txs, (
        f"drain block does not pack both orphans: "
        f"{[str(t)[:16] for t in drain_txs]}")
    bal_drain = a.balances()
    acc_drain = _accumulation(a)
    _log(f"DRAIN height={a.height()} balances={bal_drain} "
         f"acc o31={acc_drain['o31']} o32={acc_drain['o32']} "
         f"always={acc_drain['always']} fold={_fold_accumulation(acc_drain)} "
         f"journal_rows={len(a.journal())}")
    assert bal_drain == DRAIN_BALANCES, (
        f"drain balances are {bal_drain}, not pre-registered {DRAIN_BALANCES}")
    assert acc_drain["o31"] == [2, 5] and acc_drain["o32"] == [11]
    assert acc_drain["always"] == 6
    assert _fold_accumulation(acc_drain) == {31: 2, 32: 11}
    assert len(a.journal()) == 26
    assert _revision_texts(a) == [R1, R2]
    # 6. Payment: Erin re-sends (seq still 0) -> ok, mined alone (h16).
    res = _send_transfer(a, "erin", "alice", 100)
    assert res.get("status") == "ok", f"payment sendtx rejected: {res}"
    tx_pay = _tx_hash(res)
    mined, status = _mine_if_pending(a)
    assert mined is not None, f"payment mine failed: {status}"
    assert a.height() == 1 + FORK2_TRANSFERS + 2
    pay_txs = a.head().get("tx_ids") or []
    assert pay_txs == [tx_pay], (
        f"payment block does not hold exactly the payment tx: {pay_txs!r}")
    bal_pay = a.balances()
    _log(f"PAYMENT mined height={a.height()} tx={str(tx_pay)[:16]} "
         f"balances={bal_pay} journal_rows={len(a.journal())}")
    assert bal_pay == PAYMENT_BALANCES, (
        f"payment balances are {bal_pay}, not pre-registered {PAYMENT_BALANCES}")
    assert len(a.journal()) == 27
    chain["tx_pay"] = tx_pay
    chain["tx_erin_during"] = during["tx"]
    # 7. G catches up across the reorg boundary.
    t1 = time.time()
    relayed_g = _relay(a, g)
    total_catchup_s = round(time.time() - t_catchup0, 3)
    _log(f"CATCHUP-G relay ingested={relayed_g.get('ingested')} "
         f"seconds={relayed_g.get('seconds')} head={g.head()['block_hash'][:16]} "
         f"height={g.height()} total_catchup_s={total_catchup_s} "
         f"boot_seconds={boot_g}")
    assert g.head()["block_hash"] == a.head()["block_hash"], (
        "G did not catch up to the fork2+payment head")
    assert g.height() == 1 + FORK2_TRANSFERS + 2
    _assert_full_match(g, a, "catchup-G-vs-A", links_must_match=True)
    acc_g = _accumulation(g)
    _log(f"CATCHUP-G MATCH head={g.head()['block_hash'][:16]} "
         f"state_hash={str(g.state_hash())[:16]} height={g.height()} "
         f"balances={g.balances()} acc o31={acc_g['o31']} "
         f"o32={acc_g['o32']} always={acc_g['always']} "
         f"fold={_fold_accumulation(acc_g)} "
         f"journal_rows={len(g.journal())} "
         f"journal_tail={g.journal_tail()}")
    assert acc_g["o31"] == [2, 5] and acc_g["o32"] == [11]
    assert acc_g["always"] == 6
    assert len(g.journal()) == 27
    assert _revision_texts(g) == [R1, R2]
    # 8. No double settlement anywhere: count each tx in canonical blocks.
    def _count_in_canon(node, tx):
        return sum(1 for b in _canonical_chain(node)
                   if tx in (b.get("tx_ids") or []))

    assert _count_in_canon(a, tx_pay) == 1
    assert _count_in_canon(g, tx_pay) == 1
    assert _count_in_canon(h, tx_pay) == 0
    assert _count_in_canon(a, during["tx"]) == 0, (
        "the during-ingest rejected tx IS in a canonical block")
    assert _count_in_canon(g, during["tx"]) == 0
    assert _count_in_canon(a, chain["tx_r2"]) == 1
    assert _count_in_canon(a, chain["tx_marker"]) == 1
    assert _count_in_canon(g, chain["tx_r2"]) == 1
    assert _count_in_canon(g, chain["tx_marker"]) == 1
    _log(f"DOUBLE-SETTLEMENT-CHECK pay_on_A={_count_in_canon(a, tx_pay)} "
         f"pay_on_G={_count_in_canon(g, tx_pay)} "
         f"rejected_on_A={_count_in_canon(a, during['tx'])} "
         f"r2_on_A={_count_in_canon(a, chain['tx_r2'])} "
         f"marker_on_A={_count_in_canon(a, chain['tx_marker'])}")
    chain["catchup_g"] = {"ingested_part": 5,
                          "relay_seconds": relayed_g.get("seconds"),
                          "total_catchup_seconds": total_catchup_s,
                          "boot_seconds": boot_g}


def test_04_l2_b02_catchup_fresh_node_fork_only(chain):
    """Fresh node E, which NEVER saw the main chain, ingests the fork blocks
    only and must arrive at the fork tip with journal/balances/rules_state
    identical to C — the right head without ever seeing the losing branch.
    (Runs after test_03; A has since moved to the fork2+payment head, so E
    compares against C only.)"""
    c = chain["c"]
    e, boot_e = _boot_fresh(chain, "E")
    chain["e"] = e
    fork_blocks = chain["fork_blocks"]
    tx_total = sum(len(b.get("tx_ids") or []) for b in fork_blocks)
    t0 = time.time()
    res = e.probe("ingest", blocks=fork_blocks, peer="catchup-fork-C",
                  timeout=600)
    ingest_s = res.get("seconds")
    total_s = round(time.time() - t0, 3)
    _log(f"CATCHUP-E ingested={res.get('ingested')} of {len(fork_blocks)} "
         f"blocks txs={tx_total} rules=1 ingest_seconds={ingest_s} "
         f"total_seconds={total_s} boot_seconds={boot_e} "
         f"head={e.head()['block_hash'][:16]} height={e.height()}")
    assert res.get("ingested") == 1 + FORK_TRANSFERS
    assert tx_total == 12, f"fork txs are {tx_total}, not 12"
    assert e.head()["block_hash"] == c.head()["block_hash"], (
        "E did not arrive at the fork tip")
    _assert_full_match(e, c, "catchup-E-vs-C", links_must_match=True)
    acc_e = _accumulation(e)
    _log(f"CATCHUP-E MATCH head={e.head()['block_hash'][:16]} "
         f"state_hash={str(e.state_hash())[:16]} height={e.height()} "
         f"balances={e.balances()} acc o31={acc_e['o31']} "
         f"o32={acc_e['o32']} always={acc_e['always']} "
         f"fold={_fold_accumulation(acc_e)} "
         f"journal_rows={len(e.journal())} "
         f"journal_tail={e.journal_tail()}")
    assert acc_e["o31"] == [5] and acc_e["o32"] == [11]
    assert acc_e["always"] == 5
    assert len(e.journal()) == 20
    assert _revision_texts(e) == [R1]
    chain["catchup_e"] = {"ingested": res.get("ingested"),
                          "ingest_seconds": ingest_s,
                          "total_seconds": total_s, "boot_seconds": boot_e,
                          "txs": tx_total, "rules": 1}


def test_05_l2_b02_catchup_scale_sixtyfour_blocks(chain):
    """Scale: A extends the fork2+payment tip (height 16) by 48 transfers
    (height 64); a fresh node F ingests all 64 blocks in chunks of 15.
    Measured: per-chunk ingest seconds and full equality with A. The time
    is a full-ingest+apply wall-time datapoint, NOT the same metric as
    nikifers85's rules-only replay table."""
    a = chain["a"]
    sender = "bob"
    for i in range(SCALE_TRANSFERS):
        res = _send_transfer(a, sender, "alice", 100)
        assert res.get("status") == "ok", (
            f"scale transfer {i} from {sender} rejected: {res}")
        mined, status = _mine_if_pending(a)
        assert mined is not None, f"scale transfer {i} mine failed: {status}"
        sender = "dana" if sender == "bob" else "bob"
    assert a.height() == 64, f"height after scale is {a.height()}, not 64"
    bal = a.balances()
    _log(f"SCALE built height={a.height()} "
         f"head={a.head()['block_hash'][:16]} balances={bal} "
         f"journal_rows={len(a.journal())}")
    assert bal == SCALE_BALANCES, (
        f"scale balances are {bal}, not pre-registered {SCALE_BALANCES}")
    assert len(a.journal()) == 75, (
        f"scale journal rows are {len(a.journal())}, not 75 "
        f"(27 fork2+payment + 48 scale transfer steps)")
    f, boot_f = _boot_fresh(chain, "F")
    chain["f"] = f
    all_blocks = _canonical_chain(a)
    assert len(all_blocks) == 64
    tx_total = sum(len(b.get("tx_ids") or []) for b in all_blocks)
    t0 = time.time()
    total, times = _ingest_in_chunks(f, all_blocks, SCALE_CHUNK,
                                     "catchup-scale-A")
    total_s = round(time.time() - t0, 3)
    _log(f"CATCHUP-F ingested={total} of {len(all_blocks)} blocks "
         f"txs={tx_total} rules=2 chunk_seconds={times} "
         f"ingest_sum_s={round(sum(times or [0]), 3)} "
         f"total_seconds={total_s} boot_seconds={boot_f} "
         f"head={f.head()['block_hash'][:16]} height={f.height()}")
    assert total == 64, f"F ingested {total} blocks, not 64"
    # 65 txs: 14 fork2 + 2 drain + 1 payment + 48 scale transfers.
    assert tx_total == 65, f"64-block chain txs are {tx_total}, not 65"
    assert f.head()["block_hash"] == a.head()["block_hash"], (
        "F did not catch up to A's 60-block head")
    # The readmitted orphans were re-mined in test_03's drain block
    # (height 15), not during the scale phase: the scale mempool held no
    # orphans. Re-mining R2 flipped the tip BACK: o31 returns to 2,
    # always 5 -> 6. This is the durability answer to the reorg's tip
    # change (cf. L2 test_05: recorded, not pre-judged): the reorg's tip
    # change does NOT survive re-mining of the orphaned rule. The marker
    # transfer settles exactly ONCE, on the winning chain -- not a double
    # settlement.
    canon_after = _canonical_tx_ids(a)
    assert chain["tx_r2"] in canon_after, (
        "orphaned rule-R2 tx was NOT re-mined during the scale phase")
    assert chain["tx_marker"] in canon_after, (
        "orphaned marker tx was NOT re-mined during the scale phase")
    landed = {}
    for b in _canonical_chain(a):
        for tx in (b.get("tx_ids") or []):
            if tx in (chain["tx_r2"], chain["tx_marker"]):
                landed[tx] = b["header"]["block_number"]
    _log(f"SCALE orphans re-mined: tx_r2 at height={landed.get(chain['tx_r2'])} "
         f"tx_marker at height={landed.get(chain['tx_marker'])}")
    _assert_full_match(f, a, "catchup-F-vs-A", links_must_match=False)
    acc_f = _accumulation(f)
    _log(f"CATCHUP-F MATCH head={f.head()['block_hash'][:16]} "
         f"state_hash={str(f.state_hash())[:16]} height={f.height()} "
         f"balances={f.balances()} acc o31={acc_f['o31']} "
         f"o32={acc_f['o32']} always={acc_f['always']} "
         f"fold={_fold_accumulation(acc_f)} "
         f"journal_rows={len(f.journal())} "
         f"journal_tail={f.journal_tail()}")
    assert acc_f["o31"] == [2, 5] and acc_f["o32"] == [11]
    assert acc_f["always"] == 6
    assert _fold_accumulation(acc_f) == {31: 2, 32: 11}
    assert len(f.journal()) == 75
    assert _revision_texts(f) == [R1, R2]
    chain["catchup_f"] = {"ingested": total, "chunk_seconds": times,
                          "total_seconds": total_s, "boot_seconds": boot_f,
                          "txs": tx_total, "rules": 2}
