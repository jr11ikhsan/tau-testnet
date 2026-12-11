"""Tau B02 record + failed rows + clauses at an earlier block, measured.

Own texts/keys/network (o121..o131 live, o141.. synthetic scale),
reusing this team's own catch-up harness. This closes the two cells
the 2026-12-10 revision declared open: "the command, the record and
the service are still design" (the record and its read service are
built here as a fork prototype; no production command) and "clauses
at an earlier block".

Design under test (continued from that revision, not a sidecar that
best-effort mirrors whatever it finds):

- The record is derived in one pass from the canonical chain (walked
  from canonical_head_hash through previous_hash, never "highest
  block number") and the committed journal. The journal hash chain
  is verified with main's own tau_journal.verify_entries before any
  row is written; a corrupt, emptied or missing journal refuses the
  whole build with a labelled error (fail-closed, same posture the
  node itself measured on 2026-12-10). Journal revisions no canonical
  user transaction accounts for (the consensus/transfer baseline
  measured in this run) are counted as system revisions, never
  silently dropped or attributed to an account.
- One outcome row per canonical rule transaction, in chain order,
  hash-linked to the previous row. Accepted: the journal revision
  row written at apply is the source (seq + outcome copied from it).
  Failed at apply (canonical in the block body, no journal revision
  -- the shared-budget cell measured 2026-12-09): the reason is
  re-derived by re-running main's own screen_shared_rule_budget,
  the exact function admission and apply share, against the count
  and nodes the record has accumulated up to that transaction. If
  that screen does not refuse it, the reason stays not_recorded;
  no class is invented.
- Per block, the engine spec text and its sha for the shared user
  units (get_current_spec on an isolated engine fed the accepted
  units through i0 in chain order; the system baseline is counted
  separately, above) -- the text the 2026-12-10 revision said the
  record must hold, not gettaustate's.
- Reads answer under the 57.4 ms design budget derived 2026-12-10,
  or a labelled deadline_exceeded with no partial data. Unknown
  height/hash, a fork block that is in the DB but not canonical,
  and a caller head that is not the record head each get their own
  label, never a guessed view.

Live scenario: ten rules from three accounts fill the shared budget
on A (snapshot of journal revisions + gettaustate sha at every
height); F is admitted on B at count 9, the 10th arrives, B drops F
at apply; a variant of B's tip carrying F in its body is ingested by
fresh D, so F is canonical yet failed -- exactly the row main does
not write. The record is then built from D's own DB and checked
against the live snapshots at every height, forwards and backwards.

Varied retest: boundaries (h0/h1/tip/tip+1, unknown account, the
failed account), reversed query order, hostile copies (journal
corrupt/emptied/dropped, record row tampered, fork block inserted,
canonical head switched in a DB copy), fresh environment (record
rebuilt from scratch twice, links and spec shas must be identical),
and scale (a synthetic 2000-block node DB, labelled synthetic: 10
accepted, 1990 budget-failed rows, 2000 journal step rows).

Open, stated: no production command or RPC; o5 clause-registry
history is not in this record (shared user rules only); libp2p live
sync unmeasured; the reorg cell is a canonical-head switch in a DB
copy, not a live network reorg.

Skip gate: native tau module must be importable (mock job SKIPs).
"""

import contextlib
import copy
import hashlib
import io
import json
import os
import shutil
import sqlite3
import statistics
import time

import pytest

import test_l2_b02_catchup_native as H
from bls_keys import pubkey_hex, sign_payload

_KEYS = {
    "minerA": 0xB02E0,
    "carol": 0xCA7E1,
    "alice": 0xA11E2,
    "bob": 0xB0BE3,
    "dana": 0xDA9E4,
    "erin": 0xE12E5,
}
PUB = {}
KEYS = {}
BUDGET_MS = 57.4  # design budget derived and posted 2026-12-10


@pytest.fixture(scope="module", autouse=True)
def _rekey_harness():
    global PUB, KEYS
    saved = (H.NETWORK_ID, H.KEYS, H.PUB, H.SK_MINER_A)
    H.NETWORK_ID = "tau-b02-record"
    H.KEYS = dict(_KEYS)
    H.PUB = {name: pubkey_hex(sk) for name, sk in H.KEYS.items()}
    H.SK_MINER_A = H.KEYS["minerA"]
    PUB = H.PUB
    KEYS = H.KEYS
    yield
    H.NETWORK_ID, H.KEYS, H.PUB, H.SK_MINER_A = saved


def _rule(stream, value):
    return (f"always ( o{stream}[t]:bv[24] = "
            f"{{ #x{value:06x} }}:bv[24] ).")


SENDERS = ["carol", "alice", "bob", "carol", "alice",
           "bob", "carol", "alice", "bob", "carol"]
GOOD = [_rule(121 + i, 2 * i + 1) for i in range(10)]  # o121=1..o130=19
F = _rule(131, 21)
FEE = 10
GEN = 100000

pytestmark = pytest.mark.skipif(
    not H._native_available(), reason="native tau module not built")


def _log(msg):
    print(f"B02-RECORD {msg}", flush=True)


def _sha(text):
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def _p95(values):
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1,
                       int(round(0.95 * (len(ordered) - 1))))]


def _timed(fn, n):
    times, last = [], None
    for _ in range(n):
        t0 = time.perf_counter()
        last = fn()
        times.append((time.perf_counter() - t0) * 1000)
    return {"n": n, "median_ms": round(statistics.median(times), 3),
            "p95_ms": round(_p95(times), 3),
            "max_ms": round(max(times), 3)}, last


# ---------------------------------------------------------------------
# The record prototype: build from a node DB, then serve labelled reads.
# ---------------------------------------------------------------------

class RecordRefused(Exception):
    def __init__(self, label, detail):
        super().__init__(f"{label}: {detail}")
        self.label = label


def _journal_rows(conn):
    try:
        rows = conn.execute(
            "SELECT seq, kind, phase, rule_text, inputs, target, "
            "accumulate, units, outcome, result_fp, identity, prev, link "
            "FROM tau_journal_v1 ORDER BY seq").fetchall()
    except sqlite3.OperationalError as exc:
        raise RecordRefused("journal_missing", str(exc))
    return [{"seq": int(r[0]), "kind": r[1], "phase": r[2],
             "rule_text": r[3], "inputs": json.loads(r[4] or "{}"),
             "target": r[5], "accumulate": bool(r[6]),
             "units": [tuple(u) for u in json.loads(r[7] or "[]")],
             "outcome": r[8], "result_fingerprint": r[9],
             "identity": json.loads(r[10]) if r[10] else None,
             "prev": r[11], "link": r[12]} for r in rows]


def build_record(node_db, record_path):
    """One deterministic pass: canonical chain + verified journal."""
    from consensus.admission import (counts_toward_shared_budget,
                                     screen_shared_rule_budget,
                                     shared_rule_shape)
    from consensus.governance import (DEFAULT_SHARED_RULE_LIMITS,
                                      SharedRuleLimits)
    from tau_journal import DivergenceError, journal_from_rows, verify_entries
    from tau_native import TauInterface

    t0 = time.perf_counter()
    conn = sqlite3.connect(f"file:{node_db}?mode=ro", uri=True, timeout=10)
    try:
        head_hash = conn.execute(
            "SELECT value FROM chain_state WHERE key='canonical_head_hash'"
        ).fetchone()[0]
        blocks = {h: json.loads(d) for h, d in conn.execute(
            "SELECT block_hash, block_data FROM blocks")}
        raw_limits = conn.execute(
            "SELECT value FROM chain_state WHERE key='shared_rule_limits'"
        ).fetchone()
        rows = _journal_rows(conn)
    finally:
        conn.close()
    limits = (SharedRuleLimits(**json.loads(raw_limits[0]))
              if raw_limits else DEFAULT_SHARED_RULE_LIMITS)

    chain, cur = [], head_hash
    while cur in blocks:
        chain.append(blocks[cur])
        if int(blocks[cur]["header"]["block_number"]) == 0:
            break
        cur = blocks[cur]["header"]["previous_hash"]
    chain.reverse()
    height = int(chain[-1]["header"]["block_number"])
    if height > 0 and not rows:
        raise RecordRefused(
            "journal_empty",
            f"canonical height {height} but the committed journal is empty")
    try:
        entries = journal_from_rows(rows).entries()
        verify_entries(entries)
    except DivergenceError as exc:
        raise RecordRefused("journal_corrupt", str(exc))
    revisions = [e for e in entries
                 if e.kind == "revision" and e.rule_text]

    if os.path.exists(record_path):
        os.remove(record_path)
    rec = sqlite3.connect(record_path)
    rec.executescript(
        "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);"
        "CREATE TABLE outcomes (height INTEGER, block_hash TEXT, "
        " tx_index INTEGER, tx_id TEXT, sender TEXT, rule_text TEXT, "
        " status TEXT, reason TEXT, journal_seq INTEGER, outcome TEXT, "
        " link TEXT);"
        "CREATE INDEX idx_out_sender ON outcomes(sender, height);"
        "CREATE INDEX idx_out_tx ON outcomes(tx_id);"
        "CREATE TABLE engine_specs (spec_sha TEXT PRIMARY KEY, "
        " engine_spec TEXT);"
        "CREATE TABLE block_specs (height INTEGER PRIMARY KEY, "
        " block_hash TEXT, spec_sha TEXT, accepted_count INTEGER);"
        "CREATE TABLE fork_blocks (block_hash TEXT PRIMARY KEY, "
        " height INTEGER);")

    shape_cache = {}

    def shape_of(text):
        if text not in shape_cache:
            shape_cache[text] = shared_rule_shape(text)
        return shape_cache[text]

    with contextlib.redirect_stdout(io.StringIO()):
        engine = TauInterface(os.path.join(H.REPO, "genesis.tau"))
        spec = engine.get_current_spec()
    count = nodes = accepted = failed = 0
    prev_link = None
    rev_i = 0
    system_revisions = 0
    for block in chain:
        h = int(block["header"]["block_number"])
        txs = block.get("transactions") or []
        tx_ids = block.get("tx_ids") or []
        for idx, tx in enumerate(txs):
            text = (tx.get("operations") or {}).get("0")
            if not isinstance(text, str) or not text.strip():
                continue
            text = text.strip()
            row = {"height": h, "block_hash": block["block_hash"],
                   "tx_index": idx,
                   "tx_id": tx_ids[idx] if idx < len(tx_ids) else None,
                   "sender": tx.get("sender_pubkey"), "rule_text": text}
            match = next((j for j in range(rev_i, len(revisions))
                          if revisions[j].rule_text == text), None)
            if match is not None:
                system_revisions += match - rev_i
                entry = revisions[match]
                rev_i = match + 1
                row.update(status="accepted", reason=None,
                           journal_seq=entry.seq, outcome=entry.outcome)
                accepted += 1
                if counts_toward_shared_budget(text):
                    shape = shape_of(text)
                    count += 1
                    nodes += shape.nodes if shape else 0
                    with contextlib.redirect_stdout(io.StringIO()):
                        engine.communicate(rule_text=text,
                                           target_output_stream_index=0)
                        spec = engine.get_current_spec()
            else:
                reason = "not_recorded"
                shape = shape_of(text)
                if shape is not None and counts_toward_shared_budget(text):
                    rejection = screen_shared_rule_budget(
                        shape, limits, count, nodes)
                    if rejection is not None:
                        reason = rejection.reason
                row.update(status="failed", reason=reason,
                           journal_seq=None, outcome=None)
                failed += 1
            link = hashlib.sha256(json.dumps(
                {"prev": prev_link, **row}, sort_keys=True).encode()
            ).hexdigest()[:32]
            prev_link = link
            rec.execute(
                "INSERT INTO outcomes VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (row["height"], row["block_hash"], row["tx_index"],
                 row["tx_id"], row["sender"], row["rule_text"],
                 row["status"], row["reason"], row["journal_seq"],
                 row["outcome"], link))
        rec.execute("INSERT OR IGNORE INTO engine_specs VALUES (?,?)",
                    (_sha(spec), spec))
        rec.execute("INSERT INTO block_specs VALUES (?,?,?,?)",
                    (h, block["block_hash"], _sha(spec), accepted))
    system_revisions += len(revisions) - rev_i
    canonical = {b["block_hash"] for b in chain}
    for hsh, b in blocks.items():
        if hsh not in canonical:
            rec.execute("INSERT INTO fork_blocks VALUES (?,?)",
                        (hsh, int(b["header"]["block_number"])))
    meta = {"head_hash": head_hash, "height": str(height),
            "journal_head": rows[-1]["link"] if rows else "",
            "journal_rows": str(len(rows)),
            "outcome_link": prev_link or ""}
    rec.executemany("INSERT INTO meta VALUES (?,?)", meta.items())
    rec.commit()
    rec.close()
    return {"seconds": round(time.perf_counter() - t0, 3),
            "height": height, "blocks": len(chain),
            "journal_rows": len(rows), "accepted": accepted,
            "failed": failed, "system_revisions": system_revisions, "fork_blocks": len(blocks) - len(canonical),
            "record_bytes": os.path.getsize(record_path),
            "head": head_hash[:16], "outcome_link": (prev_link or "")[:16]}


class Record:
    """Labelled reads; the outcome hash chain is verified on open."""

    def __init__(self, path):
        self.path = path
        self.conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        self.conn.row_factory = sqlite3.Row
        self.meta = {r[0]: r[1] for r in
                     self.conn.execute("SELECT key, value FROM meta")}
        prev = None
        for r in self.conn.execute(
                "SELECT * FROM outcomes ORDER BY height, tx_index"):
            row = {k: r[k] for k in
                   ("height", "block_hash", "tx_index", "tx_id", "sender",
                    "rule_text", "status", "reason", "journal_seq",
                    "outcome")}
            link = hashlib.sha256(json.dumps(
                {"prev": prev, **row}, sort_keys=True).encode()
            ).hexdigest()[:32]
            if link != r["link"]:
                raise RecordRefused(
                    "record_tampered",
                    f"outcome row at height {r['height']} does not match "
                    "its hash link")
            prev = link
        if (prev or "") != self.meta["outcome_link"]:
            raise RecordRefused("record_tampered", "outcome chain head moved")

    def close(self):
        self.conn.close()

    def _answer(self, t0, budget_ms, payload):
        elapsed = (time.perf_counter() - t0) * 1000
        if elapsed > budget_ms:
            return {"status": "deadline_exceeded",
                    "height": int(self.meta["height"]),
                    "budget_ms": budget_ms}
        return payload

    def outcome_of(self, tx_id, budget_ms=BUDGET_MS):
        t0 = time.perf_counter()
        r = self.conn.execute(
            "SELECT * FROM outcomes WHERE tx_id=?", (tx_id,)).fetchone()
        if r is None:
            return {"status": "unknown_tx"}
        row = {k: r[k] for k in r.keys() if k != "link"}
        row["row_status"] = row.pop("status")
        return self._answer(t0, budget_ms, {"status": "ok", **row})

    def clauses_at(self, account, height=None, block_hash=None,
                   expected_head=None, budget_ms=BUDGET_MS):
        t0 = time.perf_counter()
        if expected_head is not None and expected_head != self.meta["head_hash"]:
            return {"status": "stale_head",
                    "record_height": int(self.meta["height"]),
                    "record_head": self.meta["head_hash"][:16]}
        if block_hash is not None:
            r = self.conn.execute(
                "SELECT height FROM block_specs WHERE block_hash=?",
                (block_hash,)).fetchone()
            if r is None:
                fork = self.conn.execute(
                    "SELECT height FROM fork_blocks WHERE block_hash=?",
                    (block_hash,)).fetchone()
                return {"status": "not_canonical" if fork else "unknown_block",
                        **({"fork_height": fork[0]} if fork else {})}
            height = r[0]
        spec = self.conn.execute(
            "SELECT b.*, e.engine_spec FROM block_specs b "
            "JOIN engine_specs e ON e.spec_sha=b.spec_sha "
            "WHERE b.height=?", (height,)).fetchone()
        if spec is None:
            return {"status": "unknown_height",
                    "record_height": int(self.meta["height"])}
        rows = self.conn.execute(
            "SELECT height, tx_id, rule_text, journal_seq, outcome "
            "FROM outcomes WHERE sender=? AND status='accepted' "
            "AND height<=? ORDER BY height, tx_index",
            (account, height)).fetchall()
        known = self.conn.execute(
            "SELECT 1 FROM outcomes WHERE sender=? LIMIT 1",
            (account,)).fetchone() is not None
        return self._answer(t0, budget_ms, {
            "status": "ok", "height": height,
            "block_hash": spec["block_hash"][:16],
            "engine_spec_sha": spec["spec_sha"],
            "engine_spec_chars": len(spec["engine_spec"]),
            "accepted_total": spec["accepted_count"],
            "account_known": known,
            "clauses": [dict(r) for r in rows]})


# ---------------------------------------------------------------------
# Live scenario
# ---------------------------------------------------------------------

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


def _send(node, who, text):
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
    res = node.rpc("sendtx '" + json.dumps(payload, separators=(",", ":")) + "'")
    return res, payload


def _mine_rule(node, who, text):
    res, _ = _send(node, who, text)
    assert res.get("status") == "ok", f"sendtx rejected: {res}"
    before = node.height()
    mined, status = H._mine_if_pending(node)
    assert mined is not None and node.height() == before + 1, status
    return H._tx_hash(res)


@pytest.fixture(scope="module")
def base(tmp_path_factory):
    return str(tmp_path_factory.mktemp("b02-record"))


def test_01_record_failed_row_and_historical_clauses(base):
    a = _boot(base, "A")
    b = d = None
    snapshots = {0: {"revisions": [], "sha": _sha(a.rules_state())}}
    try:
        tx_ids = []
        for who, text in zip(SENDERS, GOOD):
            tx_ids.append(_mine_rule(a, who, text))
            h = a.height()
            snapshots[h] = {
                "revisions": [r[2] for r in a.journal()
                              if r[1].lower() == "revision" and r[2] in GOOD],
                "sha": _sha(a.rules_state())}
        expected = {"carol": GEN - 4 * FEE, "alice": GEN - 3 * FEE,
                    "bob": GEN - 3 * FEE, "dana": GEN, "erin": GEN,
                    "minerA": 10 * FEE}
        assert a.height() == 10 and a.balances() == expected
        a_blocks = H._canonical_chain(a)
        tx_ids = [blk["tx_ids"][0] for blk in a_blocks]
        _log(f"LIVE A h10 balances={a.balances()} "
             f"snapshot_shas={ {h: v['sha'] for h, v in snapshots.items()} }")

        b = _boot(base, "B", genesis_from=a)
        b.probe("ingest", blocks=a_blocks[:9], peer="record-a9")
        res_f, payload_f = _send(b, "dana", F)
        assert res_f.get("status") == "ok", res_f
        tx_f = H._tx_hash(res_f)
        b.probe("ingest", blocks=a_blocks[9:], peer="record-a10")
        H._mine_if_pending(b)
        status_b = b.txstatus(tx_f)
        _log(f"LIVE B height={b.height()} gettxstatus_F={status_b}")
        assert b.height() == 11
        assert status_b["status"] == "rejected"
        assert status_b["reason"] == "shared_rule_budget"
        b_tip = H._canonical_chain(b)[-1]

        import block as block_mod
        from py_ecc.bls import G2Basic
        crafted = copy.deepcopy(b_tip)
        crafted["transactions"] = [payload_f]
        crafted["tx_ids"] = [block_mod.compute_tx_hash(payload_f)]
        crafted["header"]["merkle_root"] = block_mod.compute_merkle_root(
            crafted["tx_ids"])
        header = block_mod.BlockHeader(**crafted["header"])
        crafted["block_hash"] = block_mod.sha256_hex(header.canonical_bytes())
        crafted["consensus_proof"] = G2Basic.Sign(
            KEYS["minerA"],
            hashlib.sha256(header.canonical_bytes()).digest()).hex()

        d = _boot(base, "D", genesis_from=a)
        d.probe("ingest", blocks=a_blocks + [crafted], peer="record-crafted",
                timeout=600)
        status_d = d.txstatus(crafted["tx_ids"][0])
        _log(f"LIVE D height={d.height()} balances={d.balances()} "
             f"gettxstatus_F={status_d} journal_rows={len(d.journal())}")
        assert d.height() == 11 and d.balances() == expected
        assert crafted["tx_ids"][0] in H._canonical_tx_ids(d)
        d_db = os.path.join(d.tree, "data", "node.db")
        d.stop()
        d = None

        # --- build the record from D's own DB, twice (fresh environment) ---
        rec_path = os.path.join(base, "record.db")
        stats = build_record(d_db, rec_path)
        stats2 = build_record(d_db, os.path.join(base, "record2.db"))
        _log(f"BUILD {stats} rebuild_seconds={stats2['seconds']}")
        assert stats["accepted"] == 10 and stats["failed"] == 1
        assert stats["outcome_link"] == stats2["outcome_link"]
        rec = Record(rec_path)
        rec2 = Record(os.path.join(base, "record2.db"))
        spec_shas = [rec.clauses_at(PUB["carol"], height=h)["engine_spec_sha"]
                     for h in range(12)]
        assert spec_shas == [rec2.clauses_at(PUB["carol"], height=h)
                             ["engine_spec_sha"] for h in range(12)]
        rec2.close()
        _log(f"SPEC engine spec sha per height={spec_shas} "
             f"chars_h0={rec.clauses_at(PUB['carol'], height=0)['engine_spec_chars']} "
             f"chars_h10={rec.clauses_at(PUB['carol'], height=10)['engine_spec_chars']} "
             f"chars_h11={rec.clauses_at(PUB['carol'], height=11)['engine_spec_chars']}")
        assert len(set(spec_shas[:11])) == 11      # spec moves every rule
        assert spec_shas[11] == spec_shas[10]       # failed F does not move it

        # --- the failed row main does not write ---
        f_row = rec.outcome_of(crafted["tx_ids"][0])
        _log(f"FAILED-ROW { {k: (v[:16] if k in ('block_hash','tx_id','sender') else v) for k, v in f_row.items() if k != 'rule_text'} }")
        assert f_row["status"] == "ok" and f_row["row_status"] == "failed" and f_row["height"] == 11
        assert f_row["reason"] == "shared_rule_budget"
        assert f_row["journal_seq"] is None
        ok_row = rec.outcome_of(tx_ids[0])
        _log(f"ACCEPTED-ROW h={ok_row['height']} journal_seq={ok_row['journal_seq']} "
             f"outcome={ok_row['outcome']} reason={ok_row['reason']}")

        # --- historical clauses vs the live snapshots, both orders ---
        def check_height(h):
            got = []
            for who in ("carol", "alice", "bob", "dana", "erin"):
                ans = rec.clauses_at(PUB[who], height=h)
                assert ans["status"] == "ok"
                got += [(c["height"], c["rule_text"]) for c in ans["clauses"]]
            got = [t for _, t in sorted(got)]
            assert got == snapshots[min(h, 10)]["revisions"], (h, got)
            return got
        for h in range(12):
            check_height(h)
        for h in reversed(range(12)):
            check_height(h)
        per_account = {who: [c["height"] for c in
                             rec.clauses_at(PUB[who], height=11)["clauses"]]
                       for who in ("carol", "alice", "bob", "dana", "erin")}
        _log(f"HISTORICAL clauses match live snapshots h0..h11 forwards and "
             f"backwards; per-account accepted heights at tip={per_account}")
        assert per_account == {"carol": [1, 4, 7, 10], "alice": [2, 5, 8],
                               "bob": [3, 6, 9], "dana": [], "erin": []}

        # --- labels: boundaries, unknown, stale, deadline ---
        labels = {
            "h0": rec.clauses_at(PUB["carol"], height=0)["clauses"],
            "tip+1": rec.clauses_at(PUB["carol"], height=12),
            "unknown_hash": rec.clauses_at(PUB["carol"], block_hash="00" * 32),
            "unknown_account": rec.clauses_at("ff" * 48, height=11),
            "stale": rec.clauses_at(PUB["carol"], height=11,
                                    expected_head=a_blocks[-1]["block_hash"]),
            "deadline_0ms": rec.clauses_at(PUB["carol"], height=11,
                                           budget_ms=0),
            "unknown_tx": rec.outcome_of("00" * 32),
        }
        _log(f"LABELS {labels}")
        assert labels["h0"] == []
        assert labels["tip+1"]["status"] == "unknown_height"
        assert labels["unknown_hash"]["status"] == "unknown_block"
        assert labels["unknown_account"]["account_known"] is False
        assert labels["unknown_account"]["clauses"] == []
        assert labels["stale"]["status"] == "stale_head"
        assert labels["deadline_0ms"]["status"] == "deadline_exceeded"
        assert "clauses" not in labels["deadline_0ms"]
        assert labels["unknown_tx"]["status"] == "unknown_tx"

        # --- read cost: warm, and fresh-connection first reads ---
        warm_hist, _ = _timed(lambda: rec.clauses_at(PUB["carol"], height=7), 50)
        warm_failed, _ = _timed(
            lambda: rec.outcome_of(crafted["tx_ids"][0]), 50)
        warm_tip, _ = _timed(lambda: rec.clauses_at(PUB["carol"], height=11), 50)

        def cold():
            r = Record(rec_path)
            try:
                return r.clauses_at(PUB["carol"], height=7)
            finally:
                r.close()
        cold_hist, _ = _timed(cold, 20)
        _log(f"COST warm historical h7={warm_hist} warm tip={warm_tip} "
             f"warm failed-row={warm_failed} "
             f"fresh-connection first read h7 (incl. chain verify)={cold_hist} "
             f"budget_ms={BUDGET_MS}")
        for m in (warm_hist, warm_failed, warm_tip, cold_hist):
            assert m["p95_ms"] < BUDGET_MS, m
        rec.close()

        # --- hostile copies: fault journal, tampered record, fork, reorg ---
        def db_copy(name):
            path = os.path.join(base, name)
            src = sqlite3.connect(f"file:{d_db}?mode=ro", uri=True)
            dst = sqlite3.connect(path)
            src.backup(dst)
            dst.close(); src.close()
            return path

        faults = {}
        p = db_copy("fault-corrupt.db")
        c = sqlite3.connect(p)
        c.execute("UPDATE tau_journal_v1 SET rule_text=? WHERE kind='revision' "
                  "AND seq=(SELECT MIN(seq) FROM tau_journal_v1 "
                  "WHERE kind='revision')", (_rule(139, 99),))
        c.commit(); c.close()
        p2 = db_copy("fault-empty.db")
        c = sqlite3.connect(p2); c.execute("DELETE FROM tau_journal_v1")
        c.commit(); c.close()
        p3 = db_copy("fault-drop.db")
        c = sqlite3.connect(p3); c.execute("DROP TABLE tau_journal_v1")
        c.commit(); c.close()
        for name, path in (("corrupt", p), ("empty", p2), ("dropped", p3)):
            try:
                build_record(path, os.path.join(base, f"rec-{name}.db"))
                faults[name] = "BUILT (unexpected)"
            except RecordRefused as exc:
                faults[name] = str(exc)
        _log(f"FAULTS {faults}")
        assert faults["corrupt"].startswith("journal_corrupt")
        assert faults["empty"].startswith("journal_empty")
        assert faults["dropped"].startswith("journal_missing")

        tampered = os.path.join(base, "record-tampered.db")
        shutil.copy2(rec_path, tampered)
        c = sqlite3.connect(tampered)
        c.execute("UPDATE outcomes SET status='accepted' WHERE status='failed'")
        c.commit(); c.close()
        try:
            Record(tampered)
            tamper_label = "OPENED (unexpected)"
        except RecordRefused as exc:
            tamper_label = str(exc)
        _log(f"TAMPER {tamper_label}")
        assert tamper_label.startswith("record_tampered")

        # Fork block present but not canonical; then head switch (DB copy).
        p4 = db_copy("fork.db")
        c = sqlite3.connect(p4)
        c.execute("INSERT OR REPLACE INTO blocks VALUES (?,?,?,?,?)",
                  (b_tip["block_hash"], 11,
                   b_tip["header"]["previous_hash"],
                   b_tip["header"].get("timestamp", 0), json.dumps(b_tip)))
        c.commit(); c.close()
        fork_stats = build_record(p4, os.path.join(base, "rec-fork.db"))
        frec = Record(os.path.join(base, "rec-fork.db"))
        fork_ans = frec.clauses_at(PUB["carol"], block_hash=b_tip["block_hash"])
        _log(f"FORK build={fork_stats} query_fork_hash={fork_ans}")
        assert fork_stats["failed"] == 1 and fork_stats["fork_blocks"] >= 1
        assert fork_ans["status"] == "not_canonical"
        frec.close()

        c = sqlite3.connect(p4)
        c.execute("UPDATE chain_state SET value=? "
                  "WHERE key='canonical_head_hash'", (b_tip["block_hash"],))
        c.commit(); c.close()
        reorg_stats = build_record(p4, os.path.join(base, "rec-reorg.db"))
        rrec = Record(os.path.join(base, "rec-reorg.db"))
        f_after = rrec.outcome_of(crafted["tx_ids"][0])
        _log(f"REORG (canonical-head switch in DB copy) build={reorg_stats} "
             f"F outcome after={f_after} "
             f"spec_h11={rrec.clauses_at(PUB['carol'], height=11)['engine_spec_sha']}")
        assert reorg_stats["accepted"] == 10 and reorg_stats["failed"] == 0
        assert f_after["status"] == "unknown_tx"
        assert (rrec.clauses_at(PUB["carol"], height=11)["engine_spec_sha"]
                == spec_shas[10])
        rrec.close()
    finally:
        a.stop()
        if b is not None:
            b.stop()
        if d is not None:
            d.stop()


def test_02_synthetic_scale_2000_blocks(base):
    """Synthetic node DB, labelled synthetic: scale of build and reads."""
    from tau_journal import Journal

    path = os.path.join(base, "synthetic-node.db")
    if os.path.exists(path):
        os.remove(path)
    conn = sqlite3.connect(path)
    conn.executescript(
        "CREATE TABLE blocks (block_hash TEXT PRIMARY KEY, "
        " block_number INTEGER, previous_hash TEXT, timestamp INTEGER, "
        " block_data TEXT);"
        "CREATE TABLE chain_state (key TEXT PRIMARY KEY, value TEXT);"
        "CREATE TABLE tau_journal_v1 (seq INTEGER PRIMARY KEY, kind TEXT, "
        " phase TEXT, rule_text TEXT, inputs TEXT DEFAULT '{}', "
        " target INTEGER, accumulate INTEGER DEFAULT 1, units TEXT, "
        " outcome TEXT, result_fp TEXT, identity TEXT, prev TEXT, "
        " link TEXT, tip TEXT);")
    accounts = [f"{i:096x}" for i in range(1, 8)]
    accepted = [_rule(141 + i, i + 1) for i in range(10)]
    failed_texts = [_rule(151 + i, i + 3) for i in range(20)]
    journal = Journal()
    prev = "00" * 32
    total = 2000
    for h in range(total + 1):
        hsh = hashlib.sha256(f"synthetic-{h}".encode()).hexdigest()
        txs, ids = [], []
        if 1 <= h <= 10:
            text, sender = accepted[h - 1], accounts[h % len(accounts)]
            journal.record("revision", phase="apply", rule_text=text,
                           outcome="ACCEPTED_CHANGED")
            txs = [{"sender_pubkey": sender, "operations": {"0": text}}]
            ids = [hashlib.sha256(f"tx-{h}".encode()).hexdigest()]
        elif h > 10:
            text = failed_texts[h % len(failed_texts)]
            txs = [{"sender_pubkey": accounts[h % len(accounts)],
                    "operations": {"0": text}}]
            ids = [hashlib.sha256(f"tx-{h}".encode()).hexdigest()]
        if h >= 1:
            journal.record("step", phase="apply", inputs={1: [str(h)]},
                           target=6)
        block = {"block_hash": hsh,
                 "header": {"block_number": h, "previous_hash": prev,
                            "timestamp": 0},
                 "transactions": txs, "tx_ids": ids}
        conn.execute("INSERT INTO blocks VALUES (?,?,?,?,?)",
                     (hsh, h, prev, 0, json.dumps(block)))
        prev = hsh
    for e in journal.entries():
        conn.execute(
            "INSERT INTO tau_journal_v1 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (e.seq, e.kind, e.phase, e.rule_text, json.dumps(e.inputs),
             e.target, int(e.accumulate), json.dumps([list(u) for u in e.units]),
             e.outcome, e.result_fingerprint,
             json.dumps(e.identity) if e.identity else None,
             e.prev, e.link, None))
    conn.execute("INSERT INTO chain_state VALUES ('canonical_head_hash',?)",
                 (prev,))
    conn.commit(); conn.close()

    rec_path = os.path.join(base, "synthetic-record.db")
    stats = build_record(path, rec_path)
    _log(f"SCALE synthetic build={stats}")
    assert stats["accepted"] == 10 and stats["failed"] == total - 10
    rec = Record(rec_path)
    last_tx = hashlib.sha256(f"tx-{total}".encode()).hexdigest()
    row = rec.outcome_of(last_tx)
    assert row["reason"] == "shared_rule_budget" and row["height"] == total
    hist, ans = _timed(lambda: rec.clauses_at(accounts[1], height=1999), 50)
    failed_read, _ = _timed(lambda: rec.outcome_of(last_tx), 50)
    early, _ = _timed(lambda: rec.clauses_at(accounts[1], height=5), 50)

    def cold():
        r = Record(rec_path)
        try:
            return r.clauses_at(accounts[1], height=1999)
        finally:
            r.close()
    cold_m, _ = _timed(cold, 10)
    _log(f"SCALE reads historical h1999={hist} h5={early} "
         f"failed-row h{total}={failed_read} "
         f"fresh-connection first read (incl. 2000-row chain verify)={cold_m} "
         f"clauses_account1={len(ans['clauses'])} budget_ms={BUDGET_MS}")
    for m in (hist, failed_read, early):
        assert m["p95_ms"] < BUDGET_MS, m
    rec.close()
