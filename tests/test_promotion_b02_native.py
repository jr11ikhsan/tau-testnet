"""Tau B02 allocator identity by construction path + per-component
effect, measured.

Own texts/keys/network/streams (o151/o152), reusing this team's own
catch-up harness. Two cells the 2026-12-11 record revision did not
cover:

1. The same committed intern mapping is named differently depending
   on how the serving evaluator was published. Promotion stores
   tau_commit._allocator_digest(parent_epoch, delta) in the commit
   row and in the descriptor (tau_authority._descriptor_from);
   reconstruction and genesis descriptors carry the table epoch
   (db._mapping_epoch, "count:hash"). A read service that compares
   every descriptor against the table epoch therefore reports a
   healthy promoted state as mismatched until a restart rebuilds
   it. The prototype verifier here records the publication path
   and compares each descriptor against its own source: promotion
   against the commit digest plus an independent recompute from
   parent epoch + delta, reconstruction/genesis against the table
   epoch recomputed from the full mapping. Wrong-source
   comparisons, tampered delta/epoch/digest/table, stale parent
   (fork delta), missing sources and an exceeded deadline each
   get their own label; no partial verdict is returned.

2. Per-component effect of a two-output rule. Earlier lane work
   (2026-12-08 view) measured one competitor displacing one
   component in one order and reported the surviving component.
   Here both components are labelled in both orders, the other
   component is displaced too, a conditional competitor labels
   the displaced component conditionally_displaced (shape-derived
   from the journal text, stated as such -- no entailment claim),
   and a fault/deadline read returns a label with no component
   data at all instead of a silent partial answer. The healthy
   component stays readable while the other is displaced, and
   per-component read cost is measured against the 57.4 ms design
   budget derived 2026-12-10.

Live part: one production node mines P (o151=7 and o152=9),
Q151 (o151=3), P again, Q152 (o152=5), then a conditional
C151 (i1 > 1000 -> o151=1); the component answer is derived
from the committed journal revision order + gettaustate, the
same sources the earlier view/record lanes used, labelled
test-side derivation (main has no such read service).

Open, stated: no production command or RPC; the conditional
label is parsed from the rule shape, not an entailment or
witness evaluation; libp2p live sync and live network reorg
unmeasured (fork cell is a stale-parent delta against the
table, plus the earlier lanes' reorg evidence).

Skip gate: native tau module must be importable (mock job SKIPs).
"""

import hashlib
import os
import re
import shutil
import sqlite3
import statistics
import time
from types import SimpleNamespace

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

pytestmark = pytest.mark.skipif(
    not H._native_available(), reason="native tau module not built")


@pytest.fixture(scope="module", autouse=True)
def _rekey_harness():
    global PUB, KEYS
    saved = (H.NETWORK_ID, H.KEYS, H.PUB, H.SK_MINER_A)
    H.NETWORK_ID = "tau-b02-promotion"
    H.KEYS = dict(_KEYS)
    H.PUB = {name: pubkey_hex(sk) for name, sk in H.KEYS.items()}
    H.SK_MINER_A = H.KEYS["minerA"]
    PUB = H.PUB
    KEYS = H.KEYS
    yield
    H.NETWORK_ID, H.KEYS, H.PUB, H.SK_MINER_A = saved


def _log(msg):
    print(f"B02-PROMOTION {msg}", flush=True)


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
# 1. Allocator identity by publication path (real main functions).
# ---------------------------------------------------------------------

def _fresh_table(rows=()):
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE tau_shrink_ids "
                 "(id INTEGER PRIMARY KEY, key TEXT UNIQUE)")
    conn.executemany("INSERT INTO tau_shrink_ids(id, key) VALUES (?, ?)",
                     [(int(i), k) for k, i in rows])
    conn.commit()
    return conn


def _epoch(conn):
    import db
    return db._mapping_epoch(conn.cursor())


def _mapping(conn):
    return {k: int(i) for i, k in conn.execute(
        "SELECT id, key FROM tau_shrink_ids ORDER BY id")}


def _publish(conn, delta, expected_epoch):
    """Main's own exact-id publish; empty delta publishes nothing,
    mirroring commit_prepared_block's `if allocation_delta:`."""
    import db
    if delta:
        db._publish_shrink_rows(conn.cursor(), dict(delta), expected_epoch)
        conn.commit()


def verify_identity(descriptor_id, path, *, commit_digest=None,
                    parent_epoch=None, delta=None, parent_mapping=None,
                    conn=None, deadline_ms=BUDGET_MS, clock=None):
    """Prototype: compare a descriptor against the source its
    publication path actually used. Returns one labelled verdict;
    on deadline/unavailable no identity claim is made at all."""
    import tau_commit
    clock = clock or time.perf_counter
    t0 = clock()
    if path not in ("promotion", "reconstruction", "genesis"):
        return {"label": "unavailable", "reason": "path_not_recorded"}
    if descriptor_id is None or conn is None:
        return {"label": "unavailable", "reason": "source_missing"}
    table_epoch = _epoch(conn)
    mapping = _mapping(conn)
    if path == "promotion":
        if commit_digest is None or parent_epoch is None \
                or delta is None or parent_mapping is None:
            return {"label": "unavailable",
                    "reason": "commit_row_or_delta_missing"}
        recomputed = tau_commit._allocator_digest(parent_epoch, delta)
        expected_mapping = dict(parent_mapping)
        expected_mapping.update(delta)
        if descriptor_id != commit_digest:
            verdict = {"label": "mismatch",
                       "reason": "descriptor_vs_commit_digest"}
        elif recomputed != commit_digest:
            verdict = {"label": "mismatch",
                       "reason": "recompute_vs_commit_digest"}
        elif mapping != expected_mapping:
            verdict = {"label": "mismatch",
                       "reason": "table_vs_parent_plus_delta"}
        else:
            verdict = {"label": "promotion_verified",
                       "descriptor": descriptor_id,
                       "table_epoch": table_epoch}
    else:
        if parent_mapping is None or delta is None:
            return {"label": "unavailable",
                    "reason": "expected_mapping_missing"}
        expected_mapping = dict(parent_mapping)
        expected_mapping.update(delta)
        if descriptor_id != table_epoch:
            verdict = {"label": "mismatch",
                       "reason": "descriptor_vs_table_epoch"}
        elif mapping != expected_mapping:
            verdict = {"label": "mismatch",
                       "reason": "table_vs_expected_mapping"}
        else:
            verdict = {"label": f"{path}_verified",
                       "descriptor": descriptor_id,
                       "table_epoch": table_epoch}
    if (clock() - t0) * 1000 > deadline_ms:
        return {"label": "deadline_exceeded"}
    return verdict


def test_01_promotion_vs_reconstruction_identity():
    import db
    import tau_allocator
    import tau_authority
    import tau_commit
    import tau_reconstruction

    # --- the smallest healthy case, computed here from main's code
    conn = _fresh_table()
    parent_epoch = _epoch(conn)
    parent_mapping = {}
    delta = {"a": 1}
    final_digest = tau_commit._allocator_digest(parent_epoch, delta)
    prepared = SimpleNamespace(
        execution_id="exec-1", journal_final_head="head-1",
        allocator_final_digest=final_digest,
        representation_plan_id=None,
        native_build_id=tau_reconstruction.native_build_id())
    promo_desc = tau_authority.AuthoritativeTauOwner._descriptor_from(
        prepared)
    assert promo_desc.allocator_state_id == final_digest
    assert promo_desc.journal_sequence is None
    _publish(conn, delta, parent_epoch)
    epoch_after = _epoch(conn)
    _log(f"T1 empty_epoch={parent_epoch} promoted_digest={final_digest} "
         f"epoch_after_a1={epoch_after}")
    assert final_digest != epoch_after  # same mapping, two names

    # Wrong-source comparison on healthy data: mismatch.
    wrong = verify_identity(
        promo_desc.allocator_state_id, "reconstruction",
        parent_mapping=parent_mapping, delta=delta, conn=conn)
    assert wrong == {"label": "mismatch",
                     "reason": "descriptor_vs_table_epoch"}, wrong
    # Right source: verified, no restart needed.
    right = verify_identity(
        promo_desc.allocator_state_id, "promotion",
        commit_digest=final_digest, parent_epoch=parent_epoch,
        delta=delta, parent_mapping=parent_mapping, conn=conn)
    assert right["label"] == "promotion_verified", right

    # Reconstruction descriptor for the same table: epoch-named.
    fake_store = SimpleNamespace(
        shrink_mapping_epoch=lambda: _epoch(conn),
        get_max_shrink_id=lambda: max(_mapping(conn).values(),
                                      default=0))
    snapshot = tau_allocator.DbMappingSnapshot(store=fake_store)
    assert snapshot.epoch == epoch_after
    journal = SimpleNamespace(entries=lambda: [])
    capture = tau_reconstruction.ReconstructionDescriptor.capture(
        journal=journal, tip_id="exec-1", store=fake_store)
    assert capture.allocator_state_id == epoch_after
    # Main's own mismatches() flags the two healthy descriptors.
    mm = promo_desc.mismatches(capture)
    assert any(m.startswith("allocator_state_id") for m in mm), mm
    rec = verify_identity(
        capture.allocator_state_id, "reconstruction",
        parent_mapping=parent_mapping, delta=delta, conn=conn)
    assert rec["label"] == "reconstruction_verified", rec
    # ...and the reconstruction descriptor against the commit
    # digest is the mirror-image wrong source.
    mirror = verify_identity(
        capture.allocator_state_id, "promotion",
        commit_digest=final_digest, parent_epoch=parent_epoch,
        delta=delta, parent_mapping=parent_mapping, conn=conn)
    assert mirror["label"] == "mismatch", mirror
    # Genesis shape: descriptor epoch-named, commit digest-named.
    gen = verify_identity(
        epoch_after, "genesis", parent_mapping=parent_mapping,
        delta=delta, conn=conn)
    assert gen["label"] == "genesis_verified", gen
    _log(f"T1 wrong_source={wrong} promotion={right['label']} "
         f"reconstruction={rec['label']} genesis={gen['label']} "
         f"descriptor_mismatches={mm}")

    # --- empty delta next block: digest moves, epoch does not
    empty_digest = tau_commit._allocator_digest(epoch_after, {})
    _publish(conn, {}, epoch_after)
    assert _epoch(conn) == epoch_after
    assert empty_digest != final_digest
    v = verify_identity(
        empty_digest, "promotion", commit_digest=empty_digest,
        parent_epoch=epoch_after, delta={},
        parent_mapping={"a": 1}, conn=conn)
    assert v["label"] == "promotion_verified", v
    _log(f"T1 empty_delta_digest={empty_digest} "
         f"epoch_unchanged={epoch_after} verdict={v['label']}")

    # --- tamper / stale / missing / deadline: labelled, no verdict
    cases = {}
    cases["tamper_delta_value"] = verify_identity(
        final_digest, "promotion", commit_digest=final_digest,
        parent_epoch=parent_epoch, delta={"a": 2},
        parent_mapping=parent_mapping, conn=_fresh_table([("a", 1)]))
    cases["tamper_delta_extra"] = verify_identity(
        final_digest, "promotion", commit_digest=final_digest,
        parent_epoch=parent_epoch, delta={"a": 1, "b": 2},
        parent_mapping=parent_mapping, conn=_fresh_table([("a", 1)]))
    cases["tamper_delta_missing"] = verify_identity(
        final_digest, "promotion", commit_digest=final_digest,
        parent_epoch=parent_epoch, delta={},
        parent_mapping=parent_mapping, conn=_fresh_table([("a", 1)]))
    cases["tamper_parent_epoch"] = verify_identity(
        final_digest, "promotion", commit_digest=final_digest,
        parent_epoch="0:" + "0" * 32, delta=delta,
        parent_mapping=parent_mapping, conn=_fresh_table([("a", 1)]))
    cases["tamper_descriptor"] = verify_identity(
        "f" * 32, "promotion", commit_digest=final_digest,
        parent_epoch=parent_epoch, delta=delta,
        parent_mapping=parent_mapping, conn=_fresh_table([("a", 1)]))
    cases["tamper_commit_digest"] = verify_identity(
        final_digest, "promotion", commit_digest="e" * 32,
        parent_epoch=parent_epoch, delta=delta,
        parent_mapping=parent_mapping, conn=_fresh_table([("a", 1)]))
    tampered_table = _fresh_table([("a", 1)])
    tampered_table.execute(
        "UPDATE tau_shrink_ids SET key='z' WHERE id=1")
    tampered_table.commit()
    cases["tamper_table_row_reconstruction"] = verify_identity(
        epoch_after, "reconstruction", parent_mapping=parent_mapping,
        delta=delta, conn=tampered_table)
    cases["tamper_table_row_promotion"] = verify_identity(
        final_digest, "promotion", commit_digest=final_digest,
        parent_epoch=parent_epoch, delta=delta,
        parent_mapping=parent_mapping, conn=tampered_table)
    cases["path_not_recorded"] = verify_identity(
        final_digest, None, commit_digest=final_digest,
        parent_epoch=parent_epoch, delta=delta,
        parent_mapping=parent_mapping, conn=_fresh_table([("a", 1)]))
    cases["commit_row_missing"] = verify_identity(
        final_digest, "promotion", parent_epoch=parent_epoch,
        delta=delta, parent_mapping=parent_mapping,
        conn=_fresh_table([("a", 1)]))
    ticks = iter([0.0, 10.0])  # fault-injected clock: 10 s elapsed
    cases["deadline"] = verify_identity(
        final_digest, "promotion", commit_digest=final_digest,
        parent_epoch=parent_epoch, delta=delta,
        parent_mapping=parent_mapping, conn=_fresh_table([("a", 1)]),
        clock=lambda: next(ticks))
    for name, verdict in cases.items():
        assert verdict["label"] in ("mismatch", "unavailable",
                                    "deadline_exceeded"), (name, verdict)
        assert "descriptor" not in verdict, (name, verdict)
    _log(f"T1 hostile={ {k: v['label'] + '/' + v.get('reason', '-') for k, v in cases.items()} }")

    # --- stale parent / fork delta: main's publish refuses, and
    # the verifier labels the losing delta mismatch, not verified
    fork_conn = _fresh_table()
    base_epoch = _epoch(fork_conn)
    _publish(fork_conn, {"a": 1}, base_epoch)
    stale_digest = tau_commit._allocator_digest(base_epoch, {"b": 1})
    try:
        db._publish_shrink_rows(fork_conn.cursor(), {"b": 1}, base_epoch)
        fork_conn.commit()
        publish_refused = False
    except ValueError:
        publish_refused = True
    stale = verify_identity(
        stale_digest, "promotion", commit_digest=stale_digest,
        parent_epoch=base_epoch, delta={"b": 1}, parent_mapping={},
        conn=fork_conn)
    assert publish_refused and stale["label"] == "mismatch", stale
    _log(f"T1 stale_parent publish_refused={publish_refused} "
         f"verdict={stale}")

    # --- id swap changes both names (epoch is not count/max)
    swap1 = _epoch(_fresh_table([("a", 1), ("b", 2)]))
    swap2 = _epoch(_fresh_table([("a", 2), ("b", 1)]))
    assert swap1 != swap2
    assert tau_commit._allocator_digest(parent_epoch, {"a": 1, "b": 2}) \
        != tau_commit._allocator_digest(parent_epoch, {"a": 2, "b": 1})

    # --- scale 0/1/10/100/1000, reversed insertion order, cost
    scale = {}
    for n in (0, 1, 10, 100, 1000):
        delta_n = {f"k{i}": i + 1 for i in range(n)}
        digest_n = tau_commit._allocator_digest(parent_epoch, delta_n)
        reversed_delta = dict(reversed(list(delta_n.items())))
        assert tau_commit._allocator_digest(
            parent_epoch, reversed_delta) == digest_n
        conn_n = _fresh_table()
        _publish(conn_n, reversed_delta, parent_epoch)
        epoch_n = _epoch(conn_n)
        conn_fwd = _fresh_table()
        _publish(conn_fwd, delta_n, parent_epoch)
        assert _epoch(conn_fwd) == epoch_n
        reps = 20 if n >= 1000 else 50
        promo_cost, promo_v = _timed(lambda: verify_identity(
            digest_n, "promotion", commit_digest=digest_n,
            parent_epoch=parent_epoch, delta=delta_n,
            parent_mapping={}, conn=conn_n), reps)
        rec_cost, rec_v = _timed(lambda: verify_identity(
            epoch_n, "reconstruction", parent_mapping={},
            delta=delta_n, conn=conn_n), reps)
        assert promo_v["label"] == "promotion_verified", promo_v
        assert rec_v["label"] == "reconstruction_verified", rec_v
        assert promo_cost["p95_ms"] < BUDGET_MS, promo_cost
        assert rec_cost["p95_ms"] < BUDGET_MS, rec_cost
        scale[n] = {"digest": digest_n[:16], "epoch": epoch_n,
                    "promotion": promo_cost, "reconstruction": rec_cost}
    _log(f"T1 scale={scale} budget_ms={BUDGET_MS}")


# ---------------------------------------------------------------------
# 2. Per-component effect on a live node.
# ---------------------------------------------------------------------

P = ("always ( (o151[t]:bv[24] = { #x000007 }:bv[24]) && "
     "(o152[t]:bv[24] = { #x000009 }:bv[24]) ).")
Q151 = "always ( o151[t]:bv[24] = { #x000003 }:bv[24] )."
Q152 = "always ( o152[t]:bv[24] = { #x000005 }:bv[24] )."
C151 = ("always ( (i1[t]:bv[24] > { #x0003e8 }:bv[24]) -> "
        "(o151[t]:bv[24] = { #x000001 }:bv[24]) ).")
TEXTS = {P: "P", Q151: "Q151", Q152: "Q152", C151: "C151"}
# component -> (value, guard or None); parsed shape of our own texts
COMPONENTS = {
    "P": {151: (7, None), 152: (9, None)},
    "Q151": {151: (3, None)},
    "Q152": {152: (5, None)},
    "C151": {151: (1, "i1>1000")},
}
_ASSIGN_RE = re.compile(
    r"o(151|152)\[t\]:bv\[24\] = \{\s*(#x[0-9a-fA-F]+|\d+)\s*\}:bv\[24\]")


def component_answer(revisions, *, deadline_ms=BUDGET_MS, clock=None,
                     fault=None):
    """Label every component of every occurrence. A fault or an
    exceeded deadline returns the label alone -- never a partial
    component list. Conditional displacement is shape-derived."""
    clock = clock or time.perf_counter
    t0 = clock()
    if fault is not None:
        return {"label": fault}
    occurrences = []
    for i, label in enumerate(revisions):
        comps = {}
        for stream, (value, guard) in COMPONENTS[label].items():
            later = [(l, COMPONENTS[l][stream])
                     for l in revisions[i + 1:]
                     if stream in COMPONENTS.get(l, {})]
            if not later:
                status = "conditional_survives" if guard else "survives"
                holder = label
            elif later[-1][1][1] is not None:
                status = "conditionally_displaced"
                holder = later[-1][0]
            else:
                status = "displaced"
                holder = later[-1][0]
            comps[stream] = {"value": value, "guard": guard,
                             "status": status, "holder": holder,
                             "current_value": later[-1][1][0]
                             if later else value}
        occurrences.append({"unit": label, "occurrence": i,
                            "components": comps})
    if (clock() - t0) * 1000 > deadline_ms:
        return {"label": "deadline_exceeded"}
    fold = {}
    for label in revisions:
        for stream, (value, guard) in COMPONENTS[label].items():
            if guard is None:
                fold[stream] = value
    return {"label": "ok", "occurrences": occurrences, "fold": fold}


def _boot(base, name):
    tree = os.path.join(base, f"node{name}")
    H._export_tree(H.REPO, tree)
    H._make_genesis(tree)
    node = H.LiveNode(name, tree, "minerA", H._bindings_dir())
    t0 = time.time()
    node.start()
    assert node.wait_ready(timeout=420), \
        f"node {name} never READY\n{node.log_tail()}"
    _log(f"BOOT {name} ready in {round(time.time() - t0, 1)}s "
         f"height={node.height()}")
    return node


def _mine_rule(node, who, text):
    res = H._send_rule(node, who, text)
    assert res.get("status") == "ok", f"rule sendtx rejected: {res}"
    before = node.height()
    mined, status = H._mine_if_pending(node)
    assert mined is not None and node.height() == before + 1, (
        f"rule mine failed: {status} height {before}->{node.height()}")
    return H._tx_hash(res)


def _revisions(node):
    return [TEXTS[r[2]] for r in node.journal()
            if r[1].lower() == "revision" and r[2] in TEXTS]


def _accumulated_values(node):
    found = {}
    for stream, raw in _ASSIGN_RE.findall(node.rules_state()):
        value = int(raw[2:], 16) if raw.startswith("#x") else int(raw)
        found.setdefault(int(stream), set()).add(value)
    return {s: sorted(v) for s, v in found.items()}


@pytest.fixture(scope="module")
def base(tmp_path_factory):
    return str(tmp_path_factory.mktemp("b02-promotion"))


def test_02_per_component_effect_both_orders(base):
    node = _boot(base, "A")
    try:
        # Order 1: P, then competitor takes o151 only.
        _mine_rule(node, "carol", P)       # h1
        _mine_rule(node, "alice", Q151)    # h2
        rev1 = _revisions(node)
        ans1 = component_answer(rev1)
        _log(f"T2 order1 revisions={rev1} answer={ans1} "
             f"accumulated={_accumulated_values(node)} "
             f"balances={node.balances()}")
        assert rev1 == ["P", "Q151"]
        assert ans1["fold"] == {151: 3, 152: 9}
        p1 = ans1["occurrences"][0]["components"]
        assert p1[151]["status"] == "displaced" \
            and p1[151]["holder"] == "Q151" \
            and p1[151]["current_value"] == 3
        assert p1[152]["status"] == "survives" \
            and p1[152]["current_value"] == 9

        # Order 2 (reversed): P again after the competitor --
        # both components survive, competitor displaced.
        _mine_rule(node, "carol", P)       # h3
        rev2 = _revisions(node)
        ans2 = component_answer(rev2)
        _log(f"T2 order2 revisions={rev2} answer={ans2}")
        assert rev2 == ["P", "Q151", "P"]
        assert ans2["fold"] == {151: 7, 152: 9}
        p2 = ans2["occurrences"][2]["components"]
        assert p2[151]["status"] == "survives"
        assert p2[152]["status"] == "survives"
        assert ans2["occurrences"][1]["components"][151]["status"] \
            == "displaced"

        # The other component: Q152 takes o152 only, o151 stays.
        _mine_rule(node, "bob", Q152)      # h4
        rev3 = _revisions(node)
        ans3 = component_answer(rev3)
        _log(f"T2 other_component revisions={rev3} answer={ans3} "
             f"accumulated={_accumulated_values(node)}")
        assert ans3["fold"] == {151: 7, 152: 5}
        p3 = ans3["occurrences"][2]["components"]
        assert p3[151]["status"] == "survives" \
            and p3[151]["current_value"] == 7
        assert p3[152]["status"] == "displaced" \
            and p3[152]["holder"] == "Q152" \
            and p3[152]["current_value"] == 5

        # Conditional competitor: o151 conditionally displaced
        # (shape-derived), o152 answer unaffected.
        _mine_rule(node, "dana", C151)     # h5
        rev4 = _revisions(node)
        ans4 = component_answer(rev4)
        _log(f"T2 conditional revisions={rev4} answer={ans4} "
             f"height={node.height()} balances={node.balances()}")
        assert rev4 == ["P", "Q151", "P", "Q152", "C151"]
        p4 = ans4["occurrences"][2]["components"]
        assert p4[151]["status"] == "conditionally_displaced" \
            and p4[151]["holder"] == "C151"
        assert p4[152]["status"] == "displaced"
        c4 = ans4["occurrences"][4]["components"][151]
        assert c4["status"] == "conditional_survives" \
            and c4["guard"] == "i1>1000"
        # Attribution: canonical tx senders in chain order.
        attribution = []
        for block in H._canonical_chain(node):
            for tx in block.get("transactions") or []:
                text = (tx.get("operations") or {}).get("0")
                if text in TEXTS:
                    sender = next(
                        (n for n, p in PUB.items()
                         if p == tx.get("sender_pubkey")), "?")
                    attribution.append(
                        (int(block["header"]["block_number"]),
                         sender, TEXTS[text]))
        _log(f"T2 attribution={attribution}")
        assert attribution == [(1, "carol", "P"), (2, "alice", "Q151"),
                               (3, "carol", "P"), (4, "bob", "Q152"),
                               (5, "dana", "C151")]

        # Fault / deadline: label alone, no partial components.
        fault = component_answer(rev4, fault="journal_unavailable")
        ticks = iter([0.0, 10.0])
        deadline = component_answer(rev4, clock=lambda: next(ticks))
        assert fault == {"label": "journal_unavailable"}
        assert deadline == {"label": "deadline_exceeded"}

        # Per-component read cost: derivation from the committed
        # journal rows already read, plus a fresh journal read.
        rows = node.journal()
        derive_cost, _ = _timed(lambda: component_answer(rev4), 200)
        journal_cost, _ = _timed(lambda: node.journal(), 50)
        per_component = {
            "derive_all_5_occurrences": derive_cost,
            "journal_read_rows": len(rows),
            "journal_read": journal_cost,
            "budget_ms": BUDGET_MS,
        }
        assert derive_cost["p95_ms"] < BUDGET_MS, derive_cost
        assert journal_cost["p95_ms"] < BUDGET_MS, journal_cost
        _log(f"T2 fault={fault} deadline={deadline} "
             f"cost={per_component}")
    finally:
        node.stop()
