"""Lane jr11ikhsan B01 — grant lifecycle + determinism (materi 2026-12-10).

Base main 569b09d. Design-first evidence; no upstream PR; nothing
copied from rivals/forkproven.

Grant lifecycle as specified (grant 5,000, draw 1,200, automatic
refund 3,800 exactly once with owner offline, retry/restart/reorg):
this tree has NO standing_payment/grant/draw transaction type (pure
scan below pins the tx_type set admission knows). The closest native
mechanism is the retractable park: full escrow, release to recipient
exactly once at the release height, sender retract before release =
full refund. Measured live on two production nodes:
- park 5,000 carol->alice; recipient retract refused; sender retract
  refunds the FULL 5,000 exactly once (no partial draw, no 3,800
  remainder path exists); retry retract moves nothing.
- park 5,000 again, owner offline: release credits alice exactly
  5,000 once when the height is reached; further blocks and a late
  retract move nothing.
- park 5,000, restart follower before expiry, retract refunds
  exactly once on both nodes.
The draw-1,200 + automatic-3,800-refund cell is therefore EMPTY on
this tree, proven by symbol absence + the all-or-nothing retract
above, not invented. Reorg before/after refund is NOT RUN live here
(cited separately from the B03 varian reorg park evidence).

Determinism beyond balances: snapshot = head hash, height, all
balances, rules_state sha256/always count, journal row count + last
link. Compared A vs B after apply, after verbatim replay refusal,
and after follower restart. Admission verdict vs apply outcome for
the same payload is recorded.
"""

import hashlib
import json
import os
import time

import pytest

from bls_keys import sign_payload
from lane1_b01_texts import A3, S3, Y3
from tau_testnet_cli import tx as cli_tx
from test_l2_b01_live_composition_native import (
    KEYS, PUB, _bindings_dir, _log, _mine_if_pending, _relay, _send,
    _send_transfer,
)
from test_lane1_live_band_native import (
    _boot_two_nodes, _install, _rules_digest, _stop_nodes,
)

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
requires_native = pytest.mark.skipif(
    _bindings_dir() is None, reason="native tau module not built")


def test_00_no_grant_draw_mechanism_in_tree():
    """Absence proof: no standing/grant/draw tx or builder in tree."""
    hits = []
    for root in ("consensus", "tau_testnet_cli", "tau_defs", "commands"):
        for dirpath, _dirs, files in os.walk(os.path.join(REPO, root)):
            for name in files:
                if not name.endswith(".py"):
                    continue
                text = open(os.path.join(dirpath, name),
                            errors="replace").read()
                for sym in ("standing_payment", "execute_standing",
                            "build_grant", "build_draw",
                            "partial_retract", "draw_down"):
                    if sym in text:
                        hits.append((root, name, sym))
    admission = open(os.path.join(REPO, "consensus", "admission.py"),
                     errors="replace").read()
    known = sorted({t for t in (
        "user_tx", "consensus_rule_update", "consensus_rule_vote",
        "approval_request", "transfer_vote", "rule_change_request",
        "rule_change_cancel", "retractable_transfer",
        "retract_transfer") if t in admission})
    _log(f"MATERI-ABSENCE grant_draw_hits={hits} known_tx_types={known}")
    assert hits == [], f"grant/draw mechanism exists: {hits}"
    assert "retractable_transfer" in known
    assert "retract_transfer" in known


def _snapshot(node):
    journal = node.journal()
    digest = _rules_digest(node)
    return {
        "head": node.head()["block_hash"],
        "height": node.height(),
        "balances": {w: node.balance(w)
                     for w in ("carol", "alice", "bob", "dana")},
        "rules_sha": digest["sha256"],
        "always": digest["always_count"],
        "journal_rows": len(journal),
        "journal_last_link": str(journal[-1][7])[:32] if journal else None,
    }


def _submit(node, who, payload):
    sign_payload(payload, KEYS[who])
    return node.rpc("sendtx '" + json.dumps(
        payload, separators=(",", ":")) + "'")


def _park(a, b, amount, release_in):
    payload = cli_tx.build_retractable_transfer_tx(
        sender_pubkey=PUB["carol"],
        sequence_number=a.sequence("carol"),
        expiration_time=int(time.time()) + 3600,
        expire_at_height=a.height() + release_in,
        recipient_pubkey=PUB["alice"], amount=amount,
        release_at_height=a.height() + release_in, fee_limit="5000")
    res = _submit(a, "carol", payload)
    assert res.get("status") == "ok", f"park refused: {res}"
    mined, status = _mine_if_pending(a)
    assert mined is not None, f"park admitted, no block: {status}"
    _relay(a, b)
    rid = (res.get("data") or {}).get("retractable_id")
    if not rid:
        # Derive id the node's way from the parked entry fields.
        from consensus.retractable import parse_retractable_transfer
        rid = parse_retractable_transfer(payload).retractable_id.hex()
    _log(f"MATERI-PARK amount={amount} rid={rid[:16]} "
         f"release_height={payload.get('release_at_height')} "
         f"height={a.height()}")
    return rid, payload


def _retract(a, b, who, rid):
    payload = cli_tx.build_retract_transfer_tx(
        sender_pubkey=PUB[who],
        sequence_number=a.sequence(who),
        expiration_time=int(time.time()) + 3600,
        expire_at_height=a.height() + 50,
        retractable_id=rid, fee_limit="0")
    res = _submit(a, who, payload)
    verdict = res.get("status")
    if verdict == "ok":
        mined, _status = _mine_if_pending(a)
        if mined is not None:
            _relay(a, b)
        tx_hash = (res.get("data") or {}).get("tx_hash")
        if tx_hash:
            st = a.rpc(f"gettxstatus {tx_hash}")["data"]
            verdict = st.get("status", verdict)
    _log(f"MATERI-RETRACT who={who} rid={rid[:16]} verdict={verdict} "
         f"detail={str(res)[:300]}")
    return verdict


def _advance(a, b, blocks):
    for _ in range(blocks):
        res = _send_transfer(a, "bob", "dana", 1)
        assert res.get("status") == "ok", f"advance transfer: {res}"
        mined, status = _mine_if_pending(a)
        assert mined is not None, f"advance admitted, no block: {status}"
        _relay(a, b)


@pytest.fixture(scope="module")
def chain(tmp_path_factory):
    ctx = _boot_two_nodes(tmp_path_factory, "materi-b01")
    yield ctx
    _stop_nodes(ctx)


@requires_native
def test_01_grant_lifecycle_and_determinism(chain):
    a, b = chain["a"], chain["b"]
    for label, text in (("S3", S3), ("A3", A3), ("Y3", Y3)):
        _install(a, b, label, text)
    snap_a, snap_b = _snapshot(a), _snapshot(b)
    _log(f"MATERI-DET after-install A={snap_a} B_equal={snap_a == snap_b}")
    assert snap_a == snap_b

    # Admission vs apply + verbatim replay determinism.
    payload = {
        "tx_type": "user_tx", "sender_pubkey": PUB["carol"],
        "sequence_number": a.sequence("carol"),
        "expiration_time": int(time.time()) + 3600,
        "expire_at_height": a.height() + 1000, "fee_limit": "5000",
        "operations": {"200": "5", "202": "101",
                       "233": "{ #x%s }:bv[384]" % PUB["alice"]},
    }
    sign_payload(payload, KEYS["carol"])
    wire = "sendtx '" + json.dumps(payload, separators=(",", ":")) + "'"
    adm = a.rpc(wire)
    assert adm.get("status") == "ok", f"admission refused feed: {adm}"
    mined, status = _mine_if_pending(a)
    assert mined is not None, f"admitted, no block: {status}"
    _relay(a, b)
    tx_hash = (adm.get("data") or {}).get("tx_hash")
    applied = a.rpc(f"gettxstatus {tx_hash}")["data"].get("status")
    snap1_a, snap1_b = _snapshot(a), _snapshot(b)
    replay = a.rpc(wire)
    snap2 = _snapshot(a)
    _log(f"MATERI-DET admission=ok apply={applied} "
         f"A_equal_B={snap1_a == snap1_b} replay_verdict="
         f"{replay.get('status')} replay_detail={str(replay)[:200]} "
         f"snapshot_unchanged_by_replay={snap1_a == snap2}")
    assert applied == "confirmed"
    assert snap1_a == snap1_b
    assert replay.get("status") != "ok"
    assert snap1_a == snap2

    # Grant 5,000: no partial draw; full refund exactly once.
    c0, al0 = a.balance("carol"), a.balance("alice")
    rid, _payload = _park(a, b, 5000, release_in=30)
    c1, al1 = a.balance("carol"), a.balance("alice")
    _log(f"MATERI-GRANT park5000 carol {c0}->{c1} delta={c1 - c0} "
         f"alice delta={al1 - al0}")
    assert al1 == al0 and c0 - c1 >= 5000
    verdict = _retract(a, b, "alice", rid)
    assert verdict != "confirmed", "recipient retracted the grant"
    assert a.balance("alice") == al0
    c_before = a.balance("carol")
    verdict = _retract(a, b, "carol", rid)
    c_after = a.balance("carol")
    _log(f"MATERI-GRANT sender-retract verdict={verdict} "
         f"refund_delta={c_after - c_before} (full 5000, no partial "
         f"draw 1200 / remainder 3800 path)")
    assert verdict == "confirmed"
    assert c_after - c_before == 5000
    verdict = _retract(a, b, "carol", rid)
    assert verdict != "confirmed"
    assert a.balance("carol") == c_after, "retry refund moved funds"
    assert _snapshot(a) == _snapshot(b)

    # Owner offline release exactly once.
    al0 = a.balance("alice")
    rid2, _p2 = _park(a, b, 5000, release_in=3)
    _advance(a, b, 5)
    al1 = a.balance("alice")
    _log(f"MATERI-GRANT offline-release alice {al0}->{al1} "
         f"delta={al1 - al0} height={a.height()}")
    assert al1 - al0 == 5000
    _advance(a, b, 2)
    assert a.balance("alice") == al1, "release credited twice"
    verdict = _retract(a, b, "carol", rid2)
    assert verdict != "confirmed"
    assert a.balance("alice") == al1
    assert _snapshot(a) == _snapshot(b)

    # Restart follower before expiry; refund exactly once after.
    rid3, _p3 = _park(a, b, 5000, release_in=30)
    snap_before = _snapshot(b)
    b.stop()
    b.start()
    assert b.wait_ready(timeout=420), "B never READY after restart"
    snap_after = _snapshot(b)
    _log(f"MATERI-DET restart-before-expiry B_snapshot_equal="
         f"{snap_before == snap_after} head={snap_after['head']}")
    assert snap_before == snap_after
    c_before = a.balance("carol")
    verdict = _retract(a, b, "carol", rid3)
    assert verdict == "confirmed"
    assert a.balance("carol") - c_before == 5000
    assert _snapshot(a) == _snapshot(b)
    _log("MATERI-VERDICT park/refund/release exactly-once live two "
         "nodes; partial draw 1200 + automatic remainder refund 3800 "
         "EMPTY on this tree (no mechanism, all-or-nothing retract, "
         "sender must act); determinism snapshot A=B across apply, "
         "replay refusal and restart")
