"""Lane jr11ikhsan B01 — materi-2 gaps (2026-12-10), base main 569b09d.

Four cells not covered by earlier posted evidence:
1. o202 conflict S1/A1 formal table + live: S1 demands o202=2 iff
   i200=5 else 0; A1 demands o202=3 iff i200=1 and i205>=1 else 0.
   Conflict exactly when either guard fires (2 vs 0, 0 vs 3); agree
   0=0 otherwise. Live two nodes: agree vectors, both conflict
   vectors, restart, snapshot A=B, no silent wrong credit.
2. Omitted-output audit: TEXT_S/TEXT_A pin o203..o207={0} in both
   branches; S1/A1 omit all five. No non-test Python reads o200..o207
   (scan below); raw outputs are not RPC-observable (fingerprints
   only), so absent-as-0 is stated NOT PROVABLE via RPC, not claimed.
   S3/A3 else-default omission is a semantic delta (o201 else=i231
   is not always 0), stated plainly.
3. Skipped-tests accounting is in the lane report (mock -q prints no
   skip names/reasons; native-gated files run in the native job list
   or, for 34 files, in neither job of this fork's ci.yml).
4. Calendar: no periods/calendar mechanism exists in this tree
   (absence scan); anchored-month arithmetic is measured as a design
   table only, plus live duplicate/backward timestamp feeds credit
   nothing twice.
"""

import calendar
import os
import re

import pytest

from lane1_b01_texts import A1, A3, S1, S3, TEXT_A, TEXT_S
from test_l2_b01_live_composition_native import _bindings_dir, _log
from test_lane1_live_band_native import (
    A_FIRE, NEITHER, S_FIRE, _arrival_whole, _boot_two_nodes,
    _feed_and_record, _install, _stop_nodes,
)
from test_materi_b01_native import _snapshot

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
requires_native = pytest.mark.skipif(
    _bindings_dir() is None, reason="native tau module not built")


def _demands(text, stream):
    return sorted(set(re.findall(
        r"\(o%d\[t\]:bv\[\d+\] = \{ (\d+) \}" % stream, text)))


def test_00_o202_conflict_table_and_omitted_outputs():
    # o202 demands per text, parsed from the texts themselves.
    assert _demands(S1, 202) == ["0", "2"]
    assert _demands(A1, 202) == ["0", "3"]
    assert "(i200[t]:bv[8] = { 5 }" in S1
    assert "(i200[t]:bv[8] = { 1 }" in A1 and "i205" in A1
    table = []
    for i200, i205 in ((5, 0), (5, 1), (1, 1), (1, 0), (0, 0), (2, 1)):
        s = 2 if i200 == 5 else 0
        a = 3 if (i200 == 1 and i205 >= 1) else 0
        table.append((i200, i205, s, a, s != a))
    _log(f"MATERI2-O202-TABLE {table}")
    assert [row[4] for row in table] == [True, True, True, False,
                                          False, False]
    # Omitted outputs: o203..o207 pinned {0} both branches in the
    # originals, absent from S1/A1; else-defaults absent from S3/A3.
    for stream in (203, 204, 205, 206, 207):
        assert _demands(TEXT_S, stream) == ["0"], stream
        assert _demands(TEXT_A, stream) == ["0"], stream
        assert f"o{stream}" not in S1 and f"o{stream}" not in A1
    assert "o201" in S3 and S3.count("o201") == 1  # then-branch only
    assert "o201" in A3 and A3.count("o201") == 1
    # No worker reads the band outputs in non-test Python.
    readers = []
    for root in ("consensus", "commands", "tau_testnet_cli"):
        for dirpath, _d, files in os.walk(os.path.join(REPO, root)):
            for name in files:
                if name.endswith(".py"):
                    text = open(os.path.join(dirpath, name),
                                errors="replace").read()
                    if re.search(r"\bo20[0-7]\b", text):
                        readers.append(os.path.join(root, name))
    _log(f"MATERI2-OMITTED o203-207 both-branch-zero in originals, "
         f"absent S1/A1; non-test readers of o200-207={readers}; "
         f"absent-as-0 NOT RPC-provable (fingerprints only)")
    assert readers == []


def test_01_calendar_absence_and_anchor_table():
    hits = []
    for root in ("consensus", "commands", "tau_testnet_cli"):
        for dirpath, _d, files in os.walk(os.path.join(REPO, root)):
            for name in files:
                if name.endswith(".py"):
                    text = open(os.path.join(dirpath, name),
                                errors="replace").read()
                    for sym in ("periods_from", "monthrange",
                                "calendar.month", "is_leap"):
                        if sym in text:
                            hits.append((root, name, sym))
    assert hits == [], f"calendar mechanism exists: {hits}"

    def anchored(year, month, anchor_day):
        last = calendar.monthrange(year, month)[1]
        return (year, month, min(anchor_day, last))

    seq = [anchored(2027, m, 31) for m in range(1, 13)]
    seq.append(anchored(2028, 1, 31))
    feb28 = anchored(2027, 2, 31)
    feb29 = anchored(2028, 2, 31)  # leap year
    _log(f"MATERI2-CALENDAR anchor31 2027={seq} feb2027={feb28} "
         f"feb2028leap={feb29} (design arithmetic only; no calendar "
         f"mechanism in tree)")
    assert feb28 == (2027, 2, 28)
    assert anchored(2027, 3, 31) == (2027, 3, 31)  # returns, no drift
    assert feb29 == (2028, 2, 29)
    assert seq[-1] == (2028, 1, 31)
    assert all(day == min(31, calendar.monthrange(y, m)[1])
               for y, m, day in seq)


@pytest.fixture(scope="module")
def chain(tmp_path_factory):
    ctx = _boot_two_nodes(tmp_path_factory, "materi2-b01")
    yield ctx
    _stop_nodes(ctx)


@requires_native
def test_02_o202_conflict_live_two_nodes(chain):
    a, b = chain["a"], chain["b"]
    _install(a, b, "S1", S1)
    _install(a, b, "A1", A1)
    alice0 = a.balance("alice")
    outcomes = {}
    for label, inputs in (
            ("AGREE-NEITHER", NEITHER),
            ("AGREE-A-OFF", {"200": "1", "205": "0"}),
            ("CONFLICT-S", S_FIRE),
            ("CONFLICT-A", A_FIRE)):
        status, detail, _n, _k = _feed_and_record(a, b, label, inputs)
        outcomes[label] = status
        _log(f"MATERI2-O202-LIVE {label} status={status} "
             f"alice_delta={a.balance('alice') - alice0} "
             f"detail={str(detail)[:200]}")
        assert status in ("confirmed", "rejected", "sendtx-error"), (
            f"{label} non-decisive: {status} {detail}")
        assert _snapshot(a) == _snapshot(b), f"{label}: A != B"
    # No silent wrong credit from any band feed.
    assert a.balance("alice") == alice0
    assert b.balance("alice") == alice0
    # Duplicate + backward timestamp feeds credit nothing twice.
    for label, inputs in (
            ("TS-DUP", {"200": "0", "5": "1700000000"}),
            ("TS-DUP2", {"200": "0", "5": "1700000000"}),
            ("TS-BACK", {"200": "0", "5": "1600000000"})):
        status, detail, _n, _k = _feed_and_record(a, b, label, inputs)
        _log(f"MATERI2-TS {label} status={status} "
             f"alice_delta={a.balance('alice') - alice0}")
        assert status in ("confirmed", "rejected", "sendtx-error")
        assert a.balance("alice") == alice0
        assert _snapshot(a) == _snapshot(b)
    # Restart follower; conflict verdict repeats identically.
    snap_before = _snapshot(b)
    b.stop()
    b.start()
    assert b.wait_ready(timeout=420), "B never READY after restart"
    assert _snapshot(b) == snap_before
    status, detail, _n, _k = _feed_and_record(
        a, b, "CONFLICT-S-AFTER-RESTART", S_FIRE)
    _log(f"MATERI2-O202-RESTART conflict-S status={status} "
         f"before={outcomes['CONFLICT-S']}")
    assert status == outcomes["CONFLICT-S"]
    assert a.balance("alice") == alice0
    assert _snapshot(a) == _snapshot(b)
    _arrival_whole(a, b, 600)
    _log(f"MATERI2-VERDICT outcomes={outcomes} alice_unchanged_by_"
         f"band=True restart_snapshot_identical=True")
