"""Lane 1 — live Y3: three payment texts in the shared spec at once.

Y2 (37 nodes) was rejected live with RULE_BUDGET (CI run 47839499928).
Y3 is the implication-form restructure of Y2 — the same move that turned
S1/A1 into S3/A3 — measured with the node's own counter at 31 nodes
(depth 6, 8 comparisons, 303 bytes; cumulative S3 19 + A3 21 + Y3 31 =
71 <= 80, count 3 <= 10, budget error None at every step).

This file proves the live half on two production nodes (same L2 harness,
genesis and keys as test_lane1_live_band_native.py, main eb29225258bf):
install S3, then A3, then Y3 as op-0 rules — all three must be admitted
under the shared budget — then feed the band five ways. Every feed MUST
confirm, and the five result fingerprints must be pairwise distinct:
each guard that fires changes the step's output assignment, and the
no-guard step changes nothing.

Vectors (guards are disjoint: S3 i200=5, A3 i200=1, Y3 i200=2 / i200=4):
  Y-FIRE    i200=2, i205=1, i213=i232=alice — Y3 pay branch claims
            o200=i2, o201=i213, o206=1.
  Y-I200-4  i200=4, i231=alice — Y3 second branch claims o201=i231.
  S-FIRE    i200=5 — S3 claims, Y3 silent.
  A-FIRE    i200=1, i205=1 — A3 claims, Y3 silent.
  NEITHER   i200=0 — no guard fires, nothing claimed.

Delta vs Y2, stated plainly: Y2's else branch claimed o201=i231 and the
reject flag o207=1. Y3 claims nothing outside its two guards
(absent-or-0), so the o207=1 reject flag is gone — the same semantic
price S3/A3 paid for their else defaults. The NEITHER fingerprint below
is the measured no-claim step under S3+A3+Y3; raw output values are not
observable via RPC, only fingerprints (same limit as the band test).

Skip gate: native tau module must be importable. In the mock job this
file SKIPs.
"""

import hashlib

import pytest

from lane1_b01_texts import A3, S3, Y3  # noqa: E402
from test_l2_b01_live_composition_native import _bindings_dir, _log  # noqa: E402
from test_lane1_live_band_native import (  # noqa: E402
    A_FIRE,
    NEITHER,
    S_FIRE,
    _ADDR,
    _arrival_whole,
    _boot_two_nodes,
    _feed_and_record,
    _install,
    _rules_digest,
    _stop_nodes,
)

Y3_SHA256 = "4779611642aced0a"  # hardcoded pin: sha256(Y3)[:16], verified

pytestmark = pytest.mark.skipif(
    _bindings_dir() is None, reason="native tau module not built")


@pytest.fixture(scope="module")
def chain_s3a3y3(tmp_path_factory):
    ctx = _boot_two_nodes(tmp_path_factory, "lane1y3-s3a3y3")
    yield ctx
    _stop_nodes(ctx)


def _feed_fps(a, b, label, inputs):
    """Feed one vector; return (status, tuple of step result fingerprints)."""
    seq_before = max(r[0] for r in a.journal())
    status, detail, n_steps, keys = _feed_and_record(a, b, label, inputs)
    rows = [r for r in a.journal() if r[0] > seq_before and r[1] == "step"]
    fps = tuple(str(r[6])[:16] for r in rows)
    _log(f"LANE1Y3-FEED-{label} status={status} step_rows={n_steps} "
         f"result_fp={fps}")
    assert status == "confirmed", (
        f"band feed {label} against S3+A3+Y3 did not confirm: "
        f"status={status} detail={detail}")
    assert n_steps >= 1, f"band feed {label} left no step rows"
    assert "i200" in keys, (
        f"band feed {label} step rows carry no i200: keys={keys}")
    return fps


Y_FIRE = {"200": "2", "205": "1", "213": _ADDR("alice"),
          "232": _ADDR("alice")}
Y_FOUR = {"200": "4", "231": _ADDR("alice")}


def test_01_lane1y3_install_s3_a3_y3(chain_s3a3y3):
    a, b = chain_s3a3y3["a"], chain_s3a3y3["b"]
    assert Y3_SHA256 == hashlib.sha256(Y3.encode()).hexdigest()[:16]
    _install(a, b, "S3", S3)
    _install(a, b, "A3", A3)
    _install(a, b, "Y3", Y3)
    digest_a = _rules_digest(a, S3, A3, Y3)
    digest_b = _rules_digest(b, S3, A3, Y3)
    _log(f"LANE1Y3-INSTALLED always={digest_a['always_count']} "
         f"sha={digest_a['sha256']} has={digest_a['has']} "
         f"B sha={digest_b['sha256']} height={a.height()}")
    assert digest_a["has"] == [True, True, True]
    assert digest_a["sha256"] == digest_b["sha256"]


def test_02_lane1y3_band_feeds_confirm(chain_s3a3y3):
    """Five band feeds against installed S3+A3+Y3 MUST all confirm with
    pairwise-distinct result fingerprints — per-step joint satisfiability
    of the three implication texts, Y3's two branches included."""
    a, b = chain_s3a3y3["a"], chain_s3a3y3["b"]
    fps = {}
    for label, inputs in (("Y-FIRE", Y_FIRE), ("Y-I200-4", Y_FOUR),
                          ("S-FIRE", S_FIRE), ("A-FIRE", A_FIRE),
                          ("NEITHER", NEITHER)):
        fps[label] = _feed_fps(a, b, label, inputs)
    _log(f"LANE1Y3-FINGERPRINTS {fps}")
    _log("LANE1Y3-DELTA-O207 neither-step claims nothing under Y3 "
         "(absent-or-0); Y2's else o201=i231 and reject flag o207=1 "
         "are gone — stated, not hidden")
    labels = list(fps)
    for i, left in enumerate(labels):
        for right in labels[i + 1:]:
            assert fps[left] != fps[right], (
                f"fingerprints collide: {left} == {right} == {fps[left]}")
    _arrival_whole(a, b, 600)
