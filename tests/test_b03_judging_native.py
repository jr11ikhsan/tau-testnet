"""Bounty 03 block judging ceiling on the native engine (issue #47).

The mock suite (test_b03_judging) pins the exact counts. This file
measures the same gate where the clock is real and every receiver's
clause text is distinct, so each judging evaluation also builds a
cold interpreter: the cost a block of many distinct receivers pays
that the count alone does not show. Printed for the record; the
assertions are the counts and the deferral, never the times.

Skips exactly like the sibling native suites when the native module
is absent.
"""
import os
import statistics
import sys
import time
import unittest

import pytest

project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

try:
    import tau_native
    tau_native.load_tau_module()
    _NATIVE_TAU = True
except Exception:
    _NATIVE_TAU = False

from consensus import sender_policy
from test_b03_judging import _body, _recipient, SENDER


@pytest.mark.skipif(not _NATIVE_TAU, reason="native tau module not available")
class TestJudgingCeilingNative(unittest.TestCase):
    def setUp(self):
        sender_policy.set_evaluator("apply", None)

    def tearDown(self):
        sender_policy.set_evaluator("apply", None)

    def _judge_block(self, n, *, hold, ceiling=None):
        bodies = {_recipient(i): _body(i) for i in range(n)}
        probes = sender_policy.GateEvaluationBudget(
            ceiling=sender_policy.GATE_BLOCK_PROBE_CEILING)
        judging = (sender_policy.GateBlockJudgingBudget(ceiling=ceiling)
                   if ceiling is not None else None)
        admitted = refused = deferred = evaluations = 0
        per_eval_ms = []
        started = time.perf_counter()
        for i in range(n):
            budget = sender_policy.GateEvaluationBudget(block=probes)
            t0 = time.perf_counter()
            try:
                blocked, info = sender_policy.recipient_clause_blocks(
                    lambda addr, stream: bodies.get(addr), _recipient(i),
                    {1: "100", 3: "{ #x" + SENDER + " }:bv[384]"},
                    hold=hold, context=2, pool="apply",
                    eval_budget=budget, judging_budget=judging)
            except sender_policy.GateJudgingDeferred:
                deferred += 1
                continue
            elapsed = time.perf_counter() - t0
            evaluations += budget.evaluations
            if budget.evaluations:
                per_eval_ms.append(elapsed * 1000 / budget.evaluations)
            if blocked:
                refused += 1
                self.assertEqual(info.get("code"), "RECIPIENT_MAX_HOLD")
                self.assertEqual(info.get("max_hold_seconds"), 600 + i)
            else:
                admitted += 1
        wall = time.perf_counter() - started
        stats = sender_policy.evaluator("apply").stats()
        print("native block n=%d hold=%d ceiling=%s admitted=%d "
              "refused=%d deferred=%d evaluations=%d wall=%.2fs "
              "per-eval median=%.2fms p95=%.2fms max=%.2fms stats=%s"
              % (n, hold, ceiling, admitted, refused, deferred,
                 evaluations, wall,
                 statistics.median(per_eval_ms),
                 sorted(per_eval_ms)[int(0.95 * len(per_eval_ms)) - 1],
                 max(per_eval_ms), stats))
        return admitted, refused, deferred, evaluations

    def test_distinct_receivers_native_counts_and_deferral(self):
        # 50 distinct clause texts, cold: every one admitted at hold
        # 100, one judging evaluation each.
        admitted, refused, deferred, evaluations = self._judge_block(
            50, hold=100)
        self.assertEqual((admitted, refused, deferred), (50, 0, 0))
        self.assertEqual(evaluations, 50)
        # Refused at hold 100000: judging plus attribution, cap
        # verified per receiver (600+i), exactly as the mock pins.
        admitted, refused, deferred, evaluations = self._judge_block(
            50, hold=100000)
        self.assertEqual((admitted, refused, deferred), (0, 50, 0))
        self.assertEqual(evaluations, 50 * 6)
        # Past a small ceiling the rest defer unjudged; the ceiling
        # itself is the mock suite's 320, pinned there at full scale.
        admitted, refused, deferred, evaluations = self._judge_block(
            50, hold=100, ceiling=20)
        self.assertEqual((admitted, refused, deferred), (20, 0, 30))
        self.assertEqual(evaluations, 20)
