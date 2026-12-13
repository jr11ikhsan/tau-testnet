"""Bounty 03 refusal bound on the native engine (issue #47): the
admission bucket and the evaluation ceilings, measured through the
real sendtx path and the real Tau evaluator.

The mock suite (test_b03_bucket) pins the exact counts and bucket
arithmetic over an injected clock. This file measures the same code
where the clock is real: one sender's repeated refusals spend that
sender's own admission share and are then refused before the gate,
another sender's payment settles throughout, and the gate's native
evaluation counts and times are printed for the record.

Harness: the paket suite's boot, imported not copied. Skips exactly
like the sibling native suites when the native module is absent.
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

import chain_state
import db
from bls_keys import SK_ALICE, SK_MALLORY
from consensus import sender_policy
from test_b03_paket_native import COMBINED_BODY, GOOD_TERMS, _PaketHarness
from test_recipient_controls_native_expand import RECIPIENT, SENDER, STRANGER


@pytest.mark.skipif(not _NATIVE_TAU, reason="native tau module not available")
class TestRefusalBucketNative(_PaketHarness, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self._install_clause(RECIPIENT, COMBINED_BODY)
        self._warm()

    def test_refusal_flood_spends_own_share_honest_sender_settles(self):
        # The same refused park, again and again: unlisted sender, every
        # term bad, so attribution runs its widest course on this clause
        # and no fee ever covers it.
        bad = dict(GOOD_TERMS, allowance_amount=500, refund_delay=7200,
                   expiry_seconds=3600)
        codes = []
        started = time.perf_counter()
        for i in range(60):
            # Distinct terms each time: identical repeats are answered
            # from the admission cache and cost no evaluation.
            res = self._park_terms(sender=STRANGER, sk=SK_MALLORY,
                                   hold_seconds=700,
                                   **dict(bad, allowance_amount=500 + i))
            self.assertFalse(res["ok"], res)
            codes.append(res.get("code"))
            if res.get("code") == "ADMISSION_RATE_LIMITED":
                break
        elapsed = time.perf_counter() - started
        print("native refusal flood:", len(codes), "submissions in",
              "%.2fs" % elapsed, "codes:", codes)
        self.assertEqual(codes[-1], "ADMISSION_RATE_LIMITED")
        self.assertGreaterEqual(len(codes), 2)
        # Nothing queued or escrowed by any of it.
        self.assertEqual(db.get_mempool_txs(), [])

        # The limited sender is refused before the gate even for a plain
        # payment to the gated recipient -- labelled and retryable --
        # while the listed sender's payment settles and mines normally.
        res = self._queue_transfer(STRANGER, RECIPIENT, 100, SK_MALLORY)
        self.assertEqual(res.get("code"), "ADMISSION_RATE_LIMITED", res)
        self.assertTrue(res["details"]["retryable"], res)
        before = chain_state._balances.get(RECIPIENT, 0)
        self._transfer(SENDER, RECIPIENT, 100, SK_ALICE)
        self.assertEqual(chain_state._balances.get(RECIPIENT, 0) - before,
                         100)

    def test_native_evaluation_counts_and_times(self):
        def run(sender, hold, context, facts, budget=None):
            values = {1: "100", 3: "{ #x" + sender + " }:bv[384]"}
            t0 = time.perf_counter()
            blocked, info = sender_policy.recipient_clause_blocks(
                lambda a, s: COMBINED_BODY if a == RECIPIENT else None,
                RECIPIENT, values, hold=hold, context=context,
                pool="apply", facts=facts, eval_budget=budget)
            return time.perf_counter() - t0, blocked, info

        cases = {
            "admit-final": (SENDER, 0, 1, None),
            "refuse-hold": (SENDER, 700, 2, {28: 0, 29: 0, 32: 0}),
            "refuse-unlisted": (STRANGER, 0, 1, None),
            "refuse-unlisted+terms": (STRANGER, 700, 2,
                                      {28: 9999, 29: 99999, 32: 100}),
        }
        for name, args in cases.items():
            run(*args)  # warm the evaluator session
            times, budget, blocked, info = [], None, None, None
            for _ in range(5):
                budget = sender_policy.GateEvaluationBudget()
                dt, blocked, info = run(*args, budget=budget)
                times.append(dt * 1000)
            print("native %-24s evaluations %2d  median %7.2f ms  "
                  "min %7.2f  max %7.2f  reason %s"
                  % (name, budget.evaluations, statistics.median(times),
                     min(times), max(times),
                     (info or {}).get("reason")))
            # Every measured shape attributes in full under the ceiling.
            self.assertLessEqual(
                budget.evaluations,
                sender_policy.GATE_TX_EVALUATION_CEILING)
            self.assertFalse(budget.ceiling_reached)

        # A ceiling spent to one evaluation still judges on the real
        # engine: the refusal refuses, plain, and the admission admits.
        budget = sender_policy.GateEvaluationBudget(ceiling=1)
        _, blocked, info = run(STRANGER, 700, 2,
                               {28: 9999, 29: 99999, 32: 100},
                               budget=budget)
        self.assertTrue(blocked)
        self.assertEqual(info["attribution"], "evaluation_ceiling")
        self.assertEqual(budget.evaluations, 1)
        _, blocked, _ = run(SENDER, 0, 1, None, budget=budget)
        self.assertFalse(blocked)
