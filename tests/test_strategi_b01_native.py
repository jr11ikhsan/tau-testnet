"""Lane jr11ikhsan B01 — slowest admissible text search + who pays refusal.

Base: main 569b09d (via lane commit cdde343, branch
lane-main569-b01-20261209). Design-first evidence only; no upstream PR,
nothing copied from rivals/forkproven.

Search: candidate rule texts are generated from five families (wide
bv[384] arithmetic trees, wide comparison conjunctions, bv[64]
div/mod trees, bv[24] div/mod trees, guard+outputs mixes) plus the
installed S3/A3/Y3 and A1 as references. Every candidate is screened
with the node's own pure counter (consensus/rule_fragment.py
parse_rule_unit) against SharedRuleLimits per-rule limits
(rule_nodes=32, rule_depth=8, rule_bytes=1024, width=384); only
admissible candidates are timed. Timing is a native child process per
candidate: build seconds and mean ms/step over 30 steps, one fixed
input vector. The slowest found is reported with its full text and
shape. This is a bounded search over the named families, NOT a proof
of the absolute worst case over all admissible texts; that limit is
stated in the log line and must be stated wherever the number is used.

Conjunctions: the slowest distinct candidates whose node counts sum
to <=80 (total_nodes) are also timed as one spec, beside S3+A3+Y3=71.

Who pays: on two production nodes with S3+A3+Y3 installed (71<=80),
balances of sender (carol) and recipient (alice) are read before and
after (a) an over-budget install attempt (71+10=81>80, RULE_BUDGET),
(b) a 17-custom-stream feed (admission bound 16), (c) a reserved
stream feed, and (d) a confirmed split feed as the paid contrast.
Assertions pin the measured deltas; the log states who paid.

The slowest admissible candidate found is also installed live on a
fresh two-node chain and fed once, so admissibility is shown on the
node path, not only by the counter.

Skip gate: native tests SKIP without the native tau module (mock
job); the pure-Python candidate screen runs in both jobs.
"""

import importlib.util
import json
import os
import re
import subprocess
import sys

import pytest

from lane1_b01_texts import A1, A3, S3, Y3  # noqa: E402
from test_l2_b01_live_composition_native import (  # noqa: E402
    _bindings_dir,
    _log,
    _mine_if_pending,
    _relay,
    _send,
    _send_rule,
)
from test_lane1_live_band_native import (  # noqa: E402
    _ADDR,
    _boot_two_nodes,
    _install,
    _rules_digest,
    _stop_nodes,
)

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
requires_native = pytest.mark.skipif(
    _bindings_dir() is None, reason="native tau module not built")

# SharedRuleLimits defaults (consensus/governance.py): occurrences=10,
# total_nodes=80, rule_nodes=32, rule_depth=8, rule_bytes=1024,
# width=384.
LIMITS = {"nodes": 32, "depth": 8, "bytes": 1024, "width": 384,
          "total_nodes": 80, "occurrences": 10}

FOUR10 = ('always ( (i200[t]:bv[8] = { 9 }:bv[8]) ? '
          '(o207[t]:bv[8] = { 1 }:bv[8]) : '
          '(o207[t]:bv[8] = { 0 }:bv[8]) ).')
SPLIT101 = {"200": "5", "202": "101", "233": _ADDR("alice")}


def _pure_shape(text):
    spec = importlib.util.spec_from_file_location(
        "strategi_rule_fragment",
        os.path.join(REPO, "consensus", "rule_fragment.py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules["strategi_rule_fragment"] = mod
    spec.loader.exec_module(mod)
    s = mod.parse_rule_unit(" ".join(text.split()))
    return (s.nodes, s.depth, s.comparisons, s.unit_bytes, s.max_width)


def _admissible(shape):
    nodes, depth, _cmp, nbytes, width = shape
    return (nodes <= LIMITS["nodes"] and depth <= LIMITS["depth"]
            and nbytes <= LIMITS["bytes"] and width <= LIMITS["width"])


# --- candidate families -------------------------------------------------
# Stream widths are fixed per stream across every candidate:
# i200/i205 bv[8], i202 bv[24], i210-i212 bv[24] amounts in A3-style
# texts are NOT reused here; bv[64]: i216,i221,i229,i230; bv[384]:
# i201,i213,i231,i232,i233. Outputs o200 bv[24], o201 bv[384],
# o202 bv[16], o204/o205 bv[64], o207 bv[8].

W384 = ["i231[t]:bv[384]", "i233[t]:bv[384]",
        "i213[t]:bv[384]", "i232[t]:bv[384]"]
BIG = ["{ 12345678901234567890 }:bv[384]",
       "{ 98765432109876543210 }:bv[384]",
       "{ 55555555555555555555 }:bv[384]",
       "{ 31415926535897932384 }:bv[384]"]


def _wide_arith():
    out = []
    for ops in (("*", "+", "^"), ("/", "+", "*"), ("%", "^", "+"),
                ("*", "*", "+"), ("/", "%", "^"), ("+", "*", "/")):
        subs = []
        for i in range(4):
            op = ops[i % len(ops)]
            if op in ("*", "/", "%"):
                subs.append(f"({W384[i]} {op} {BIG[i]})")
            else:
                subs.append(f"({W384[i]} {op} {W384[(i + 1) % 4]})")
        expr = f"(({subs[0]} + {subs[1]}) ^ ({subs[2]} + {subs[3]}))"
        out.append(("wide384-" + "".join(ops),
                    f"always ( (o201[t]:bv[384] = {expr}) )."))
        expr2 = f"(({subs[0]} ^ {subs[1]}) + ({subs[2]} ^ {subs[3]}))"
        out.append(("wide384b-" + "".join(ops),
                    f"always ( (o201[t]:bv[384] = {expr2}) )."))
    return out


def _wide_compare():
    out = []
    pairs = [(0, 1), (2, 3), (0, 2), (1, 3), (0, 3), (1, 2)]
    for cmps in ((">=", "<", "!=", ">"), ("<=", ">=", "=", "<"),
                 (">", ">", "<", "!="), ("!=", "!=", ">=", "<=")):
        conds = [f"({W384[a]} {cmps[i]} {W384[b]})"
                 for i, (a, b) in enumerate(pairs[:4])]
        cond = f"(({conds[0]} && {conds[1]}) && ({conds[2]} && {conds[3]}))"
        out.append(("cmp384-" + "".join(cmps),
                    f"always ( {cond} -> (o207[t]:bv[8] = "
                    f"{{ 1 }}:bv[8]) )."))
        conds6 = [f"({W384[a]} {cmps[i % 4]} {W384[b]})"
                  for i, (a, b) in enumerate(pairs)]
        cond6 = (f"((({conds6[0]} && {conds6[1]}) && "
                 f"({conds6[2]} && {conds6[3]})) && "
                 f"({conds6[4]} && {conds6[5]}))")
        out.append(("cmp384x6-" + "".join(cmps),
                    f"always ( {cond6} -> (o207[t]:bv[8] = "
                    f"{{ 1 }}:bv[8]) )."))
    return out


def _divmod(width, streams, out_stream, consts):
    out = []
    s = [f"{n}[t]:bv[{width}]" for n in streams]
    c = [f"{{ {v} }}:bv[{width}]" for v in consts]
    for ops in (("/", "%", "/"), ("%", "/", "%"), ("/", "/", "%")):
        subs = [f"({s[i % len(s)]} {ops[i % 3]} {c[i]})"
                for i in range(4)]
        expr = f"(({subs[0]} + {subs[1]}) % {c[0]})"
        expr = f"({expr} + ({subs[2]} + {subs[3]}))"
        out.append((f"divmod{width}-" + "".join(ops),
                    f"always ( ({out_stream}[t]:bv[{width}] = "
                    f"{expr}) )."))
    return out


def _guard_outputs():
    out = []
    for div in (3, 7, 11, 13):
        text = (
            "always ( (((i200[t]:bv[8] = { 5 }:bv[8]) && "
            f"(i231[t]:bv[384] >= i233[t]:bv[384])) && "
            "(i213[t]:bv[384] != i232[t]:bv[384])) -> "
            f"((o200[t]:bv[24] = ((i202[t]:bv[24] / {{ {div} }}:bv[24]) "
            "* { 2 }:bv[24])) && (o201[t]:bv[384] = "
            "((i231[t]:bv[384] * { 12345678901234567890 }:bv[384]) + "
            "i233[t]:bv[384])) && (o202[t]:bv[16] = { 2 }:bv[16])) ).")
        out.append((f"guard-out-div{div}", text))
    return out


def _candidates():
    cands = [("ref-S3", S3), ("ref-A3", A3), ("ref-Y3", Y3),
             ("ref-A1-32nodes", A1)]
    cands += _wide_arith()
    cands += _wide_compare()
    cands += _divmod(64, ["i229", "i230", "i216", "i221"], "o204",
                     [604800, 86400, 3600, 97])
    cands += _divmod(24, ["i202"], "o200", [3, 7, 11, 13])
    cands += _guard_outputs()
    seen, uniq = set(), []
    for name, text in cands:
        if text in seen:
            continue
        seen.add(text)
        uniq.append((name, text))
    return uniq


def test_00_candidate_screen_pure_python():
    """Every generated candidate screened; admissible set logged."""
    rows = []
    for name, text in _candidates():
        shape = _pure_shape(text)
        rows.append((name, shape, _admissible(shape)))
    adm = [r for r in rows if r[2]]
    _log(f"STRATEGI-SCREEN candidates={len(rows)} admissible={len(adm)} "
         f"limits={LIMITS}")
    for name, shape, ok in rows:
        _log(f"STRATEGI-SCREEN {name} shape={shape} admissible={ok}")
    assert len(adm) >= 20, f"only {len(adm)} admissible candidates"
    assert all(_admissible(_pure_shape(t)) for _n, t in
               [("S3", S3), ("A3", A3), ("Y3", Y3), ("A1", A1)])


# --- native timing -------------------------------------------------------

_CHILD = r'''
import json, os, sys, tempfile, time
SENTINEL = "STRATEGI_RESULT "
def emit(obj):
    print("\n" + SENTINEL + json.dumps(obj)); sys.stdout.flush(); os._exit(0)
import tau_native
texts = json.loads(os.environ["RULE_TEXTS"])
bodies = [t[len("always ( "):-len(" ).")] for t in texts]
spec = "always ( " + " && ".join("(" + b + ")" for b in bodies) + " )."
f = tempfile.NamedTemporaryFile("w", suffix=".tau", delete=False)
f.write(spec + "\n"); f.close()
t0 = time.time()
iface = tau_native.TauInterface(f.name)
build_s = time.time() - t0
vals = json.loads(os.environ["VECTOR"])
res = iface.communicate_multi(input_stream_values=vals)
t0 = time.time()
for _ in range(30):
    iface.communicate_multi(input_stream_values=vals)
ms = (time.time() - t0) / 30 * 1000
emit({"build_s": round(build_s, 3), "ms_per_step": round(ms, 3),
      "outputs": {str(k): str(v)[:40] for k, v in res.items()}})
'''

_VALUES = {
    "200": "5", "202": "101", "205": "1",
    "216": "1700000000", "221": "1690000000",
    "229": "1700604800", "230": "1699000000",
}


def _vector_for(texts):
    vals = {}
    for text in texts:
        for m in re.finditer(r"i(\d+)\[t\]:bv\[(\d+)\]", text):
            idx, width = m.group(1), int(m.group(2))
            if width == 384:
                vals[idx] = _ADDR("alice")
            elif idx in _VALUES:
                vals[idx] = _VALUES[idx]
            else:
                vals[idx] = "7"
    return vals


def _time_texts(tmp_path, label, texts):
    script = tmp_path / f"strategi-{label}.py"
    script.write_text(_CHILD)
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(
        [p for p in [_bindings_dir(), REPO, os.path.join(REPO, "tests")]
         if p] + [env.get("PYTHONPATH", "")])
    env["RULE_TEXTS"] = json.dumps(texts)
    env["VECTOR"] = json.dumps(_vector_for(texts))
    env["TAU_ENV"] = "test"
    env["TAU_FORCE_TEST"] = "0"
    try:
        proc = subprocess.run([sys.executable, str(script)],
                              capture_output=True, text=True, env=env,
                              cwd=REPO, timeout=120)
    except subprocess.TimeoutExpired:
        _log(f"STRATEGI-TIME {label} TIMEOUT>120s")
        return None
    for line in proc.stdout.splitlines():
        if line.startswith("STRATEGI_RESULT "):
            return json.loads(line[len("STRATEGI_RESULT "):])
    _log(f"STRATEGI-TIME {label} FAILED rc={proc.returncode} "
         f"err={proc.stderr[-400:]}")
    return None


RESULTS = {}


@requires_native
def test_01_slowest_admissible_search(tmp_path):
    """Time every admissible candidate; report the slowest found."""
    timed = []
    for name, text in _candidates():
        shape = _pure_shape(text)
        if not _admissible(shape):
            continue
        r = _time_texts(tmp_path, re.sub(r"[^A-Za-z0-9]+", "-", name),
                        [text])
        if r is None:
            continue
        timed.append((name, text, shape, r))
        _log(f"STRATEGI-TIME {name} shape={shape} "
             f"build_s={r['build_s']} ms_per_step={r['ms_per_step']}")
    assert len(timed) >= 20, f"only {len(timed)} candidates timed"
    timed.sort(key=lambda row: row[3]["ms_per_step"], reverse=True)
    RESULTS["timed"] = timed
    name, text, shape, r = timed[0]
    _log(f"STRATEGI-SLOWEST name={name} shape={shape} "
         f"build_s={r['build_s']} ms_per_step={r['ms_per_step']} "
         f"searched={len(timed)} admissible candidates from 5 families "
         f"+ references; bounded search, NOT an absolute worst-case "
         f"proof over all admissible texts")
    _log(f"STRATEGI-SLOWEST-TEXT {text}")
    for name2, _t2, shape2, r2 in timed[1:6]:
        _log(f"STRATEGI-RUNNERUP {name2} shape={shape2} "
             f"build_s={r2['build_s']} ms_per_step={r2['ms_per_step']}")
    # Conjunctions under total_nodes=80: slowest distinct candidates
    # that fit together, beside the installed S3+A3+Y3=71 reference.
    picked, total = [], 0
    for name3, text3, shape3, _r3 in timed:
        if name3.startswith("ref-"):
            continue
        if total + shape3[0] <= LIMITS["total_nodes"] and len(picked) < 10:
            picked.append((name3, text3, shape3))
            total += shape3[0]
    if picked:
        r = _time_texts(tmp_path, "conj-slowest",
                        [t for _n, t, _s in picked])
        _log(f"STRATEGI-CONJ slowest-fit names={[n for n, _t, _s in picked]} "
             f"total_nodes={total}<=80 count={len(picked)}<=10 "
             f"result={r}")
        RESULTS["conj"] = (picked, total, r)
    r = _time_texts(tmp_path, "conj-s3a3y3", [S3, A3, Y3])
    _log(f"STRATEGI-CONJ S3+A3+Y3 total_nodes=71<=80 count=3 result={r}")
    RESULTS["conj_ref"] = r


# --- who pays for a refusal ----------------------------------------------

@pytest.fixture(scope="module")
def chain_refusal(tmp_path_factory):
    ctx = _boot_two_nodes(tmp_path_factory, "strategi-refusal")
    yield ctx
    _stop_nodes(ctx)


@requires_native
def test_02_who_pays_refusal(chain_refusal):
    a, b = chain_refusal["a"], chain_refusal["b"]
    for label, text in (("S3", S3), ("A3", A3), ("Y3", Y3)):
        _install(a, b, label, text)
    digest = _rules_digest(a, S3, A3, Y3)
    _log(f"STRATEGI-REFUSAL installed always={digest['always_count']} "
         f"sha={digest['sha256']} nodes=71<=80 count=3<=10")

    def balances():
        return a.balance("carol"), a.balance("alice")

    # (a) Over-budget install: 71+10=81>80 must be refused; who pays?
    c0, al0 = balances()
    res = _send_rule(a, "carol", FOUR10)
    verdict, detail = res.get("status"), str(res)[:600]
    if verdict == "ok":
        mined, status = _mine_if_pending(a)
        if mined is not None:
            _relay(a, b)
        tx_hash = (res.get("data") or {}).get("tx_hash")
        st = a.rpc(f"gettxstatus {tx_hash}")["data"] if tx_hash else {}
        detail = f"mine={status} gettxstatus={st}"
        verdict = st.get("status", verdict)
    c1, al1 = balances()
    _log(f"STRATEGI-REFUSAL over-budget-install verdict={verdict} "
         f"detail={detail} carol {c0}->{c1} delta={c1 - c0} "
         f"alice {al0}->{al1} delta={al1 - al0}")
    assert verdict != "confirmed"
    assert "RULE_BUDGET" in detail
    assert c1 - c0 == 0 and al1 - al0 == 0, (
        "refused install charged someone")

    # (b) 17 custom streams: admission bound is 16.
    c0, al0 = balances()
    res = _send(a, "carol", {str(200 + i): "0" for i in range(17)})
    c1, al1 = balances()
    _log(f"STRATEGI-REFUSAL streams17 sendtx={res.get('status')} "
         f"detail={str(res)[:300]} carol delta={c1 - c0} "
         f"alice delta={al1 - al0}")
    assert res.get("status") != "ok"
    assert c1 - c0 == 0 and al1 - al0 == 0

    # (c) Reserved streams i2/i5 in a band feed: refused at admission.
    c0, al0 = balances()
    res = _send(a, "carol", {"200": "2", "205": "1", "2": "500",
                             "5": "1700000000"})
    c1, al1 = balances()
    _log(f"STRATEGI-REFUSAL reserved-feed sendtx={res.get('status')} "
         f"detail={str(res)[:300]} carol delta={c1 - c0} "
         f"alice delta={al1 - al0}")
    assert res.get("status") != "ok"
    assert c1 - c0 == 0 and al1 - al0 == 0

    # (d) Paid contrast: a confirmed split feed charges the sender.
    c0, al0 = balances()
    res = _send(a, "carol", dict(SPLIT101))
    assert res.get("status") == "ok", f"split feed rejected: {res}"
    mined, status = _mine_if_pending(a)
    assert mined is not None, f"split feed admitted, no block: {status}"
    _relay(a, b)
    tx_hash = (res.get("data") or {}).get("tx_hash")
    st = a.rpc(f"gettxstatus {tx_hash}")["data"]
    c1, al1 = balances()
    _log(f"STRATEGI-REFUSAL confirmed-feed status={st.get('status')} "
         f"carol {c0}->{c1} delta={c1 - c0} alice delta={al1 - al0} "
         f"head_match={a.head()['block_hash'] == b.head()['block_hash']}")
    assert st.get("status") == "confirmed"
    assert c0 - c1 > 0, "confirmed feed charged no fee"
    _log("STRATEGI-REFUSAL verdict: refused evaluations above charged "
         "sender 0 and recipient 0; the admitting node bears the "
         "evaluation cost, no fee is collected; a confirmed feed "
         "charges its sender")


# --- slowest candidate live ----------------------------------------------

@pytest.fixture(scope="module")
def chain_slow(tmp_path_factory):
    ctx = _boot_two_nodes(tmp_path_factory, "strategi-slowest-live")
    yield ctx
    _stop_nodes(ctx)


@requires_native
def test_03_slowest_installs_and_feeds_live(chain_slow):
    timed = RESULTS.get("timed")
    assert timed, "search test did not run before live slowest test"
    name, text, shape, r = timed[0]
    a, b = chain_slow["a"], chain_slow["b"]
    _install(a, b, "SLOWEST", text)
    digest_a = _rules_digest(a, text)
    digest_b = _rules_digest(b, text)
    c0 = a.balance("carol")
    res = _send(a, "carol", _vector_for([text]))
    verdict = res.get("status")
    detail = str(res)[:400]
    if verdict == "ok":
        mined, status = _mine_if_pending(a)
        if mined is not None:
            _relay(a, b)
        tx_hash = (res.get("data") or {}).get("tx_hash")
        st = a.rpc(f"gettxstatus {tx_hash}")["data"] if tx_hash else {}
        detail = f"mine={status} gettxstatus={st}"
        verdict = st.get("status", verdict)
    _log(f"STRATEGI-SLOWEST-LIVE name={name} shape={shape} "
         f"ms_per_step={r['ms_per_step']} always={digest_a['always_count']} "
         f"sha_a={digest_a['sha256']} sha_b={digest_b['sha256']} "
         f"feed_verdict={verdict} detail={detail} "
         f"carol_delta={a.balance('carol') - c0} "
         f"head_match={a.head()['block_hash'] == b.head()['block_hash']}")
    assert digest_a["has"] == [True]
    assert digest_a["sha256"] == digest_b["sha256"]
    assert verdict == "confirmed", f"slowest feed not confirmed: {detail}"
