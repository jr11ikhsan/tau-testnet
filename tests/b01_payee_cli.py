#!/usr/bin/env python3
"""B01 payee-read CLI prototype (jr11ikhsan lane).

Prototype command line over the payee-read completeness seal
(tests/test_seal_b01.py). This is NOT node RPC: main has no
payee-read RPC today, and RPC exposure (next due, status,
payee read) is maintainer decision 1 in the B01 design. The
CLI therefore reads an answer file a node would serve and a
trusted seal tip the reader obtained from a trusted header /
state_hash source; it fetches neither itself. What it proves
is the reader side: verify the whole range against the tip,
print deterministically, reject omission with a label.

Commands:
  payee  --address A --from H1 --to H2 --tip HEX --answer FILE
  status --record FILE --now T

Exit 0 with verdict=COMPLETE, exit 2 with the rejection label.
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

from test_seal_b01 import verify_answer  # noqa: E402


def cmd_payee(args):
    with open(args.answer) as f:
        ans = json.load(f)
    verdict = verify_answer(ans, args.address, args.from_h,
                            args.to_h, args.tip)
    print(f"verdict={verdict}")
    print(f"address={args.address}")
    print(f"range={args.from_h}..{args.to_h}")
    if verdict != "COMPLETE":
        return 2
    receipts = [r for e in ans["blocks"] for r in e["receipts"]]
    receipts.sort(key=lambda r: (r["height"], r["index"]))
    received = sum(r["amount"] for r in receipts
                   if r["payee"] == args.address)
    sent = sum(r["amount"] for r in receipts
               if r["payer"] == args.address)
    print(f"receipts={len(receipts)}")
    for r in receipts:
        print(f"receipt height={r['height']} index={r['index']} "
              f"payer={r['payer']} payee={r['payee']} "
              f"amount={r['amount']} fee={r['fee']} auth={r['auth']}")
    print(f"total_received={received}")
    print(f"total_sent={sent}")
    return 0


def cmd_status(args):
    with open(args.record) as f:
        rec = json.load(f)
    status = rec["status"]
    if status == "active" and args.now >= rec["expiry"]:
        status = "expired"
    remaining = rec["max_total"] - rec["spent_total"]
    if status == "active" and remaining <= 0:
        status = "exhausted"
    if status != "active":
        next_due = "none"
    elif args.now < rec["start"]:
        next_due = str(rec["start"])
    else:
        idx = (args.now - rec["start"]) // rec["period"]
        if rec["last_period_index"] >= idx:
            next_due = str(rec["start"] + (idx + 1) * rec["period"])
        else:
            next_due = str(rec["start"] + idx * rec["period"])
    print(f"owner={rec['owner']}")
    print(f"authorization={rec['authorization_id']}")
    print(f"status={status}")
    print(f"spent_total={rec['spent_total']}")
    print(f"remaining_total={remaining}")
    print(f"last_period_index={rec['last_period_index']}")
    print(f"next_due={next_due}")
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="b01-payee-cli",
        description="B01 payee-read CLI prototype over the "
                    "completeness seal; not node RPC.")
    sub = p.add_subparsers(dest="cmd", required=True)
    q = sub.add_parser("payee", help="verify and print a payee "
                                     "read over a block range")
    q.add_argument("--address", required=True)
    q.add_argument("--from", dest="from_h", type=int, required=True)
    q.add_argument("--to", dest="to_h", type=int, required=True)
    q.add_argument("--tip", required=True,
                   help="trusted seal-chain tip at --to height")
    q.add_argument("--answer", required=True,
                   help="answer JSON a node would serve")
    q.set_defaults(fn=cmd_payee)
    s = sub.add_parser("status", help="record status and next due")
    s.add_argument("--record", required=True)
    s.add_argument("--now", type=int, required=True)
    s.set_defaults(fn=cmd_status)
    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
