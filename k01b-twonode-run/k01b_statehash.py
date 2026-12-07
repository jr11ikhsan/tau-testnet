#!/usr/bin/env python3
"""Recompute the consensus state hash from one node's database,
offline (node stopped), initialized exactly as server.py /
livenode_comp_parity.py initialize persistent state, and compare
it against the head block header's state_hash stored in the same
database. Prints one JSON object on the last stdout line.

Run with cwd = the node's tree, TAU_DB_PATH=data/node.db, under
the frozen clock of the chain's final step.
"""
import json
import os
import sys

sys.path.insert(0, os.getcwd())

import db as db_module  # noqa: E402

db_module.init_db()

import chain_state  # noqa: E402

chain_state.initialize_persistent_state(authority=True)

import tau_authority  # noqa: E402

baseline = tau_authority.program_baseline()
tau_authority.owner().initialize(
    baseline=baseline,
    rebuild=tau_authority.rebuild_mode_from_env(
        os.environ.get("TAU_REBUILD_JOURNAL")))

from consensus.state import compute_consensus_state_hash  # noqa: E402

head = db_module.get_canonical_head_block()
header = head["header"]

cons = chain_state._consensus_rules_state or ""
app = chain_state._application_rules_state or ""
acc_hash = chain_state.compute_accounts_hash(
    chain_state._balances, chain_state._sequence_numbers)
meta_hash = chain_state._lifecycle_manager.consensus_meta_hash()
recomputed = compute_consensus_state_hash(
    cons.encode("utf-8"), app.encode("utf-8"), acc_hash, meta_hash)

print(json.dumps({
    "head_number": header["block_number"],
    "head_hash": head["block_hash"],
    "header_state_hash": header.get("state_hash"),
    "engine_state_hash": chain_state._tau_engine_state_hash,
    "recomputed_state_hash": recomputed,
    "recomputed_matches_header": recomputed == header.get("state_hash"),
    "engine_matches_header":
        chain_state._tau_engine_state_hash == header.get("state_hash"),
    "accounts": len(chain_state._balances),
    "genesis_hash": db_module.get_genesis_hash(),
}))
