"""B02 displacement texts (our own design, REVISI-B02-DRAFT.md SS12.3).

Byte-identical to R_DISPLACE_1 / R_DISPLACE_2 in
tests/test_b02_reorg_replay_native.py (branch l1-reverif-b02-eb29225) and to
R_A / R_B in tests/test_b02_owns_native.py. NOT a rival test body: these are
the displacement probe texts of our own B02 design, published 3 Dec 2026.

- R_A installs o26=7 and o27=9.
- R_B displaces o26 to 3 (o27=9 survives: A partly_replaced, owns o27=9).
"""

R_A = ("always ( (o26[t]:bv[24] = { #x000007 }:bv[24]) && "
       "(o27[t]:bv[24] = { #x000009 }:bv[24]) ).")
R_B = "always ( o26[t]:bv[24] = { #x000003 }:bv[24] )."
