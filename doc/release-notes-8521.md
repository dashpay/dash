P2P and network changes
-----------------------

- A node with `-maxuploadtarget` keeps part of its 24-hour target in reserve for relaying new blocks: once only
  the reserve is left, it stops serving blocks older than one week, and filtered blocks (`-peerbloomfilters`) of
  any age. The reserve is one 2,000,000-byte block for every block interval left in the cycle, so it shrinks to
  zero as the cycle runs out. It used a 10-minute interval; it now uses Dash's 2.5-minute block interval, which
  makes it four times larger: 1,152,000,000 bytes at the start of a cycle instead of 288,000,000.

  A node with `-maxuploadtarget=1098M` (1,151,336,448 bytes) or less serves no historical or filtered blocks at
  the start of a cycle and starts serving them later in it, once the reserve has shrunk below what is left of the
  target. For example, a node with `-maxuploadtarget=500M` (524,288,000 bytes) that sent little else serves them
  only in about the last 11 hours of each cycle, instead of from its start. The `serve_historical_blocks` field
  of `getnettotals` follows the same rule. Nodes without `-maxuploadtarget` are not affected.
