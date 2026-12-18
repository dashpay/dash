Witnesses served between nodes
------------------------------

- A node answers `getwitnesses` with the witnesses of a block that it has with its checked set and
  would send itself, as many entries as 4,000,000 bytes hold, and with no entries otherwise
  (dashpay/dips#203). A request for no transaction, or for a run outside the block's transactions,
  counts against the peer. So nodes pass each other blocks whose transactions have witnesses.
- Where `pqai2` is in force, a node sends a compact block of a block once it has the block's
  checked set; a block that it connected without its witnesses under `-assumevalid` is announced
  by header and sent whole.
- Nodes set the service bit `NODE_WITNESS` (bit 3, shown as `WITNESS`): they give the witnesses of
  at least the last 288 blocks of their chain. Once `pqai2` is in force for the block after its
  tip, a node makes its outbound connections only to peers that set it; before that it connects
  as before. `pqai2` is not scheduled on mainnet or testnet in this release; there the service
  bit is the only change.
