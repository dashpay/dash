Witnesses served between nodes
------------------------------

- A node gives its peers the witnesses of the blocks that it would send them (dashpay/dips#203),
  and sends compact blocks of blocks whose transactions have witnesses.
- Nodes set the service bit `NODE_WITNESS` (bit 3, shown as `WITNESS`): they give the witnesses of
  at least the last 288 blocks of their chain. `pqai` is not scheduled on mainnet or testnet in
  this release, so the service bit is the only change there.
