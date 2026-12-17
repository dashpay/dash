Keeping witnesses
-----------------

- A node drops the witnesses of a block once the block lies deeper than the last 288 blocks of its
  chain (dashpay/dips#203), a block file at a time, when it writes the block index. Dropping them
  does not touch the block. A node that needs them again, as in a reorganisation that reaches
  the block, asks peers for them. `-prune` drops the witnesses of a block with the block, as
  before.
- New option `-keepwitnesses=<n>`: keep the witnesses of the last `<n>` blocks, at least 288
  (the default), or of all blocks with `0`.
- A masternode also keeps the witnesses of every block above its retention point: the block two
  weeks of work, as `-assumevalid` measures them, below the `-assumevalid` default of the
  previous major release. Where it does not know that block, as on regtest and devnets, it keeps
  all of them. A masternode started on the data directory of an ordinary node keeps what it has
  and does not yet fetch the witnesses that node dropped.
- `pqai2` is not scheduled on mainnet or testnet in this release; there no block has witnesses
  to keep.
