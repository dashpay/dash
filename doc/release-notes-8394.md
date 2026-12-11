Witnesses for post-quantum spends
---------------------------------

- Dash Core can enforce the block rules of dashpay/dips#203, which moves the data that spends a
  post-quantum output into a witness of the input. The rules come into force once the `pqai2`
  deployment is active. `pqai2` is not scheduled on mainnet or testnet in this release, and
  nothing changes on a network that does not schedule it. No transaction with a witness is valid
  yet on any network: the output type that is spent through a witness comes with a later change.
- Where `pqai2` is active, the block size limit bounds a block's virtual size, a quarter of its
  weight. For a block without witnesses that is its serialized size, as before. A block with
  witnesses may serialize to more than the limit, up to 5,000,000 bytes at the 2 MB limit and
  11,000,000 bytes at the 8 MB ceiling, and its witnesses may add up to 4,000,000 bytes.
  `blockSizeCounted` in the coinbase payload is the sum of the virtual sizes of the block's
  transactions other than the coinbase. Each is rounded up on its own, so the sum can exceed the
  block's virtual size, and the limit, by up to three quarters of a byte for each transaction with
  witnesses; for the next block's limit a counted size above the limit counts as the limit.
- Where `pqai2` is scheduled (regtest and devnets), blocks are stored with their witnesses, and
  earlier versions cannot read block files that hold such blocks. A node that followed a chain
  past the activation of `pqai2` with an earlier version stored blocks without their witnesses
  and has to be restarted with `-reindex`. It says so when it starts: it looks at the stored
  copy of every block that it holds as invalid and for which witnesses are active. It looks
  again once it has connected the blocks it has stored: a node that rebuilds its chainstate
  (`-reindex-chainstate`) can tell only then, and stops then.

Updated RPCs
------------

- `submitblock`, and `getblocktemplate` in `proposal` mode, accept a block whose transactions
  have witnesses where `pqai2` is scheduled. A copy of a block that lacks a witness is refused
  as `bad-witness-missing` and one with a witness that its input does not commit to as
  `bad-witness-commitment`; neither marks the block invalid. A block that is longer than a block
  with its witnesses can be, or whose witnesses take more than 4,000,000 bytes, which those of
  no block do, is refused as a block that does not decode.
- `blocksizelimit` of `getblockchaininfo` and `sizelimit` of `getblocktemplate` are limits on a
  block's virtual size where `pqai2` is active.
