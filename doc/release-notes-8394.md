Witnesses for post-quantum spends
---------------------------------

- Dash Core can enforce the block rules of dashpay/dips#203, which moves the data that spends a
  post-quantum output into a witness of the input. The rules come into force once the `pqai2`
  deployment is active. `pqai2` is not scheduled on mainnet or testnet in this release. On a
  network that does not schedule it, the only changes are those that are said below to hold on
  every network. No transaction with a witness is valid yet on any network: the output type
  that is spent through a witness comes with a later change.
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

P2P and network changes
-----------------------

- The protocol version is 70243, on every network. Where `pqai2` is scheduled, a peer of this
  version sends a block with the witnesses of its transactions when it is asked with the flag
  `MSG_WITNESS_FLAG` (`1 << 30`) on a `getdata` for a block, is sent `blocktxn` with witnesses,
  and reads `block`, `cmpctblock` and `blocktxn` messages with witnesses. Without the flag, and
  to a peer below this version, a block is sent without witnesses, as before; a block that is
  sent in place of a compact block or of the transactions of a block goes to a peer of this
  version with its witnesses. A node asks only peers of this version for a block that has to come
  with its witnesses, or for which it cannot tell yet. A `block`, `cmpctblock` or `blocktxn`
  message whose witnesses take more than 4,000,000 bytes, which those of no block do, is not
  read. A compact block whose prefilled transactions take more memory than the largest block
  takes in a message is not kept until its other transactions come: it is handled as a compact
  block that cannot be used, and the block is fetched whole.
- A `blocktxn` message from a peer that was not asked for transactions of the block is dropped
  before it is read instead of after, on every network.
- A peer that sends a `block` or `blocktxn` message with a witness that the input does not
  commit to is disconnected. So is a peer of version 70243 or later that sends a block without
  the witnesses it has to come with, or a `blocktxn` with a witness for a block for which
  witnesses are not active. Where a compact block has such a witness in one of its own
  transactions, nothing is made of the compact block and the block is fetched whole, from that
  peer where no other was asked for it first.
- A node accepts P2P messages of up to 12 MiB (12,582,912 bytes) instead of 9 MiB, on every
  network and from the start of a connection, so that the largest block with its witnesses fits
  one message: 11,000,000 bytes at the 8 MB ceiling of the block size limit.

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
- `getblockfrompeer` fails with "Peer does not send witnesses" for a peer below protocol version
  70243 and a block that has to come with its witnesses, or for which the node cannot tell yet.
