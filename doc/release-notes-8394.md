Blocks with witnesses
---------------------

- From the first block for which `pqai` is active, Dash Core enforces the block rules of
  witnesses (dashpay/dips#203). `pqai` is not scheduled on mainnet or testnet in this release.
  A witness on an input whose spent output is not spent through a witness fails the input's
  script check with `Witness provided for non-witness script`.
- A block is sent and stored without the witnesses of its transactions, as before. Where `pqai`
  is active a node connects a block only with its witnesses, checked as a set against
  `merkleRootWitnesses` of its coinbase payload. A block none of whose transactions has a witness
  has its set without asking. Until a node has the witnesses of any other block, the block counts
  as one that has not arrived: it is not connected, not built on and not marked invalid, and a
  block of the same height can be connected first. Among blocks of equal work, the one whose
  witnesses passed the check first counts as received first. The witnesses of a block are stored
  apart from it, in `wit?????.dat` beside the undo files, and read again when a reorganisation
  or `-checklevel=4` connects the block again. The witness files count toward the `-prune` target
  and are pruned with their block files. A node that does not check the scripts of a block
  under `-assumevalid` connects it without its witnesses.
- From the first block whose coinbase payload has version 5 the block size limit bounds a block's
  virtual size, a sixteenth of its weight, and `blockSizeCounted` in the coinbase payload is the
  sum of the virtual sizes of the block's transactions other than the coinbase. For a block or a
  transaction without witnesses the virtual size is the serialized size. Each virtual size in
  `blockSizeCounted` is rounded up on its own, so the sum can exceed the limit by up to fifteen
  sixteenths of a byte for each transaction with a witness; the next block's limit then follows as
  after a full block. The witnesses of inputs that spend post-quantum outputs count signature
  operations, and an input's witness and a transaction's weight have limits (`bad-witness-size`,
  `bad-txns-overweight`).

Updated RPCs
------------

- `blocksizelimit` of `getblockchaininfo` is the largest virtual size of the next block.
- `size_on_disk` of `getblockchaininfo` includes the witness files.
