Blocks with witnesses
---------------------

- From the first block for which `pqai2` is in force, Dash Core enforces the block rules of
  witnesses (dashpay/dips#203). `pqai2` is not scheduled on mainnet or testnet in this release.
  No output is spent through a witness yet, so a block in which a transaction has a witness is
  invalid: its script check fails with `Witness provided for non-witness script`.
- A block is sent and stored without the witnesses of its transactions, as before. Where `pqai2`
  is in force a node connects a block only with its witnesses, checked as a set against
  `merkleRootWitnesses` of its coinbase payload. A block none of whose transactions has a witness
  has its set without asking. Until a node has the witnesses of any other block, the block counts
  as one that has not arrived: it is not connected, not built on and not marked invalid, and a
  block of the same height can be connected first. Among blocks of equal work, the one whose
  witnesses passed the check first counts as received first. The witnesses of a block are stored
  apart from it, in `wit?????.dat` beside the undo files, and read again when a reorganisation
  connects the block again. A node that does not check the scripts of a block under
  `-assumevalid` connects it without its witnesses.
- Once `pqai2` is in force the block size limit bounds a block's virtual size, a sixteenth of its
  weight, and `blockSizeCounted` in the coinbase payload is the sum of the virtual sizes of the
  block's transactions other than the coinbase. For a block or a transaction without witnesses
  the virtual size is the serialized size, as before. Each virtual size in `blockSizeCounted` is
  rounded up on its own, so the sum can exceed the limit by up to fifteen sixteenths of a byte for
  each transaction with a witness; the next block's limit then follows as after a full block.
  Witnesses count signature operations, and an input's witness and a transaction's weight have
  limits (`bad-witness-size`, `bad-txns-overweight`).

Updated RPCs
------------

- `blocksizelimit` of `getblockchaininfo` is the largest virtual size of the next block.
