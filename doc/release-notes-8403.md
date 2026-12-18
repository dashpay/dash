Witnesses over RPC, REST and ZMQ
--------------------------------

- A transaction that a caller gives in hex is read with its witnesses (dashpay/dips#203): in the
  form with witnesses and in the base form, the one whose scripts decode where both read, and the
  form with witnesses where both or neither do.
- A serialized transaction is given with its witnesses on RPC, REST and the ZMQ topics `rawtx`,
  `rawtxlock`, `rawtxlocksig` and `rawinstantsenddoublespend`; one without a witness is serialized
  as before. A transaction of a block whose witnesses the node does not have is given without them.
- A serialized block stays in the base form everywhere: the hex and binary of RPC and REST, the ZMQ
  topics `rawblock`, `rawchainlock` and `rawchainlocksig`, and block templates and submitted
  blocks.
- A decoded transaction has `hash` (the wtxid), `vsize` and `weight`, its `size` counts witnesses,
  and an input with a witness has `txinwitness`. Mempool entries have `wtxid`. `getblock` gives
  `weight` where the node has the block's witnesses, and decoded blocks show them.
- `getblockstats` gives its fee rates by virtual size, and fails for a block whose witnesses the
  node does not have.
- `converttopsbt` refuses a transaction with a witness, as one with a scriptSig, unless
  `permitsigdata` is set, which drops both.
