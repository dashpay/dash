Witnesses over RPC, REST and ZMQ
--------------------------------

- Once `pqai` is active, a transaction may have witnesses (dashpay/dips#203). Wherever RPC, REST or
  ZMQ give a serialized transaction, it is given with its witnesses, in the extended serialization
  of BIP 144 (a marker byte `0x00` and a flag byte `0x01` after the version, and the witness of each
  input after the outputs). There is no option for the base form. A transaction without a witness is
  serialized as before, so the output changes only for transactions with witnesses. **Software that
  parses these outputs has to read the extended form**: a parser that does not know it misreads a
  transaction with a witness. This applies to:
  - RPC: `getrawtransaction` and `getrawtransactionmulti` (the hex, and `hex` in verbose output),
    the `hex` of each transaction in `getblock` at verbosity 2 and 3 and in `getspecialtxes`,
    `gettransaction` (`hex`), and
    the transactions that `signrawtransactionwithkey`, `signrawtransactionwithwallet`,
    `combinerawtransaction`, `fundrawtransaction`, `send` and `sendall` (with `add_to_wallet`
    false) return; also `dash-tx`;
  - REST: `/rest/tx/<txid>.bin` and `.hex`;
  - ZMQ: `rawtx`, `rawtxlock`, `rawtxlocksig` and `rawinstantsenddoublespend`.
  A transaction of a block whose witnesses the node does not have is given without them.
- A serialized block stays in the base form everywhere, without the witnesses of its transactions:
  `getblock` at verbosity 0, `/rest/block/<hash>.bin` and `.hex`, the ZMQ topics `rawblock`,
  `rawchainlock` and `rawchainlocksig`, the `data` of block template transactions, and the blocks
  that `submitblock` and `generateblock` take and give.
- A transaction that a caller gives in hex is read in both forms: in the extended form and in the
  base form, the one whose scripts decode where both read, and the extended form where both or
  neither do.
- A decoded transaction has `hash` (the wtxid, the hash of the transaction serialized with its
  witnesses), `vsize` and `weight`, its `size` counts witnesses, and an input with a witness has
  `txinwitness`. Mempool entries have `wtxid`. The `size` of a block, in `getblock` and REST, does
  not count witnesses; `getblock` gives `weight` where the node has the block's witnesses, and
  decoded blocks show them.
- `getblockstats` gives its fee rates by virtual size. For a block whose witnesses the node does not
  have, it fails where a requested statistic needs the sizes of its transactions, and gives the
  others.
- `converttopsbt` refuses a transaction with a witness, as one with a scriptSig, unless
  `permitsigdata` is set, which drops both.
