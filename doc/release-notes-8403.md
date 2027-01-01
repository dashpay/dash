Witnesses over RPC, REST and ZMQ
--------------------------------

- RPC, REST and ZMQ give transactions and blocks with their prunable signatures (dashpay/dips#203) in
  the serialization of BIP 144, or without them if the node does not have those of the block.
  **Software that parses them has to read that serialization before `pqai` is active.** `pqai` is
  not scheduled on mainnet or testnet in this release, and nothing changes for transactions and
  blocks without witnesses.
- RPCs read a transaction given in hex with its witnesses. Hex of a transaction without inputs that can
  also be read as one with witnesses is now read so.
- Decoded transactions have `hash` (the wtxid), `vsize`, `weight` and `txinwitness`. Mempool entries
  and the results of `testmempoolaccept` have `wtxid`.
- `getblock` gives `size` with witnesses, `strippedsize` without, and `weight`. `weight` is omitted if
  the node does not have the witnesses of the block, and `getblockstats` then fails for sizes and
  fee rates. These fee rates are per virtual byte.
- `converttopsbt` refuses inputs with a witness unless `permitsigdata` is set.
