Mining with witnesses
---------------------

- `getblocktemplate` gives transactions with witnesses to a client that names the rule `pqai`
  (dashpay/dips#203), with the witness in `data`. Such a template lists the rule as `!pqai`. Each
  transaction has a `txid`, a `weight` and a `hash`, which is the wtxid for such a client and the txid,
  as before, for any other. `weightlimit` is given once `pqai` is active.
- A pool that already names `pqai` gets these transactions from then on. It has to build the merkle
  root from `txid`, and `merkleRootWitnesses` from `hash` if it changes the transactions.
- `submitblock` and block proposals read blocks with and without witnesses; `generateblock` gives
  them with witnesses. For a block without its witnesses the node uses those of its mempool. If it
  does not have them, the answer is `unknown-witnesses` instead of `inconclusive`, and the block is
  not connected until it gets them. A block that takes 16 MiB or more with its witnesses is too large for
  an RPC request and has to be submitted without them.
- `getblocktemplate` gives no template on a block whose scripts the node did not check
  (`-assumevalid`).
