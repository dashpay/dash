Coinbase payload version 5
--------------------------

- Coinbase payload version 5, which the `pqai` deployment brings, ends with `merkleRootWitnesses`:
  the Merkle root over the wtxids of the block's transactions, with a leaf of zero for the coinbase
  (dashpay/dips#203). `pqai` is not scheduled on mainnet or testnet in this release. A devnet or
  regtest chain that already has blocks with a version 5 payload has to be started again. (#8476)

Updated RPCs
------------

- `getblock` and the other RPCs that show a decoded coinbase payload list `merkleRootWitnesses` in
  `cbTx` for a payload of version 5. (#8476)
- The `coinbase_payload` of a block template commits to the template's transactions with
  `merkleRootWitnesses` too: a pool that mines a different set of transactions has to compute it
  again over their wtxids, the double SHA-256 of each transaction's `data`. (#8476)
