Mining with witnesses
---------------------

- Block templates take transactions with witnesses once `pqai` is active, for a client that
  names the rule `pqai` (dashpay/dips#203); a template that has one lists the rule as `!pqai`.
  Blocks are assembled by virtual size. The `data` of a transaction stays in the base form; each
  transaction gives its `txid` and its `weight`. Its `hash` is the wtxid for a client that names
  `pqai`, and the txid, as before, for any other. The template gives `weightlimit`, `sizelimit`
  times 16, where `pqai` is active, and its coinbase payload has `merkleRootWitnesses`. A pool that
  names `pqai` in its rules, as the adaptive block size lets it, gets transactions with witnesses
  from then on and has to write them into its blocks in the base form and build the merkle root
  from their txids, its witness root from their `hash`.
- `submitblock`, `generateblock` and block proposals take and give blocks in the base form; the
  node takes the witnesses of their transactions from its mempool. A miner that changes the
  transactions of a template has to compute `merkleRootWitnesses` again. `submitblock` refuses a
  block whose root is wrong as `bad-witness-merkle-match` where none of its transactions can have a
  witness, and answers `unknown-witnesses`, not `inconclusive`, where the block waits for witnesses
  that the node does not have, also when the block is submitted again; a block proposal answers the
  same. Such a block is not connected or relayed until it gets them: it is submitted again once its
  transactions are in the node's mempool, or a peer that has the block serves them.
- No block template is given on a tip that the node connected without checking its scripts under
  `-assumevalid`.
