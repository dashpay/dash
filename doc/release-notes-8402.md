Mining with witnesses
---------------------

- Block templates take transactions with witnesses once `pqai2` is in force, for a client that
  names the rule `pqai2` (dashpay/dips#203); a template that has one lists the rule as `!pqai2`.
  Blocks are assembled by virtual size. The `data` of a transaction stays in the base form; each
  transaction gives its `txid` and its `weight`. Its `hash` is the wtxid for a client that names
  `pqai2`, and the txid, as before, for any other. The template gives `weightlimit`, `sizelimit`
  times 16, where `pqai2` is in force, and its coinbase payload has `merkleRootWitnesses`.
- `submitblock`, `generateblock` and block proposals take and give blocks in the base form; the
  node takes the witnesses of their transactions from its mempool.
- No block template is given on a tip that the node connected without checking its scripts under
  `-assumevalid`.
