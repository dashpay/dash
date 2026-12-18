Coinbase payload version 6
--------------------------

- The coinbase payload has version 6 from the first block for which the `pqai2` deployment is in
  force. Version 6 is version 5 followed by
  `merkleRootWitnesses`, the Merkle root over the wtxids of the block's transactions with a leaf
  of zero for the coinbase (dashpay/dips#203), and by three fields that the BLS24-509 quorums will
  use: `bestCLScheme`, `bestCLProof` and `bls24SwitchHeight`, which have to be 0, empty and 0 for
  now. Software that parses the coinbase payload has to accept version 6 before `pqai2` is in force
  on its network. `pqai2` is not scheduled on mainnet or testnet in this release.
- `pqai2` is in force for a block only where its own deployment state is active and `pqai` is
  active for that block too. On regtest a node refuses to start with arguments that schedule
  `pqai2` and leave `pqai` never active.

Updated RPCs
------------

- `getblock` and the other RPCs that show a decoded coinbase payload list `merkleRootWitnesses`,
  `bestCLScheme`, `bestCLProof` and `bls24SwitchHeight` in `cbTx` for a payload of version 6.
- `getdeploymentinfo` and `getblockchaininfo` (with `-deprecatedrpc=softforks`) give `active` and
  `height` of `pqai2` as whether it is in force and the first block for which it is; its `bip9`
  object keeps the deployment's own state. `getblocktemplate` lists the rule `pqai2` once it is in
  force.
- The `coinbase_payload` of a block template commits to the template's transactions with
  `merkleRootWitnesses`: a pool that mines a different set of transactions has to compute it again
  over their wtxids, the double SHA-256 of each transaction's `data`.
