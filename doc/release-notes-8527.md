Updated RPCs
------------

- `getdeploymentinfo` gives `active` and `height` of `pqai2` as whether it is in force for the next
  block and the first block for which it is: `pqai2` is in force for a block only where its own
  deployment state is active and `pqai` is active for that block too. Its `bip9` object keeps the
  deployment's own state. `getblocktemplate` lists the rule `pqai2` only once it is in force. On
  regtest a node refuses to start with arguments that schedule `pqai2` and leave `pqai` never
  active. (#8527)
