Adaptive block size limit
-------------------------

- Dash Core can enforce a block size limit that follows demand (dashpay/dips#199). The limit
  starts at today's 2 MB, never goes below it and never exceeds 8 MB. It rises while blocks are
  larger than a threshold, the faster the fuller they are: full blocks raise it by about 0.85%
  a day from the 2 MB floor and by less than 2% a day from any state. It falls by at most 0.38%
  a day while blocks are not larger than the threshold. The threshold moves with the state the
  limit is computed from: at the 2 MB floor it is about a third of the limit, and after a run of
  nearly full blocks it is higher than that.
  The rules come into force once the `pqai` deployment is active. `pqai` is not scheduled on
  mainnet or testnet in this release: until a later release schedules it, no block larger than
  2 MB is valid on those networks. (#8334)
- Once the rules are in force, the coinbase payload has version 5, which appends
  `blockSizeControl`, `blockSizeBuffer` and `blockSizeCounted` to version 4. Software that parses
  the coinbase payload has to accept version 5 before `pqai` activates. (#8334)
- Devnets and regtest schedule `pqai`. There the rules are in force from the first block for
  which `pqai` and v24, which is signalled separately, are both active. Blocks that an earlier
  release mined from that block on do not carry the block size state, and a node of this release
  neither accepts nor extends them: upgrade the nodes of such a chain before that block, or start
  the chain again. (#8334)
- On regtest a node refuses to start with `-vbparams` that would let `pqai` activate before
  v20. (#8334)

P2P and network changes
-----------------------

- A block of more than 65,535 transactions is announced by header and sent whole instead of as a
  compact block. No such block fits in 2 MB. (#8334)

Updated RPCs
------------

- `getblockchaininfo` returns `blocksizelimit`, the largest serialized size the next block may
  have, in bytes. (#8334)
- `getblock` and the other RPCs that show a decoded coinbase payload list `blockSizeControl`,
  `blockSizeBuffer` and `blockSizeCounted` in `cbTx` for a payload of version 5. (#8334)
- `getblocktemplate` reports the `sizelimit` and `sigoplimit` of the block being built, which
  follow the adaptive limit once it is in force. The `coinbase_payload` of a template then
  commits to the size of the template's transactions: a pool that mines a different set of
  transactions has to set `blockSizeCounted` to the serialized size of the ones it includes. (#8334)
- A compact quorum proof (`getquorumproofchain`, `verifyquorumproofchain`) may carry a Merkle path
  of up to 18 siblings over up to 262,144 leaves, instead of 17 and 100,000, so that a
  transaction of a block at the block size ceiling can be proven. Proofs of blocks that are valid
  today do not change. Software that verifies these proofs has to accept the larger bounds
  before `pqai` activates. (#8334)

Mining
------

- Where the adaptive block size rules are in force, block assembly fills a block up to its limit
  unless `-blockmaxsize` is set, which stays a cap. (#8334)
