What lattice masternode keys sign
---------------------------------

Once `pqai` is active and a masternode has the key in question:

- **Operator transactions.** A `ProUpServTx` and a `ProUpRevTx` carry the signature of the
  operator's lattice key next to the BLS signature, and are invalid without it
  (`bad-protx-pq-auth`). `protx update_service`, `protx update_service_evo` and `protx revoke`
  take the key's seed as `pqOperatorSeed`. In a block, such a transaction is invalid behind a
  transaction that gave the masternode another operator key, BLS (`bad-protx-sig`) or lattice
  (`bad-protx-pq-auth`): the keys it was signed with are the ones of the block before.
- **Governance.** A vote on a proposal is signed by the lattice voting key alone (a 3,309-byte
  signature). What the operator signs, votes on triggers and the triggers themselves, carries
  the BLS signature followed by the signature of the operator's lattice key. `gobject
  vote-many` and `gobject vote-alias` take the seed of the voting key as `pqVotingSeed`, and
  with it vote for a masternode whose ECDSA voting key the wallet does not hold, without
  unlocking the wallet where the seed signs every vote. Votes of a key that a block replaces
  are removed, as before.
- **Superblocks.** A vote counts for a superblock only if the keys that its masternode has in
  the list of the block before signed it. A trigger counts as it was accepted, also when the
  masternode that made it gets other operator keys or leaves the list. A masternode whose
  operator keys change between its vote and the superblock votes again by itself; that takes a
  block, so operator keys are best not changed in the last block before a superblock.
- **Masternode connections.** A masternode authenticates to its peers (`mnauth`) with its
  operator's lattice key as well as with its BLS key. Start it with
  `-masternodepqkey=<seed>`, the 64 hex characters that `protx pq_keygen operator` returned.
  `-masternodepqkey` needs `-masternodeblsprivkey` and, like it, belongs in the configuration
  file rather than on the command line.
  Peers accept the BLS key alone for 576 blocks after the block that set the key (48 on
  devnets and regtest). From then on they close connections that authenticated without the
  lattice key and do not count such a node as a masternode: its quorum messages are not
  accepted and it will be banned for not taking part. This grace is not a consensus rule.
  A node that holds the key when its entry is given it adds the key's signature on the
  connections it has, some blocks later (a further `mnauth` message, within the first quarter
  of the grace, sent twice more a quarter of the grace apart for a peer that had not yet
  read the block with the key), and keeps them; a node that is given the key later is
  restarted with it and connects anew.
  `masternode status` shows `pqOperatorKey` (`registeredKeyId`, `requiredFromHeight`,
  `configuredKeyId`, `missing`, `status`), and the node logs a warning while the key its
  entry names is missing or another. `getpeerinfo` has `verified_pq_operator_key` for a peer
  that authenticated with both keys.
- After an operator lattice key is registered: give the operator the seed, restart the
  masternode with `-masternodepqkey` within the grace, and check `masternode status`.

New RPCs
--------

- `protx pq_sign` also signs a governance vote or object and the authentication of a
  masternode connection.

GUI changes
-----------

The history of the debug console no longer keeps `gobject` commands either: several of them
take the seed of a lattice key.
