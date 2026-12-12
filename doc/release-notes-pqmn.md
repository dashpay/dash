Post-quantum masternode keys and the predefined withdrawal address
------------------------------------------------------------------

This release contains the code for lattice (ML-DSA-65, FIPS 204) keys of masternodes. Its rules
activate with the `pqai` deployment (EHF, bit 16), which cannot activate on mainnet or testnet
until its dates are set: nothing changes for those networks. On devnets and regtest `pqai`
activates by the masternodes' EHF signal; regtest tests schedule it with `-vbparams`.

Once active:

- A masternode can have a lattice owner key, voting key and operator key, registered with the
  new transaction `ProUpPqTx` (special transaction type 19) or with the registration itself
  (`pqKeys`, a new last argument of the `protx register*` commands). Each key comes with a
  proof of possession for its masternode. The masternode list names a key by its identifier
  (`state.pq` in `protx info`, `protx list` and `protx listdiff`).
- From the block that gives a masternode a lattice owner key, its ECDSA owner key signs
  nothing for it: a `ProUpRegTx` is signed with the lattice owner key (`pqOwnerSeed`, a new
  last argument of `protx update_registrar`), and only that key replaces the masternode's
  lattice keys.
- The operator's BLS key sets the operator's lattice key only while the masternode has none
  (`protx pq_register_operator`). Afterwards only the owner sets or replaces it. The owner's
  first lattice key clears it unless it names it again, and appointing another operator
  (`ProUpRegTx`, `ProUpSharedRegTx`) or a `ProUpRevTx` clears it. A shared masternode has no
  owner key of any kind, so the operator's key is the one lattice key it can have.
- One operator lattice key is one masternode's: a transaction that would give a masternode a
  key that another masternode of the list has is invalid (`bad-protx-dup-key`). An operator of
  several masternodes makes a key for each.
- The operator's BLS24-509 key (role 4 of a key entry, `operatorBls24`) can be registered next
  to its lattice key, by the same transactions and rules: the operator's BLS key sets either or
  both while the masternode has neither, the owner's lattice key sets or replaces it,
  the owner's first lattice key clears it unless it names it again, and appointing another
  operator or a revocation clears it. A registration may carry it, alone or with other keys,
  and so may a shared registration, alone or with the operator lattice key. It signs nothing but
  its proof of possession in this release, is not needed by the deadline, and is one
  masternode's (`bad-protx-dup-key`). The masternode list holds the key itself
  (`state.pq.pubKeyOperatorBls24`).
- A masternode's operator lattice key is not its owner or voting key: a registration or a
  `ProUpPqTx` that would leave one key in both places is invalid (`bad-protx-pq-key-reuse`).
  Make the keys from different seeds.
- A `ProUpPqTx` may have a payload of up to 21,600 bytes, and a registration with keys up to
  21,397 bytes more than before.
- The mempool holds one `ProUpPqTx` for a masternode at a time, next to no other provider
  transaction of that masternode. A transaction signed by a key of the owner takes the place
  of waiting ones signed by the operator if its fee covers theirs and the minimum relay fee
  for its own size (`protx-replacement-fee`), and only when it is submitted alone
  (`protx-replacement-in-package`). A transaction with lattice keys shares a package with no
  other provider transaction (`package-protx-pq-not-alone`).
- Decoded transactions show a `ProUpPqTx` as `proUpPqTx`, and the keys of a registration as
  `proRegTx.pqKeys`.
- A UTXO snapshot whose masternode list names lattice keys carries the keys in its evo
  section (section version 5). A snapshot without such keys is unchanged.

What the keys sign
------------------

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
- **Superblocks.** A trigger and a vote count for a superblock only if the keys that their
  masternode has in the list of the block before signed them. A masternode whose operator keys
  change between its vote and the superblock votes again by itself. If the masternode that made
  a trigger gets other operator keys, another masternode makes the trigger anew and the
  masternodes vote for that one; this takes a few blocks, so operator keys are best not
  changed in the last blocks before a superblock.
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

The deadline for lattice keys
-----------------------------

- Every masternode needs its lattice keys by a deadline that follows from `pqai`'s activation:
  an owner key, a voting key and an operator key, or the operator key alone for a shared
  masternode. The deadline is 24,192 blocks after the activation on mainnet and testnet (a
  placeholder until `pqai`'s dates are set), 4,000 on devnets and 1,000 on regtest. `protx
  pq_status` shows the heights.
- From the selection height, one life of the chain's longest-lived quorum before the deadline
  (3,456 blocks, six days, on mainnet and testnet):
  - a registration must carry every key it needs (`bad-protx-pq-keys-required`);
  - a masternode without them is still paid and still valid, and is selected for no new
    quorum. Its entry shows `state.pq.quorumExcluded`, and the simplified masternode list has
    it as not valid. The flag follows the keys block by block: it is gone from the block that
    gives the masternode its last key.
- At the deadline every masternode without its keys is banned. An update of its service
  revives it only once it has them.
- Quorums formed before the selection height are retired before the deadline when their
  replacements form. If they do not form, a quorum from before the selection height stays in
  use past the deadline and loses the members that are banned then: this happens when fewer
  valid masternodes have their keys than a quorum type needs to start its DKG (80 Evo
  masternodes for Platform's quorums on mainnet), or when DKGs fail one after another. `protx
  pq_status` shows how many masternodes of each type have their keys.
- Register the keys before the selection height. A shared masternode's registration takes the
  operator's lattice key as `pqKeys` of `protx shared_register_prepare` and
  `protx shared_register_prepare_evo`; the share owners consent to it with the other terms.
  From the selection height on the two commands prepare no registration without it.

Cost of the key checks in a block
---------------------------------

Once `pqai` is active, the proofs of possession and lattice signatures that the provider
transactions of a block carry count against a budget, whether or not a node checks them. A
check costs what it takes a node, in thousands of instructions: an ML-DSA-65 signature or proof
1,941, a proof of possession of role 4 (the operator's BLS24-509 key) 206,551. A key entry of a
role a node does not know costs as much as one of role 4, and a lattice signature of any size
as much as an ML-DSA-65 one. A block may ask for 20,655,100, the cost of 100 proofs of role 4.
A block that asks for more is invalid (`bad-blk-pq-key-checks`) before any key in it is checked,
and a miner's block template stays within the budget.

Predefined withdrawal address
-----------------------------

Once `pqai` is active, the owner of a masternode with a lattice owner key can give it a
**predefined withdrawal address**: the one address its collateral may ever be sent to.

- From the block that sets the address, a registration on the collateral no longer replaces
  the masternode (`bad-protx-pq-owned`). From 576 blocks after that block (8 on devnets and
  regtest; `withdrawalAddressEffectiveHeight` in `state.pq`), a spend of the collateral that
  does not pay the address the collateral's full value is invalid
  (`bad-collateral-withdrawal-address`), and only the lattice owner key moves the collateral
  into a new registration, whose collateral is then the output at the address (`protx pq_move`,
  which builds the move of a regular masternode only; `bad-protx-pq-move-auth`,
  `bad-protx-pq-move`). An address can be replaced by another, which
  keeps the first one's heights. It cannot be removed: a collateral that has an address has one
  until it is spent.
- Every transaction that sets an address carries the consent of the key that controls the
  coins **to that address**: a message signature of the collateral's key over the text

      <address> is the withdrawal address of Dash masternode <proTxHash> (collateral <txid>:<n>, chain <main|test|devnet|regtest>)

  `protx pq_withdrawal_consent <proTxHash> <address> [ownerSeed]` prints it, with the address whose key
  signs and the SHA-256 of the text, also on a node without a wallet. The lattice owner key
  signs the transaction as well:
  neither key sets an address without the other. The signature has one valid encoding (a
  header byte from 27 to 34 and the lower of the two values of S); the commands bring a
  signature that a device made in another encoding into it. The collateral must be an ordinary
  key address (P2PKH), the address a key or script hash address other than the collateral's
  own, and a shared masternode has no address. The consent publishes the collateral's public
  key: from then on the collateral is protected by the rule and not by the hash of its key.
- **Before signing a consent, check that the text begins with your own address**, one you can
  spend from, on the device that signs. A consent sends the coins nowhere but to the address
  in it, whoever holds the masternode's lattice owner key. Dash Core's `signmessage` shows
  nothing and signs what it is given: read the text before you pass it.
- `protx pq_withdrawal_consent` refuses when the masternode already has a lattice owner key
  and that key's seed is not given (`ownerSeed`). If you did not register that key, do not
  consent to anything for it: register the masternode anew on its collateral, which the
  collateral's key can always do while no address is set.
- A wallet that holds the collateral's key signs the consent by itself only when the seed of
  the lattice owner key is given in the same command. For an owner key that is given as a
  public key with its proof, pass the consent as `collateralSig`.
- A consent names no lattice owner key and does not expire: the masternode's lattice owner
  key, also a later one, can set again an address that was consented to earlier for this
  masternode and collateral.
- An address protects a collateral only if it is set before the collateral's key can be
  forged.

New RPCs
--------

- `protx pq_keygen`, `protx pq_pop`, `protx pq_pop_registration`, `protx pq_sign` (for the
  proof of possession only) and the `pqKeys` of the registration commands and of
  `protx pq_register` take the role `operatorBls24`, the operator's BLS24-509 key.
  `protx pq_register_operator` takes its seed as a new last argument, `bls24Seed`, and its
  lattice seed may then be empty.
- `protx pq_keygen <role> [seed]` makes a key from 32 random bytes, which it returns as the
  seed, or returns the public key and identifier of a given seed. The seed is the secret; the
  node stores nothing.
- `protx pq_pop` and `protx pq_pop_registration` make the proof of possession of a key for a
  masternode or for a registration that is being prepared, so that a key held elsewhere can be
  registered by its public key and proof.
- `protx pq_register <proTxHash> <pqKeys> [ownerSeed]` creates and sends a `ProUpPqTx` of the
  owner; with `withdrawalAddress` (and `collateralSig`) it sets the address as well. Its
  result lists what the masternode still rests on an elliptic curve key for.
- `protx pq_withdrawal_consent`, `protx pq_set_withdrawal_address` and `protx pq_move` print
  the consent text, set or replace the address, and move the collateral of a regular
  masternode that has an address into a new registration.
- `protx pq_register_operator <proTxHash> <operatorKey> <seed>` creates and sends the
  operator's `ProUpPqTx`.
- `protx pq_key <keyId>` returns a registered key by its identifier, and `protx pq_status`
  counts the masternodes that have keys, those with every key they need at the deadline and
  those with a withdrawal address, and shows the activation, selection and deadline heights.
- `protx pq_sign` signs a provider transaction, a proof of possession, a governance vote or
  object, or the authentication of a masternode connection with a seed, for tools that build
  these themselves.

GUI changes
-----------

The history of the debug console no longer keeps `protx` and `gobject` commands: several of
them take the seed of a lattice key.
