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
  `bad-protx-pq-move-auth`, `bad-protx-pq-move`). An address can be replaced by another, which
  keeps the first one's heights. It cannot be removed: a collateral that has an address has one
  until it is spent.
- Every transaction that sets an address carries the consent of the key that controls the
  coins **to that address**: a message signature of the collateral's key over the text

      <address> is the withdrawal address of Dash masternode <proTxHash> (collateral <txid>:<n>, chain <main|test|devnet|regtest>)

  `protx pq_withdrawal_consent <proTxHash> <address>` prints it, with the address whose key
  signs and the SHA-256 of the text. The lattice owner key signs the transaction as well:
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
  the consent text, set or replace the address, and move a collateral that has an address
  into a new registration.
- `protx pq_register_operator <proTxHash> <operatorKey> <seed>` creates and sends the
  operator's `ProUpPqTx`.
- `protx pq_key <keyId>` returns a registered key by its identifier, and `protx pq_status`
  counts the masternodes that have keys and those with a withdrawal address.
- `protx pq_sign` signs a provider transaction or a proof of possession with a seed, for tools
  that build these themselves.

GUI changes
-----------

The history of the debug console no longer keeps `protx` commands: several of them take the
seed of a lattice key.
