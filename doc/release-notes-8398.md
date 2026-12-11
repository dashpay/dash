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

- `protx pq_withdrawal_consent`, `protx pq_set_withdrawal_address` and `protx pq_move` print
  the consent text, set or replace the address, and move the collateral of a regular
  masternode that has an address into a new registration.
- `protx pq_register` takes `withdrawalAddress` (and `collateralSig`) to set the address in the
  same transaction.
- `protx pq_status` also counts the masternodes with a withdrawal address.
