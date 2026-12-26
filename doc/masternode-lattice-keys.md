# Lattice keys for masternodes

This note is for masternode owners and operators. It describes how a masternode gets its
lattice (ML-DSA-65, FIPS 204) keys under the `pqai` deployment, in what order, and what changes
for the masternode afterwards. The rules are in dashpay/dips#200; the commands are described by
`help protx <command>`. Nothing here applies before `pqai` is active on the network
(`protx pq_status` shows `active`).

## Keys and seeds

- A masternode can have three lattice keys: the **owner** key, the **voting** key and the
  **operator** key. A shared masternode has an operator key only.
- The operator may also register its **BLS24-509 key** (`operatorBls24`), the key it will sign
  with once quorums use BLS24-509. Until then it signs nothing but its proof of possession, and
  the deadline below does not ask for it. It is made from a seed as the lattice keys are, it is
  one masternode's (`bad-protx-dup-key`), and the same rules set, replace and clear it as the
  operator lattice key.
- A key is made from a **seed** of 32 random bytes, written as 64 hex characters. The seed is
  the secret. The node stores none: `protx pq_keygen <role>` returns a new seed with its public
  key and identifier once, and given a seed it returns the public key and the identifier.
- The three keys are different keys from different seeds: the operator key may be neither the
  owner nor the voting key (`bad-protx-pq-key-reuse`), and each masternode needs an operator
  key of its own, also where one operator runs several (`bad-protx-dup-key`).
- A seed that is typed into a command is in the shell history and in the process list.
  `dash-cli -stdin` avoids both. The GUI's debug console does not keep `protx` and `gobject`
  commands in its history.
- A key held elsewhere can be registered without its seed: `protx pq_pop` (for a registered
  masternode) and `protx pq_pop_registration` (for a registration that is being prepared) make
  the proof of possession, and `protx pq_register` takes the public key with that proof in
  place of a seed.
- Whoever may call `protx` on a node with an unlocked wallet can do with a masternode whatever
  the wallet's keys can, which now includes registering a lattice owner key for a masternode
  that has none. Give RPC access to `protx` only to whom you would give the unlocked wallet.

## For owners

1. **Register the keys.** One `protx pq_register <proTxHash> <pqKeys>` signed by the ECDSA
   owner key in the wallet can set all three keys. Name the operator's key in it, or let the
   operator set its own (below) after this step: this first `protx pq_register` clears an
   operator key that the operator set before it, unless it names that key again (with its
   proof from `protx pq_pop`). The result lists what the masternode still rests on an
   elliptic curve key for.
2. **From the block that sets the owner key**, the ECDSA owner key signs nothing more for the
   masternode. `protx update_registrar` and every later `protx pq_register` take the owner
   seed (`pqOwnerSeed`, `ownerSeed`). Votes on proposals are signed by the lattice voting key
   once there is one: `gobject vote-many` and `gobject vote-alias` take `pqVotingSeed`, also in
   a wallet that does not hold the ECDSA voting key. The votes the masternode cast before it
   got the key count no more: vote again.
3. **Optionally set a withdrawal address**: the one address the collateral may be sent to.
   - `protx pq_withdrawal_consent <proTxHash> <address> <ownerSeed>` prints the text that the
     key of the collateral signs, the address of that key, and the SHA-256 of the text. The
     text begins with the withdrawal address. Once the masternode has a lattice owner key, as
     after step 1, the command refuses without that key's seed. It needs no wallet.
   - **Check on the device that signs that the text begins with your own address.** If the
     device shows only a hash, compare it with the SHA-256 of the text as a machine you trust
     computes it.
   - `protx pq_set_withdrawal_address` (or `protx pq_register` with `withdrawalAddress`)
     sets the address with that signature (`collateralSig`). A wallet that holds the
     collateral's key signs by itself when the owner seed is given in the same command.
   - The address binds 576 blocks after the block that set it (8 on devnets and regtest).
     From then on the collateral can be spent only to that address, and `protx pq_move` moves
     the collateral of a regular masternode into a new registration whose collateral stays at
     the address (the command does not build the move of an EvoNode). The move is a
     `ProRegTx` that spends the collateral, so the collateral's key signs an input of a
     special transaction. A collateral whose key is on a device that signs only ordinary
     transactions and messages cannot be moved that way: it is withdrawn to its withdrawal
     address and registered anew from there. An address can be replaced by another, with a
     new consent. It cannot be removed.
   - An address protects the collateral only if it is set before the collateral's key can be
     forged.
   - If the masternode already has a lattice owner key that you did not register, do not
     consent to an address for it. While no address is set, the collateral's key can register
     the masternode anew.
4. **Give the operator its seed**, if you made the operator's key.

## For operators

1. **The key.** Either the owner registers the operator's key, or the operator sets its first
   one with `protx pq_register_operator <proTxHash> <operatorKey> <seed>` (`operatorKey` is
   the operator's BLS secret key). Once the masternode has an operator lattice key, only the
   owner sets or replaces it; a revocation, and a change of the operator, remove it, and so
   does the owner's first `protx pq_register` unless it names the key again. Set the key
   after the owner's first `protx pq_register`, or have the owner name it there. The
   BLS24-509 key goes with it: give its seed as the last argument of
   `protx pq_register_operator` (`bls24Seed`) to set both in one transaction, which is the
   only one the operator can send; with either key set, only the owner adds the other.
2. **Start the masternode with `-masternodepqkey=<seed>`** (next to `-masternodeblsprivkey`,
   in the configuration file rather than on the command line). `masternode status` shows
   `pqOperatorKey`: the registered key, the configured one, and the height from which peers
   require it.
3. **The grace.** Peers accept the BLS key alone for 576 blocks after the block that set the
   key (48 on devnets and regtest). After that a masternode that does not authenticate with
   its lattice key is not treated as a masternode by its peers, takes part in no quorum and
   will be banned. A node that runs with the seed before the key is registered needs no
   restart: it adds the key's signature on the connections it has within the first quarter
   of the grace. A node that gets the seed afterwards is restarted with it within the grace.
4. **Transactions.** `protx update_service`, `protx update_service_evo` and `protx revoke`
   take `pqOperatorSeed` once the masternode has the key: both operator keys sign.
5. A new operator appointed by `protx update_registrar` starts without a lattice key and
   registers one again.
6. **Superblocks.** A vote on a trigger counts only while the operator keys that signed it are
   the masternode's, and a masternode votes again by itself after its keys changed. A trigger
   counts as it was accepted, whatever becomes of the masternode that made it. The new vote
   takes a block: do not change operator keys in the last block before a superblock.

## The deadline

- Every masternode needs its keys by a deadline that follows from the activation of `pqai`.
  `protx pq_status` shows the activation, selection and deadline heights, and how many
  masternodes have every key.
- From the selection height, some days before the deadline, a masternode without its keys is
  selected for no new quorum (`state.pq.quorumExcluded` in `protx info`), and a new
  registration must carry its keys.
- At the deadline a masternode without its keys is banned. It is revived by an update of its
  service once it has them.
- Quorums formed before the selection height are retired before the deadline when their
  replacements form. Where too few masternodes of a type have their keys for a new quorum to
  form, or DKGs fail one after another, a quorum from before the selection height stays in use
  past the deadline and loses its banned members.
- A shared masternode needs its operator's key only: `protx shared_register_prepare` and
  `protx shared_register_prepare_evo` take it as `pqKeys`, with the operator's BLS24-509 key as
  `operatorBls24`, or the operator sets both afterwards with one `protx pq_register_operator`.
  A shared masternode has no owner key, so once one of the two is set its operator cannot add
  the other: that takes the share owners appointing an operator again. Give both at once. From
  the selection height on a shared registration is prepared with the lattice key.
- Register the keys before the selection height.

## What to check afterwards

- `protx info <proTxHash>`: `state.pq` has `ownerKeyId`, `votingKeyId`, `operatorKeyId`,
  `pubKeyOperatorBls24`, and the withdrawal address with the height from which it binds.
- `masternode status` on the masternode: `pqOperatorKey.registeredKeyId` is there and
  `pqOperatorKey.missing` is false.
- `getpeerinfo` on a peer: `verified_pq_operator_key` for the masternode's connection.
