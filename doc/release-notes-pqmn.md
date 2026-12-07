Post-quantum masternode keys and the predefined withdrawal address
------------------------------------------------------------------

This release contains the code for lattice (ML-DSA, FIPS 204) keys of masternodes. Its rules
activate with the `pqai` deployment (EHF, bit 16), which cannot activate on mainnet or testnet
until its dates are set: nothing changes for those networks. On devnets and regtest `pqai`
activates by the masternodes' EHF signal; regtest tests schedule it with `-vbparams`.

Once active:

- A masternode can have a lattice owner key (ML-DSA-65), voting key (ML-DSA-44) and operator
  key (ML-DSA-65), registered with the new transaction `ProUpPqTx` (type 19) or with the
  registration itself. From the block that gives a masternode a lattice owner key, its ECDSA
  owner key signs nothing for it. The operator signs with its BLS key and its lattice key.
- The operator's key on BLS24-509 is registered as role 4 of the same key entries
  (`operatorBls24`; a 256-byte key and a 64-byte proof of possession over the same 32-byte
  message as the lattice keys' proofs). Nothing signs with it in this release. The RPCs make it
  from a 32-byte seed as they make the lattice keys (`protx pq_keygen operatorBls24`).
- The operator's BLS key sets the operator's post-quantum keys (role 3, role 4 or both) only
  while the masternode has neither; set both in one transaction (`protx pq_register_operator
  <proTxHash> <operatorKey> <seed> <bls24Seed>`, whose fourth argument is new). Afterwards only
  the owner sets, replaces or clears them: the operator no longer replaces its own lattice key.
  The owner's first lattice key clears both unless it names them again, and appointing another
  operator (`ProUpRegTx`, `ProUpSharedRegTx`) or `ProUpRevTx` clears both.
- An owner can give the masternode a **predefined withdrawal address**: the one address its
  collateral may ever be sent to. From the block that sets it, a registration on the collateral
  no longer replaces the masternode. From 576 blocks after that block (8 on devnet and
  regtest; `withdrawalAddressEffectiveHeight`), a spend of the collateral that does not pay
  that address its full value is invalid, and only the lattice owner key moves the collateral
  into a new registration. An address can be replaced by another, which keeps the first one's
  heights. It cannot be removed: a collateral that has an address has one until it is spent.
- Every transaction that sets an address carries the consent of the key that controls the
  coins **to that address**: a message signature of the collateral's key over the text

      <address> is the withdrawal address of Dash masternode <proTxHash> (collateral <txid>:<n>, chain <main|test|devnet|regtest>)

  (`protx pq_withdrawal_consent <proTxHash> <address>` prints it, with the address whose key
  signs and the SHA-256 of the text). The lattice owner key signs the transaction as well:
  neither key sets an address without the other. The collateral must be an ordinary key
  address (P2PKH); a shared masternode has no address. The consent publishes the collateral's
  public key: from then on the collateral is protected by the rule and not by the hash of its
  key.
- A withdrawal address may also be a **post-quantum address**, from the block on which
  masternode payout and collateral scripts may be post-quantum (`getpqinfo`
  `masternode_payouts`): `pqai2` active and the masternode payout height reached, or the ECDSA
  freeze locked in where the chain allows it. Under the freeze a withdrawal to a key-hash
  address makes an output that is frozen when spent; one to a post-quantum address does not.
  A move to such an address gives the new masternode a post-quantum collateral. The RPCs show
  such an address as `withdrawalAddress`, and as `pqWithdrawalAddress` too.
- One operator lattice key, or key on BLS24-509, is one masternode's: a transaction that would
  give a masternode a key that another masternode of the list has is invalid
  (`bad-protx-dup-key`). An operator of several masternodes makes a key for each, and a
  collateral that moves into a new registration gets a new operator key.
- A masternode's owner and operator lattice keys are different keys: a registration or a
  `ProUpPqTx` that would leave one key as both is invalid (`bad-protx-pq-key-reuse`). Make the
  owner key and the operator key from different seeds.
- Governance votes and triggers of a masternode with lattice keys carry lattice signatures, as
  does `mnauth` (`-masternodepqkey` gives a masternode its operator's lattice key).

What the holder of a collateral checks before signing a consent:

- **The text begins with your own address**, one you can spend from, read on the device that
  signs. A consent sends the coins nowhere but to the address in it, whoever holds the
  masternode's lattice owner key. Never sign a consent that begins with an address you did not
  choose.
- **What each device shows.**
  - **Trezor (both models): first the address that signs, then the text.** The first address
    on the screen is your collateral's own, the key that signs. It is always yours and is
    not the one to check. The address to check is the first word of the message on the
    screens after it (the text is about 236 characters, four pages on a Trezor One, and the
    address breaks across the first two lines of the first page). Compare all of it.
  - **Ledger (the Dash app): only a hash.** The Dash app shows "Message hash" and 64 hex
    characters for every message and never the text, so you cannot check the address on the
    device. Check it on a second machine that whoever asks you to sign does not control: the
    text is made of public data only (the address, the masternode's `proTxHash`, the
    collateral's outpoint, the chain), so write it out yourself with your own address, compute
    `printf '%s' '<text>' | sha256sum` (no line end after the text), and compare the result
    with what the device shows, without regard to upper and lower case. `signMessageSha256`
    of `protx pq_withdrawal_consent` is the same number when it comes from a node of your
    own. A hash that somebody else gives you tells you nothing. **A Dash app for Ledger
    that shows the text of a message is a requirement before these rules are activated on
    mainnet.**
  - **Dash Core** (`signmessage`, `signmessagewithprivkey`) shows nothing and signs what it is
    given: read the text before you pass it.
- **The signature has one valid encoding** (a header byte from 27 to 34 and the lower of the
  two values of S; `bad-protx-pq-withdrawal-consent` otherwise). Dash Core signs in it, and
  `protx pq_set_withdrawal_address` and `pq_register` bring a `collateralSig` that a device
  made in another encoding into it, so a holder has nothing to do for this.
- **`protx pq_withdrawal_consent` refuses** when the masternode already has a lattice owner key
  and you do not give that key's seed (`ownerSeed`). It then names the key and the last block
  in which an elliptic curve key decided about the masternode's lattice keys. If you did not
  register that key, whoever holds the masternode's ECDSA owner key did. Do not consent to
  anything for it: register the masternode anew on its collateral (the collateral's key can
  always do that while no address is set), with lattice keys of your own.
- A wallet that holds the collateral's key signs the consent by itself only when the seed of
  the lattice owner key is given in the same command. For an owner key that is given as a
  public key with its proof (somebody else's), pass the consent as `collateralSig`.
- A consent names no lattice owner key and does not expire. The masternode's lattice owner key,
  also a later one, can set again an address you consented to earlier for this masternode and
  collateral. A new registration is a new masternode: no earlier consent applies to it.

Order of steps for an owner. (1) While no elliptic curve key is at risk: register the lattice
owner, voting and operator keys in one `protx pq_register` signed by the ECDSA owner key, and
name the operator's key in it (a bootstrap that names no operator key removes one the operator
set with its BLS key, and the RPC warns when it leaves a BLS-set operator key or an ECDSA
voting key in place). (2) Sign the consent to your withdrawal address with the collateral's
key and set the address, in the same transaction or a later one. Changing the address later
costs one more signature of the collateral's key, for the new address. An address protects a
collateral only if it is set before the collateral's key can be forged: afterwards whoever
forges that key spends the coins first, and nothing in these rules can prevent it. Once an
address is set, a forger of the collateral's key can sign consents but cannot use them without
the lattice owner key, and can send the coins only to the address. (3) Give the operator the
seed, restart the masternode with `-masternodepqkey`, and check `masternode status`.

Seeds:

- A seed is given as 64 hex characters, to an RPC and to `-masternodepqkey`. A seed in hex is
  in the shell history and the process list; `dash-cli -stdin` avoids both. `protx` and
  `gobject` commands are kept out of the GUI console history.
- `protx pq_keygen` returns the seed of a key it makes. Given a seed it returns the public key
  and the identifier and not the seed.
- **`rpcwhitelist` is per method, and `protx` is the wallet.** A user who may call `protx`
  (a dashboard that calls `protx list`) may call every `protx` command. With an unlocked
  wallet that is everything the wallet's keys can do to a masternode, as it always was
  (`protx register_fund` pays the wallet's coins into a collateral at any address). With
  these rules it includes this: **for a masternode that has no lattice owner key yet, a
  wallet that holds its ECDSA owner key and its collateral's key lets such a user register a
  lattice owner key of the user's own and set a withdrawal address of the user's own**, in
  one `protx pq_register`; the wallet signs both. Give `protx` to nobody you would not give
  the unlocked wallet to; a dashboard gets a node without a wallet. Keep owner and voting
  seeds on the machine that signs for the owner.

For operators:

- `masternode status` has `pqOperatorKey` when the masternode's entry names a lattice operator
  key: the registered key, the configured one, the height from which peers require it, and
  `MISSING` or `MISMATCH` if the node cannot sign with it. The same is logged as a warning at
  start and at every block.
- After a key is registered, peers still accept the BLS key alone for 576 blocks (one day; 48
  on devnets and regtest), shown as `requiredFromHeight`. Until that height whoever has the
  BLS key alone can still be taken for the masternode by peers it is not connected to.
  During the grace, connections that came with the BLS key alone are closed one by one at
  random times in its first half, so that the masternodes of one block do not all reconnect
  at once, and all that are left are closed at that height. A masternode whose node does not
  have the key by then is not a verified peer, its DKG messages are not accepted, and it will
  be banned. Restart the masternode with the key within the grace.
- The deadline follows from `pqai`'s activation: it is `D` blocks after it (a placeholder of
  24,192 blocks on mainnet and testnet until `pqai`'s dates are set; 4,000 on devnets, 1,000
  on regtest; `protx pq_status` shows the heights). From the selection height, one life of the
  chain's longest-lived quorum before the deadline (3,456 blocks, six days, on mainnet and
  testnet), a registration must carry every lattice key, and a masternode without them is
  still paid and still valid but is no longer selected for new quorums
  (`state.pq.quorumExcluded`, and not valid in the simplified masternode list that light
  clients select quorum members from). A quorum's members are selected from the masternode
  list eight blocks before its first block, so the first quorums without such masternodes are
  those that begin eight blocks after the selection height. At the deadline the masternode is
  banned. Register before the selection height.
- A devnet data directory written by an earlier build of this code with lattice keys in it, or
  with `pqai` active, needs `-reindex`: the node refuses to start on it and says so.
  A devnet on which an earlier build set a withdrawal address, removed one, or let two
  masternodes share an operator lattice key has blocks that these rules refuse: it is started
  anew.

Blocks: the lattice signatures and proofs of possession that a block's provider transactions
ask for count against a budget per block of 100 proofs of BLS24-509 keys (about a second of a
node's time; an ML-DSA check counts for a small fraction of one). A block over it is refused as
`bad-blk-pq-key-checks`, and block templates stay within it. Proofs of possession are checked
after everything else about a transaction, in the mempool only once its inputs' scripts verify.

Mempool: a provider transaction signed with the authority of a masternode's owner (a
`ProUpPqTx` of an owner key, or a move of the collateral) replaces transactions of that
masternode signed with the operator's, if it pays their fees and its own relay fee. If it does
not, the RPC answers

    protx-replacement-fee, <fee paid> < <fee required> duffs: it must pay for the masternode's waiting transactions that it replaces; raise the fee rate (settxfee), and -maxtxfee if that caps the fee (code -26)

Raise the wallet's fee rate with `settxfee` so that the fee reaches the second number, and
send again. A wallet pays no fee above `-maxtxfee` (0.1 DASH by default): if somebody keeps a
transaction with a fee near that waiting for your masternode, start the wallet with a higher
`-maxtxfee` as well. Whoever does that pays the fee each time his transaction is mined. Between
two transactions of the kinds that existed before (a `ProUpRegTx` and a `ProUpServTx`) nothing
changes: the first to arrive waits and the other is refused. Nothing is replaced inside a
package: `submitpackage` and `testmempoolaccept` with several transactions refuse a provider
transaction that would replace a waiting one (`protx-replacement-in-package`), and a package
in which a `ProUpPqTx`, a registration with lattice keys or a move of a collateral stands
next to another provider transaction (`package-protx-pq-not-alone`). Send such a transaction
alone.

InstantSend: no lock overrides the block that sets a withdrawal address. A lock made before
that block on a spend of the collateral binds as any lock does until the address is in force;
from then on a lock that has the collateral among its inputs binds nothing in a block, and
neither does it after a block of that chain spent the collateral. Once `pqai` is active,
masternodes lock a spend of a listed masternode's collateral only if it has no other input: a
payment from a collateral pays its fee from the collateral. Every lock is develop's (version 1).
Once the best ChainLocked block is one after which such a lock binds nothing (with ChainLocks
off, also once that block is as deep as InstantSend keeps the locks of mined transactions),
every node forgets the lock; a node that learns it after that drops it. Until then a transaction
counts as locked, in the wallet's balances and for mining, only while its lock binds the next
block.
After a reorganisation the mempool drops spends that a lock binds again. Masternodes make no
lock for a spend of a collateral that has an address: such a spend is confirmed by a block, and
once it is mined the lock they make for it lets its block be ChainLocked at once (where no lock
made before the address was set is on the collateral; otherwise the ChainLock waits as for any
transaction without a lock). Once `pqai` is active, they lock no transaction that builds on a
spend of a masternode collateral that is unconfirmed or not yet ChainLocked.

New RPCs: `protx pq_keygen`, `pq_sign`, `pq_pop`, `pq_pop_registration`, `pq_key`,
`pq_status`, `pq_register`, `pq_register_operator`, `pq_withdrawal_consent`,
`pq_set_withdrawal_address`, `pq_move`. `protx pq_sign` builds the message it signs from named
fields and returns it. `protx register*` accepts `pqKeys`, `protx update_service`,
`update_registrar` and `revoke` accept the seed of the lattice key that signs, and
`gobject vote-many` / `vote-alias` accept `pqVotingSeed`.

Updated RPCs: `protx info`, `protx list` and `protx diff` show `state.pq` for a masternode
with lattice data (`ownerKeyId`, `votingKeyId`, `operatorKeyId`, `operatorKeyHeight`,
`pubKeyOperatorBls24`, `classicalAuthHeight`, `quorumExcluded`, `withdrawalAddressSet`,
`withdrawalScript`, `withdrawalAddress`, `pqWithdrawalAddress` (for a post-quantum address), `withdrawalAddressSetHeight`,
`withdrawalAddressEffectiveHeight`); `protx pq_status` shows the activation, selection and
deadline heights once `pqai` is active; `getpeerinfo` has `verified_pq_operator_key` for a
masternode peer that authenticated with its lattice key.
