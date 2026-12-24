Post-quantum outputs
--------------------

- From the first block for which `pqai` is active, an output `OP_2 <32 bytes>` commits to the
  Merkle root of a tree of leaf scripts and is spent only through one of them, with the spend in
  the input's witness and an empty `scriptSig` (dashpay/dips#202). A leaf script checks ML-DSA-65
  signatures with `OP_CHECKMLDSA65SIG`, SLH-DSA-SHA2-128s signatures with
  `OP_CHECKSLHDSA128SSIG` and secp256k1 ECDSA signatures with `OP_CHECKSIG`, each on a raw public
  key. Before `pqai` is active anyone can spend such an output, as before.
- A node running an earlier version does not accept a block that spends such an output through a
  leaf script, so nodes on a network that schedules `pqai` have to upgrade before it activates.
  `pqai` is not scheduled on mainnet or testnet in this release.
- Such spends are not relayed or mined from the mempool yet.
