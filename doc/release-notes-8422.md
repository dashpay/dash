Post-quantum outputs
--------------------

Where the `pqai2` deployment is active, an output `OP_2 <32 bytes>` commits to the Merkle root of a tree of
leaf scripts and is spent through one of them, with the spend in the input's witness. A leaf script checks
ML-DSA-65 signatures with `OP_CHECKMLDSA65SIG`, SLH-DSA-SHA2-128s signatures with `OP_CHECKSLHDSA128SSIG` and
secp256k1 ECDSA signatures with `OP_CHECKSIG`, each on a raw public key (dashpay/dips#202). Before `pqai2` is
active anyone can spend such an output, as today. A node running an earlier version does not accept a block that
spends such an output through a leaf script, so nodes on a network that schedules `pqai2` have to upgrade before it
activates.

Once `pqai2` is active for the next block, transactions that pay to such outputs, and those that spend them
through a leaf of version `0xd0` without an `OP_SUCCESSx`, are relayed and mined. An output below 2,079 duffs
at the default dust relay fee is dust. A spend through another leaf version or an `OP_SUCCESSx` is valid but
not relayed, and so is a leaf spend with more than one ECDSA signature check per 168 bytes of 300 plus the
size of its witness.

RPC shows the output type as `merkle_root`, with no address; `decodescript` gives no P2SH address for it.
Script assembly names the opcodes `0xbc` to `0xbf`.
