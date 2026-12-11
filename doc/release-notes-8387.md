P2P and network changes
-----------------------

- Transactions that create pay-to-public-key (P2PK) outputs are now non-standard, with the reject reason `p2pk`.
  Such outputs publish their public keys as soon as they are created. Nodes running this release no longer accept
  them into their mempools or relay them, and masternodes running it do not InstantSend-lock them before they are
  mined. Submitting one to such a node with `sendrawtransaction` or `submitpackage` fails with RPC error code -26,
  and `testmempoolaccept` reports `allowed: false` with that reason. There is no option to accept them on mainnet;
  on test networks `-acceptnonstdtxn=1` does.

- `-permitbaremultisig` now defaults to `0`, so transactions that create bare (non-P2SH) multisig outputs, which
  also publish their public keys, are non-standard as well, with the existing reject reason `bare-multisig`.
  `-permitbaremultisig=1` restores the previous behaviour for those outputs.

- Spending existing P2PK and bare multisig outputs is not affected, and neither are coinbase outputs. Block
  validity does not change: blocks that contain such transactions are valid as before.

- A `mempool.dat` written by an earlier version is loaded under the node's current policy: transactions of these
  kinds are dropped at start-up unless the node still accepts them (`-permitbaremultisig=1` for bare multisig
  outputs, `-acceptnonstdtxn=1` on test networks for both).
