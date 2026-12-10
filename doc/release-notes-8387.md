P2P and network changes
-----------------------

- Transactions that create pay-to-public-key (P2PK) outputs are now non-standard, with the reject reason `p2pk`.
  Such outputs publish their public keys as soon as they are created. Nodes running this release no longer accept
  them into their mempools or relay them, and masternodes running it do not InstantSend-lock them before they are
  mined. Submitting one to such a node with `sendrawtransaction` or `submitpackage` fails with RPC error code -26,
  and `testmempoolaccept` reports `allowed: false` with that reason. There is no option to accept them on mainnet;
  on test networks `-acceptnonstdtxn=1` does.

- Spending existing P2PK outputs is not affected, and neither are coinbase outputs. Block validity does not
  change: blocks that contain such transactions are valid as before.

- Transactions of this kind in a `mempool.dat` written by an earlier version are dropped when the mempool is loaded
  at start-up.
