Creating P2PK and bare multisig outputs
---------------------------------------

- The wallet no longer creates transactions with pay-to-public-key (P2PK) or bare multisig outputs, which show
  their public keys before they are spent. `fundrawtransaction` refuses to fund one.

- `sendrawtransaction`, `submitpackage`, `importmempool`, ProTx submission and the GUI's PSBT broadcast refuse such a
  transaction with the reason `p2pk` or `bare-multisig` (RPC error code -26; `importmempool` skips it and logs it as
  refused). For each transaction, `testmempoolaccept` gives the same answer: `allowed: false` with that
  `reject-reason`, before any other result. So `testmempoolaccept` no longer predicts whether the node would accept
  such a transaction from a peer, which it still does. The GUI's PSBT dialog shows only "Transaction rejected by
  mempool".

- A transaction that is already in the mempool, or that has an unspent output in the chain, creates nothing new and
  is not refused: submitting it again behaves as before. Platform withdrawals (asset unlocks), which a quorum
  creates, are never refused.

- The new option `-allowcreatepubkeyoutputs=1` restores the previous behaviour. It is per node.

- Services that broadcast other people's transactions through this node's `sendrawtransaction` refuse them too. This
  includes Platform's DAPI on evonodes, which mobile wallets and the Platform SDKs use, and explorers. During an
  upgrade, the answer such a client gets depends on the version of the node it reaches. An operator who wants to keep
  broadcasting such transactions for others can set `-allowcreatepubkeyoutputs=1`.

- Nothing else changes. Transactions from peers, from blocks, from a reorganisation or from `mempool.dat` at
  start-up, and the wallet's rebroadcast of transactions it made earlier, are accepted, relayed, mined and
  InstantSend-locked as before, and `-permitbaremultisig` keeps its meaning and its default (`1`). A transaction that
  other software broadcasts over the P2P network is not affected.

- The mining RPCs are not affected (for example `generateblock` with raw transactions, or `generatetodescriptor`
  with a `pk()` descriptor). Spending existing P2PK and bare multisig outputs is not affected either.
