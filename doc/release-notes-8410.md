Transactions with witnesses in the wallet
-----------------------------------------

- A wallet stores its transactions with their witnesses (dashpay/dips#203). Before it writes the
  first one, it sets the wallet flag `witness_txs`, which earlier versions refuse: they do not load
  such a wallet. A wallet that holds such a transaction without the flag gets it when it is
  loaded. A wallet that holds no transaction with witnesses is unchanged.
- A wallet that holds a transaction without witnesses takes the same transaction with them in its
  place when it sees it in the mempool, in a block or in a rescan.
