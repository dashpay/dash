Transactions with witnesses in the wallet
-----------------------------------------

- A wallet stores its transactions with their witnesses (dashpay/dips#203). Before it writes the
  first one, it sets the wallet flag `witness_txs`, which earlier versions refuse: they do not load
  such a wallet. A wallet that holds no transaction with witnesses is unchanged.
- A wallet that holds a transaction without witnesses takes the same transaction with them in its
  place when it sees it in the mempool, in a block or in a rescan.
- `signrawtransactionwithkey` and `signrawtransactionwithwallet` leave an input with a witness as
  it is and check it with its witness; one whose witness fails its script is reported with that
  error.
- `combinerawtransaction` takes a witness only from copies of the same unsigned transaction (equal
  txids once every scriptSig is emptied), for each input the witness of the first copy that has
  one, and fails where those witnesses would take more bytes than a transaction may have.
  Signatures for scriptSig inputs are merged from all copies, as before.
