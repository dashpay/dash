Transactions with witnesses in the wallet
-----------------------------------------

- A wallet stores its transactions with their witnesses (dashpay/dips#203). Before it writes the
  first one, it sets the wallet flag `witness_txs`, which earlier versions refuse: they do not load
  such a wallet. A wallet that holds such a transaction without the flag gets it when it is
  loaded. A wallet that holds no transaction with witnesses is unchanged.
- A wallet that holds a transaction without witnesses takes the same transaction with them in its
  place when it sees it in the mempool, in a block or in a rescan.
- `signrawtransactionwithkey` and `signrawtransactionwithwallet` leave an input with a witness as
  it is and check it with its witness; one whose witness fails its script is reported with that
  error, and one that spends an output which takes no witness as such.
- `importprunedfunds` keeps no witness of the transaction it is given: its proof binds the txid
  alone.
- `combinerawtransaction` takes a witness only for an input that spends a post-quantum output, and
  only from copies of the same unsigned transaction (equal txids once every scriptSig is emptied):
  the witness of the first copy that has one. It fails where those witnesses would take more bytes
  than a transaction may have. Other inputs get no witness, and their signatures are merged from
  all copies, as before.
