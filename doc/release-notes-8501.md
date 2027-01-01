Witnesses in PSBTs and in transactions that are signed in parts
---------------------------------------------------------------

- A PSBT carries the output of an input that is spent through a witness in `PSBT_IN_WITNESS_UTXO`
  (`0x01`) and its final witness in `PSBT_IN_FINAL_SCRIPTWITNESS` (`0x08`), as in BIP 174. Until now
  both were unknown fields. `decodepsbt` shows them as `witness_utxo` and `final_scriptwitness`.
  A PSBT in which one of them cannot be read is refused.
- The wallet does not sign inputs that spend post-quantum outputs yet. Another signer can add the
  final witness to a PSBT; `finalizepsbt`, `walletprocesspsbt` and `descriptorprocesspsbt` verify it.
- `descriptorprocesspsbt` gives `complete` as false for a PSBT with a final signature that does not
  verify.
- `signrawtransactionwithkey` and `signrawtransactionwithwallet` verify the witness of an input that
  spends a post-quantum output and remove one from any other input. The entries of `errors` have
  `witness`.
- `combinerawtransaction` takes the witness of an input from whichever transaction has it, and fails
  if two have different ones.
- `fundrawtransaction` keeps the witnesses of the inputs it is given, and estimates the size of a spend
  of a post-quantum output from its witness unless `input_sizes` gives it.
