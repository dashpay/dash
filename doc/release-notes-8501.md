Witnesses in PSBTs
------------------

- A PSBT carries the witness of a finalized input in `PSBT_IN_FINAL_SCRIPTWITNESS` (`0x08`), as in
  BIP 174 (dashpay/dips#203); such an input has no final scriptSig, and an extractor puts the
  witness on the input. `decodepsbt` shows it as `final_scriptwitness`.
- A PSBT may give the output that an input spends in `PSBT_IN_WITNESS_UTXO` (`0x01`); it is used
  only where that output is spent through a witness. `decodepsbt` shows it as `witness_utxo`.
- Final witnesses are read with the limits of a witness in a transaction: at most 100 items, and
  at most 1,600,000 bytes over the final witnesses of all inputs. `combinepsbt` fails where two
  PSBTs have different final witnesses for an input, or one a final scriptSig and the other a final
  witness, or where the result would have more bytes.
- The spent transaction of an input (`non_witness_utxo`) is read in either form. `finalizepsbt`,
  `walletprocesspsbt` and `descriptorprocesspsbt` give the extracted transaction with its
  witnesses; `analyzepsbt` estimates the size of a transaction with them.
- PSBTs that Dash Core read before and now refuses: an input with both a final scriptSig (`0x07`)
  and a final witness (`0x08`), a `0x01` value that is not an output, a final witness of more than
  100 items.
- Two BIP 174 test vectors that use the keys `0x01` and `0x08` with extra key bytes, which Dash
  Core passed through as unknown, are now refused, as in other implementations.
