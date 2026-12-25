Post-quantum outputs: relay and mining
--------------------------------------

- Once `pqai` is active for the next block, transactions that pay to post-quantum outputs
  (`OP_2 <32 bytes>`, dashpay/dips#202), and those that spend them through a leaf of version
  `0xd0` without an `OP_SUCCESSx`, are relayed and mined. Before activation, paying to such an
  output and spending one are not standard, since anyone can spend it; a transaction that pays to
  one leaves the mempool when the chain is reorganised to a tip for which `pqai` is not active for
  the next block.
- Such an output is dust below 1,242 duffs at the default dust relay fee: the fee of the output and
  of a spend of 371 virtual bytes, an input with the witness of a one-leaf ML-DSA-65 spend.
- A spend through another leaf version or an `OP_SUCCESSx` is valid but not relayed, and so is a
  leaf that verifies more ECDSA signatures than one for each 168 bytes of 300 plus the serialized
  size of its witness. Such a spend is refused as `non-mandatory-script-verify-flag`, and the peer that sent
  it is not penalised.
- RPC shows the output type as `merkle_root`; `decodescript` gives no P2SH address for it.
- The wallet cannot sign for these outputs yet.
