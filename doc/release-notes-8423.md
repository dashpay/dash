Post-quantum outputs: relay
---------------------------

- Once `pqai` is active for the next block, payments to post-quantum outputs (`OP_2 <32 bytes>`,
  dashpay/dips#202) and spends of them are relayed. Until then neither is, as anyone can spend such
  an output.
- Such an output is dust below 1,242 duffs at the default dust relay fee, which covers a spend with
  one ML-DSA-65 signature.
- A spend through a leaf version other than `0xd0` or a leaf script with an `OP_SUCCESSx` is not
  relayed, nor is a leaf script that verifies more than one ECDSA signature per 168 bytes of 300 plus
  the size of its witness. A block may have them.
- The wallet neither pays to these outputs nor spends them yet.
