Updated RPCs
------------

- Descriptors have a new top-level function `mr(TREE)` for post-quantum outputs. `TREE` is a leaf,
  `mldsa65(HEX)` or `slhdsa128s(HEX)` with a public key in hex, or two trees `{TREE,TREE}`.
  `getdescriptorinfo`, `deriveaddresses`, `scantxoutset` and `scanblocks` accept such descriptors.
- `importdescriptors` and `importmulti` refuse them: the wallet cannot hold post-quantum outputs yet,
  and anyone can spend such an output until its rules are active. (#8652)
