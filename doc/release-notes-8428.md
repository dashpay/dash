Post-quantum address lookups
----------------------------

`-addressindex` and `-spentindex` record payments to post-quantum
addresses and spends of those payments, and `getaddressbalance`,
`getaddressutxos`, `getaddresstxids`, `getaddressdeltas` and
`getaddressmempool` accept these addresses. An output is recorded under
its address only from the block at which post-quantum outputs are active;
one created before, and its spend, is under no address. Records of other
addresses keep their format.
