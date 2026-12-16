Post-quantum address lookups
----------------------------

`-addressindex` and `-spentindex` record payments to post-quantum
addresses and spends of those payments, and `getaddressbalance`,
`getaddressutxos`, `getaddresstxids`, `getaddressdeltas` and
`getaddressmempool` accept these addresses. An output is recorded under
its address only from the block at which post-quantum outputs are active;
one created before, and its spend, is under no address. Records of other
addresses keep their format.

An address or spent index kept from an earlier version is used as it is
if post-quantum outputs were not yet active at the last block it holds.
Otherwise the node stops at startup and asks to rebuild the index with
`-reindex`. Rebuild these indexes as well after running an earlier
version with them on a chain where post-quantum outputs are active.
