Mining
------

- Block assembly sets aside what the header and the coinbase of a block take before it chooses
  transactions, and chooses again where the coinbase turns out larger. Before, with a mempool that
  fills a block, a coinbase of more than 1,920 bytes or 101 signature operations, such as one that
  pays a superblock with many payments, made `getblocktemplate` fail (`bad-blk-length`,
  `bad-blk-sigops`) instead of giving a template.
