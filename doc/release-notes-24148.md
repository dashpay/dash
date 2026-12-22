Notable changes
===============

Wallet
------

- The `sh()` output descriptor was extended with Miniscript support. You can import Miniscript
  descriptors for P2SH to track coins, and descriptor wallets can spend coins sent to them.
  A relative timelock `older(n)` is at most 65535 blocks (about 114 days) or 65535 × 512 seconds
  (about 388 days): only the low 16 bits of `n` and the time flag are enforced, so a larger `n`
  is accepted but gives a much shorter lock than written.
  The redeem script must fit in 520 bytes. A spend in which an empty signature matches an `OP_0`
  of the redeem script (from the `0`, `l:`, `u:` and `and_n` fragments) is valid but non-standard,
  so a descriptor that allows such a spend is rejected.
  You can find more about Miniscript on the [reference website](https://bitcoin.sipa.be/miniscript/).


Low-level changes
=================

RPC
---

- The `deriveaddresses`, `getdescriptorinfo`, `importdescriptors` and `scantxoutset` commands now
  accept Miniscript expression within a `sh()` descriptor.

- The `getaddressinfo`, `listdescriptors` and `listunspent` commands may now output
  a Miniscript descriptor inside a `sh()` where an `addr()` descriptor was previously returned.

- `finalizepsbt` is now able to finalize a transaction with inputs spending Miniscript-compatible
  P2SH scripts.
