Notable changes
===============

Wallet
------

- The `sh()` output descriptor was extended with Miniscript support. You can import Miniscript
  descriptors for P2SH in a watchonly wallet to track coins, but you can't spend from them using
  the Dash Core wallet yet.
  You can find more about Miniscript on the [reference website](https://bitcoin.sipa.be/miniscript/).


Low-level changes
=================

RPC
---

- The `deriveaddresses`, `getdescriptorinfo`, `importdescriptors` and `scantxoutset` commands now
  accept Miniscript expression within a `sh()` descriptor.

- The `getaddressinfo`, `listdescriptors` and `listunspent` commands may now output
  a Miniscript descriptor inside a `sh()` where an `addr()` descriptor was previously returned.
