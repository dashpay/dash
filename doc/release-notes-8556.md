Masternodes
-----------

- The operator of a shared masternode could remove it from the masternode list and leave its owners' collateral
  unspendable, by giving it an I2P address that reads as the collateral outpoint of another registration. Nodes no
  longer mine a `ProRegTx` whose collateral is only a network address of a listed masternode, and their mempool
  rejects it with `protx-collateral-alias`. Blocks containing one stay valid, so the protection depends on miners
  upgrading. (#8556)
