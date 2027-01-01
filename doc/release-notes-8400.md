Witnesses between peers
-----------------------

- The protocol version is 70300, with four new messages: `getwtxids`, `wtxids`, `getwitnesses` and
  `witnesses` (dashpay/dips#203). With them a node asks its peers for the witnesses of a block for
  which `pqai` is active. `pqai` is not scheduled on mainnet or testnet in this release, so
  they are not used there.
