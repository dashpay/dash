Witnesses between peers
-----------------------

- The protocol version is 70244. A block is sent without the witnesses of its transactions, as
  before; a peer of 70244 or later is asked for them with `getwitnesses`, and answers with
  `witnesses` (dashpay/dips#203). `pqai2` is not scheduled on mainnet or testnet in this release,
  and nothing changes there but the protocol version.
- Where `pqai2` is in force, a node asks one peer at a time for the witnesses of a block that it
  holds back for want of them, at the tip and in sync, of the peers that have announced the
  block. After a compact block it asks the peer that sent it together with `getblocktxn`, and only
  for the transactions that it does not have in its mempool. A `witnesses` message carries at most
  4,000,000 bytes of entries; a set that is larger comes in parts.
- A set is asked whole of one peer at a time. A set that is not the block's and came whole from one
  peer is held against that peer as a block that does not match its header, and the set is asked of
  another peer. A set with entries the node had without that peer is held against nobody and is
  asked again. Neither makes the block invalid. A peer that answers with no entries, or does not
  deliver a set in the time it has for a block, extended by that again for each 4,000,000 bytes it
  gave, is passed over; one that takes longer is disconnected as a peer that does not deliver a
  block.
- This version answers `getwitnesses` with no entries, as a node answers that does not have them,
  and does not send a block for which `pqai2` is in force as a compact block. So two nodes of this
  version cannot yet pass each other a block whose transactions have witnesses; a later version
  serves witnesses from the store.
