Relay of transactions by wtxid
------------------------------

- Peers of protocol version 70300 or later announce transactions to each other, and request them, by
  wtxid (BIP 339, inventory type `MSG_WTX`). CoinJoin broadcasts and version 2 asset unlocks keep
  their inventory types. A peer that does not send `wtxidrelay` is still served by txid.
- While a node has a peer that relays by wtxid, it requests a transaction that is announced by txid 2
  seconds later than before. Masternodes do not wait.
