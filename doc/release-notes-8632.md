P2P and network changes
-----------------------

- A peer that relays a shared masternode transaction with an invalid share
  owner signature is now immediately disconnected and discouraged. Previously
  the transaction was rejected without penalizing the peer. (#8632)
