P2P and network changes
-----------------------

- A node accepts P2P messages of up to 9 MiB (9,437,184 bytes) instead of 3 MiB, on every network,
  from peers that advertise protocol version 70243 or later. The limit stays at 3 MiB for older
  peers and until the peer's `version` message is processed. This prepares for blocks larger than
  2 MB (dashpay/dips#199): every node has to accept such a block in one message before a network
  can produce one. A node does not send a message over the limit of the peer: it disconnects the
  peer instead. A node buffers a message as its bytes arrive, so a peer has to send what it
  announces. What a peer can make a node hold rises with it: one message of up to 9 MiB being
  received, in addition to the messages already queued for processing. `-maxreceivebuffer` (5 MB
  by default) does not cap that queue: once the queued messages exceed it, the node stops reading
  from the peer until they are processed, so a single message can be larger than it.
