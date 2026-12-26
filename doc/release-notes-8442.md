P2P and network changes
-----------------------

- A new message `sendhdrs32k` (no payload) asks a peer to answer `getheaders2`
  with up to 32000 compressed headers instead of 8000. A node sends it after
  `verack` to every peer that serves compressed headers, so header sync from an
  upgraded peer needs a quarter of the round trips. A peer that does not know
  the message ignores it and keeps sending 8000; the node still asks it for the
  next batch. Peers that do not send `sendhdrs32k`, such as light clients, still
  get at most 8000 headers per message. The protocol version is unchanged.
  (#8442)
