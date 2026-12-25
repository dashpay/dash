Relay by wtxid
--------------

- A node sends `wtxidrelay` (BIP 339) between `version` and `verack` to a peer of protocol version
  70244 or later (dashpay/dips#203). Two peers that have both sent it announce and request
  transactions as `MSG_WTX` with the wtxid, and the answer carries the witnesses. From such a peer
  an announcement as `MSG_TX` is ignored, and from any other peer one as `MSG_WTX`; a `wtxidrelay`
  after `verack` disconnects the peer.
- CoinJoin broadcasts (`MSG_DSTX`) and asset unlocks of payload version 2 or later
  (`MSG_ASSET_UNLOCK`) keep their own inventory types with every peer, and a request by txid is
  still answered to a peer that relays by wtxid.
- A wtxid that was refused, that the mempool or the orphanage holds, or that was recently
  confirmed is not requested again; another copy of the transaction, with other witnesses, still is.
  A copy whose txid is in the mempool with other witnesses is remembered so as well.
- While any peer relays by wtxid, a transaction announced as `MSG_TX` is requested 2 seconds later
  than before (masternodes excepted), so that a transaction announced both ways is usually fetched
  once, by its wtxid.
- A node that receives an InstantSend lock for a transaction that it lacks and that no peer is known
  to have asks the peer that sent the lock and up to four outbound peers that relay transactions by
  wtxid (not block-relay-only ones).
