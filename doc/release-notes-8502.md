P2P and network changes
-----------------------

- `PROTOCOL_VERSION` and `MIN_MASTERNODE_PROTO_VERSION` have been bumped from
  `70242` to `70243`. During DKGs, upgraded masternodes vote quorum members
  advertising a protocol version below `70243` (v24.0.x and earlier) as bad
  (always enabled on mainnet; gated by `SPORK_23_QUORUM_POSE` on test networks).
  When a commitment excluding them is mined, those masternodes receive PoSe
  penalties that lead to a PoSe ban across missed DKGs, so masternodes must
  upgrade in time to sign and activate the `relay_fee` EHF deployment. General
  peer compatibility is unchanged (`MIN_PEER_PROTO_VERSION` remains `70221`).
  (#8502)
