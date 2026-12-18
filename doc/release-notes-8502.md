P2P and network changes
-----------------------

- `PROTOCOL_VERSION` and `MIN_MASTERNODE_PROTO_VERSION` have been bumped from
  `70242` to `70243`. During DKGs, upgraded masternodes vote out quorum members
  advertising a protocol version below `70243` (v24.0.x and earlier) whenever
  `SPORK_23_QUORUM_POSE` is active, leading to PoSe punishment and banning of
  unupgraded masternodes so operators upgrade in time to sign and activate the
  `relay_fee` EHF deployment. General peer compatibility is unchanged
  (`MIN_PEER_PROTO_VERSION` remains `70221`). (#8502)
