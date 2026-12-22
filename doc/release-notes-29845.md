RPC
---

- the `warnings` field in `getblockchaininfo`, `getmininginfo` and
  `getnetworkinfo` now returns all the active node warnings as an array
  of strings, instead of just a single warning. The current behaviour
  can temporarily be restored by running dashd with configuration
  option `-deprecatedrpc=warnings`.
  Dash Platform nodes must set this option until their Platform version
  can read the array; without it, Platform services fail to parse these
  RPCs.
