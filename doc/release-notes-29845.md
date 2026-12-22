RPC
---

- The `warnings` field in `getblockchaininfo`, `getmininginfo` and
  `getnetworkinfo` still returns a single string by default. Run dashd with
  `-nodeprecatedrpc` to get all active node warnings as an array of strings
  instead. The array will be the default in v25.0.
