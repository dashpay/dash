Updated RPCs
------------

- RPC handlers that let a local Evo-state exception reach the RPC dispatcher
  now return `RPC_INTERNAL_ERROR` (-32603) instead of `RPC_MISC_ERROR` (-1).
  RPCs that handle the failure as a validation result, such as `submitblock`
  and the package RPCs, report it through their own error paths. (#8270)
