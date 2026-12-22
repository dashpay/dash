Updated RPCs
------------

- The `-deprecatedrpc=softforks` configuration option has been removed.  The
  RPC `getblockchaininfo` no longer returns the `softforks` field, which was
  previously deprecated in v24.0.0. Information on soft fork status is
  now only available via the `getdeploymentinfo` RPC. Dash Platform versions before v5.0.0 read the removed
  field and do not work with this release. Later versions need
  `-deprecatedrpc=warnings` until they can read the new `warnings` array.
