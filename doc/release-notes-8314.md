Updated RPCs
------------

- The `v24` deployment is now buried at its activation height. `getdeploymentinfo`
  and `getblockchaininfo` report it as `"type": "buried"` with `active` and
  `height`, without the `bip9` object or `ehf_height`, and `getblocktemplate` no
  longer lists it in `rules`. On regtest it activates at height 432 by default;
  `-testactivationheight=v24@<height>` moves it. (#8314)
