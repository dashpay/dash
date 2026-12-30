Updated RPCs
------------

- `sendall` now respects the `avoid_reuse` wallet flag, as its help says: in wallets with the flag set, it no longer
  spends coins received on addresses that were already spent from. To spend such coins, pass them in the `inputs`
  option. (#8690)
