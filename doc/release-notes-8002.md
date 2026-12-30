Wallet
------

- New wallet RPC `getnewoperatorkey` issues masternode operator keys derived
  from the wallet mnemonic at `m/9'/coin'/3'/3'/index`, the keys the DashPay
  mobile wallets derive from the same recovery phrase, so that phrase (with its
  mnemonic passphrase, if it has one) is the only backup an operator needs.
  Each call issues the next key; `getoperatorkey <index>` returns a key issued
  earlier. A wallet restored from the phrase
  skips indexes whose key is in the masternode list at the chain tip, and a
  rescan moves past every key it sees assigned by a ProRegTx, ProUpRegTx or
  ProUpSharedRegTx, so keys rotated away earlier are not issued again. A wallet
  starts following its operator keys when a recovery phrase is restored into it
  or at its first `getnewoperatorkey` call; from then on its rescans inspect
  full blocks instead of block filters. A pruned node cannot rescan the blocks
  it has discarded, so issuing on a pruned node returns a warning. No key is
  issued while a rescan is running. If a recovery phrase was used before,
  complete a `rescanblockchain` before the first `getnewoperatorkey` call; if
  that rescan fails or is aborted, run it again first. This is enough only if
  the phrase was restored into the wallet with this version or later. In any
  other wallet, call `getnewoperatorkey` once and do not use the key it
  returns, because it may have been used before. Then complete the rescan and
  call `getnewoperatorkey` again. A locked wallet recognizes the next 1000 keys
  only, and the list is refilled at unlock: a recovery phrase with more
  operator keys than that needs a second rescan after unlocking. Requires an
  unlocked descriptor wallet with a mnemonic. (#8002)
