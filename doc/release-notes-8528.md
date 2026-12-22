Wallet
------

- CoinJoin promotion and demotion now keep the small denominations a wallet
  needs for payments. A denomination with fewer than 10 coins is refilled from
  any larger fully-mixed coin, one below 80% of `-coinjoindenomsgoal` (at most
  40 coins) from a well-stocked larger denomination, and a denomination is
  only promoted once it holds 10 coins more than the goal. Previously a wallet
  that paid with its mixed coins could be left unable to make any CoinJoin
  payment while most of its balance sat in 10 and 1 DASH coins, and small
  coins were promoted away whenever the wallet held fewer than the goal of
  10 DASH coins. A conversion's outputs start mixing over, so conversions only
  start while spending their fully-mixed inputs leaves the wallet below its
  `-coinjoinamount` target; raise the target if a wallet holding more mixed
  coins than that should keep refilling. (#8528)
