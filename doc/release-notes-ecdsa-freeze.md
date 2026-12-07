Wallet
------

- Once the ECDSA freeze is locked in, the wallet creates no output of more than 100 DASH whose spend rests on
  ECDSA alone, change included. This refuses a new 1000 DASH collateral at a legacy (P2PKH) address, for example
  from `protx register_fund`.

Updated RPCs
------------

- Where a masternode's collateral, payout or operator payout script is a post-quantum output,
  `collateralAddress`, `payoutAddress` and `operatorPayoutAddress` hold its post-quantum address,
  and `pqCollateralAddress`, `pqPayoutAddress` and `pqOperatorPayoutAddress` repeat it. So does
  `address` in each entry of `payouts` and in each payee of `masternode payments`, repeated in
  `pqAddress`. The fields are there whatever the type of the address.
