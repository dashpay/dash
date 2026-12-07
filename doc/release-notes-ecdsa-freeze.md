Wallet
------

- Once the ECDSA freeze is locked in, the wallet creates no output of more than 100 DASH whose spend rests on
  ECDSA alone, change included. This refuses a new 1000 DASH collateral at a legacy (P2PKH) address, for example
  from `protx register_fund`.
