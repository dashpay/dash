P2P and network changes
-----------------------

- The default minimum relay fee (`-minrelaytxfee`) rises from 1 to 100 duffs per byte once
  masternodes have signalled the change on chain, and is then discounted by the age of the coins
  a transaction spends. The signal is the EHF signal of the new `relay_fee` deployment (bit 15):
  every node running this version with the default switches in the block that has it.
  The deployment is used for nothing else, and its later activation by miners changes no rule.
  Under the new default every confirmed input earns a credit of 0.0225% of its
  value per day, and the credit of all inputs is taken off the fee, down to 1 duff per byte (the new
  `-agedcoinrelayfee`). A payment spending 1 DASH pays 1 duff per byte again after a day, one
  spending 0.1 DASH after 10 days and one spending 0.01 DASH after 100 days. Outputs worth less
  than 0.001 DASH are left out of the discount in proportion to their value, so creating one costs
  up to 3,400 duffs whatever is spent. Asset unlocks and CoinJoin collaterals are relayed at
  `-agedcoinrelayfee` as before. The dust threshold and `-blockmintxfee` do not change, so
  discounted transactions are still mined by default. A node that sets `-minrelaytxfee` in its
  configuration keeps the value it sets, but when that value is above `-agedcoinrelayfee` its
  mempool applies the discount from the upgrade on, without waiting for the signal. To
  keep a flat floor, such a node also sets `-agedcoinrelayfee` to the same value. See
  `doc/policy/relay-fee.md`. (#8303)

- Software that pays a fixed 1 duff per byte should be updated to pay 100 duffs per byte. From the
  signal on, nodes running this version relay 1 duff per byte transactions, asset locks included,
  only when the coins they spend are old enough. With 1 DASH in one coin that is one payment per
  day, because change starts without credit. The coin age discount is intended as a compatibility
  bridge for un-upgraded wallets and may be removed in a future release. (#8303)

- The fee rate a masternode asks for an InstantSend lock (`instantsendminfee` in `getmempoolinfo`)
  starts from `-agedcoinrelayfee`, so it stays at 1 duff per byte by default. (#8303)

- A masternode refuses to start with `-agedcoinrelayfee` above its default, as it does with
  `-minrelaytxfee`. (#8303)

Wallet
------

- Once the signal is mined, the wallet pays at least the new 100 duffs per byte minimum relay fee
  without applying the coin age discount (and `settxfee`, `-paytxfee`, and `-maxtxfee` require at
  least `-minrelaytxfee` as before). (#8303)

- Before the signal is mined, remove `-paytxfee` from the configuration or raise it to at least
  0.001 DASH/kB, and make sure `-maxtxfee`, if set, is at least 0.001 DASH. A node that loads a
  wallet at startup with a lower value keeps running when the signal is mined, but refuses to start
  the next time it is restarted. These limits assume the default `-minrelaytxfee`; a node that sets
  its own needs both options to be at least that value, before and after the signal. (#8303)

Updated RPCs
------------

- `getmempoolinfo` and `getnetworkinfo` have a new field `agedcoinrelayfee`. Their `minrelaytxfee`
  and `relayfee` fields, and the lower bound of `mempoolminfee` and `estimatesmartfee`, are the fee
  rate before the coin age discount, which any transaction is relayed at. (#8303)
