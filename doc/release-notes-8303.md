P2P and network changes
-----------------------

- The default minimum relay fee (`-minrelaytxfee`) rises from 1 to 100 duffs per byte once
  masternodes have signalled the change on chain, and is then discounted by the age of the coins
  a transaction spends. The signal is the EHF signal of the new `relay_fee` deployment (bit 15):
  every node running this version switches in the block that has it, and nothing changes before.
  The deployment is used for nothing else, and its later activation by miners changes no rule.
  Under the new default every confirmed input earns a credit of 0.0225% of its
  value per day, and the credit of all inputs is taken off the fee, down to 1 duff per byte (the new
  `-agedcoinrelayfee`). A payment spending 1 DASH pays 1 duff per byte again after a day, one
  spending 0.1 DASH after 10 days and one spending 0.01 DASH after 100 days. Outputs worth less
  than 0.001 DASH are left out of the discount in proportion to their value, so creating one costs
  up to 3,400 duffs whatever is spent. Asset unlocks and CoinJoin collaterals are relayed at
  `-agedcoinrelayfee` as before. The dust threshold and `-blockmintxfee` do not change, so
  discounted transactions are still mined by default. A node that sets `-minrelaytxfee` in its
  configuration keeps the value it sets. See `doc/policy/relay-fee.md`. (#8303)

- Software that pays a fixed 1 duff per byte has to be updated to pay 100 duffs per byte, or the
  fee `doc/policy/relay-fee.md` describes. From the signal on, nodes running this version relay
  its transactions, asset locks included, only when the coins they spend are old enough. With 1 DASH in one coin that
  is one payment per day, because change starts without credit. (#8303)

- The fee rate a masternode asks for an InstantSend lock (`instantsendminfee` in `getmempoolinfo`)
  starts from `-agedcoinrelayfee`, so it stays at 1 duff per byte by default. (#8303)

- A masternode refuses to start with `-agedcoinrelayfee` above its default, as it does with
  `-minrelaytxfee`. (#8303)

Wallet
------

- The wallet pays the minimum relay fee of the coins it selects when that is more than the fee rate
  it would use otherwise. It does not prefer older coins when selecting, and the fee shown before
  sending in the GUI does not include the difference yet. A fee rate given for a single
  transaction (`fee_rate`, or the custom fee in the GUI) is not raised: creating the transaction
  fails if the selected coins are too young for it, except in `fundrawtransaction` and
  `walletcreatefundedpsbt`, which fund at the rate they are given. Transactions that create CoinJoin
  denominations and collaterals pay `-minrelaytxfee` without the discount. (#8303)

Updated RPCs
------------

- `getmempoolinfo` and `getnetworkinfo` have a new field `agedcoinrelayfee`. Their `minrelaytxfee`
  and `relayfee` fields, and the lower bound of `mempoolminfee` and `estimatesmartfee`, are the fee
  rate before the coin age discount, which any transaction is relayed at. (#8303)

- `sendall` with `send_max` also leaves behind the coins that are worth less than the minimum relay
  fee they add at their own age. (#8303)
