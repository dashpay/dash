# Minimum Relay Fee and Coin Age

A transaction enters the mempool, and is relayed, only if it pays at least its minimum relay fee.
That fee starts at `-minrelaytxfee` (default 100 duffs per byte once it is activated, see below)
and is discounted by the age of the coins the transaction spends, down to `-agedcoinrelayfee`
(default 1 duff per byte).

## Activation

The default of `-minrelaytxfee` stays at 1 duff per byte, where nothing is discounted, until
masternodes have signalled the change on chain. All nodes that run a version with this rule then
switch in the same block.

- The signal is the EHF signal of the `relay_fee` deployment (version bit 15). Masternodes running
  a version that knows the deployment sign it once its start time has passed, and it takes a
  quorum of them to produce it.
- From the block that has the signal, the default is 100 duffs per byte. `minrelaytxfee` in
  `getmempoolinfo` and `relayfee` in `getnetworkinfo` show the rate in use, and
  `getdeploymentinfo` shows whether the signal has been mined.
- Nothing else depends on the deployment. Miners signal it afterwards like any other, and its
  activation changes no rule, in consensus or in policy. Older versions report an unknown
  version bit when it activates, as for any new deployment.
- On devnets the bit was signed earlier for a deployment that has since been removed. A devnet
  that mined that signal switches as soon as it upgrades, unless it is reset or its nodes set
  `-minrelaytxfee`.
- A node that sets `-minrelaytxfee` uses that rate before and after the signal.
- The rule is policy only. A reorganisation to a chain without the signal takes the default back
  to 1 duff per byte.

## The rule

For a transaction of `size` bytes, where `size` is what the mempool counts for it: its serialized
size, or 20 bytes (`-bytespersigop`) per signature operation if that is more:

```
credit   = sum over inputs of  value * confirmations / 2560000
eligible = size - sum over outputs of  output_size * max(0, 100000 - value) / 100000
min fee  = minrelaytxfee * size - min(credit, (minrelaytxfee - agedcoinrelayfee) * eligible)
```

Values, credit and fees are in whole duffs, and the rounding always goes against the discount:

- the credit of each input is rounded down before the inputs are added up;
- the bytes left out for small outputs are added up over the outputs first and then rounded up to
  a whole byte, so that `eligible` is a whole number of bytes;
- a fee rate times a number of bytes is rounded up, each time it is taken. With rates that are not
  whole duffs per byte the largest discount is therefore `minrelaytxfee * size` less
  `agedcoinrelayfee * size` less `(minrelaytxfee - agedcoinrelayfee) * (size - eligible)`, each
  of the three rounded up on its own, and never less than zero.

- **Credit.** A confirmed coin earns 0.0225% of its value per day (576 blocks) for as long as it
  is unspent, so 1 DASH earns 22,500 duffs per day. A coin still in the mempool has no confirmations and earns nothing. The credit of all
  inputs is added up and pays for the discount of the whole transaction.
- **Eligible bytes.** The discount applies to every byte of the transaction except those of small
  outputs. An output of 0.001 DASH or more is discounted in full, an output of 0 duffs not at all,
  and outputs in between in proportion to their value. Creating a small output therefore costs
  up to 3,400 duffs (34 bytes at 100 duffs per byte) whatever is spent.

There are no other conditions. In particular the number of inputs and outputs and the value of
individual inputs do not matter beyond what the formula says.

## What it means

A payment with one input and two outputs is 226 bytes, so it needs 22,600 duffs without credit
and 226 duffs with a credit of 22,374 duffs or more.

| Coin spent | Fee right away | Lowest fee after |
|-----------:|---------------:|-----------------:|
| 10 DASH    | 22,600 duffs   | 2.4 hours        |
| 1 DASH     | 22,600 duffs   | 1 day            |
| 0.1 DASH   | 22,600 duffs   | 10 days          |
| 0.03 DASH  | 22,600 duffs   | 34 days          |
| 0.01 DASH  | 22,600 duffs   | 100 days         |

In between, the fee falls by the credit earned so far: a 0.1 DASH coin spent after a week needs
22,600 - 15,750 = 6,850 duffs. Change is a new coin and starts without credit, so a wallet that
holds 1 DASH in one coin can make one payment per day at the lowest fee. The table assumes both outputs are worth 0.001 DASH or more. A coin
too small for that never reaches 226 duffs, because its outputs are left out of the discount.

Small coins earn too little to matter. A 546 duff output earns an eighth of a duff per day, and
spending it takes 148 bytes, so its age pays for its own input after about 330 years. A transaction creating
2,850 outputs of 546 duffs is 97 kB and needs 0.097 DASH, of which at most 0.7% can be discounted.

## Exceptions

Two kinds of transaction pay a fee that is fixed elsewhere and are relayed at `-agedcoinrelayfee`:

- Asset unlocks (Platform withdrawals), which have no inputs.
- CoinJoin collaterals: a transaction without a special payload that has one input of 0.0001 to
  0.0004 DASH, one output that pays to a public key hash or is unspendable, and a fee of at least
  0.0001 DASH.

## Mining and the mempool

Coin age decides one thing: the lowest fee a transaction is accepted into the mempool for. It is
read when the transaction arrives and not kept. Everything after that goes by the fee paid, as
before.

- **Block template.** Transactions are taken by the fee rate of the package they are mined with.
  No space is set aside for discounted transactions and age does not rank them. `-blockmintxfee`
  stays at 1 duff per byte, so they are mined by default when there is room. A miner that does
  not want them raises `-blockmintxfee`.
- **Full mempool.** Transactions are evicted by fee rate, together with their descendants, and
  the mempool minimum fee that follows applies to every transaction. A transaction that paid
  little because of the discount is evicted like any other transaction paying that little.
- **InstantSend.** The fee rate a masternode asks for to lock a transaction starts from
  `-agedcoinrelayfee`, not from `-minrelaytxfee`, so a discounted transaction is locked like any
  other. It rises with the mempool space locked transactions take up, as before.
- **What is not accepted.** A transaction that pays less than `-minrelaytxfee` and whose coins
  have not earned the credit for the difference is not accepted, whatever `-blockmintxfee` is. A node that should accept it
  sets `-minrelaytxfee` to the value of `-agedcoinrelayfee`, which turns the discount off. It
  still only sees the transactions its peers forward or that are submitted to it.

## Wallets

The Dash Core wallet pays the minimum relay fee of the coins it selects whenever that is more
than the fee rate it would use otherwise. A fee rate set for a single transaction is never
raised: creating the transaction fails if the coins selected are too young for it. The exception are
`fundrawtransaction` and `walletcreatefundedpsbt` with `fee_rate`, which fund at exactly the rate
they are given, as they do below the wallet's other minimums. `sendall` with
`send_max` leaves behind the coins that are worth less than the fee they add at their own age.

Nodes that have not seen the latest block yet count one confirmation less, and so ask for more.
The wallet therefore counts confirmations as of two blocks before its tip. Other wallets that
compute the fee should leave a similar margin, or pay `-minrelaytxfee`.

Coin selection does not prefer older coins, so a wallet holding both old and recent coins can
pay more than it has to.

`relayfee` in `getnetworkinfo` and `minrelaytxfee` in `getmempoolinfo` report the fee rate before
the discount, which every transaction can be relayed at. `agedcoinrelayfee` reports the lowest one.
