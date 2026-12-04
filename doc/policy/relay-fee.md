# Minimum Relay Fee and Coin Age

A transaction enters the mempool, and is relayed, only if it pays at least its minimum relay fee.
That fee starts at `-minrelaytxfee` (default 100 duffs per byte) and is discounted by the age of
the coins the transaction spends, down to `-agedcoinrelayfee` (default 1 duff per byte).

## The rule

For a transaction of `size` bytes, where `size` is what the mempool counts for it: its serialized
size, or 20 bytes (`-bytespersigop`) per signature operation if that is more:

```
credit   = sum over inputs of  value * confirmations / 576000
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

- **Credit.** A confirmed coin earns 0.1% of its value per day (576 blocks) for as long as it is
  unspent. A coin still in the mempool has no confirmations and earns nothing. The credit of all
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
| 1 DASH     | 22,600 duffs   | 5.4 hours        |
| 0.1 DASH   | 22,600 duffs   | 2.2 days         |
| 0.03 DASH  | 22,600 duffs   | 7.5 days         |
| 0.01 DASH  | 22,600 duffs   | 23 days          |

In between, the fee falls by the credit earned so far: a 0.01 DASH coin spent after a week needs
22,600 - 7,000 = 15,600 duffs. The table assumes both outputs are worth 0.001 DASH or more. A coin
too small for that never reaches 226 duffs, because its outputs are left out of the discount.

Small coins earn too little to matter. A 546 duff output earns half a duff per day, and spending
it takes 148 bytes, so its age pays for its own input after about 73 years. A transaction creating
2,850 outputs of 546 duffs is 97 kB and needs 0.097 DASH, of which at most 0.7% can be discounted.

## Exceptions

Two kinds of transaction pay a fee that is fixed elsewhere and are relayed at `-agedcoinrelayfee`:

- Asset unlocks (Platform withdrawals), which have no inputs.
- CoinJoin collaterals: one input of 0.0001 to 0.0004 DASH, one output, a fee of at least
  0.0001 DASH.

## Mining and the mempool

`-blockmintxfee` stays at 1 duff per byte, so discounted transactions are mined by default, after
the transactions that pay more. A miner that does not want them raises `-blockmintxfee`.

Discounted transactions pay the lowest fee rate in the mempool, so they are the first to be
evicted when it fills up, and the mempool minimum fee applies to them as to any other transaction.

## Wallets

The Dash Core wallet pays the minimum relay fee of the coins it selects whenever that is more
than the fee rate it would use otherwise. A fee rate set for a single transaction is never
raised: creating the transaction fails if the coins selected are too young for it. `sendall` with
`send_max` leaves behind the coins that are worth less than the fee they add at their own age.

Nodes that have not seen the latest block yet count one confirmation less, and so ask for more.
The wallet therefore counts confirmations as of two blocks before its tip. Other wallets that
compute the fee should leave a similar margin, or pay `-minrelaytxfee`.

Coin selection does not prefer older coins, so a wallet holding both old and recent coins can
pay more than it has to.

`relayfee` in `getnetworkinfo` and `minrelaytxfee` in `getmempoolinfo` report the fee rate before
the discount, which every transaction can be relayed at. `agedcoinrelayfee` reports the lowest one.
