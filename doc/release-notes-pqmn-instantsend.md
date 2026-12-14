InstantSend and the predefined withdrawal address
-------------------------------------------------

A spend of a masternode collateral that does not pay its predefined withdrawal address stops
being valid 576 blocks after the address is set. Once `pqai` is active, InstantSend makes sure
that no lock stands on such a spend once that matters:

- Masternodes do not lock a spend of a collateral that has a withdrawal address, whether the
  address is in force yet or not, the withdrawal to the address included. Such a transaction is
  confirmed by a block and its ChainLock, as a provider transaction is: a miner includes it, and
  ChainLock signers accept it, once it is ten minutes old. Until its block is ChainLocked,
  `getrawtransaction`, `gettransaction` and the wallet's balances show it without an
  InstantSend lock (`instantlock` false), and its recipient waits for the ChainLock.
- A transaction that sets a withdrawal address counts for InstantSend as a spend of the
  collateral. While a node holds an InstantSend lock on a spend of the collateral,
  `protx pq_set_withdrawal_address` and `protx pq_register` with a withdrawal address fail with
  `tx-txlock-conflict`, and the node refuses a block that sets the address
  (`conflict-tx-lock`) unless the block is ChainLocked or carries the locked spend itself. The
  locked spend stays valid and ends the masternode once it is mined. A ChainLocked block that
  sets the address removes the lock.
- A lock on a spend of the collateral that a node receives after the block that set the address,
  or a lock on a transaction that spends from an unconfirmed spend of the collateral, is treated
  as a lock that conflicts with a mined transaction: the block is invalidated, unless it is
  final for InstantSend, that is ChainLocked or 24 blocks deep (6 on test networks). Then a lock
  on a spend of the collateral is dropped, and a lock on a transaction that only spends from an
  unconfirmed spend is judged again after every block the node connects and taken once that
  spend is mined.
- Once the block that set the address is final for InstantSend, no lock on a spend of the
  collateral binds. A node that still holds one, for example from a time when it connected blocks
  without checking them against locks (initial block download, InstantSend disabled), removes it
  when a transaction or a block conflicts with it and accepts the transaction or block. Until
  then the transaction is still treated as locked: `getislocks` and `instantlock` report it as
  locked, the mempool admits it below its minimum fee and keeps it when full, and it is mined and
  ChainLocked without the ten-minute wait. Those exceptions end at the latest 576 blocks after
  the address was set, when the transaction can no longer be mined; the report as locked lasts
  until the lock is removed.
- A mempool holds a transaction that sets an address or a spend of that collateral, whichever
  it received first; the other is refused (`protx-dup` or `txn-mempool-conflict`). A lock on the
  spend removes the transaction that sets the address.

Nothing new is stored: a node decides from its masternode lists, the locks it holds and the
ChainLocks it knows, and a lock it drops is archived like any other dropped lock, so that it is
not taken again (a lock that waits for a spend to be mined is kept in memory only, as a lock that
waits for its transaction is). Two nodes can therefore disagree about a lock on such a spend, or
on a transaction that spends from one, when they decided at different tips: one may refuse a
block that the other accepts. With ChainLocks enabled the next ChainLock on that branch settles
it; a block that a node refused for a lock is reconsidered only then. Before `pqai` is active,
and on networks where it cannot activate, InstantSend is unchanged.
