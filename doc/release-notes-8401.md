Transactions with witnesses
---------------------------

- Once `pqai` is active for the next block, the mempool takes transactions with witnesses
  (dashpay/dips#203). Before, one is refused as `no-witness-yet`. Fee rates and mempool limits
  use the virtual size of a transaction, its weight divided by 16, which is its size where it has
  no witness; signature operations in witnesses count.
- The witness of an input is not relayed above 25,000 bytes (`bad-witness-nonstandard`).
- A copy of a transaction that is in the mempool with other witnesses is refused
  (`txn-same-nonwitness-data-in-mempool`) before its witnesses or scripts are checked.
- A peer of protocol version 70244 or later is asked for transactions with `MSG_WITNESS_FLAG`,
  and sent them with their witnesses when it asks so. A transaction with a witness is neither
  announced nor sent to an older peer, unless the peer has loaded a bloom filter.
- A peer that sends a transaction whose witness fails its script is disconnected, as for any
  transaction that is invalid by consensus. A copy with a witness that is refused is remembered
  by its wtxid, so another peer can still deliver the transaction, and by its txid as well where
  no witness changes the refusal (inputs that are not standard, a conflict with an InstantSend
  lock).
- A copy that lacks the witness of an input that is spent through one is refused
  (`bad-witness-missing`) before its scripts are checked; its sender is not penalised, and nothing
  is remembered of the copy, so the transaction can still be fetched by its txid.
- `mempool.dat` keeps the witnesses of transactions. Block templates leave out transactions with
  witnesses for now.
