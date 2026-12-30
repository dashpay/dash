Transactions with witnesses
---------------------------

- Once `pqai` is active, the mempool accepts transactions with witnesses (dashpay/dips#203) and
  `mempool.dat` keeps them.
- Fee rates and the limits on ancestors and descendants use the virtual size, where a witness byte
  counts 1/16. Nothing changes for transactions without witnesses.
- The witness of an input is not relayed above 25,000 bytes.
- The protocol version is 70300. Older peers are not sent transactions with witnesses.
