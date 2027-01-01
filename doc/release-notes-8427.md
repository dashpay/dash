Sending to post-quantum addresses
---------------------------------

Once post-quantum outputs (`pqai`) are active for the next block, the
wallet pays to post-quantum addresses, as a recipient or as change, in the
GUI and in `sendtoaddress`, `sendmany`, `send`, `sendall`,
`fundrawtransaction` and `walletcreatefundedpsbt`. Until then it keeps
refusing them.
