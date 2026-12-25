Sending to post-quantum addresses
---------------------------------

The wallet pays post-quantum addresses (`sendtoaddress`, `sendmany`,
`send`, `sendall`, `fundrawtransaction`, `walletcreatefundedpsbt` and the
GUI) once post-quantum outputs (`pqai`) are active for the next block.
Until then it refuses such a payment, or such a change address, with
"Post-quantum outputs are not active on this chain".

`sendmany` matches the addresses in `subtractfeefrom` to recipients by the
script they pay, so a post-quantum address matches in lower or upper case.
`sendall` gives the remainder to a recipient however its address is
written.
