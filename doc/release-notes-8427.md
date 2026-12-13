Post-quantum addresses
----------------------

Outputs of the form `OP_2 <32 bytes>` now have an address: a Bech32m
string that begins with `dash1x` on mainnet and `tdash1x` on testnet,
devnets and regtest. RPC results such as `decodescript`,
`getrawtransaction` and `gettxout` show it, descriptors use it
(`addr(dash1x…)`), and `validateaddress` describes it. Dash Core prints
it in lower case and accepts it in all lower or all upper case.

The address is defined on every network. On a network where post-quantum
outputs are not active, RPC results now show an address for such outputs
and `validateaddress` accepts the string; nothing about the validity or
relay of transactions changes.

Governance proposals and superblock triggers do not accept these
addresses.

Sending to post-quantum addresses
---------------------------------

The wallet pays post-quantum addresses (`sendtoaddress`, `sendmany`,
`send`, `sendall`, `fundrawtransaction`, `walletcreatefundedpsbt` and the
GUI) once post-quantum outputs are active for the next block. Until then,
and on a network that does not schedule them, it refuses such a payment,
or such a change address, with "Post-quantum outputs are not active on
this chain". `createrawtransaction` and `createpsbt` build what they are
given; the node does not relay such an output before activation.

`sendmany` matches the addresses in `subtractfeefrom` to recipients by the
script they pay, so a post-quantum address matches in lower or upper case.

Older versions do not know these addresses. A legacy wallet that has one in
its address book still loads there, with an empty address in place of the
entry; a descriptor wallet with an `addr()` descriptor of one does not load.
