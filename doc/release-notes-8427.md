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
