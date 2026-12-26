Post-quantum addresses
----------------------

Outputs of the form `OP_2 <32 bytes>` are now reported with the script
type `merkle_root` instead of `nonstandard`, and they have an address: a
Bech32m string that begins with `dash1x` on mainnet and `tdash1x` on
testnet, devnets and regtest. RPC results such as `decodescript`,
`getrawtransaction` and `gettxout` show it, descriptors use it
(`addr(dash1x…)`), and `validateaddress` describes it. Dash Core prints
it in lower case and accepts it in all lower or all upper case.

The address is defined on every network. Nothing about the validity or
relay of transactions changes: such outputs, and inputs that spend them,
stay non-standard. Until the spend rule of these outputs is active, such
an output can be spent by anyone, so the wallet refuses to pay to the
address, as a recipient or as change (`sendtoaddress`, `sendmany`, `send`,
`sendall`, `fundrawtransaction`, `walletcreatefundedpsbt` and the GUI),
with "Post-quantum outputs are not active on this chain".
`createrawtransaction` and `createpsbt` build what they are given, and
other RPCs that take any address, such as `importaddress`,
`importmulti`, `generatetoaddress` and `generateblock`, accept it.

A Bech32m string under the network's prefix whose type byte is reserved
for Dash Core but not defined is refused with a specific reason, and a
Bech32 string under another prefix is refused with "Invalid or
unsupported prefix for Bech32m address". Dash Platform addresses are
handled as before.

Governance proposals and superblock triggers do not accept these
addresses, and the address index RPCs (`getaddressbalance` and the
others) refuse them. The masternode provider RPCs (`protx register*`,
`protx update_registrar*`, `protx shared_*` and the others) and the
masternode dialogs of the GUI refuse them in every address field.

Older versions do not know these addresses. A legacy wallet that has one in
its address book still loads there, with an empty address in place of the
entry; a descriptor wallet with an `addr()` descriptor of one does not load.
`migratewallet` gives a legacy wallet that watches such an output script
that descriptor too.
