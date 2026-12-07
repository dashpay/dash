Post-quantum addresses
----------------------

- A post-quantum output (`OP_2 <32-byte Merkle root>`) has an address in the Bech32m form of DIP-18, under the
  same human-readable part as Dash Platform addresses: `dash` on mainnet and `tdash` on testnet, devnets and
  regtest. Its payload is the type byte `0x30` followed by the root, so the address begins with `dash1x` (64
  characters) or `tdash1x` (65 characters). Nodes print it in lower case and read it in either case.

- RPCs that take or return an address use this form: `validateaddress`, `getaddressinfo`, `sendtoaddress`,
  `sendmany`, `send`, `createrawtransaction`, PSBT and descriptor RPCs (`addr(...)`), `pqgetnewaddress`, decoded
  scripts, and the address index RPCs with `-addressindex`. A governance proposal names such an address in lower
  case.

- The address is valid only where the rules schedule post-quantum outputs. On a network where they are never
  active (mainnet and testnet today) every address RPC answers as before, and such a string is refused with
  "Post-quantum addresses are not in use on this chain".

- DIP-18's type bytes `0x30` to `0x7f` and `0xc0` to `0xc7` belong to Dash Core. Only `0x30` is an address; the
  others are refused with "Reserved Dash Core address type". A string with a Platform type byte is still refused
  as a Platform address. Strings under other prefixes, including `ds`, `tds` and `dsrt`, are refused.

- Experimental builds wrote these addresses in other forms: Base58, and later Bech32m under `ds`, `tds` and `dsrt`.
  Neither is an address any more. A wallet that names an address in either form in its address book, payment
  requests or `addr(...)` descriptors is not loaded and is not changed; the error says so. Open it with the build
  that wrote it.
