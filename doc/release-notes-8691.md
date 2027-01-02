Wallet
------

- `combo()` descriptors of uncompressed keys now include the key's P2PKH address, as documented. Wallets that already
  have such a descriptor recognize the address after the upgrade; run `rescanblockchain` to find coins it received
  earlier. (#8691)
