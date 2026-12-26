Quorum types on BLS24-509
-------------------------

- Devnets and regtest have quorum types on BLS24-509 (dashpay/dips#201): `llmq_devnet_bls24`,
  `llmq_devnet_dip0024_bls24` and `llmq_devnet_platform_bls24` on devnets, `llmq_test_bls24`,
  `llmq_test_dip0024_bls24` and `llmq_test_platform_bls24` on regtest. They are enabled where the `pqai2`
  deployment is active; a block with a commitment of such a type before that is invalid. Their final
  commitments have versions 5 and 6, with a 256-byte quorum public key and 64-byte signatures. Mainnet and
  testnet have no such type in this release.
- A quorum type on BLS24-509 draws only masternodes that have registered an operator key on that curve (role 4
  of their post-quantum keys), and none at all while fewer than four fifths of the masternodes it draws from
  have one.
