Quorums on BLS24-509
--------------------

- A masternode that has registered an operator key on BLS24-509 (role 4 of its post-quantum keys) is given
  that key with the new option `-masternodebls24privkey=<hex>`, the 32-byte seed that
  `protx pq_keygen operatorBls24` returned. With it the masternode takes part in the quorums on BLS24-509
  (dashpay/dips#201) once a network runs them; without it, it is not a working member of those quorums.
  `masternode status` reports the key the masternode's entry names and the key the node holds
  (`bls24OperatorKey`).
- Devnets and regtest have quorum types on BLS24-509 (`llmq_devnet_bls24`, `llmq_devnet_dip0024_bls24`,
  `llmq_devnet_platform_bls24`; `llmq_test_bls24`, `llmq_test_dip0024_bls24`, `llmq_test_platform_bls24`),
  which run DKGs where the `pqai2` deployment is active. Their final commitments have versions 5 and 6, with a
  256-byte quorum public key and 64-byte signatures. Mainnet and testnet have no such type in this release.
- The quorums on BLS24-509 sign the requests given to them with `quorum sign`. Their signature shares and
  recovered signatures are 64 bytes: `quorum sign … false` returns a 64-byte share, `quorum getrecsig` and the
  ZMQ topic `rawrecoveredsig` carry a 64-byte signature, and `quorum verify` takes a 64-byte signature for such a
  type and refuses any other length as an invalid signature format. `quorum hasrecsig` and `quorum isconflicting`
  work for them as for the other types. They sign no ChainLock, InstantSend lock, EHF signal or Platform request.
- `quorum sign` refuses a quorum type on BLS24-509 that the chain has not enabled at its tip ("invalid LLMQ
  type"), whether or not it submits the share.
- Batches of signature shares of a quorum on BLS24-509 travel in the new P2P message `qbsigs24`; the other
  signing messages keep their names and take the size of the signature from the quorum type they name.
