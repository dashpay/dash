Quorums on BLS24-509
--------------------

- Masternodes run the DKGs of the quorum types on BLS24-509 where the `pqai2` deployment is active.
- A masternode that has registered an operator key on BLS24-509 (role 4 of its post-quantum keys) is given
  that key with the new option `-masternodebls24privkey=<hex>`, the 32-byte seed that
  `protx pq_keygen operatorBls24` returned. With it the masternode takes part in the quorums on BLS24-509
  (dashpay/dips#201) once a network runs them; without it, it is not a working member of those quorums.
  `masternode status` reports the key the masternode's entry names and the key the node holds
  (`bls24OperatorKey`).
