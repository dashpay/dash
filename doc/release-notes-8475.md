Signing with quorums on BLS24-509
---------------------------------

- The quorums on BLS24-509 sign the requests given to them with `quorum sign`. Their signature shares and
  recovered signatures are 64 bytes: `quorum sign … false` returns a 64-byte share, `quorum getrecsig` and the
  ZMQ topic `rawrecoveredsig` carry a 64-byte signature, and `quorum verify` takes a 64-byte signature for such a
  type and refuses any other length as an invalid signature format. `quorum hasrecsig` and `quorum isconflicting`
  work for them as for the other types. They sign no ChainLock, InstantSend lock, EHF signal or Platform request.
- `quorum sign` refuses a quorum type on BLS24-509 that the chain has not enabled at its tip ("invalid LLMQ
  type"), whether or not it submits the share.
- Batches of signature shares of a quorum on BLS24-509 travel in the new P2P message `qbsigs24`; the other
  signing messages keep their names and take the size of the signature from the quorum type they name.
