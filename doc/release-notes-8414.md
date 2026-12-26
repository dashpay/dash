The operator's BLS24-509 key
----------------------------

- Once `pqai` is active, the operator's BLS24-509 key (role 4 of a key entry, `operatorBls24`)
  can be registered next to its lattice key, by the same transactions and rules: the operator's
  BLS key sets either or both while the masternode has neither, the owner's lattice key sets or
  replaces it, the owner's first lattice key clears it unless it names it again, and appointing
  another operator or a revocation clears it. A registration may carry it, alone or with other
  keys, and so may a shared registration, alone or with the operator lattice key (from the
  selection height a registration carries every key it needs at the deadline as well). It signs
  nothing but its proof of possession in this release, is not needed by the deadline, and is one
  masternode's (`bad-protx-dup-key`). The masternode list holds the key itself
  (`state.pq.pubKeyOperatorBls24`).

Updated RPCs
------------

- `protx pq_keygen`, `protx pq_pop`, `protx pq_pop_registration`, `protx pq_sign` (for the
  proof of possession only) and the `pqKeys` of the registration commands and of
  `protx pq_register` take the role `operatorBls24`, the operator's BLS24-509 key.
  `protx pq_register_operator` takes its seed as a new last argument, `bls24Seed`, and its
  lattice seed may then be empty.
