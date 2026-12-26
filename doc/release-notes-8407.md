The deadline for lattice keys
-----------------------------

- Every masternode needs its lattice keys by a deadline that follows from `pqai`'s activation:
  an owner key, a voting key and an operator key, or the operator key alone for a shared
  masternode. The deadline is 24,192 blocks after the activation on mainnet and testnet (a
  placeholder until `pqai`'s dates are set), 4,000 on devnets and 1,000 on regtest. `protx
  pq_status` shows the heights.
- From the selection height, one life of the chain's longest-lived quorum before the deadline
  (3,456 blocks, six days, on mainnet and testnet):
  - a registration must carry every key it needs (`bad-protx-pq-keys-required`);
  - a masternode without them is still paid and still valid, and is selected for no new
    quorum. Its entry shows `state.pq.quorumExcluded`, and the simplified masternode list has
    it as not valid. The flag follows the keys block by block: it is gone from the block that
    gives the masternode its last key.
- At the deadline every masternode without its keys is banned. An update of its service
  revives it only once it has them.
- Quorums formed before the selection height are retired before the deadline when their
  replacements form. If they do not form, a quorum from before the selection height stays in
  use past the deadline and loses the members that are banned then: this happens when fewer
  valid masternodes have their keys than a quorum type needs to start its DKG (80 Evo
  masternodes for Platform's quorums on mainnet), or when DKGs fail one after another. `protx
  pq_status` shows how many masternodes of each type have their keys.
- Register the keys before the selection height. A shared masternode's registration takes the
  operator's lattice key as `pqKeys` of `protx shared_register_prepare` and
  `protx shared_register_prepare_evo`; the share owners consent to it with the other terms.
  From the selection height on the two commands prepare no registration without it.

Updated RPCs
------------

- `protx pq_status` also counts the masternodes with every key they need at the deadline, and
  shows the activation, selection and deadline heights.
