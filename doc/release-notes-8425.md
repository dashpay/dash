Freeze of large ECDSA-only coins
--------------------------------

This release defines the rule of the `ecdsa_freeze` deployment (dashpay/dips#202) and schedules it on no
network. Where `ecdsa_freeze` and `pqai2` are both active, an input that spends an output of more than 100 DASH
is invalid if its scripts verified an ECDSA signature and no post-quantum signature. Outputs of 100 DASH or less,
inputs that verify a post-quantum signature, and inputs that verify no signature are not affected. Nothing is
burned: a frozen output stays in the UTXO set.

When the rule starts to apply to the next block, the mempool drops the transactions it refuses and those that
spend from them. It then refuses such a transaction with
`mandatory-script-verify-flag-failed (Input of more than 100 DASH rests on ECDSA alone)` and does not penalise
the peer that relayed it.
