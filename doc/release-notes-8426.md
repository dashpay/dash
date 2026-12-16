InstantSend and the freeze of large ECDSA-only coins
----------------------------------------------------

Once the freeze of the `ecdsa_freeze` deployment is locked in (`ecdsa_freeze` and `pqai2` each locked in or
active), masternodes sign no InstantSend lock for a transaction in the mempool that has an input the freeze will
refuse, or that spends from such a transaction. Such a transaction stays valid until the freeze applies; once mined
it is locked as any other. `ecdsa_freeze` is scheduled on no network.
