# CoinJoin entry sequence validation

Coordinators reject CoinJoin entries with relative input locking enabled and apply the existing malformed-entry collateral policy. Final sequences and other sequences with the disable flag set remain supported. Existing input errors and collateral decisions take precedence over this admission check.

Wallets continue to validate the final transaction and require their own submitted inputs, including their sequences, to match before signing. They do not reject a final transaction solely because another participant uses a relative-lock input. This preserves compatibility with older coordinators that still admit those entries and avoids treating an upgraded participant as a signing-timeout offender for another entry's sequence.

The admission policy changes only on upgraded coordinators. Transaction serialization, block validity and the protocol version are unchanged.
