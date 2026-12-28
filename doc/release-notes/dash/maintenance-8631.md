# CoinJoin input sequence validation

CoinJoin entries and final proposals require input sequences with relative locking disabled. Final sequences remain supported. This changes CoinJoin policy without changing block validity or transaction serialization.

Existing malformed-input rejection and collateral decisions take precedence over sequence eligibility. Relative-lock rejection alone does not request an immediate collateral charge; existing session timeout rules still apply. During a mixed-version rollout, an older coordinator may treat an updated wallet's refusal to sign as a signing timeout.
