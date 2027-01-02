# Provider transaction mempool conflicts

Provider addresses and identities use consistent property keys when checking mempool conflicts and removing conflicts after a block. The mempool indexes are rebuilt from transactions when loaded. Block validity and transaction serialization remain unchanged.
