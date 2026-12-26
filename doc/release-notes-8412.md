Cost of the key checks in a block
---------------------------------

Once `pqai` is active, the proofs of possession and lattice signatures that the provider
transactions of a block carry count against a budget, whether or not a node checks them. A
check costs what it takes a node, in thousands of instructions: an ML-DSA-65 signature or proof
1,941, a proof of possession of role 4 (the operator's BLS24-509 key) 206,551. A key entry of a
role a node does not know costs as much as one of role 4, and a lattice signature of any size
as much as an ML-DSA-65 one. A block may ask for 20,655,100, the cost of 100 proofs of role 4.
A block that asks for more is invalid (`bad-blk-pq-key-checks`) before any key in it is checked,
and a miner's block template stays within the budget.
