# Pending InstantSend lock admission

Remote pending InstantSend locks are limited to 64 locks and 4 MiB per peer. Capacity is released when locks leave the pending queue. Existing global limits and local lock production remain unchanged.

Locks deferred by temporary admission pressure are requested again through the bounded inventory tracker after a delay. Locks already accepted while waiting for their transaction are retained when attached, even if the peer temporarily exceeds its admission allowance. Fresh admissions resume as the worker drains that usage.
