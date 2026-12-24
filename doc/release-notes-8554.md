Regtest
-------

- A single evonode can run all five regtest quorum types once `testdummy`
  is active. Use `-llmqtestparams=3:1`, `-llmqtestinstantsendparams=3:1`,
  `-llmqtestv17params=3:1`, `-llmqtestplatformparams=3:1`,
  `-llmqtestdip0024params=4:1` and `-dip0024quorumsheight=2147483646`.
  The new height override keeps the old InstantSend quorums forming alongside
  the rotating quorums until that height. It defaults to the DIP0024
  activation height. The new V17 override accepts a positive size and a
  threshold from one through the size. Rotating quorum sizes must still be
  positive multiples of four.
- With threshold one and size greater than one, each quorum selects one
  signer, skips DKG and keeps the configured bitset size. If the selected
  operator is offline, the quorum cannot form. After an operator key change,
  rotating quorums, and InstantSend with them, can miss up to three cycles.
  They recover once the fourth cycle's commitments are mined.
- Existing size-one regtest and devnet quorums keep their plain member
  signatures. Keep the same parameters when reopening a chain. The 24.0 to
  24.1 upgrade restriction still applies to regtest chains and devnets that
  had short or empty rotation quarters. Start those chains over, since
  reindexing may derive different historical members.
