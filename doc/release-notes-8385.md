P2P and network changes
-----------------------

- A masternode now treats a peer as a quorum watcher (`QWATCH`, sent by nodes started with
  `-watchquorums`) only if the peer is a verified masternode or was given the new `qwatch`
  permission, for example `-whitelist=qwatch@192.0.2.1`. Before, any peer could send `QWATCH` and
  receive the DKG messages of the masternode's quorums, their signature shares, and through
  `qgetdata` the verification vectors and encrypted contributions. Masternodes keep watching other
  quorums as before. Monitoring nodes that are not masternodes and run with `-watchquorums` (quorum
  probes, explorers, alerting), including nodes that sync quorum data as observers
  (`-llmq-qvvec-sync`), get nothing until the masternode operators whitelist them with `qwatch`; their
  quorum data requests are refused without penalty. A masternode also no longer answers a request
  for a DKG message or a signature share from a peer that is neither a masternode nor a permitted
  watcher. `qwatch` is not part of the `all` permission.
