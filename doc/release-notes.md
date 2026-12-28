# Dash Core version v24.1.0

This is a new minor version release, bringing new features, various bugfixes and other improvements.

Masternodes must upgrade: masternodes running v24.0.x or older are voted bad in DKG sessions by
upgraded masternodes and are eventually PoSe-banned (see [Masternodes](#masternodes)). Upgrading is
strongly recommended for all other nodes, especially miners. Wallets and services that build
transactions should read [Minimum relay fee](#minimum-relay-fee).

Please report bugs using the issue tracker at GitHub:

  <https://github.com/dashpay/dash/issues>

# Upgrading and downgrading

## How to Upgrade

If you are running an older version, shut it down. Wait until it has completely
shut down (which might take a few minutes for older versions), then run the
installer (on Windows) or just copy over /Applications/Dash-Qt (on Mac) or
dashd/dash-qt (on Linux).

On the first start after upgrading, every node builds a new governance collateral index in the
background. It reads every block once, and governance sync waits until it has finished. A node that
has already pruned blocks cannot build the index and starts with governance disabled and a warning
(see [Governance on pruned nodes](#governance-on-pruned-nodes)).

Before upgrading, check the configuration for these settings:

- `-maxtimeadjustment` has been removed. On the command line it is now an error; in `dash.conf` it is
  ignored with a log message.
- `-upnp` is ignored with a warning; use `-natpmp` instead.
- `-paytxfee` below 0.001 DASH/kB should be removed or raised, and `-maxtxfee` below 0.001 DASH
  should be raised, or the node will refuse to start once the new minimum relay fee is in effect
  (see [Minimum relay fee](#minimum-relay-fee)).
- `-font-scale` below -50 is rejected.

The system clock has to be accurate, because network-adjusted time has been removed (see
[P2P and network changes](#p2p-and-network-changes)).

If you are upgrading from v24.0.0, v24.0.1, v24.0.2 or v24.0.3, note that a masternode that sets
`-maxmempool` below 500 refuses to start since v24.0.5. If you are upgrading from v23.1.x or older,
read "How to Upgrade" in the
[v24.0.0 release notes](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-24.0.0.md)
first: the first start migrates the address, spent and timestamp indexes, and some settings changed.

## Downgrade warning

### Downgrade to v24.0.x

Downgrading to v24.0.x is possible, with the following caveats:

- A node that has set `-blockcompression` above 0, or whose block files were copied from such a
  node, needs `-reindex` after the downgrade: older versions cannot read compressed records.
- A node that has loaded an AssumeUTXO snapshot should finish background validation and be
  restarted once before the downgrade. Otherwise it needs `-reindex`.
- A pruned node runs without governance again. Remove `-disablegovernance=0` from the configuration
  of a pruned node, and set `-disablegovernance` on a node that runs with `-txindex=0`; v24.0.x refuses
  to start otherwise.
- Masternode operator keys issued by `getnewoperatorkey` cannot be derived by older versions. Keep a
  copy of the keys in use.
- Options that are new in this release have to be removed from the command line.

### Downgrade to a version < v24.0.0

There is no supported downgrade to a version older than v24.0.0: v23 and older cannot follow the
network since the `v24` network upgrade activated.

## Compatibility

Supported platforms are unchanged from v24.0.x. Protocol version 70243 is new;
`MIN_PEER_PROTO_VERSION` remains 70221, so ordinary peers of older versions stay connected.

# Network upgrade

This release does not contain a new hard fork.

- `v24` activated on mainnet at block 2,588,544. It is now a buried deployment (see
  [Updated RPCs](#updated-rpcs)). (#8314)
- `relay_fee` (version bit 15) is a new deployment that uses the masternode-activated
  [Enhanced Hard Fork](https://github.com/dashpay/dips/blob/master/dip-0023.md) (EHF, DIP-0023)
  signal only to switch a relay policy default on all upgraded nodes in the same block. It changes
  no consensus rule. Its start time on mainnet was December 15, 2026, so masternodes running v24.1
  sign the signal as soon as 85% of an `LLMQ_400_85` quorum's members have upgraded. See
  [Minimum relay fee](#minimum-relay-fee). (#8303, #8317)
- `evo_shares` (version bit 14) is still **not** signed by this release. EvoNodes cannot use shared
  collateral or more than one owner payout until a later release signs it, once Dash Platform
  supports them.

# Notable changes

## Minimum relay fee

- The default minimum relay fee (`-minrelaytxfee`) rises from 1 to 100 duffs per byte once
  masternodes have signalled the change on chain, and is then discounted by the age of the coins a
  transaction spends. Every node running this version with the default switches in the block that has
  the EHF signal of the `relay_fee` deployment.
- Under the new default every confirmed input earns a credit of 0.0225% of its value per day. The
  credit of all inputs is taken off the fee, down to 1 duff per byte (the new `-agedcoinrelayfee`). A
  payment spending 1 DASH pays 1 duff per byte again after a day, one spending 0.1 DASH after 10 days
  and one spending 0.01 DASH after 100 days.
- Outputs worth less than 0.001 DASH are left out of the discount in proportion to their value, so
  creating one costs up to 3,400 duffs whatever is spent.
- Asset unlocks and CoinJoin collaterals are relayed at `-agedcoinrelayfee` as before. The dust
  threshold and `-blockmintxfee` do not change, so discounted transactions are still mined by default.
- A node that sets `-minrelaytxfee` in its configuration keeps the value it sets. When that value is
  above `-agedcoinrelayfee`, its mempool applies the discount from the upgrade on, without waiting for
  the signal. To keep a flat floor, such a node also sets `-agedcoinrelayfee` to the same value.
- **Software that pays a fixed 1 duff per byte should be updated to pay 100 duffs per byte.** From the
  signal on, nodes running this version relay 1 duff per byte transactions, asset locks included, only
  when the coins they spend are old enough. With 1 DASH in one coin that is one payment per day,
  because change starts without credit. The discount is a compatibility bridge for wallets that have
  not been upgraded and may be removed in a future release.
- Once the signal is mined, the wallet pays at least 100 duffs per byte and does not apply the
  discount. `settxfee`, `-paytxfee` and `-maxtxfee` require at least `-minrelaytxfee` as before.
  Before the signal is mined, remove `-paytxfee` from the configuration or raise it to at least 0.001
  DASH/kB, and make sure `-maxtxfee`, if set, is at least 0.001 DASH. A node that loads a wallet at
  startup with a lower value keeps running when the signal is mined, but refuses to start the next time
  it is restarted. These limits assume the default `-minrelaytxfee`; a node that sets its own needs both
  options to be at least that value, before and after the signal.
- The fee rate a masternode asks for an InstantSend lock (`instantsendminfee` in `getmempoolinfo`)
  starts from `-agedcoinrelayfee`, so it stays at 1 duff per byte by default. A masternode refuses to
  start with `-agedcoinrelayfee` above its default, as it does with `-minrelaytxfee`.
- A transaction that has an InstantSend lock is accepted even if it pays less than the minimum relay
  fee. (#8351)

See `doc/policy/relay-fee.md` for the exact rule. (#8303)

## AssumeUTXO

A node can now load a snapshot of the UTXO set, together with the masternode list, quorums and credit
pool at the same block, and be usable at the network tip within minutes. It validates the chain up to
the snapshot in the background.

- `loadtxoutset` loads a snapshot and `getchainstates` shows the progress of the background
  validation. Mainnet accepts the snapshot at height 2,588,700 and testnet the one at height 1,599,687.
  The hashes are fixed in the source code, so a snapshot can come from any source, and
  `dumptxoutset` writes the same file on every node.
- Pruned nodes, masternodes and nodes started with `-watchquorums` refuse to load a snapshot, and a
  node with a snapshot does not start with these settings until the snapshot has been validated and a
  restart has promoted it.
- Indexes do not prevent loading a snapshot. With `-addressindex`, `-spentindex` or
  `-timestampindex`, the RPCs of these indexes refuse to answer until background validation completes.
- While a loaded snapshot has not been validated, an InstantSend lock that conflicts with a block on
  the snapshot chain does not invalidate that block. The block is kept and the lock is discarded: it is
  not applied, announced or relayed, and it is removed from the locks the node serves once the conflict
  is found. Once background validation completes, such a lock invalidates the conflicting blocks as
  before. (#8078)

See `doc/design/assumeutxo.md`. (#7593, #7601, #8078, #8079, #8271, #8272, #8273, #8276, #8445, #8531)

## Governance on pruned nodes

- Pruned nodes can now run governance. Proposal collateral is looked up in a new governance
  collateral index instead of `-txindex`. The index stores only the transactions that could be a
  proposal's collateral, works with `-prune`, and always runs; there is no option for it. Pruned nodes,
  and nodes started with `-txindex=0`, now sync proposals and votes, check superblock payments against
  the governance triggers they know, and can create and submit proposals.
- Every node builds the index once, on the first start after upgrading, and the node's governance sync
  waits until it has finished. `getindexinfo` reports it as `govcollateralindex`. (#8578)
- A node that pruned blocks before it had this index cannot build it, because the index has to start
  from the genesis block. It starts with governance turned off and a warning; restarting it once with
  `-reindex` downloads the blockchain again and enables governance, and the node stays pruned.
- Dash-Qt used to save `disablegovernance=1` in `settings.json` when pruning was turned on in the
  options. That setting stays until it is removed, so governance stays off on those nodes.
- `gobject prepare` and `gobject submit` now fail straight away on a node that cannot check or relay
  proposals. Before, `gobject prepare` burned the proposal fee and only `gobject submit` failed
  afterwards. Collateral errors now also say what is wrong with the collateral instead of only
  `Invalid proposal collateral`.

(#7860, #8312)

## Compressed block files

Block files (`blocks/blk*.dat`) can now be written zstd-compressed, one frame per record, which saves
about a fifth of the space of new block files. Block undo data (`blocks/rev*.dat`) is compressed the
same way, which saves about a quarter.

- The new `-blockcompression=<level>` option selects the zstd level. It defaults to 0 in this release,
  which stores records exactly as before. Level 3 is the recommended setting when opting in; levels
  above 5 cost several times more CPU for no measurable gain and produce a startup warning. A future
  release is planned to enable compression by default.
- Files written by earlier versions are read as before and are never rewritten. This version reads
  compressed records whether or not it writes them.
- A node whose block files contain no compressed records can be downgraded without a reindex.
  Versions before this one cannot read compressed records and need `-reindex`.
- A build without zstd stores everything uncompressed, accepts only `-blockcompression=0`, and refuses
  to start on block files that contain compressed records. With `-reindex` it skips those records and
  downloads the blocks again from peers.
- `contrib/linearize/linearize-data.py` reads compressed records with the `zstandard` Python module or
  Python 3.14 and later, and always writes uncompressed records to the bootstrap file.

(#7939, #8315)

## Masternodes

- `PROTOCOL_VERSION` and `MIN_MASTERNODE_PROTO_VERSION` have been raised from 70242 to 70243. During
  DKGs, upgraded masternodes vote quorum members advertising a protocol version below 70243 (v24.0.x
  and earlier) as bad (always enabled on mainnet; gated by `SPORK_23_QUORUM_POSE` on test networks).
  When a commitment excluding them is mined, those masternodes receive PoSe penalties that lead to a
  PoSe ban across missed DKGs. (#8502)
- DKG members now also vote a member bad if it persistently does not sign final commitments. This
  applies to a masternode that was a valid member of at least 6 commitments mined for quorums of the
  last 4032 blocks (about a week) and signed at most a quarter of them. No member is voted bad for this
  in a round where those votes would leave too few members to form the quorum. A commitment in which the
  masternode was voted bad adds nothing to its signing history, so once over the threshold it keeps
  being voted bad until it is PoSe-banned. Reviving it with a `ProUpServTx`, after fixing the cause,
  clears the history. (#8086)
- Operators can see this coming. `masternode status` reports a `signingHistory` object; alert on
  `signingHistory.atRisk` or `signingHistory.votedBad`. A masternode also logs a `WARNING` during the
  DKG sessions it is a member of while its history is at risk or already gets it voted bad. The object
  is absent unless the masternode state is `READY`, or if the history could not be gathered, so its
  absence alone does not mean a ban. `atRisk` cannot warn about several unsigned commitments mined
  within the same hour. (#8207)
  - To find the cause, look for `quorum memberof` entries with `isValidMember: true` and
    `isSigner: false`, and check `quorum dkgstatus` during the next session. Once fixed, new quorums show
    `isSigner: true` and `recentUnsigned` goes back to 0.
  - A masternode that is already voted bad does not have to wait for the PoSe penalties to ban it: a
    `ProUpRegTx` that changes the operator key bans it at once, and a `ProUpServTx` with the new key
    revives it and restarts its signing history. As with any revival, it moves to the back of the
    payment queue.
- A masternode in a quorum whose members are all connected signs at once and sends its signature share
  directly, instead of waiting for the next periodic pass, and the recovery member verifies only the
  recovered signature. InstantSend locks form faster. (#8335)
- A Platform ban of an EvoNode is accepted only if it is signed by a Platform quorum that was eligible to
  sign at the height the ban names. Peers that send forged bans are penalized. (#8349, #8537)
- A block that is rejected no longer clears the Platform ban of an EvoNode it would have revived. (#7835)
- Fixed an assertion failure that could stop a masternode at startup when a new block arrived while it
  processed the current tip. (#8444)
- Fixed cases in which a masternode did not build an InstantSend lock although it had all signatures
  (#8220), kept resending a signature share nobody could use (#8050), or lost the verification vector of
  a recovered quorum (#8371).

## Consensus and quorums

- A rotating quorum (DIP-0024) cycle that cannot fill a quarter, because too few eligible masternodes
  are left, now keeps the members it actually selected: the quarter stays short or empty when it is
  rebuilt from the cycle's quorum snapshot. Previously the rebuilt quarter was padded with members that
  were never selected. Given the same earlier quarters, cycles whose quarters all fill are selected, stored
  and rebuilt exactly as before, and quorum sizes, minimum sizes and thresholds are
  unchanged.
  - There is no activation: the new rules apply to every cycle. Older and upgraded nodes can derive
    different quorum members if a cycle has a short or empty quarter, and reject each other's
    commitments, so nodes have to upgrade before such a cycle occurs. The testnet cycles whose selection
    differs (base blocks at heights 838368, 901152-903168 and 1366560-1367136) keep the old rules.
  - Devnets and regtest chains that already had a cycle with a short or empty quarter are not supported
    across this upgrade and have to be started over. Reindexing alone is not a guaranteed recovery.
  - Light clients that rebuild rotating quorums from `qrinfo` have to be updated, see
    [Notes for light clients](#notes-for-light-clients). (#8318)
- A block has to contain the output that burns the Platform share of the block reward also when
  masternodes are registered but none of them is eligible for payment. (#8361)
- A superblock whose payments add up to more than the limit is refused without overflowing the sum.
  (#8229)
- A block that this node has stored but cannot read back while it derives the credit pool no longer
  makes the block being validated invalid. Block validation then shuts the node down with a
  "Failed to read block" error instead, as it does when it cannot read a block it is connecting. (#8235)

### Notes for light clients

The serialized `CQuorumSnapshot` and `qrinfo` formats do not change, but `mnSkipListMode` gains a
value, `MODE_SHORT_QUARTERS` (4). Snapshots in `MODE_NO_SKIPPING` (0) and `MODE_SKIPPING_ENTRIES` (1)
keep their meaning and are decoded as before. Nodes store `MODE_SHORT_QUARTERS` for cycles that legacy
snapshots cannot represent, mainly those with a short or empty quarter, so clients must decode it before
such a cycle occurs:

- Candidate list: as before, `activeQuorumMembers` refers to the work block's valid masternodes with a
  confirmed registration (non-null `confirmedHash`), sorted by score. The candidates are the unmarked ones
  followed by the marked ones, each part in that order.
- Walk: a step counter starts at 0 and counts every candidate visited in the cycle, across all quorum indices
  in order. The candidate at step `t` is `list[t % list.size()]`. For each quorum index, a visited candidate is
  skipped if `t` is a skip step and added otherwise. An index's quarter ends when it has `quarterSize` members
  or after `list.size()` consecutive skips; the next index continues at the next step. An empty candidate list
  gives empty quarters and an empty skip list.
- Skip steps: `mnSkipList` holds the steps at which a candidate was skipped. The first entry is the absolute
  step of the first skip; each later entry is the positive difference from the previous skip step. A snapshot
  is malformed if an entry is negative (or a later entry is zero), if a skip step is never reached by the walk,
  or if a quarter would contain the same position twice. In every mode, a snapshot whose `activeQuorumMembers`
  is shorter than the candidate list is malformed. A node that finds one of its own stored snapshots
  malformed treats it as local database corruption: it shuts down and asks to be restarted with
  `-reindex-chainstate`, instead of rejecting the block it was validating.
- Newest quarter: `qrinfo` carries no snapshot for the requested cycle, so a client that builds its new quarter
  from the work block's list must also select it as nodes now do. Candidates are ordered and accepted as before,
  and the walk above runs with a candidate skipped wherever it can't be added. There is no early return when
  fewer enabled masternodes than `quarterSize` remain. Before V19 outside testnet, if the candidates include
  previous members no longer in the work block's list and the walk leaves a quarter short, or there are fewer
  enabled masternodes than `quarterSize`, the cycle is walked again without those members. The exempt testnet
  cycles above keep the legacy walk.

For cycles they compute successfully, outside predictions, nodes now store a snapshot even when no masternodes
are eligible. The exempt testnet cycles keep the old storage behaviour.

## Performance

- BLS signatures now use the blst library instead of relic. Verifying a BLS signature takes less than
  half the time it did, and signing about half. (#7678, #8146)
- Batches of signatures, signature shares and quorum commitments are verified, recovered and aggregated
  with multi-scalar multiplication. (#8261, #8343, #8350)
- Block validation and initial sync are faster: masternode lists, payees, active quorums and rotation
  quarters are derived incrementally or cached instead of being recomputed for every block (#7934, #8263,
  #8264, #8267, #8277, #8329), quorum commitments and coinbase payloads are parsed once (#7935, #7936), the
  X11 hash of a block or header is computed once (#8443), the credit pool no longer reads the previous
  block from disk (#8262), the signature of an asset unlock is skipped below the assume-valid block
  (#8269), and the coins cache is no longer emptied on periodic and pruning flushes (bitcoin#28233,
  bitcoin#28280).
- Transactions with an InstantSend lock are announced without the usual random delay, so that nodes no
  longer receive locks for transactions they do not have yet. (#8341)
- Fewer database reads and less lock contention in InstantSend and quorum signing. (#8268, #8338, #8339,
  #8340)
- Large wallets sync faster: the records of a block are written in one database transaction (#8439), and
  blocks before a wallet's birth time are skipped (bitcoin#27469, #8635).

## Bitcoin Core backports

This release continues the backporting of Bitcoin Core with about 600 pull requests, mostly from the
v26, v27 and v28 release cycles. User-visible changes from these backports are listed in the sections
below.

## P2P and network changes

- A node accepts P2P messages of up to 9 MiB (9,437,184 bytes) instead of 3 MiB, on every network, from
  peers that advertise protocol version 70243 or later. The limit stays at 3 MiB for older peers and until
  the peer's `version` message is processed. This prepares for blocks larger than 2 MB (dashpay/dips#199);
  the block size limit does not change in this release. A node does not send a message over the limit of
  the peer: it disconnects the peer instead. `-maxreceivebuffer` (5 MB by default) does not cap a single
  message: once the queued messages exceed it, the node stops reading from the peer until they are
  processed. (#8416, #8550)
- Transactions that create pay-to-public-key (P2PK) outputs are now non-standard, with the reject reason
  `p2pk`. Such outputs publish their public keys as soon as they are created. Nodes running this release no
  longer accept them into their mempools or relay them, and masternodes running it do not InstantSend-lock
  them before they are mined. Submitting one with `sendrawtransaction` or `submitpackage` fails with RPC
  error code -26, and `testmempoolaccept` reports `allowed: false`. There is no option to accept them on
  mainnet; on test networks `-acceptnonstdtxn=1` does. (#8387)
- `-permitbaremultisig` now defaults to `0`, so transactions that create bare (non-P2SH) multisig outputs
  are non-standard as well, with the existing reject reason `bare-multisig`. `-permitbaremultisig=1`
  restores the previous behaviour, and masternodes no longer have to set it to start. Spending existing P2PK and bare multisig outputs is not affected, neither
  are coinbase outputs, and block validity does not change. A `mempool.dat` written by an earlier version is
  loaded under the node's current policy. (#8387)
- Network-adjusted time has been removed. Governance, sporks, CoinJoin and LLMQ status now use the system
  clock, as block validation already did, so the system clock has to be kept accurate (for example with
  NTP). This matters for masternodes and for wallets that mix with CoinJoin: CoinJoin queues are only
  accepted within 30 seconds of the receiving node's clock. The time offsets of outbound peers are now only
  used to warn that the local clock appears to be out of sync: once at least 5 outbound peers have connected,
  the warning is raised when the median offset of the last 50 outbound peers exceeds 10 minutes, and
  `getnetworkinfo`'s `timeoffset` reports that median. (#8189)
- Support for UPnP was dropped. To open a port automatically, use the `-natpmp` option, which now uses a
  built-in PCP or NAT-PMP implementation depending on router support. (bitcoin#30043, bitcoin#31130)
- `getmnlistd` and `getqrinfo` requests are now rate-limited for each peer. (#7868)
- Governance trigger data received from a peer is limited to 512 KiB. A peer that sends a governance object
  with more data than that is discouraged. (#8532)
- The cache of governance votes that arrive before the object they belong to is now limited to 50,000 votes,
  and votes signed more than an hour ago are not held in it. A node no longer asks every peer for the missing
  objects. (#7819, #7886)
- Masternode hard fork signals that are already mined are kept out of the mempool. (#8358)
- InstantSend locks with an unknown version or a cycle hash that does not match their quorum are rejected.
  (#8101)
- A block that conflicts with an InstantSend lock is now disconnected also when the lock arrives while the
  block is being processed (#8211). A lock that conflicts with a ChainLocked block is no longer relayed or
  reported (#8360, #7885), and a local error while a conflict is resolved shuts the node down cleanly (#8212).
- A node that is a few blocks behind no longer penalizes the peer that relays a ChainLock it cannot verify
  yet, and requests that ChainLock again. (#8356)
- A node no longer disconnects peers that relay a quorum commitment that is too old for its own tip (#8251),
  and downloads a replacement chain from a peer whose previous best chain it has marked invalid (#8308).
- Provider transactions in the mempool that a chain reorganization has made invalid are removed. They could
  make block templates fail or keep a service address reserved. (#7638, #8214)
- `-seednode` peers are now tried before the DNS seeds. (bitcoin#28016)

### Sporks

- Mainnet nodes no longer request, process or relay sporks. Spork values have been fixed on mainnet since
  v22, so received sporks already had no effect there. `getsporks` and `spork` messages are ignored on
  mainnet, and the `sporkupdate` RPC returns an error. Light clients that read spork values from mainnet
  peers will no longer receive them from upgraded nodes. On mainnet, `sporks.dat` is no longer read or
  written, and one left by an earlier version can be deleted. (#7847, #8383)
- Sporks are now signed and verified over their serialized fields on every network, as testnet already did.
  Every node on a devnet and its spork signer must run a version with this change: older nodes reject the new
  sporks and penalize the peer that sends them. Light clients and tooling that verify sporks on devnet or
  regtest must also use the new format. Cached sporks in the old format no longer verify and are dropped on
  startup, so spork values fall back to their defaults until the signer re-issues them. (#7847)

## Mining

- A node never produces a block or block template that conflicts with the best ChainLock it knows.
  `getblocktemplate` reports that it is waiting for the ChainLocked block until that block is connected.
  (#8095, #8121)
- `getblocktemplate` no longer lists `v24` in `rules`. (#8314)

## Updated RPCs

- The `v24` deployment is now buried at its activation height. `getdeploymentinfo` and `getblockchaininfo`
  report it as `"type": "buried"` with `active` and `height`, without the `bip9` object or `ehf_height`. On
  regtest it activates at height 432 by default; `-testactivationheight=v24@<height>` moves it. (#8314)
- The JSON-RPC server now recognizes JSON-RPC 2.0 requests and responds with strict adherence to the
  [specification](https://www.jsonrpc.org/specification) (bitcoin#27101):
  - Returning HTTP "204 No Content" responses to JSON-RPC 2.0 notifications instead of full responses.
  - Returning HTTP "200 OK" responses in all other cases, rather than 404 responses for unknown methods, 500
    responses for invalid parameters, etc.
  - Returning either "result" fields or "error" fields in JSON-RPC responses, rather than returning both
    fields with one field set to null.
- For RPC methods that accept `options` parameters (`importmulti`, `listunspent`, `fundrawtransaction`, `send`,
  `sendall`, `walletcreatefundedpsbt`, `simulaterawtransaction`), it is now possible to pass the options as named
  parameters without the need for a nested object, for example `dash-cli -named listunspent coinType=1` instead
  of `dash-cli -named listunspent query_options='{"coinType": 1}'`. (#8010)
- The `warnings` field in `getblockchaininfo`, `getmininginfo` and `getnetworkinfo` still returns a single string
  by default. Run dashd with `-nodeprecatedrpc` to get all active node warnings as an array of strings instead.
  The array will be the default in v25.0. (#8541)
- `getmempoolinfo` and `getnetworkinfo` have a new field `agedcoinrelayfee`. Their `minrelaytxfee` and `relayfee`
  fields, and the lower bound of `mempoolminfee` and `estimatesmartfee`, are the fee rate before the coin age
  discount, which any transaction is relayed at. (#8303) `getmempoolinfo` also reports `incrementalrelayfee`.
  (bitcoin#25439)
- `estimatesmartfee` now uses the `economical` estimate mode by default instead of `conservative`. (bitcoin#30275)
- `gettxoutsetinfo` no longer offers `hash_serialized_2`, because the value was calculated with a bug and did not
  take all data into account. `hash_serialized_3` replaces it and is the new default. (bitcoin#28685)
- `dumptxoutset` and `loadtxoutset` are no longer hidden. `dumptxoutset` writes a new format that includes the
  Dash state of the base block and reports it in the new `evo` object. Dumps in the old format are no longer
  supported and need to be recreated. (#7601, #8276, bitcoin#29612)
- `sendrawtransaction` has a new, optional argument, `maxburnamount`, with a default value of `0`. Any transaction
  containing an unspendable output with a value greater than `maxburnamount` will not be submitted. Outputs deemed
  unspendable are those with scripts that begin with an `OP_RETURN` code, scripts that exceed the maximum script
  size, and scripts that contain invalid opcodes. Asset lock transactions are exempt from this check: their
  `OP_RETURN` output carries the amount locked for Dash Platform and is not a burn. (bitcoin#25943)
- `testmempoolaccept` with more than one transaction reports the `package-error` `evo-local-unavailable`, and
  `submitpackage` fails with that reason, when this node cannot read the Evo state it needs to check the package.
  The request was not at fault. (#8235)
- `getwalletinfo` reports the new fields `birthtime`, the time from which blocks are scanned for the wallet, and
  `blank`, whether the wallet intentionally contains no keys, scripts or descriptors. (bitcoin#25634, bitcoin#28920)
- `masternode status` reports the new `signingHistory` object: how many commitments of the last 4032 blocks the
  masternode was a valid member of and how many of those it signed, counted since its registration or last revival,
  `recentUnsigned` (unsigned ones since the last signed one), `oneMissAway`, `expiringSoon`, `atRisk` and
  `votedBad`. Members in `quorum info` report `signed`, and entries in `quorum memberof` report `isSigner`. (#8207)
- `masternode status` no longer reports `quorumParticipation`. It could only be `false` while a masternode ran on an
  unvalidated snapshot, which is no longer possible. (#8273)
- `masternode connect` opens a masternode connection again. Since v18.1.0 it opened a masternode probe instead, which
  was dropped as soon as the peer had authenticated, after the RPC had already reported success. When called on a
  masternode, the connection is now authenticated by both ends. As with other masternode connections, it is closed
  once the node has enough non-masternode peers, unless the peer is one of its quorum or quorum relay peers. (#8051)
- `quorum dkginfo`: `active_dkgs` now counts the DKG sessions that the given or local masternode is a member of, from
  each session's start block through the end of its Commit phase. Previously it counted local DKG debug records, which
  appear only after the DKG worker starts a session and remain after it ends. Sessions whose membership cannot be
  determined are counted. Without a proTxHash, `active_dkgs` is 0. (#7812)
- `getsuperblockbudget` no longer hangs for heights near the maximum block height. (#8378)
- `scantxoutset` reports the `blockhash` and number of `confirmations` of each output (bitcoin#30515), `scanblocks` has a
  `filter_false_positives` option and reports whether the scan `completed` (bitcoin#26325), and `getrawaddrman` reports
  `mapped_as` and `source_mapped_as` when an AS map is used (bitcoin#30062).
- `getchaintxstats` omits `txcount`, `window_tx_count` and `txrate` when they are not known, for example on a snapshot
  chain. (bitcoin#29720)

## New RPCs

- `loadtxoutset` loads an AssumeUTXO snapshot and `getchainstates` reports the state of the node's chainstates. See
  [AssumeUTXO](#assumeutxo). (#8276)
- `submitpackage` submits a list of raw hex transactions to the mempool to be evaluated as a package using consensus and
  mempool policy rules. These policies include package CPFP, allowing a child with high fees to bump a parent below the
  mempool minimum feerate (but not minimum relay feerate). (bitcoin#27609)
  - Warning: successful submission does not mean the transactions will propagate throughout the network, as package relay
    is not supported.
  - The package is limited to a child with all of its unconfirmed parents, and no parent may spend the output of another
    parent. Refer to doc/policy/packages.md for more details on package policies and limitations.
  - This RPC is experimental. Its interface may change.
- `importmempool` loads a valid `mempool.dat` file and attempts to add its contents to the mempool. This can be useful to
  import mempool data from another node without having to modify the datadir contents and without having to restart the
  node. (#8071)
  - Warning: importing untrusted files is dangerous, especially if metadata from the file is taken over.
  - If you want to apply fee deltas, it is recommended to use the `getprioritisedtransactions` and
    `prioritisetransaction` RPCs instead of the `apply_fee_delta_priority` option to avoid double-prioritising any
    already-prioritised transactions in the mempool.
- `getprioritisedtransactions` returns a map of all fee deltas created by the user with `prioritisetransaction`, indexed
  by txid, and whether each transaction is present in the mempool. (bitcoin#27501)
- `getaddrmaninfo` is no longer hidden. It returns the number of addresses in the new and tried tables of the node's address
  manager, for each network and in total. (#7862)
- `descriptorprocesspsbt` updates a PSBT with data from the given output descriptors and from the UTXO set or the mempool,
  and signs the inputs it can. Its result includes the field `hex` with the serialized transaction if the transaction is
  complete. (bitcoin#25796, bitcoin#28492)
- `getnewoperatorkey` and `getoperatorkey` issue masternode operator keys derived from the wallet's recovery phrase. See
  [Wallet](#wallet). (#8002)

## Command-line options

### New options

- `-agedcoinrelayfee=<amt>`: the lowest fee rate the coin age of a transaction's inputs can discount `-minrelaytxfee` to
  (default: 1 duff per byte). (#8303)
- `-blockcompression=<level>`: zstd compression level for newly written block and undo files (default: 0, uncompressed).
  (#7939)
- `-maxwalletbackups=<n>`: the maximum total number of automatic wallet backups to keep (default: 30). `0` disables
  automatic backups, as does `-createwalletbackups=0`; existing backups are left untouched while automatic backups are
  disabled. (#7005)
- `-rpccookieperms=<readable-by>`: makes the RPC cookie file readable by `owner` (default), `group` or `all`.
  (bitcoin#28167)
- `-ipcbind=<address>`: lets a node built with multiprocess support listen on a Unix socket. Release binaries are built
  without it. (bitcoin#30509)

### Changed options

- `-minrelaytxfee` changes its default from 1 to 100 duffs per byte when masternodes signal it. (#8303)
- `-permitbaremultisig` defaults to `0`. (#8387)
- `-natpmp` uses PCP or NAT-PMP. If it is not set, the value of `-upnp` is used for it. The GUI's former "Map port using
  UPnP" option is migrated to `natpmp` on startup, whether it is stored as an `upnp` entry in `settings.json` or, from
  releases before v23.1.0, in the GUI's own settings. (bitcoin#31130)
- `-createwalletbackups` has a maximum of 20 instead of 10. (#7005)
- `-prune` can be combined with `-disablegovernance=0`, and `-txindex=0` no longer requires `-disablegovernance`. (#7860)
- `-font-scale` accepts values from -50 to 100. (#7216)

### Removed options

- `-maxtimeadjustment` has been removed. (#8189)
- `-upnp` is ignored with a warning. (bitcoin#31130, bitcoin#31916)

## Wallet

- New wallet RPC `getnewoperatorkey` issues masternode operator keys derived from the wallet mnemonic at
  `m/9'/coin'/3'/3'/index`, the keys the DashPay mobile wallets derive from the same recovery phrase, so that phrase is
  the only backup an operator needs. Each call issues the next key; `getoperatorkey <index>` returns a key issued
  earlier. Requires an unlocked descriptor wallet with a mnemonic. (#8002)
  - A wallet restored from the phrase skips indexes whose key is in the masternode list at the chain tip, and a rescan
    moves past every key it sees assigned by a ProRegTx, ProUpRegTx or ProUpSharedRegTx, so keys rotated away earlier are
    not issued again. A wallet starts following its operator keys when a recovery phrase is restored into it or at its
    first `getnewoperatorkey` call; from then on its rescans inspect full blocks instead of block filters. No key is
    issued while a rescan is running, and issuing on a pruned node returns a warning, because it cannot rescan the blocks
    it has discarded.
  - If a recovery phrase was used before, complete a `rescanblockchain` before the first `getnewoperatorkey` call; if
    that rescan fails or is aborted, run it again first. This is enough only if the phrase was restored into the wallet
    with this version or later. In any other wallet, call `getnewoperatorkey` once and do not use the key it returns,
    because it may have been used before. Then complete the rescan and call `getnewoperatorkey` again.
  - A locked wallet recognizes the next 1000 keys only, and the list is refilled at unlock: a recovery phrase with more
    operator keys than that needs a second rescan after unlocking.
- CoinJoin promotion and demotion now keep the small denominations a wallet needs for payments. A denomination with fewer
  than 10 coins is refilled from any larger fully-mixed coin, one below 80% of `-coinjoindenomsgoal` (at most 40 coins)
  from a well-stocked larger denomination, and a denomination is only promoted once it holds 10 coins more than the goal.
  Previously a wallet that paid with its mixed coins could be left unable to make any CoinJoin payment while most of its
  balance sat in 10 and 1 DASH coins. A conversion's outputs start mixing over, so conversions only start while spending
  their fully-mixed inputs leaves the wallet below its `-coinjoinamount` target; raise the target if a wallet holding more
  mixed coins than that should keep refilling. (#8528)
- Automatic wallet backups now keep older restore points instead of only the most recent ones. The newest
  `-createwalletbackups` backups are still always kept (default: 10). Beyond those, at most one backup is kept from each
  exponentially widening age range (1-2 hours old, 2-4 hours, 4-8 hours, and so on), up to a total of `-maxwalletbackups`
  files (default: 30). By default this keeps up to 30 files per wallet instead of 10; set `-maxwalletbackups=10` to keep
  the previous footprint. A backup's age is read from the timestamp in its filename, so a renamed backup is never pruned.
  See section 1.7 of `doc/managing-wallets.md` for details. (#7005, #8194)
- The wallet now detects when wallet transactions conflict with the mempool. Mempool conflicting transactions can be seen
  in the `"mempoolconflicts"` field of `gettransaction`. The inputs of mempool conflicted transactions can now be respent
  without manually abandoning the transactions when the parent transaction is dropped from the mempool, which can cause
  wallet balances to appear higher. (bitcoin#27307)
- Wallet loading has changed in this release. Wallets with some corrupted records that could be previously loaded (with
  warnings) may no longer load. For example, wallets with corrupted address book entries may no longer load. If this
  happens, it is recommended to load the wallet in a previous version of Dash Core and import the data into a new wallet.
  Please also report an issue to help improve the software and make wallet loading more robust in these cases.
  (bitcoin#24914)
- A wallet file with an unreadable transaction, or with a recovery phrase that does not match its private key, is reported
  as corrupt instead of crashing the node. (#7823)
- `sendtoaddress` and `sendmany` refuse to send less than 0.00056 DASH to a Platform address, because Platform cannot
  credit smaller amounts. (#7993)
- Fixed a deadlock when an address book entry was deleted or edited while another thread wrote to the same descriptor
  wallet. (#8530)
- `migratewallet` is no longer marked as experimental. (bitcoin#28037)

## GUI changes

- The Window menu has new Zoom In, Zoom Out and Reset Zoom entries that change the font scale of the whole application,
  bound to the platform zoom shortcuts (Ctrl++ / Ctrl+= and Ctrl+- / Ctrl+_; Cmd on macOS) and Ctrl+0. The new scale is
  saved like the Appearance tab's font scale setting. Inside the RPC console window the zoom-in/out keys still resize only
  the console text. (#7216)
- The font scale range of the Appearance tab is now -50 to 100, instead of -30 to 30. A saved font scale outside the range
  is clamped on load. (#7216)
- Shift-click selects or clears a range of coins in the coin control dialog. (#7260)
- The masternode details dialog shows labelled fields, and copying one copies its exact value. (#8287)
- The Governance tab shows how many payments are left for each proposal (#8266), and proposal details show the right number
  of payments requested (#8381).
- Shared masternodes: a registration started in the console can be pasted into the shared masternode window, reviewed,
  approved and broadcast there (#8437). Share owners can approve a key rotation whose fee coin is still unconfirmed (#8461).
  The tabs of the dissolution dialog are readable in all themes (#8429).
- Dash-Qt stays usable during the initial sync with a large wallet. (#8324, #8370)
- The Send dialog reports a transaction that the node refuses, instead of showing it as sent. (#7905)

## Build system

- Dash Core is now built with CMake. The Autotools build system (`autogen.sh`, `configure` and the `Makefile.am` files) has
  been removed, following Bitcoin Core's migration. See the build guides in `doc/` for the new instructions; in short:

  ```sh
  cmake -B build
  cmake --build build
  ctest --test-dir build
  ```

  Builds using depends pass its toolchain file instead of `--prefix`, for example
  `cmake -B build --toolchain depends/x86_64-pc-linux-gnu/toolchain.cmake`. Configure options now map to CMake options, for
  example `--disable-wallet` becomes `-DENABLE_WALLET=OFF` and `--with-gui` becomes `-DBUILD_GUI=ON`; run `cmake -B build -LH`
  to list them. Functional tests are run from the build directory with `build/test/functional/test_runner.py`. (#7481)
- ZeroMQ support is disabled by default when building from source; enable it with `-DWITH_ZMQ=ON`. Release binaries include it.
- Berkeley DB support, which legacy wallets need, is disabled by default when building from source; enable it with
  `-DWITH_BDB=ON`. Release binaries include it.
- zstd is a new dependency. It is required unless the build is configured with `-DWITH_ZSTD=OFF` (`NO_ZSTD=1` for depends).
  (#7939, #8315)
- Building dash-qt now requires Qt 5.15 or later (previously 5.11.3). (#8083)
- The miniupnpc, libnatpmp and GMP dependencies were removed. (#8114, bitcoin#30043, bitcoin#31130)
- For coverage builds, set lcov options in `LCOV_OPTS`; `--enable-lcov-branch-coverage` has been removed. (bitcoin#30192)

# v24.1.0 Change log

See detailed [set of changes][set-of-changes].

# Credits

Thanks to everyone who directly contributed to this release:

- Dmitriy Korniychuk
- Ivan Shumkov
- Konstantin Akimov
- PastaClaw
- PastaPastaPasta
- thephez
- UdjinM6

As well as everyone that submitted issues, reviewed pull requests and helped
debug the release candidates.

# Older releases

These releases are considered obsolete. Old release notes can be found here:

- [v24.0.7](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-24.0.7.md) released Dec/15/2026
- [v24.0.6](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-24.0.6.md) released Dec/9/2026
- [v24.0.5](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-24.0.5.md) released Dec/3/2026
- [v24.0.3](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-24.0.3.md) released Nov/23/2026
- [v24.0.2](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-24.0.2.md) released Nov/14/2026
- [v24.0.1](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-24.0.1.md) released Nov/13/2026
- [v24.0.0](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-24.0.0.md) released Nov/5/2026
- [v23.1.10](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-23.1.10.md) released Nov/2/2026
- [v23.1.9](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-23.1.9.md) released Oct/29/2026
- [v23.1.8](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-23.1.8.md) released Jul/29/2026
- [v23.1.7](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-23.1.7.md) released Jun/30/2026
- [v23.1.5](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-23.1.5.md) released Jun/19/2026
- [v23.1.4](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-23.1.4.md) released Jun/18/2026
- [v23.1.3](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-23.1.3.md) released May/28/2026
- [v23.1.2](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-23.1.2.md) released Mar/12/2026
- [v23.1.0](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-23.1.0.md) released Feb/15/2026
- [v23.0.2](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-23.0.2.md) released Dec/4/2025
- [v23.0.0](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-23.0.0.md) released Nov/10/2025
- [v22.1.3](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-22.1.3.md) released Jul/15/2025
- [v22.1.2](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-22.1.2.md) released Apr/15/2025
- [v22.1.1](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-22.1.1.md) released Feb/17/2025
- [v22.1.0](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-22.1.0.md) released Feb/10/2025
- [v22.0.0](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-22.0.0.md) released Dec/12/2024
- [v21.1.1](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-21.1.1.md) released Oct/22/2024
- [v21.1.0](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-21.1.0.md) released Aug/8/2024
- [v21.0.2](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-21.0.2.md) released Aug/1/2024
- [v21.0.0](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-21.0.0.md) released Jul/25/2024
- [v20.1.1](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-20.1.1.md) released April/3/2024
- [v20.1.0](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-20.1.0.md) released March/5/2024
- [v20.0.4](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-20.0.4.md) released Jan/13/2024
- [v20.0.3](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-20.0.3.md) released December/26/2023
- [v20.0.2](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-20.0.2.md) released December/06/2023
- [v20.0.1](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-20.0.1.md) released November/18/2023
- [v20.0.0](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-20.0.0.md) released November/15/2023
- [v19.3.0](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-19.3.0.md) released July/31/2023
- [v19.2.0](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-19.2.0.md) released June/19/2023
- [v19.1.0](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-19.1.0.md) released May/22/2023
- [v19.0.0](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-19.0.0.md) released Apr/14/2023
- [v18.2.2](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-18.2.2.md) released Mar/21/2023
- [v18.2.1](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-18.2.1.md) released Jan/17/2023
- [v18.2.0](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-18.2.0.md) released Jan/01/2023
- [v18.1.1](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-18.1.1.md) released January/08/2023
- [v18.1.0](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-18.1.0.md) released October/09/2022
- [v18.0.2](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-18.0.2.md) released October/09/2022
- [v18.0.1](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-18.0.1.md) released August/17/2022
- [v0.17.0.3](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-0.17.0.3.md) released June/07/2021
- [v0.17.0.2](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-0.17.0.2.md) released May/19/2021
- [v0.16.1.1](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-0.16.1.1.md) released November/17/2020
- [v0.16.1.0](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-0.16.1.0.md) released November/14/2020
- [v0.16.0.1](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-0.16.0.1.md) released September/30/2020
- [v0.15.0.0](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-0.15.0.md) released February/18/2020
- [v0.14.0.5](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-0.14.0.5.md) released December/08/2019
- [v0.14.0.4](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-0.14.0.4.md) released November/22/2019
- [v0.14.0.3](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-0.14.0.3.md) released August/15/2019
- [v0.14.0.2](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-0.14.0.2.md) released July/4/2019
- [v0.14.0.1](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-0.14.0.1.md) released May/31/2019
- [v0.14.0](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-0.14.0.md) released May/22/2019
- [v0.13.3](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-0.13.3.md) released Apr/04/2019
- [v0.13.2](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-0.13.2.md) released Mar/15/2019
- [v0.13.1](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-0.13.1.md) released Feb/9/2019
- [v0.13.0](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-0.13.0.md) released Jan/14/2019
- [v0.12.3.4](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-0.12.3.4.md) released Dec/14/2018
- [v0.12.3.3](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-0.12.3.3.md) released Sep/19/2018
- [v0.12.3.2](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-0.12.3.2.md) released Jul/09/2018
- [v0.12.3.1](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-0.12.3.1.md) released Jul/03/2018
- [v0.12.2.3](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-0.12.2.3.md) released Jan/12/2018
- [v0.12.2.2](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-0.12.2.2.md) released Dec/17/2017
- [v0.12.2](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-0.12.2.md) released Nov/08/2017
- [v0.12.0](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-0.12.0.md) released Aug/15/2015
- [v0.11.2](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-0.11.2.md) released Mar/04/2015
- [v0.11.1](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-0.11.1.md) released Feb/10/2015
- [v0.11.0](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-0.11.0.md) released Jan/15/2015
- [v0.10.x](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-0.10.0.md) released Sep/25/2014
- [v0.9.x](https://github.com/dashpay/dash/blob/master/doc/release-notes/dash/release-notes-0.9.0.md) released Mar/13/2014

[set-of-changes]: https://github.com/dashpay/dash/compare/v24.0.7...dashpay:v24.1.0
