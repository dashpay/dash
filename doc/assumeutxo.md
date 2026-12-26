# Assumeutxo Usage

Assumeutxo is a feature that allows fast bootstrapping of a validating dashd
instance.

For notes on the design of Assumeutxo, please refer to [the design doc](/doc/assumeutxo.md).

## Loading a snapshot

There is currently no canonical source for snapshots, but any downloaded snapshot
will be checked against a hash that's been hardcoded in source code. If there is
no source for the snapshot you need, you can generate it yourself using
`dumptxoutset` on another node that is already synced (see
[Generating a snapshot](#generating-a-snapshot)).

Dash Core accepts one snapshot per network:

| network | base height | base block hash | snapshot file size | snapshot file sha256 |
| ------- | ----------- | --------------- | ------------------ | -------------------- |
| mainnet | 2588700 | `000000000000001a4276985a037421a4fc7f3a279e90938f42fd28dbbba5a130` | 801542497 bytes | `5c430458d36f94deba12bb12bdcfa7d2fcf5a8ad0e5c21f2efe6f995af173541` |
| testnet | 1599687 | `0000006e4b85a1f38f3224ead2865de8e7f29d98229b58b00a1b1bedab624872` | 53789664 bytes | `44bec37e5533eedc5e2940c87984ca50d5e6576e62a075b4994cff3d3c14c75e` |

The snapshot file is deterministic: `dumptxoutset` writes the same bytes at the same
base block on every node, so a file can be checked with `sha256sum` before loading it.
Loading checks the file again, independently of where it came from: the coins against
the pinned UTXO set hash and the Dash evo section (masternode list, quorums, credit
pool and hard-fork signals) against the pinned evo hash.

Once you've obtained the snapshot, start the node and wait until its headers have
passed the base block (`getblockchaininfo` reports `headers` at or above the base
height). You can then use the RPC command `loadtxoutset` to load it.

```
$ dash-cli -rpcclienttimeout=0 loadtxoutset /path/to/input
```

After the snapshot has loaded, the syncing process of both the snapshot chain
and the background IBD chain can be monitored with the `getchainstates` RPC,
which also shows whether the snapshot has been validated yet. Once background
validation has reached the base block and a restart has promoted the snapshot
chainstate, the node is indistinguishable from one that synced from genesis.

A masternode does not load snapshots, and a node does not start with
`-masternodeblsprivkey` while it has a snapshot chainstate, validated or not,
until a restart has promoted it.

### Pruning

A pruned node cannot load a snapshot, and a node does not start with `-prune`
while it has a snapshot chainstate, validated or not, until a restart has
promoted it: the promotion checks the snapshot's Evo section against the
validated chainstate, which reads the base block. A `-reindex` discards the
snapshot chainstate, so a node starts with it whatever its other options.
`-reindex-chainstate` discards it as well, but cannot be combined with
`-prune`, which needs a full `-reindex`. To save space, it's possible to delete
the snapshot file as soon as `loadtxoutset` finishes.

As the background sync continues there will be temporarily two chainstate
directories, each multiple gigabytes in size (likely growing larger than the
downloaded snapshot).

### Indexes

Indexes work but don't take advantage of this feature. They always start building
from the genesis block and can only apply blocks in order. Once the background
validation reaches the snapshot block, indexes will continue to build all the
way to the tip.

Until then, the RPCs of Dash's address, spent and timestamp indexes refuse to
answer, as these indexes do not cover the active chain yet.

For indexes that support pruning, note that these indexes only allow blocks that
were already indexed to be pruned. Blocks that are not indexed yet will also
not be pruned.

This means that, if the snapshot is old, then a lot of blocks after the snapshot
block will need to be downloaded, and these blocks can't be pruned until they
are indexed, so they could consume a lot of disk space until indexing catches up
to the snapshot block.

Governance waits until the governance collateral index covers the active chain,
after background validation has completed: until then the node holds back
governance objects instead of looking up their collateral.

## Generating a snapshot

The RPC command `dumptxoutset` can be used to generate a snapshot for the current
tip (using type "latest") or a recent height (using type "rollback"). A generated
snapshot from one node can then be loaded
on any other node. However, keep in mind that the snapshot hash needs to be
listed in the chainparams to make it usable. If there is no snapshot hash for
the height you have chosen already, you will need to change the code there and
re-compile.

Using the type parameter "rollback", `dumptxoutset` can also be used to verify the
hardcoded snapshot hash in the source code by regenerating the snapshot and
comparing the hash. The `txoutset_hash`, `evo.hash` and `nchaintx` fields of its
result are the values pinned in `src/kernel/chainparams.cpp`.

Example usage:

```
$ dash-cli -rpcclienttimeout=0 dumptxoutset /path/to/output rollback
```

For most of the duration of `dumptxoutset` running the node is in a temporary
state that does not actually reflect reality, i.e. blocks are marked invalid
although we know they are not invalid. Because of this it is discouraged to
interact with the node in any other way during this time to avoid inconsistent
results and race conditions, particularly RPCs that interact with blockstorage.
This inconsistent state is also why network activity is temporarily disabled,
causing us to disconnect from all peers.

Use "rollback" on a copy of a synced datadir, with the node started without peers
(`-connect=0 -listen=0`, and no `addnode` or `connect` entries in its
configuration). A node that has received a ChainLock above the requested height
since it started reconnects the blocks within seconds, so `dumptxoutset` can fail
with "Could not roll back to requested height", and disabling network activity on
a running node does not prevent that.

`dumptxoutset` takes some time to complete, independent of hardware and
what parameter is chosen. Because of that it is recommended to increase the RPC
client timeout value (use `-rpcclienttimeout=0` for no timeout).
