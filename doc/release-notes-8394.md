Witnesses for post-quantum spends
---------------------------------

- Dash Core can enforce the block rules of dashpay/dips#203, which moves the data that spends a
  post-quantum output into a witness of the input. The rules come into force once the `pqai2`
  deployment is active. `pqai2` is not scheduled on mainnet or testnet in this release. On a
  network that does not schedule it, the only changes are those that are said below to hold on
  every network. No transaction with a witness is valid yet on any network: the output type
  that is spent through a witness comes with a later change.
- Where `pqai2` is active, the block size limit bounds a block's virtual size, a quarter of its
  weight. For a block without witnesses that is its serialized size, as before. A block with
  witnesses may serialize to more than the limit, up to 5,000,000 bytes at the 2 MB limit and
  11,000,000 bytes at the 8 MB ceiling, and its witnesses may add up to 4,000,000 bytes.
  `blockSizeCounted` in the coinbase payload is the sum of the virtual sizes of the block's
  transactions other than the coinbase. Each is rounded up on its own, so the sum can exceed the
  block's virtual size, and the limit, by up to three quarters of a byte for each transaction with
  witnesses; for the next block's limit a counted size above the limit counts as the limit.
- Where `pqai2` is scheduled (regtest and devnets), blocks are stored with their witnesses, and
  earlier versions cannot read block files that hold such blocks. A node that followed a chain
  past the activation of `pqai2` with an earlier version stored blocks without their witnesses
  and has to be restarted with `-reindex`. It says so when it starts: it looks at the stored
  copy of every block that it holds as invalid and for which witnesses are active. It looks
  again once it has connected the blocks it has stored: a node that rebuilds its chainstate
  (`-reindex-chainstate`) can tell only then, and stops then.

Mempool and relay policy
------------------------

- Where `pqai2` is active for the block after the tip, a transaction may have witnesses, and a
  copy of a transaction that lacks a witness (`bad-witness-missing`) or has one that its input
  does not commit to (`bad-witness-commitment`) is refused without being held against the
  transaction id. Before that, a transaction with a witness is refused as
  `bad-witness-premature`, without being held against the transaction id either.
- Sizes for fee rates and for the limits of the mempool are virtual sizes, a quarter of a
  transaction's weight. For a transaction without witnesses that is its serialized size, as
  before. The witness of an input of a standard transaction serializes to at most 25,000 bytes.
- `mempool.dat` holds transactions with their witnesses. A file without any is written byte for
  byte as before. A file is read up to a transaction whose witnesses take more than 400,000
  bytes, which those of no transaction do. An earlier version does not read a file that holds a
  transaction with a witness beyond that transaction.
- A reorganisation to a tip for which witnesses are not active for the next block removes the
  transactions with witnesses from the mempool.

P2P and network changes
-----------------------

- The protocol version is 70243, on every network. Where `pqai2` is scheduled, a peer of this
  version sends a block with the witnesses of its transactions when it is asked with the flag
  `MSG_WITNESS_FLAG` (`1 << 30`) on a `getdata` for a block, is sent `blocktxn` with witnesses,
  and reads `block`, `cmpctblock` and `blocktxn` messages with witnesses. Without the flag, and
  to a peer below this version, a block is sent without witnesses, as before; a block that is
  sent in place of a compact block or of the transactions of a block goes to a peer of this
  version with its witnesses. A node asks only peers of this version for a block that has to come
  with its witnesses, or for which it cannot tell yet. A `block`, `cmpctblock` or `blocktxn`
  message whose witnesses take more than 4,000,000 bytes, which those of no block do, is not
  read. A compact block whose prefilled transactions take more memory than the largest block
  takes in a message is not kept until its other transactions come: it is handled as a compact
  block that cannot be used, and the block is fetched whole.
- A `blocktxn` message from a peer that was not asked for transactions of the block is dropped
  before it is read instead of after, on every network.
- A peer that sends a `block` or `blocktxn` message with a witness that the input does not
  commit to is disconnected. So is a peer of version 70243 or later that sends a block without
  the witnesses it has to come with, or a `blocktxn` with a witness for a block for which
  witnesses are not active. Where a compact block has such a witness in one of its own
  transactions, nothing is made of the compact block and the block is fetched whole, from that
  peer where no other was asked for it first.
- Where `pqai2` is active for the block after the tip, a peer of version 70243 or later is asked
  for a transaction with `MSG_WITNESS_FLAG` on `MSG_TX` or `MSG_DSTX` and sends it with its
  witnesses when it is asked so. A transaction with a witness is neither announced nor sent to
  a peer below that version, unless that peer has set a bloom filter, which gets it without
  witnesses. A `tx` or `dstx` message whose witnesses take more than 400,000 bytes, which
  those of no transaction do, is not read. A peer that sends a transaction with a witness that
  the input does not commit to is disconnected; a peer of version 70243 or later that sends a
  transaction without its witness unasked, or in answer to a request that was made before
  witnesses were active, is asked for it with the flag.
- A node accepts P2P messages of up to 12 MiB (12,582,912 bytes) instead of 9 MiB, on every
  network and from the start of a connection, so that the largest block with its witnesses fits
  one message: 11,000,000 bytes at the 8 MB ceiling of the block size limit.

Mining
------

- Where `pqai2` is active for a block, block assembly takes transactions with witnesses and
  keeps the block within the limit on the witnesses of a block, 4,000,000 bytes, as well as
  within the block size limit, which bounds virtual size there, as does `-blockmaxsize`.
- Block assembly takes what the header and the coinbase of a block need off the size and the
  signature operations of the block before it chooses transactions, on every network. It sets
  aside 1,000 bytes and 100 signature operations for them as before, and more where a coinbase
  takes more, as that of a superblock with many payments does.
- `getblocktemplate` includes transactions with witnesses only for a client that names the rule
  `pqai2` in its request. `data` of a transaction with witnesses is its serialization with them,
  and a template that has such a transaction names the rule as `!pqai2` in `rules`.
  Where `pqai2` is active for the block, the template has `weightlimit`, four times `sizelimit`,
  and `witnesslimit`, the bytes of witnesses the block may have (twice `sizelimit`, at most
  4,000,000).

Updated RPCs
------------

- `submitblock`, and `getblocktemplate` in `proposal` mode, accept a block whose transactions
  have witnesses where `pqai2` is scheduled. A copy of a block that lacks a witness is refused
  as `bad-witness-missing` and one with a witness that its input does not commit to as
  `bad-witness-commitment`; neither marks the block invalid. A block that is longer than a block
  with its witnesses can be, or whose witnesses take more than 4,000,000 bytes, which those of
  no block do, is refused as a block that does not decode.
- `blocksizelimit` of `getblockchaininfo` and `sizelimit` of `getblocktemplate` are limits on a
  block's virtual size where `pqai2` is active.
- Where `pqai2` is scheduled, `sendrawtransaction`, `testmempoolaccept`, `submitpackage`,
  `decoderawtransaction` and `generateblock` read a transaction with its witnesses, of which no
  more than 400,000 bytes are read, which is more than a transaction may have. A copy without a
  witness that an input commits to is refused by the mempool as `bad-witness-missing`. The
  `hex` that `generateblock` returns for a block that it does not submit has the witnesses of
  its transactions. So do `signrawtransactionwithkey`, `signrawtransactionwithwallet`,
  `combinerawtransaction`, `converttopsbt`, `importprunedfunds` and `simulaterawtransaction`.
  The other calls that take a transaction in hex read it without witnesses.
- `signrawtransactionwithkey`, `signrawtransactionwithwallet` and `combinerawtransaction` return a
  transaction with the witnesses it was given, and, where `pqai2` is scheduled, leave an input
  that has a witness, or whose scriptSig commits to one, as it is: they cannot sign such an input.
  The two signing calls report it in `errors` with the error its script fails with, or, where its
  scriptSig is not a commitment, as an input with a witness that its scriptSig does not commit to,
  and sign the other inputs as before. Until now its scriptSig was replaced, which changed the
  transaction id. Where one of its transactions has a witness or a commitment to one,
  `combinerawtransaction` requires all of them to be the same transaction but for their scriptSigs
  and witnesses. For an input that one of them has a witness or a commitment for, it fails, naming
  the input, where two of them unlock it differently (a witness without its commitment counts as
  that commitment). It puts a commitment and the witness it commits to together from whichever
  transactions have them, and otherwise keeps what one of them has, the commitment alone or the
  witness alone. A witness beside a scriptSig that does not commit to it is left out. The result
  does not depend on the order of the transactions. It fails where the witnesses of the result
  would take more than the 400,000 bytes a transaction is read with.
- `converttopsbt` refuses a transaction whose inputs have witnesses unless `permitsigdata` is
  set, and then removes them with the scriptSigs.
- A PSBT input may have a final witness (`PSBT_IN_FINAL_SCRIPTWITNESS`, key type `0x08`, of BIP
  174), which `decodepsbt` shows as `final_scriptwitness`, `combinepsbt` merges and
  `finalizepsbt`, `walletprocesspsbt` and `descriptorprocesspsbt` put on the input of the
  transaction they return, whose `hex` has its witnesses. Such an input needs the commitment to
  its witness as its final scriptSig; where a PSBT has the witness alone, finalizing adds it. A
  PSBT is not read where an input has a final witness and another final scriptSig, a final
  scriptSig that is a commitment and no final witness, or a final witness in a transaction of a
  type that cannot have one. Final witnesses are read as a transaction's are: no more than 1,000
  items each and 400,000 bytes over all inputs. `combinepsbt` fails where both PSBTs have final
  data for an input and their final witnesses differ, and where their final witnesses together
  would take more than those 400,000 bytes. An input with a final witness counts as signed once
  its final scriptSig is the commitment and the transaction it spends is there:
  `walletprocesspsbt` and `descriptorprocesspsbt` look that transaction up and, unless `finalize`
  is false, add the commitment to a witness that came alone, also where other inputs are not
  signed and in a wallet with an external signer or without keys, so that the PSBT they return is
  final for that input. A transaction they find that does not have the output such an input spends
  is not added to it: `walletprocesspsbt` fails ("Inputs missing or spent"), and
  `descriptorprocesspsbt` and `utxoupdatepsbt` return the input as it was given. `analyzepsbt`
  gives such an input as final once its final scriptSig is the commitment. The spent transaction
  of an input (`PSBT_IN_NON_WITNESS_UTXO`) may be given with its witnesses, of which no more than
  400,000 bytes are read; it is kept and written without them.
  PSBTs are read the same on every chain: an input field of type `0x08`, which was kept as an
  unknown field, is now the final witness.
- `importprunedfunds` refuses a transaction whose witnesses do not match it. It takes one without
  the witnesses that its inputs commit to, which the wallet replaces with the whole transaction
  when it sees it. It fails where the wallet cannot write the transaction.
- Where `pqai2` is scheduled, a decoded transaction (`getrawtransaction`, `decoderawtransaction`,
  `getblock` with verbosity 2 or 3, and the JSON format of REST) has `vsize` and `weight`, and
  `size` counts its witnesses. An input shows its witness as `txinwitness`, and an input that
  commits to a witness that the copy is without shows `"witness_missing": true`. `getblock` has
  `strippedsize` and `weight`, and its `size` counts witnesses.
- `getblockstats` gives `avgfeerate`, `minfeerate`, `maxfeerate` and `feerate_percentiles` by
  virtual size. Nothing differs for a block without witnesses.
- `getblockfrompeer` fails with "Peer does not send witnesses" for a peer below protocol version
  70243 and a block that has to come with its witnesses, or for which the node cannot tell yet.

Wallet
------

- A wallet stores a transaction with its witnesses, so that it still has them after a restart.
  A wallet that held a transaction without its witnesses, as earlier versions stored it,
  replaces it with the whole transaction when it sees it again, in the mempool, in a block or in
  a rescan, also the rescan of `importwallet`.
- Before the first transaction with witnesses is written to a wallet, the wallet gets the flag
  `witness_txs` (bit 48), which earlier versions do not know: they refuse to load such a wallet.
  Versions up to 24.0 report it as "Wallet corrupted", with "Unknown non-tolerable wallet flags
  found" in the log; the wallet is not damaged and loads in this version. A wallet that never
  held a transaction with a witness is written as before and can be opened by earlier versions.
  A wallet that holds a transaction with witnesses without the flag gets it when it is loaded.
  The flag cannot be set or removed with `setwalletflag`.

Command-line options
--------------------

- `-rpcserialversion` (default 0) sets the form of the transactions and blocks that RPC and REST
  return in hex or binary: without witnesses (0) or with them (1). It applies to
  `getrawtransaction`, `getrawtransactionmulti`, `getspecialtxes`, `getblock` and to the `tx` and
  `block` endpoints of REST, also to the `hex` field of a decoded transaction, and to the `hex`
  of `gettransaction` of the wallet. The copy of a raw transaction in the GUI gives the form
  without witnesses whatever the option is. The form without witnesses is the one that software
  from before witnesses reads, and gives the same transaction ids; it is not what
  `sendrawtransaction` takes for a transaction that has a witness. Nothing differs between the
  two where no transaction has a witness.
- `-zmqserialversion` (default 0) does the same for the ZMQ topics that publish a serialized
  transaction or block. With 1, a subscriber to `rawtxlocksig` or `rawchainlocksig` has to read
  the form with witnesses to find the lock that follows the transaction or block.
