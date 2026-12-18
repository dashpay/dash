Witnesses a masternode fetches
------------------------------

- A masternode fetches from peers the witnesses it keeps and lacks: those of a block above its
  retention point that it connected without them, as under `-assumevalid`, and, when it is
  started on the data directory of an ordinary node, those that node dropped. It asks only for
  blocks that have witnesses. An ordinary node fetches none.
