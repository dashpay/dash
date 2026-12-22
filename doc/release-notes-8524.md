P2P and network changes
-----------------------

- The reserve that a node with `-maxuploadtarget` keeps for relaying new blocks is now one block of the block size
  limit in force for every block interval left in the cycle, instead of one 2,000,000-byte block. While the
  adaptive block size limit is above 2,000,000 bytes the reserve is larger, up to four times at an 8,000,000-byte
  limit, so such a node stops serving historical and filtered blocks sooner in each cycle. At a 2,000,000-byte
  limit nothing changes.
