Updated settings
----------------

- On mainnet, where spork values are fixed and spork messages are already neither requested nor
  relayed, `dashd` no longer reads `sporks.dat` at startup or writes it at shutdown, so it keeps
  no spork messages and serves none to peers. A `sporks.dat` left by an earlier version is
  ignored and can be deleted. Test networks are unchanged.
