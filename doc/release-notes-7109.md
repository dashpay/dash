Build System
------------

- Building Dash Core now requires [dash-pkc](https://github.com/dashpay/base-sdk),
  which has no system package and must be built using depends, and LLVM. See
  `doc/dependencies.md`. (#7109)

- NetBSD, OpenBSD, and 32-bit x86, little-endian POWER, 32-bit RISC-V and S390X
  Linux can no longer be built for. (#7109)
