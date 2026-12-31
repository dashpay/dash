# FreeBSD Build Guide

**Updated for FreeBSD [15.2](https://www.freebsd.org/releases/15.2R/announce/)**

This guide describes how to build dashd, command-line utilities, and GUI on FreeBSD.

## Preparation

### 1. Install Required Dependencies
Run the following as root to install the base dependencies for building.

```bash
pkg install bash cmake boost-libs curl git gmake libevent pkgconf libbacktrace zstd

```

dash-pkc has no system package and must be built using depends, see [dependencies.md](dependencies.md#dash-pkc).
This needs Bazel.

###### Bazel

dash-pkc assumes a host with Bazel 9.1.x available. Bazel publishes no binaries for FreeBSD and `pkg` ships a later version.
Run the following as root to install it from the last revision of ports with the supported version:

```bash
pkg install go126 openjdk21 python312 zip
mkdir bazel-ports
fetch -o - https://github.com/freebsd/freebsd-ports/archive/3eee3a94c52006bf82ed7fc55fd0ee08be7260ff.tar.gz | tar -xzf - -C bazel-ports --strip-components 1
make -C bazel-ports/devel/bazel9 BATCH=yes DEFAULT_VERSIONS=go=1.26 install clean
pkg lock bazel9
```

`pkg lock` keeps `pkg upgrade` from replacing it.

See [dependencies.md](dependencies.md) for a complete overview.

### 2. Clone Dash Repo
Now that `git` and all the required dependencies are installed, let's clone the Dash Core repository to a directory. All build scripts and commands will run from this directory.
``` bash
git clone https://github.com/dashpay/dash.git
```

### 3. Install Optional Dependencies

It is not necessary to build wallet functionality to run either `dashd` or `dash-qt`.

###### Descriptor Wallet Support

`sqlite3` is required to support [descriptor wallets](descriptors.md).
Skip if you don't intend to use descriptor wallets.
``` bash
pkg install sqlite3
```

###### Legacy Wallet Support
BerkeleyDB is only required if legacy wallet support is required.

It is required to use Berkeley DB 4.8. You **cannot** use the BerkeleyDB library
from ports. However, you can build DB 4.8 yourself [using depends](/depends).

```
gmake -C depends NO_BOOST=1 NO_LIBEVENT=1 NO_QT=1 NO_SQLITE=1 NO_ZMQ=1 NO_USDT=1
```

When the build is complete, the Berkeley DB installation location will be displayed:

```
to: /path/to/dash/depends/x86_64-unknown-freebsd[release-number]
```

Finally, set `BDB_PREFIX` to this path according to your shell:

```
csh: setenv BDB_PREFIX [path displayed above]
```

```
sh/bash: export BDB_PREFIX=[path displayed above]
```

#### GUI Dependencies
###### Qt5

Dash Core includes a GUI built with the cross-platform Qt Framework. To compile the GUI, install the necessary parts of Qt and pass `-DBUILD_GUI=ON` to CMake. Skip if you don't intend to use the GUI.
```bash
pkg install qt5-buildtools qt5-core qt5-gui qt5-linguisttools qt5-qmake qt5-testlib qt5-widgets
```

###### libqrencode

The GUI can encode addresses in a QR Code. To build in QR support for the GUI, install `libqrencode`. Pass `-DWITH_QRENCODE=OFF` if you do not want QR code functionality.
```bash
pkg install libqrencode
```
---

#### Notifications
###### ZeroMQ

Dash Core can provide notifications via ZeroMQ. Pass `-DWITH_ZMQ=ON` to CMake to enable support.
```bash
pkg install libzmq4
```

#### Test Suite Dependencies
There is an included test suite that is useful for testing code changes when developing.
To run the test suite (recommended), you will need to have Python 3 installed, with the modules for its version. For
Python 3.12:

```bash
pkg install python3 py312-sqlite3 py312-pyzmq
```
---

## Building Dash Core

### 1. Configuration

There are many ways to configure Dash Core, here are a few common examples:

##### Descriptor Wallet and GUI:
This explicitly enables the GUI and disables legacy wallet support, assuming `sqlite` and `qt` are installed.
```bash
cmake -B build -DWITH_BDB=OFF -DBUILD_GUI=ON
```

##### Descriptor & Legacy Wallet. No GUI:
This enables support for both wallet types and disables the GUI, assuming
`sqlite3` and `db4` are both installed.
```bash
cmake -B build -DBUILD_GUI=OFF -DWITH_BDB=ON \
    -DBerkeleyDB_INCLUDE_DIR:PATH="${BDB_PREFIX}/include"
```

##### No Wallet or GUI
``` bash
cmake -B build -DENABLE_WALLET=OFF -DBUILD_GUI=OFF
```

### 2. Compile

```bash
cmake --build build     # use "-j N" for N parallel jobs
ctest --test-dir build  # Some tests require Python 3
```
