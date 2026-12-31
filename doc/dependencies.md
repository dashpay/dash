# Dependencies

These are the dependencies used by Dash Core.
You can find installation instructions in the `build-*.md` file for your platform.
"Runtime" and "Version Used" are both in reference to the release binaries.

| Dependency | Minimum required |
| --- | --- |
| [CMake](https://cmake.org) | 3.22 |
| [Clang](https://clang.llvm.org) | [16.0](https://github.com/bitcoin/bitcoin/pull/30263) |
| [GCC](https://gcc.gnu.org) | [11.1](https://github.com/bitcoin/bitcoin/pull/29091) |
| [Python](https://www.python.org) (scripts, tests) | [3.10](https://github.com/bitcoin/bitcoin/pull/30527) |
| [systemtap](https://sourceware.org/systemtap/) ([tracing](tracing.md))| N/A |

## Required

| Dependency | Releases | Version used | Minimum required | Runtime |
| --- | --- | --- | --- | --- |
| [Boost](../depends/packages/boost.mk) | [link](https://www.boost.org/users/download/) | 1.81.0 | [1.73.0](https://github.com/bitcoin/bitcoin/pull/29066) | No |
| [libevent](../depends/packages/libevent.mk) | [link](https://github.com/libevent/libevent/releases) | [2.1.12-stable](https://github.com/bitcoin/bitcoin/pull/21991) | [2.1.8](https://github.com/bitcoin/bitcoin/pull/24681) | No |
| [dash-pkc](../depends/packages/dashpkc.mk) (see [below](#dash-pkc)) | [link](https://github.com/dashpay/base-sdk/releases) | 0.5.0-beta | 0.5.0-beta | No |
| glibc | [link](https://www.gnu.org/software/libc/) | N/A | [2.31](https://github.com/bitcoin/bitcoin/pull/29987) | Yes |
| Linux Kernel | [link](https://www.kernel.org/) | N/A | [3.17.0](https://github.com/bitcoin/bitcoin/pull/27699) | Yes |

### dash-pkc
No system packages [dash-pkc](../depends/packages/dashpkc.mk), so builds that otherwise do without depends must build it
there:

```sh
make -C depends NO_BOOST=1 NO_LIBEVENT=1 NO_QT=1 NO_WALLET=1 NO_ZMQ=1 NO_ZSTD=1 NO_USDT=1
export PKG_CONFIG_PATH="$PWD/depends/<host-platform-triplet>/lib/pkgconfig"
```

Depends provides Rust and Bazel, but LLVM must be installed. On FreeBSD, use `gmake` and
[install Bazel](build-freebsd.md#bazel) as well, as Bazel publishes no binaries for it.

| Build tool | Releases | Version used | Minimum required |
| --- | --- | --- | --- |
| [Rust](../depends/packages/native_rust.mk) | [link](https://forge.rust-lang.org/infra/other-installation-methods.html#standalone-installers) | 1.98.1 | 1.89 |
| [Bazel](../depends/packages/native_bazel.mk) | [link](https://github.com/bazelbuild/bazel/releases) | 9.1.0 | 9.1.0 |
| [LLVM](https://llvm.org) (`llvm-ar`, and `llvm-dlltool` for Windows) | [link](https://github.com/llvm/llvm-project/releases) | 19 | |

## Optional

| Dependency | Releases | Version used | Minimum required | Runtime |
| --- | --- | --- | --- | --- |
| [zstd](../depends/packages/zstd.mk) (block file compression) | [link](https://github.com/facebook/zstd/releases) | 1.5.7 | 1.4.0 | No |

### GUI
| Dependency | Releases | Version used | Minimum required | Runtime |
| --- | --- | --- | --- | --- |
| [Fontconfig](../depends/packages/fontconfig.mk) | [link](https://www.freedesktop.org/wiki/Software/fontconfig/) | [2.12.6](https://github.com/bitcoin/bitcoin/pull/23495) | 2.6 | Yes |
| [FreeType](../depends/packages/freetype.mk) | [link](https://freetype.org) | [2.11.0](https://github.com/bitcoin/bitcoin/commit/01544dd78ccc0b0474571da854e27adef97137fb) | 2.3.0 | Yes |
| [qrencode](../depends/packages/qrencode.mk) | [link](https://fukuchi.org/works/qrencode/) | [4.1.1](https://github.com/bitcoin/bitcoin/pull/27312) | | No |
| [Qt](../depends/packages/qt.mk) | [link](https://download.qt.io/official_releases/qt/) | [5.15.18](https://github.com/dashpay/dash/pull/6949) | 5.15 | No |

### Dash Platform GUI (`-DENABLE_PLATFORM_GUI=ON`, depends `PLATFORM_GUI=1` only)
`-DENABLE_PLATFORM_GUI=ON` is an opt-in developer build. Official release binaries are built without it (Guix refuses
`PLATFORM_GUI`), and CI builds and tests it on x86_64 Linux only. It uses the same Rust as [dash-pkc](#dash-pkc).
protoc is a pinned prebuilt binary verified by SHA256, except on FreeBSD, which builds it from source.

| Dependency | Releases | Version used | Minimum required | Runtime |
| --- | --- | --- | --- | --- |
| [protoc](../depends/packages/native_protobuf.mk) (build tool) | [link](https://github.com/protocolbuffers/protobuf/releases) | 32.0 | 25.0 | No |
| [dash-sdk-cxx](../depends/packages/platform_cxx.mk) (Dash Platform SDK C++ binding) | [link](https://github.com/dashpay/platform) | commit [fb463c2...](https://github.com/dashpay/platform/tree/fb463c282ea09adf93dd5d256fc9471969f7a46f) | | No |

### Notifications
| Dependency | Releases | Version used | Minimum required | Runtime |
| --- | --- | --- | --- | --- |
| [ZeroMQ](../depends/packages/zeromq.mk) | [link](https://github.com/zeromq/libzmq/releases) | 4.3.5 | 4.0.0 | No |

### Wallet
| Dependency | Releases | Version used | Minimum required | Runtime |
| --- | --- | --- | --- | --- |
| [Berkeley DB](../depends/packages/bdb.mk) (legacy wallet) | [link](https://www.oracle.com/technetwork/database/database-technologies/berkeleydb/downloads/index.html) | 4.8.30 | 4.8.x | No |
| [SQLite](../depends/packages/sqlite.mk) | [link](https://sqlite.org) | [3.38.5](https://github.com/bitcoin/bitcoin/pull/25378) | [3.7.17](https://github.com/bitcoin/bitcoin/pull/19077) | No |
