packages:=backtrace

boost_packages = boost

libevent_packages = libevent

qrencode_linux_packages = qrencode
qrencode_darwin_packages = qrencode
qrencode_mingw32_packages = qrencode

qt_linux_packages:=qt expat libxcb xcb_proto libXau xproto freetype fontconfig libxkbcommon libxcb_util libxcb_util_render libxcb_util_keysyms libxcb_util_image libxcb_util_wm
qt_freebsd_packages:=$(qt_linux_packages)
qt_darwin_packages=qt
qt_mingw32_packages=qt

bdb_packages=bdb
sqlite_packages=sqlite

zmq_packages=zeromq

zstd_packages=zstd

multiprocess_packages = capnp
multiprocess_native_packages = native_libmultiprocess native_capnp

rust_packages = rust_stdlib
rust_native_packages = native_rust

dashpkc_packages = dashpkc
ifneq ($(build_os),freebsd)
dashpkc_native_packages = native_bazel
endif

platform_packages = platform_cxx
platform_native_packages = native_protobuf

usdt_linux_packages=systemtap
