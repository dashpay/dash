# Copyright (c) 2023-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

include(GNUInstallDirs)
include(AddWindowsResources)

configure_file(${PROJECT_SOURCE_DIR}/cmake/bitcoin-config.h.in config/bitcoin-config.h USE_SOURCE_PERMISSIONS @ONLY)
include_directories(${CMAKE_CURRENT_BINARY_DIR} ${CMAKE_CURRENT_SOURCE_DIR})
include_directories(SYSTEM ${CMAKE_CURRENT_SOURCE_DIR}/immer)

# TODO: After the transition from Autotools to CMake, the obj/ subdirectory
#       could be dropped as its only purpose was to separate a generated header
#       from source files.
add_custom_target(generate_build_info
  BYPRODUCTS ${PROJECT_BINARY_DIR}/src/obj/build.h
  COMMAND ${CMAKE_COMMAND} -E make_directory ${PROJECT_BINARY_DIR}/src/obj
  COMMAND ${CMAKE_COMMAND} -DBUILD_INFO_HEADER_PATH=${PROJECT_BINARY_DIR}/src/obj/build.h -DSOURCE_DIR=${PROJECT_SOURCE_DIR} -P ${PROJECT_SOURCE_DIR}/cmake/script/GenerateBuildInfo.cmake
  COMMENT "Generating obj/build.h"
  VERBATIM
)
add_library(bitcoin_clientversion OBJECT EXCLUDE_FROM_ALL
  clientversion.cpp
)
target_compile_definitions(bitcoin_clientversion
  PRIVATE
    HAVE_BUILD_INFO
)
target_link_libraries(bitcoin_clientversion
  PRIVATE
    core_interface
)
add_dependencies(bitcoin_clientversion generate_build_info)

add_subdirectory(crypto)
add_subdirectory(univalue)
if (ENABLE_IPC AND NOT WITH_EXTERNAL_LIBMULTIPROCESS)
  include(../cmake/libmultiprocess.cmake)
  add_libmultiprocess(ipc/libmultiprocess)
endif()
add_subdirectory(util)
if(ENABLE_IPC)
  add_subdirectory(ipc)
endif()

#=============================
# secp256k1 subtree
#=============================
message("")
message("Configuring secp256k1 subtree...")
set(SECP256K1_DISABLE_SHARED ON CACHE BOOL "" FORCE)
# The ECDH module is required by the wallet's Platform key provider
# (DashPay contact request encryption, wallet/platformkeys.cpp).
set(SECP256K1_ENABLE_MODULE_ECDH ON CACHE BOOL "" FORCE)
set(SECP256K1_ENABLE_MODULE_RECOVERY ON CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_BENCHMARK OFF CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_TESTS ${BUILD_TESTS} CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_EXHAUSTIVE_TESTS ${BUILD_TESTS} CACHE BOOL "" FORCE)
if(NOT BUILD_TESTS)
  # Always skip the ctime tests, if we are building no other tests.
  # Otherwise, they are built if Valgrind is available. See SECP256K1_VALGRIND.
  set(SECP256K1_BUILD_CTIME_TESTS ${BUILD_TESTS} CACHE BOOL "" FORCE)
endif()
set(SECP256K1_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
# We want to build libsecp256k1 with the most tested RelWithDebInfo configuration.
enable_language(C)
foreach(config IN LISTS CMAKE_BUILD_TYPE CMAKE_CONFIGURATION_TYPES)
  if(config STREQUAL "")
    continue()
  endif()
  string(TOUPPER "${config}" config)
  set(CMAKE_C_FLAGS_${config} "${CMAKE_C_FLAGS_RELWITHDEBINFO}")
endforeach()
# If the CFLAGS environment variable is defined during building depends
# and configuring this build system, its content might be duplicated.
if(DEFINED ENV{CFLAGS})
  deduplicate_flags(CMAKE_C_FLAGS)
endif()
set(CMAKE_EXPORT_COMPILE_COMMANDS OFF)
add_subdirectory(secp256k1)
set_target_properties(secp256k1 PROPERTIES
  EXCLUDE_FROM_ALL TRUE
)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Stable, backwards-compatible consensus functionality.
set(consensus_sources
  arith_uint256.cpp
  bls/bls.cpp
  bls/legacy.cpp
  consensus/blocksize.cpp
  consensus/merkle.cpp
  consensus/tx_check.cpp
  hash.cpp
  primitives/block.cpp
  primitives/transaction.cpp
  pubkey.cpp
  script/bitcoinconsensus.cpp
  script/interpreter.cpp
  script/script.cpp
  script/script_error.cpp
  uint256.cpp
  util/strencodings.cpp
  util/string.cpp
)
# Internal-only; the installable library below is the public dashconsensus.
add_library(bitcoin_consensus STATIC EXCLUDE_FROM_ALL ${consensus_sources})
target_link_libraries(bitcoin_consensus
  PRIVATE
    core_interface
    bitcoin_crypto
    blst
    bls24
    secp256k1
    $<TARGET_NAME_IF_EXISTS:Boost::headers>
)

# Dash still ships the public consensus library that upstream dropped in
# bitcoin#29648, so build and install it here too. It gets its own compilation
# of the consensus and crypto sources because the public library is built
# without the optimised SHA-256 backends. This has to stay below add_subdirectory(crypto), which is
# what sets crypto_base_sources and crypto_sph_sources in this scope.
if(BUILD_CONSENSUS_LIB)
  add_library(dashconsensus SHARED
    ${consensus_sources}
    ${crypto_base_sources}
    ${crypto_sph_sources}
    support/lockedpool.cpp
  )
  target_compile_definitions(dashconsensus
    PRIVATE
      BUILD_BITCOIN_INTERNAL
      DISABLE_OPTIMIZED_SHA256
      SPH_SMALL_FOOTPRINT_CUBEHASH=1
      SPH_SMALL_FOOTPRINT_JH=1
  )
  target_link_libraries(dashconsensus
    PRIVATE
      core_interface
      blst
      bls24
      secp256k1
  )
  # Releases built with Autotools installed libdashconsensus.so.0.0.0 with an
  # .so.0 soname (libtool's 0:0:0). Keep that, otherwise consumers linked
  # against an earlier release cannot resolve DT_NEEDED against this one.
  set_target_properties(dashconsensus PROPERTIES VERSION 0.0.0 SOVERSION 0)
  if(MINGW)
    # libtool includes the ABI version in the DLL name, but not its import library.
    set_target_properties(dashconsensus PROPERTIES RUNTIME_OUTPUT_NAME dashconsensus-0)
  endif()
  if(APPLE)
    # libtool derives the Mach-O versions as (current - age + 1), so 0:0:0
    # yields 1.0.0 where CMake would otherwise take them from the properties
    # above and emit 0.0.0. dyld refuses a library whose compatibility version
    # is below the one recorded in the consumer, so set them explicitly.
    set_target_properties(dashconsensus PROPERTIES
      MACHO_COMPATIBILITY_VERSION 1.0.0
      MACHO_CURRENT_VERSION 1.0.0
      MACOSX_RPATH OFF
      INSTALL_NAME_DIR "${CMAKE_INSTALL_FULL_LIBDIR}"
    )
  endif()
  install(TARGETS dashconsensus
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
  )
  # Automake's include_HEADERS strips the directory, installing the header
  # flat as <includedir>/bitcoinconsensus.h, which is the layout the
  # pkg-config file's "Cflags: -I${includedir}" expects. Match it.
  install(FILES script/bitcoinconsensus.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
  )
  set(prefix ${CMAKE_INSTALL_PREFIX})
  set(exec_prefix "\${prefix}")
  if(IS_ABSOLUTE "${CMAKE_INSTALL_LIBDIR}")
    set(libdir "${CMAKE_INSTALL_LIBDIR}")
  else()
    set(libdir "\${exec_prefix}/${CMAKE_INSTALL_LIBDIR}")
  endif()
  if(IS_ABSOLUTE "${CMAKE_INSTALL_INCLUDEDIR}")
    set(includedir "${CMAKE_INSTALL_INCLUDEDIR}")
  else()
    set(includedir "\${prefix}/${CMAKE_INSTALL_INCLUDEDIR}")
  endif()
  configure_file(${PROJECT_SOURCE_DIR}/libdashconsensus.pc.in
    ${PROJECT_BINARY_DIR}/libdashconsensus.pc USE_SOURCE_PERMISSIONS @ONLY
  )
  install(FILES ${PROJECT_BINARY_DIR}/libdashconsensus.pc
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig
  )
endif()

if(WITH_ZMQ)
  add_subdirectory(zmq)
endif()

# Home for common functionality shared by different executables and libraries.
# Similar to `bitcoin_util` library, but higher-level.
add_library(bitcoin_common STATIC EXCLUDE_FROM_ALL
  addresstype.cpp
  base58.cpp
  bech32.cpp
  chainparams.cpp
  chainparamsbase.cpp
  coins.cpp
  common/args.cpp
  common/bloom.cpp
  common/config.cpp
  common/init.cpp
  common/interfaces.cpp
  common/netif.cpp
  common/pcp.cpp
  common/run_command.cpp
  common/settings.cpp
  common/system.cpp
  common/url.cpp
  compressor.cpp
  core_read.cpp
  core_write.cpp
  deploymentinfo.cpp
  evo/core_write.cpp
  evo/netinfo.cpp
  evo/providertx_util.cpp
  external_signer.cpp
  governance/common.cpp
  init/common.cpp
  kernel/chainparams.cpp
  key.cpp
  key_io.cpp
  llmq/core_write.cpp
  merkleblock.cpp
  mldsa/mldsa65.cpp
  net_permissions.cpp
  net_types.cpp
  netaddress.cpp
  netbase.cpp
  outputtype.cpp
  policy/feerate.cpp
  policy/policy.cpp
  pqmn/bls24key.cpp
  pqmn/keys.cpp
  pqmn/signing.cpp
  protocol.cpp
  psbt.cpp
  rpc/external_signer.cpp
  rpc/rawtransaction_util.cpp
  rpc/request.cpp
  rpc/util.cpp
  saltedhasher.cpp
  scheduler.cpp
  script/descriptor.cpp
  script/miniscript.cpp
  script/sign.cpp
  script/signingprovider.cpp
  script/solver.cpp
  slhdsa/slhdsa128s.cpp
  warnings.cpp
)
target_link_libraries(bitcoin_common
  PRIVATE
    core_interface
    bitcoin_consensus
    bitcoin_util
    univalue
    blst
    bls24
    mldsa65
    secp256k1
    slhdsa
    $<TARGET_NAME_IF_EXISTS:Boost::headers>
    $<TARGET_NAME_IF_EXISTS:USDT::headers>
    $<$<PLATFORM_ID:Windows>:ws2_32>
)


set(installable_targets)
if(ENABLE_WALLET)
  add_subdirectory(wallet)

  if(BUILD_WALLET_TOOL)
    add_executable(bitcoin-wallet
      bitcoin-wallet.cpp
      init/bitcoin-wallet.cpp
      wallet/wallettool.cpp
    )
    add_windows_resources(bitcoin-wallet dash-wallet-res.rc)
    target_link_libraries(bitcoin-wallet
      core_interface
      bitcoin_wallet
      bitcoin_common
      bitcoin_util
      univalue
      blst
      Boost::headers
    )
    set_target_properties(bitcoin-wallet PROPERTIES OUTPUT_NAME dash-wallet)
    list(APPEND installable_targets bitcoin-wallet)
  endif()
endif()


# P2P and RPC server functionality used by `bitcoind` and `bitcoin-qt` executables.
add_library(bitcoin_node STATIC EXCLUDE_FROM_ALL
  active/context.cpp
  active/dkgsession.cpp
  active/dkgsessionhandler.cpp
  active/masternode.cpp
  addrdb.cpp
  addrman.cpp
  banman.cpp
  batchedlogger.cpp
  bip324.cpp
  blockencodings.cpp
  blockfilter.cpp
  chainlock/chainlock.cpp
  chainlock/clsig.cpp
  chainlock/handler.cpp
  chainlock/signing.cpp
  coinjoin/coinjoin.cpp
  coinjoin/server.cpp
  chain.cpp
  consensus/tx_verify.cpp
  dbwrapper.cpp
  deploymentstatus.cpp
  dsnotificationinterface.cpp
  evo/assetlocktx.cpp
  evo/cbtx.cpp
  evo/creditpool.cpp
  evo/deterministicmns.cpp
  evo/dmnstate.cpp
  evo/evochainstate.cpp
  evo/evodb.cpp
  evo/mnauth.cpp
  evo/mnhftx.cpp
  evo/providertx.cpp
  evo/providertx_service.cpp
  evo/simplifiedmns.cpp
  evo/smldiff.cpp
  evo/snapshot.cpp
  evo/snapshot_chain.cpp
  evo/specialtx.cpp
  evo/specialtx_filter.cpp
  evo/specialtxman.cpp
  flatfile.cpp
  governance/collateral.cpp
  governance/governance.cpp
  governance/net_governance.cpp
  governance/object.cpp
  governance/signing.cpp
  governance/superblock.cpp
  governance/vote.cpp
  governance/votedb.cpp
  gsl/assert.cpp
  httprpc.cpp
  httpserver.cpp
  i2p.cpp
  index/addressindex.cpp
  index/addressindex_util.cpp
  index/base.cpp
  index/blockfilterindex.cpp
  index/coinstatsindex.cpp
  index/govcollateralindex.cpp
  index/spentindex.cpp
  index/timestampindex.cpp
  index/txindex.cpp
  init.cpp
  kernel/chain.cpp
  kernel/checks.cpp
  kernel/coinstats.cpp
  kernel/context.cpp
  kernel/cs_main.cpp
  kernel/disconnected_transactions.cpp
  kernel/mempool_removal_reason.cpp
  instantsend/db.cpp
  instantsend/instantsend.cpp
  instantsend/lock.cpp
  instantsend/net_instantsend.cpp
  instantsend/signing.cpp
  llmq/blockprocessor.cpp
  llmq/commitment.cpp
  llmq/context.cpp
  llmq/debug.cpp
  llmq/dkgsession.cpp
  llmq/dkgsessionhandler.cpp
  llmq/dkgsessionmgr.cpp
  llmq/ehf_signals.cpp
  llmq/net_dkg.cpp
  llmq/net_quorum.cpp
  llmq/net_signing.cpp
  llmq/observer.cpp
  llmq/options_args.cpp
  llmq/quorumproofs.cpp
  llmq/quorums.cpp
  llmq/quorumsman.cpp
  llmq/signhash.cpp
  llmq/signing.cpp
  llmq/signing_shares.cpp
  llmq/snapshot.cpp
  llmq/utils.cpp
  mapport.cpp
  masternode/meta.cpp
  masternode/payments.cpp
  masternode/sync.cpp
  masternode/utils.cpp
  net.cpp
  netfulfilledman.cpp
  net_processing.cpp
  netgroup.cpp
  node/abort.cpp
  node/blockmanager_args.cpp
  node/blockstorage.cpp
  node/caches.cpp
  node/chainstate.cpp
  node/chainstatemanager_args.cpp
  node/coin.cpp
  node/coins_view_args.cpp
  node/connection_types.cpp
  node/context.cpp
  node/database_args.cpp
  node/eviction.cpp
  node/interface_ui.cpp
  node/interfaces.cpp
  node/kernel_notifications.cpp
  node/mempool_args.cpp
  node/mempool_persist.cpp
  node/mempool_persist_args.cpp
  node/miner.cpp
  node/minisketchwrapper.cpp
  node/peerman_args.cpp
  node/psbt.cpp
  node/sync_manager.cpp
  node/timeoffsets.cpp
  node/transaction.cpp
  node/txreconciliation.cpp
  node/utxo_snapshot.cpp
  node/validation_cache_args.cpp
  noui.cpp
  policy/fees.cpp
  policy/fees_args.cpp
  policy/packages.cpp
  policy/settings.cpp
  pow.cpp
  rest.cpp
  rpc/blockchain.cpp
  rpc/coinjoin.cpp
  rpc/evo.cpp
  rpc/fees.cpp
  rpc/governance.cpp
  rpc/json_help.cpp
  rpc/masternode.cpp
  rpc/mempool.cpp
  rpc/mining.cpp
  rpc/net.cpp
  rpc/node.cpp
  rpc/output_script.cpp
  rpc/quorums.cpp
  rpc/rawtransaction.cpp
  rpc/server.cpp
  rpc/server_util.cpp
  rpc/signmessage.cpp
  rpc/txoutproof.cpp
  script/sigcache.cpp
  spork.cpp
  stats/client.cpp
  stats/rawsender.cpp
  torcontrol.cpp
  txdb.cpp
  txmempool.cpp
  txorphanage.cpp
  txrequest.cpp
  validation.cpp
  validationinterface.cpp
  versionbits.cpp
  $<$<TARGET_EXISTS:bitcoin_wallet>:wallet/init.cpp>
  $<$<NOT:$<TARGET_EXISTS:bitcoin_wallet>>:dummywallet.cpp>
)
target_link_libraries(bitcoin_node
  PRIVATE
    core_interface
    bitcoin_common
    bitcoin_util
    $<TARGET_NAME_IF_EXISTS:bitcoin_zmq>
    blst
    leveldb
    minisketch
    univalue
    $<TARGET_NAME_IF_EXISTS:Boost::headers>
    $<TARGET_NAME_IF_EXISTS:libevent::core>
    $<TARGET_NAME_IF_EXISTS:libevent::extra>
    $<TARGET_NAME_IF_EXISTS:libevent::pthreads>
    $<TARGET_NAME_IF_EXISTS:USDT::headers>
)


# Bitcoin Core bitcoind.
if(BUILD_DAEMON)
  add_executable(bitcoind
    bitcoind.cpp
    init/bitcoind.cpp
  )
  add_windows_resources(bitcoind dashd-res.rc)
  target_link_libraries(bitcoind
    core_interface
    bitcoin_node
    blst
    $<TARGET_NAME_IF_EXISTS:bitcoin_wallet>
  )
  set_target_properties(bitcoind PROPERTIES OUTPUT_NAME dashd)
  list(APPEND installable_targets bitcoind)
endif()
if(ENABLE_IPC)
  add_executable(bitcoin-node
    bitcoind.cpp
    init/bitcoin-node.cpp
  )
  target_link_libraries(bitcoin-node
    core_interface
    bitcoin_node
    bitcoin_ipc
    blst
    $<TARGET_NAME_IF_EXISTS:bitcoin_wallet>
  )
  set_target_properties(bitcoin-node PROPERTIES OUTPUT_NAME dash-node)
  list(APPEND installable_targets bitcoin-node)

  if(BUILD_TESTS)
    # bitcoin_ipc_test library target is defined here in src/CMakeLists.txt
    # instead of src/test/CMakeLists.txt so capnp files in src/test/ are able to
    # reference capnp files in src/ipc/capnp/ by relative path. The Cap'n Proto
    # compiler only allows importing by relative path when the importing and
    # imported files are underneath the same compilation source prefix, so the
    # source prefix must be src/, not src/test/
    add_library(bitcoin_ipc_test STATIC EXCLUDE_FROM_ALL
      test/ipc_test.cpp
    )
    target_capnp_sources(bitcoin_ipc_test ${PROJECT_SOURCE_DIR}
      test/ipc_test.capnp
    )
    add_dependencies(bitcoin_ipc_test bitcoin_ipc_headers)
  endif()
endif()


add_library(bitcoin_cli STATIC EXCLUDE_FROM_ALL
  compat/stdin.cpp
  rpc/client.cpp
)
target_link_libraries(bitcoin_cli
  PUBLIC
    core_interface
    univalue
)


# Bitcoin Core RPC client
if(BUILD_CLI)
  add_executable(bitcoin-cli bitcoin-cli.cpp)
  add_windows_resources(bitcoin-cli dash-cli-res.rc)
  target_link_libraries(bitcoin-cli
    core_interface
    bitcoin_cli
    bitcoin_common
    bitcoin_util
    libevent::core
    libevent::extra
  )
  set_target_properties(bitcoin-cli PROPERTIES OUTPUT_NAME dash-cli)
  list(APPEND installable_targets bitcoin-cli)
endif()


if(BUILD_TX)
  add_executable(bitcoin-tx bitcoin-tx.cpp)
  add_windows_resources(bitcoin-tx dash-tx-res.rc)
  target_link_libraries(bitcoin-tx
    core_interface
    bitcoin_common
    bitcoin_util
    univalue
  )
  set_target_properties(bitcoin-tx PROPERTIES OUTPUT_NAME dash-tx)
  list(APPEND installable_targets bitcoin-tx)
endif()


if(BUILD_UTIL)
  add_executable(bitcoin-util bitcoin-util.cpp)
  add_windows_resources(bitcoin-util bitcoin-util-res.rc)
  target_link_libraries(bitcoin-util
    core_interface
    bitcoin_common
    bitcoin_util
  )
  set_target_properties(bitcoin-util PROPERTIES OUTPUT_NAME dash-util)
  list(APPEND installable_targets bitcoin-util)
endif()


if(BUILD_GUI)
  add_subdirectory(qt)
endif()


if(BUILD_UTIL_CHAINSTATE)
  add_subdirectory(kernel)
  add_executable(bitcoin-chainstate
    bitcoin-chainstate.cpp
  )
  # TODO: The `SKIP_BUILD_RPATH` property setting can be deleted
  #       in the future after reordering Guix script commands to
  #       perform binary checks after the installation step.
  # Relevant discussions:
  # - https://github.com/hebasto/bitcoin/pull/236#issuecomment-2183120953
  # - https://github.com/bitcoin/bitcoin/pull/30312#issuecomment-2191235833
  set_target_properties(bitcoin-chainstate PROPERTIES
    SKIP_BUILD_RPATH OFF
  )
  target_link_libraries(bitcoin-chainstate
    PRIVATE
      core_interface
      bitcoinkernel
  )
  set_target_properties(bitcoin-chainstate PROPERTIES OUTPUT_NAME dash-chainstate)
  list(APPEND installable_targets bitcoin-chainstate)
endif()


add_subdirectory(test/util)
if(BUILD_BENCH)
  add_subdirectory(bench)
endif()

if(BUILD_TESTS)
  add_subdirectory(test)
endif()

if(BUILD_FUZZ_BINARY)
  add_subdirectory(test/fuzz)
endif()

# Every program that checks masternode registrations contains the BLS24-509
# library, and with it RELIC and the RFC 4634 SHA-2 code, whose notices have
# to come with it.
install(FILES
    bls24/COPYING
    bls24/LICENSES.md
  DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/bls24
)
install(FILES
    bls24/relic/COPYRIGHT
    bls24/relic/LICENSE.Apache-2.0
  DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/bls24/relic
)


install(TARGETS ${installable_targets}
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)
unset(installable_targets)

# Programs that verify or make ML-DSA signatures contain mldsa-native, whose
# licence asks for its notice in every copy.
install(FILES ${PROJECT_SOURCE_DIR}/src/mldsa-native/LICENSE
  DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/mldsa-native
)

# Programs that verify or make SLH-DSA signatures contain slhdsa-c, whose
# licence asks for its notice in every copy. NOTICE names a copyright holder
# that some of its files have and its LICENSE does not.
install(FILES ${PROJECT_SOURCE_DIR}/src/slhdsa-c/LICENSE ${PROJECT_SOURCE_DIR}/src/slhdsa/NOTICE
  DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/slhdsa-c
)

if(INSTALL_MAN)
  # TODO: these stubs are no longer needed. man pages should be generated at install time.
  install(DIRECTORY ../doc/man/
    DESTINATION ${CMAKE_INSTALL_MANDIR}/man1
    FILES_MATCHING PATTERN *.1
  )
endif()
