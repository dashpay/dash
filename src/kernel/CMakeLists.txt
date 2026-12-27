# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

# The kernel supplies its own globals and helpers instead of pulling in the full node and RPC layers.
add_library(bitcoinkernel STATIC EXCLUDE_FROM_ALL
  bitcoinkernel.cpp
  ../addresstype.cpp
  ../arith_uint256.cpp
  ../base58.cpp
  ../batchedlogger.cpp
  ../bech32.cpp
  ../bls/bls.cpp
  ../bls/bls24.cpp
  ../bls/bls_worker.cpp
  ../bls/legacy.cpp
  ../chain.cpp
  ../chainlock/chainlock.cpp
  ../chainlock/clsig.cpp
  ../coins.cpp
  ../common/bloom.cpp
  ../compressor.cpp
  ../consensus/blocksize.cpp
  ../consensus/merkle.cpp
  ../consensus/tx_check.cpp
  ../consensus/tx_verify.cpp
  ../core_read.cpp
  ../dbwrapper.cpp
  ../deploymentinfo.cpp
  ../deploymentstatus.cpp
  ../evo/assetlocktx.cpp
  ../evo/cbtx.cpp
  ../evo/creditpool.cpp
  ../evo/deterministicmns.cpp
  ../evo/dmnstate.cpp
  ../evo/evochainstate.cpp
  ../evo/evodb.cpp
  ../evo/mnhftx.cpp
  ../evo/netinfo.cpp
  ../evo/providertx.cpp
  ../evo/providertx_util.cpp
  ../evo/simplifiedmns.cpp
  ../evo/smldiff.cpp
  ../evo/snapshot.cpp
  ../evo/snapshot_chain.cpp
  ../evo/specialtx.cpp
  ../evo/specialtxman.cpp
  ../flatfile.cpp
  ../gsl/assert.cpp
  ../hash.cpp
  ../index/addressindex_util.cpp
  ../instantsend/db.cpp
  ../instantsend/instantsend.cpp
  ../instantsend/lock.cpp
  ../mldsa/mldsa65.cpp
  chain.cpp
  chainparams.cpp
  checks.cpp
  coinstats.cpp
  context.cpp
  cs_main.cpp
  disconnected_transactions.cpp
  mempool_removal_reason.cpp
  ../key.cpp
  ../llmq/blockprocessor.cpp
  ../llmq/commitment.cpp
  ../llmq/context.cpp
  ../llmq/dkgsessionmgr.cpp
  ../llmq/quorums.cpp
  ../llmq/quorumsman.cpp
  ../llmq/signhash.cpp
  ../llmq/signing.cpp
  ../llmq/snapshot.cpp
  ../llmq/utils.cpp
  ../logging.cpp
  ../masternode/meta.cpp
  ../masternode/payments.cpp
  ../merkleblock.cpp
  ../messagesigner_verify.cpp
  ../netaddress.cpp
  ../node/blockstorage.cpp
  ../node/chainstate.cpp
  ../node/utxo_snapshot.cpp
  ../policy/feerate.cpp
  ../policy/packages.cpp
  ../policy/policy.cpp
  ../policy/settings.cpp
  ../pow.cpp
  ../primitives/block.cpp
  ../primitives/transaction.cpp
  ../protocol.cpp
  ../pubkey.cpp
  ../random.cpp
  ../randomenv.cpp
  ../saltedhasher.cpp
  ../script/interpreter.cpp
  ../script/script.cpp
  ../script/script_error.cpp
  ../script/sigcache.cpp
  ../script/solver.cpp
  ../slhdsa/slhdsa128s.cpp
  ../streams.cpp
  ../support/cleanse.cpp
  ../support/lockedpool.cpp
  ../sync.cpp
  ../txdb.cpp
  ../txmempool.cpp
  ../uint256.cpp
  ../util/chaintype.cpp
  ../util/check.cpp
  ../util/exception.cpp
  ../util/feefrac.cpp
  ../util/fs.cpp
  ../util/fs_helpers.cpp
  ../util/hasher.cpp
  ../util/moneystr.cpp
  ../util/ranges_set.cpp
  ../util/serfloat.cpp
  ../util/signalinterrupt.cpp
  ../util/strencodings.cpp
  ../util/string.cpp
  ../util/syserror.cpp
  ../util/thread.cpp
  ../util/threadnames.cpp
  ../util/time.cpp
  ../util/tokenpipe.cpp
  ../util/zstd.cpp
  ../validation.cpp
  ../validationinterface.cpp
  ../versionbits.cpp
  ../warnings.cpp
  $<TARGET_OBJECTS:bitcoin_clientversion>
)
target_compile_definitions(bitcoinkernel PRIVATE BUILD_BITCOIN_INTERNAL)
target_link_libraries(bitcoinkernel
  PRIVATE
    core_interface
    bitcoin_crypto
    $<TARGET_NAME_IF_EXISTS:USDT::headers>
    $<$<PLATFORM_ID:Windows>:ws2_32>
    $<$<PLATFORM_ID:Windows>:bcrypt>
  PUBLIC
    $<TARGET_NAME_IF_EXISTS:PkgConfig::libzstd>
    Boost::headers
    blst
    bls24
    leveldb
    mldsa65
    secp256k1
    slhdsa
)

# Install all static libraries the bitcoinkernel depends on. This is not
# conditional on BUILD_SHARED_LIBS, because the bitcoinkernel is always static.

# Recursively get all the static libraries a target depends on and put them in libs_out
function(get_target_static_link_libs target libs_out)
  get_target_property(linked_libraries ${target} LINK_LIBRARIES)
  foreach(dep ${linked_libraries})
    if(TARGET ${dep})
      get_target_property(dep_type ${dep} TYPE)
      if(dep_type STREQUAL "STATIC_LIBRARY")
        list(APPEND ${libs_out} ${dep})
        get_target_static_link_libs(${dep} ${libs_out})
      endif()
    endif()
  endforeach()
  set(${libs_out} ${${libs_out}} PARENT_SCOPE)
endfunction()

set(all_kernel_static_link_libs "")
get_target_static_link_libs(bitcoinkernel all_kernel_static_link_libs)

# LIBS_PRIVATE is substituted in the pkg-config file.
set(LIBS_PRIVATE "")
foreach(lib ${all_kernel_static_link_libs})
  install(TARGETS ${lib} ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
  string(APPEND LIBS_PRIVATE " -l${lib}")
endforeach()

string(STRIP "${LIBS_PRIVATE}" LIBS_PRIVATE)

# REQUIRES_PRIVATE is substituted in the pkg-config file.
set(REQUIRES_PRIVATE "")
if(WITH_ZSTD)
  set(REQUIRES_PRIVATE "libzstd")
endif()

configure_file(${PROJECT_SOURCE_DIR}/libbitcoinkernel.pc.in ${PROJECT_BINARY_DIR}/libbitcoinkernel.pc @ONLY)
install(FILES ${PROJECT_BINARY_DIR}/libbitcoinkernel.pc DESTINATION "${CMAKE_INSTALL_LIBDIR}/pkgconfig")

include(GNUInstallDirs)
install(TARGETS bitcoinkernel
  RUNTIME
    DESTINATION ${CMAKE_INSTALL_BINDIR}
    COMPONENT Kernel
  LIBRARY
    DESTINATION ${CMAKE_INSTALL_LIBDIR}
    COMPONENT Kernel
  ARCHIVE
    DESTINATION ${CMAKE_INSTALL_LIBDIR}
    COMPONENT Kernel
)
