# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

# What a build of the library compiles and where its headers are. This file is
# the one list: the library's own CMakeLists.txt includes it, and so does a
# project that holds the library as a subtree and builds it with its own flags.
# The caller sets BLS24_SOURCE_DIR to the root of the library.

if(NOT DEFINED BLS24_SOURCE_DIR)
  message(FATAL_ERROR "Set BLS24_SOURCE_DIR to the root of the bls24 library before including sources.cmake")
endif()

# The C++ interface, and the secret-wiping helper it uses.
set(BLS24_CXX_SOURCES
  ${BLS24_SOURCE_DIR}/src/bls24.cpp
  ${BLS24_SOURCE_DIR}/src/cleanse.cpp
)
# The flat C interface on top of it.
set(BLS24_C_INTERFACE_SOURCES
  ${BLS24_SOURCE_DIR}/src/bls24_c.cpp
)
# Public headers are included as <bls24/...>.
set(BLS24_INCLUDE_DIR ${BLS24_SOURCE_DIR}/include)

# RELIC (relic/) for one curve, BLS24-509, on its portable C backend. Upstream
# configures the library with CMake options that end up in a generated
# relic_conf.h. Here that header is config/relic_conf.h, the same for every
# host, so the sources are listed and upstream's build is not used.
set(BLS24_RELIC_INCLUDE_DIRS
  ${BLS24_SOURCE_DIR}/config
  ${BLS24_SOURCE_DIR}/relic/include
  ${BLS24_SOURCE_DIR}/relic/include/low
)
set(BLS24_RELIC_PRIVATE_INCLUDE_DIRS
  ${BLS24_SOURCE_DIR}/relic/src/tmpl
)
set(BLS24_RELIC_SOURCES
  ${BLS24_SOURCE_DIR}/relic/src/relic_conf.c
  ${BLS24_SOURCE_DIR}/relic/src/relic_core.c
  ${BLS24_SOURCE_DIR}/relic/src/relic_err.c
  ${BLS24_SOURCE_DIR}/relic/src/relic_util.c
  ${BLS24_SOURCE_DIR}/relic/src/arch/relic_arch_none.c
  ${BLS24_SOURCE_DIR}/relic/src/rand/relic_rand_core.c
  ${BLS24_SOURCE_DIR}/relic/src/rand/relic_rand_call.c
  ${BLS24_SOURCE_DIR}/relic/src/bn/relic_bn_add.c
  ${BLS24_SOURCE_DIR}/relic/src/bn/relic_bn_cmp.c
  ${BLS24_SOURCE_DIR}/relic/src/bn/relic_bn_div.c
  ${BLS24_SOURCE_DIR}/relic/src/bn/relic_bn_factor.c
  ${BLS24_SOURCE_DIR}/relic/src/bn/relic_bn_gcd.c
  ${BLS24_SOURCE_DIR}/relic/src/bn/relic_bn_inv.c
  ${BLS24_SOURCE_DIR}/relic/src/bn/relic_bn_lag.c
  ${BLS24_SOURCE_DIR}/relic/src/bn/relic_bn_lcm.c
  ${BLS24_SOURCE_DIR}/relic/src/bn/relic_bn_mem.c
  ${BLS24_SOURCE_DIR}/relic/src/bn/relic_bn_mod.c
  ${BLS24_SOURCE_DIR}/relic/src/bn/relic_bn_mul.c
  ${BLS24_SOURCE_DIR}/relic/src/bn/relic_bn_mxp.c
  ${BLS24_SOURCE_DIR}/relic/src/bn/relic_bn_mxp_sim.c
  ${BLS24_SOURCE_DIR}/relic/src/bn/relic_bn_prime.c
  ${BLS24_SOURCE_DIR}/relic/src/bn/relic_bn_rec.c
  ${BLS24_SOURCE_DIR}/relic/src/bn/relic_bn_shift.c
  ${BLS24_SOURCE_DIR}/relic/src/bn/relic_bn_smb.c
  ${BLS24_SOURCE_DIR}/relic/src/bn/relic_bn_sqr.c
  ${BLS24_SOURCE_DIR}/relic/src/bn/relic_bn_srt.c
  ${BLS24_SOURCE_DIR}/relic/src/bn/relic_bn_util.c
  ${BLS24_SOURCE_DIR}/relic/src/dv/relic_dv_mem.c
  ${BLS24_SOURCE_DIR}/relic/src/dv/relic_dv_util.c
  ${BLS24_SOURCE_DIR}/relic/src/fp/relic_fp_add.c
  ${BLS24_SOURCE_DIR}/relic/src/fp/relic_fp_cmp.c
  ${BLS24_SOURCE_DIR}/relic/src/fp/relic_fp_crt.c
  ${BLS24_SOURCE_DIR}/relic/src/fp/relic_fp_div.c
  ${BLS24_SOURCE_DIR}/relic/src/fp/relic_fp_exp.c
  ${BLS24_SOURCE_DIR}/relic/src/fp/relic_fp_inv.c
  ${BLS24_SOURCE_DIR}/relic/src/fp/relic_fp_mul.c
  ${BLS24_SOURCE_DIR}/relic/src/fp/relic_fp_param.c
  ${BLS24_SOURCE_DIR}/relic/src/fp/relic_fp_prime.c
  ${BLS24_SOURCE_DIR}/relic/src/fp/relic_fp_rdc.c
  ${BLS24_SOURCE_DIR}/relic/src/fp/relic_fp_shift.c
  ${BLS24_SOURCE_DIR}/relic/src/fp/relic_fp_smb.c
  ${BLS24_SOURCE_DIR}/relic/src/fp/relic_fp_sqr.c
  ${BLS24_SOURCE_DIR}/relic/src/fp/relic_fp_srt.c
  ${BLS24_SOURCE_DIR}/relic/src/fp/relic_fp_util.c
  ${BLS24_SOURCE_DIR}/relic/src/fpx/relic_fp12.c
  ${BLS24_SOURCE_DIR}/relic/src/fpx/relic_fp16.c
  ${BLS24_SOURCE_DIR}/relic/src/fpx/relic_fp18.c
  ${BLS24_SOURCE_DIR}/relic/src/fpx/relic_fp2.c
  ${BLS24_SOURCE_DIR}/relic/src/fpx/relic_fp24.c
  ${BLS24_SOURCE_DIR}/relic/src/fpx/relic_fp2_srt.c
  ${BLS24_SOURCE_DIR}/relic/src/fpx/relic_fp3.c
  ${BLS24_SOURCE_DIR}/relic/src/fpx/relic_fp3_srt.c
  ${BLS24_SOURCE_DIR}/relic/src/fpx/relic_fp4.c
  ${BLS24_SOURCE_DIR}/relic/src/fpx/relic_fp48.c
  ${BLS24_SOURCE_DIR}/relic/src/fpx/relic_fp54.c
  ${BLS24_SOURCE_DIR}/relic/src/fpx/relic_fp6.c
  ${BLS24_SOURCE_DIR}/relic/src/fpx/relic_fp8.c
  ${BLS24_SOURCE_DIR}/relic/src/fpx/relic_fp9.c
  ${BLS24_SOURCE_DIR}/relic/src/fpx/relic_fp9_srt.c
  ${BLS24_SOURCE_DIR}/relic/src/fpx/relic_fpx_field.c
  ${BLS24_SOURCE_DIR}/relic/src/ep/relic_ep.c
  ${BLS24_SOURCE_DIR}/relic/src/ep/relic_ep_curve.c
  ${BLS24_SOURCE_DIR}/relic/src/ep/relic_ep_map.c
  ${BLS24_SOURCE_DIR}/relic/src/ep/relic_ep_mul.c
  ${BLS24_SOURCE_DIR}/relic/src/ep/relic_ep_mul_cof.c
  ${BLS24_SOURCE_DIR}/relic/src/ep/relic_ep_mul_fix.c
  ${BLS24_SOURCE_DIR}/relic/src/ep/relic_ep_mul_sim.c
  ${BLS24_SOURCE_DIR}/relic/src/ep/relic_ep_param.c
  ${BLS24_SOURCE_DIR}/relic/src/epx/relic_ep2.c
  ${BLS24_SOURCE_DIR}/relic/src/epx/relic_ep2_curve.c
  ${BLS24_SOURCE_DIR}/relic/src/epx/relic_ep2_map.c
  ${BLS24_SOURCE_DIR}/relic/src/epx/relic_ep2_mul.c
  ${BLS24_SOURCE_DIR}/relic/src/epx/relic_ep3.c
  ${BLS24_SOURCE_DIR}/relic/src/epx/relic_ep3_curve.c
  ${BLS24_SOURCE_DIR}/relic/src/epx/relic_ep3_mul.c
  ${BLS24_SOURCE_DIR}/relic/src/epx/relic_ep4.c
  ${BLS24_SOURCE_DIR}/relic/src/epx/relic_ep4_curve.c
  ${BLS24_SOURCE_DIR}/relic/src/epx/relic_ep4_mul.c
  ${BLS24_SOURCE_DIR}/relic/src/epx/relic_ep8.c
  ${BLS24_SOURCE_DIR}/relic/src/epx/relic_ep8_curve.c
  ${BLS24_SOURCE_DIR}/relic/src/epx/relic_ep8_mul.c
  ${BLS24_SOURCE_DIR}/relic/src/epx/relic_ep9.c
  ${BLS24_SOURCE_DIR}/relic/src/epx/relic_ep9_curve.c
  ${BLS24_SOURCE_DIR}/relic/src/epx/relic_ep9_mul.c
  ${BLS24_SOURCE_DIR}/relic/src/pp/relic_pp_exp_k1.c
  ${BLS24_SOURCE_DIR}/relic/src/pp/relic_pp_exp_k12.c
  ${BLS24_SOURCE_DIR}/relic/src/pp/relic_pp_exp_k16.c
  ${BLS24_SOURCE_DIR}/relic/src/pp/relic_pp_exp_k18.c
  ${BLS24_SOURCE_DIR}/relic/src/pp/relic_pp_exp_k2.c
  ${BLS24_SOURCE_DIR}/relic/src/pp/relic_pp_exp_k24.c
  ${BLS24_SOURCE_DIR}/relic/src/pp/relic_pp_exp_k3.c
  ${BLS24_SOURCE_DIR}/relic/src/pp/relic_pp_exp_k48.c
  ${BLS24_SOURCE_DIR}/relic/src/pp/relic_pp_exp_k54.c
  ${BLS24_SOURCE_DIR}/relic/src/pp/relic_pp_exp_k8.c
  ${BLS24_SOURCE_DIR}/relic/src/pp/relic_pp_map.c
  ${BLS24_SOURCE_DIR}/relic/src/pp/relic_pp_map_k1.c
  ${BLS24_SOURCE_DIR}/relic/src/pp/relic_pp_map_k12.c
  ${BLS24_SOURCE_DIR}/relic/src/pp/relic_pp_map_k16.c
  ${BLS24_SOURCE_DIR}/relic/src/pp/relic_pp_map_k18.c
  ${BLS24_SOURCE_DIR}/relic/src/pp/relic_pp_map_k2.c
  ${BLS24_SOURCE_DIR}/relic/src/pp/relic_pp_map_k24.c
  ${BLS24_SOURCE_DIR}/relic/src/pp/relic_pp_map_k3.c
  ${BLS24_SOURCE_DIR}/relic/src/pp/relic_pp_map_k48.c
  ${BLS24_SOURCE_DIR}/relic/src/pp/relic_pp_map_k54.c
  ${BLS24_SOURCE_DIR}/relic/src/pp/relic_pp_map_k8.c
  ${BLS24_SOURCE_DIR}/relic/src/pc/relic_pc_core.c
  ${BLS24_SOURCE_DIR}/relic/src/pc/relic_pc_exp.c
  ${BLS24_SOURCE_DIR}/relic/src/pc/relic_pc_map.c
  ${BLS24_SOURCE_DIR}/relic/src/pc/relic_pc_util.c
  ${BLS24_SOURCE_DIR}/relic/src/md/blake2s-ref.c
  ${BLS24_SOURCE_DIR}/relic/src/md/relic_md_blake2s.c
  ${BLS24_SOURCE_DIR}/relic/src/md/relic_md_hmac.c
  ${BLS24_SOURCE_DIR}/relic/src/md/relic_md_kdf.c
  ${BLS24_SOURCE_DIR}/relic/src/md/relic_md_sha224.c
  ${BLS24_SOURCE_DIR}/relic/src/md/relic_md_sha256.c
  ${BLS24_SOURCE_DIR}/relic/src/md/relic_md_sha3.c
  ${BLS24_SOURCE_DIR}/relic/src/md/relic_md_sha384.c
  ${BLS24_SOURCE_DIR}/relic/src/md/relic_md_sha512.c
  ${BLS24_SOURCE_DIR}/relic/src/md/relic_md_xmd.c
  ${BLS24_SOURCE_DIR}/relic/src/md/relic_md_xof.c
  ${BLS24_SOURCE_DIR}/relic/src/md/sha224-256.c
  ${BLS24_SOURCE_DIR}/relic/src/md/sha384-512.c
  ${BLS24_SOURCE_DIR}/relic/src/low/easy/relic_bn_add_low.c
  ${BLS24_SOURCE_DIR}/relic/src/low/easy/relic_bn_cmp_low.c
  ${BLS24_SOURCE_DIR}/relic/src/low/easy/relic_bn_div_low.c
  ${BLS24_SOURCE_DIR}/relic/src/low/easy/relic_bn_gcd_low.c
  ${BLS24_SOURCE_DIR}/relic/src/low/easy/relic_bn_mod_low.c
  ${BLS24_SOURCE_DIR}/relic/src/low/easy/relic_bn_mul_low.c
  ${BLS24_SOURCE_DIR}/relic/src/low/easy/relic_bn_mxp_low.c
  ${BLS24_SOURCE_DIR}/relic/src/low/easy/relic_bn_shift_low.c
  ${BLS24_SOURCE_DIR}/relic/src/low/easy/relic_bn_sqr_low.c
  ${BLS24_SOURCE_DIR}/relic/src/low/easy/relic_fp_add_low.c
  ${BLS24_SOURCE_DIR}/relic/src/low/easy/relic_fp_inv_low.c
  ${BLS24_SOURCE_DIR}/relic/src/low/easy/relic_fp_mul_low.c
  ${BLS24_SOURCE_DIR}/relic/src/low/easy/relic_fp_rdc_low.c
  ${BLS24_SOURCE_DIR}/relic/src/low/easy/relic_fp_shift_low.c
  ${BLS24_SOURCE_DIR}/relic/src/low/easy/relic_fp_smb_low.c
  ${BLS24_SOURCE_DIR}/relic/src/low/easy/relic_fp_sqr_low.c
  ${BLS24_SOURCE_DIR}/relic/src/low/easy/relic_fpx_add_low.c
  ${BLS24_SOURCE_DIR}/relic/src/low/easy/relic_fpx_mul_low.c
  ${BLS24_SOURCE_DIR}/relic/src/low/easy/relic_fpx_rdc_low.c
  ${BLS24_SOURCE_DIR}/relic/src/low/easy/relic_fpx_sqr_low.c
)

# RELIC's own test programs, relic/test/test_<name>.c. They need relic_test.c
# and a build of the sources with DASH_RELIC_TESTS defined, which leaves the
# default context in and lets the library print.
set(BLS24_RELIC_TEST_SUPPORT_SOURCE ${BLS24_SOURCE_DIR}/relic/src/relic_test.c)
set(BLS24_RELIC_TEST_NAMES core bn dv fp fpx ep epx pp pc md)
