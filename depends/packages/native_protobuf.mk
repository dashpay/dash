# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

package=native_protobuf
$(package)_version=32.0
$(package)_download_path=https://github.com/protocolbuffers/protobuf/releases/download/v$($(package)_version)

# Linux (ARMv8)
$(package)_file_name_aarch64_linux=protoc-$($(package)_version)-linux-aarch_64.zip
$(package)_sha256_hash_aarch64_linux=56af3fc2e43a0230802e6fadb621d890ba506c5c17a1ae1070f685fe79ba12d0

# Linux (x86_64)
$(package)_file_name_x86_64_linux=protoc-$($(package)_version)-linux-x86_64.zip
$(package)_sha256_hash_x86_64_linux=7ca037bfe5e5cabd4255ccd21dd265f79eb82d3c010117994f5dc81d2140ee88

# macOS (ARMv8)
$(package)_file_name_aarch64_darwin=protoc-$($(package)_version)-osx-aarch_64.zip
$(package)_sha256_hash_aarch64_darwin=09a2c729cc821215cc0d4c564b761760961fe338c52f24b302fd7e18e7b675d1

# macOS (x86_64)
$(package)_file_name_x86_64_darwin=protoc-$($(package)_version)-osx-x86_64.zip
$(package)_sha256_hash_x86_64_darwin=63eeba15ddc12ab11b0a8bce81fb2d46cc69022c3e6ad21fecde90d52139bff6

# FreeBSD has no prebuilt protoc, so it is built from source.
ifeq ($(build_os),freebsd)
$(package)_file_name_$(build_arch)_freebsd=protobuf-$($(package)_version).tar.gz
$(package)_sha256_hash_$(build_arch)_freebsd=9dfdf08129f025a6c5802613b8ee1395044fecb71d38210ca59ecad283ef68bb
$(package)_abseil_version=20250512.1
$(package)_abseil_download_path=https://github.com/abseil/abseil-cpp/releases/download/$($(package)_abseil_version)
$(package)_abseil_file_name=abseil-cpp-$($(package)_abseil_version).tar.gz
$(package)_abseil_sha256_hash=9b7a064305e9fd94d124ffa6cc358592eb42b5da588fb4e07d09254aa40086db
$(package)_extra_sources=$($(package)_abseil_file_name)
$(package)_fetched_id=$($(package)_abseil_sha256_hash)
endif

$(package)_file_name=$($(package)_file_name_$(build_arch)_$(build_os))
$(package)_sha256_hash=$($(package)_sha256_hash_$(build_arch)_$(build_os))

ifeq ($($(package)_file_name),)
$(error native_protobuf has no prebuilt protoc $($(package)_version) for $(build_arch)-$(build_os))
endif

ifeq ($(build_os),freebsd)
define $(package)_fetch_cmds
$(call fetch_file,$(package),$($(package)_download_path),$($(package)_file_name),$($(package)_file_name),$($(package)_sha256_hash)) && \
$(call fetch_file,$(package),$($(package)_abseil_download_path),$($(package)_abseil_file_name),$($(package)_abseil_file_name),$($(package)_abseil_sha256_hash))
endef

define $(package)_extract_cmds
  echo "$($(package)_sha256_hash)  $($(package)_source)" > .$($(package)_file_name).hash && \
  echo "$($(package)_abseil_sha256_hash)  $($(package)_source_dir)/$($(package)_abseil_file_name)" >> .$($(package)_file_name).hash && \
  $(build_SHA256SUM) -c .$($(package)_file_name).hash && \
  mkdir -p abseil && \
  $(build_TAR) --no-same-owner --strip-components=1 -xf $($(package)_source) && \
  $(build_TAR) --no-same-owner --strip-components=1 -xf $($(package)_source_dir)/$($(package)_abseil_file_name) -C abseil
endef

# Forcing the fetch keeps a system Abseil out; the source directory stands in
# for the download.
define $(package)_set_vars
  $(package)_config_opts := -DCMAKE_BUILD_TYPE=Release -Dprotobuf_BUILD_TESTS=OFF -Dprotobuf_WITH_ZLIB=OFF
  $(package)_config_opts += -Dprotobuf_FORCE_FETCH_DEPENDENCIES=ON -DFETCHCONTENT_SOURCE_DIR_ABSL=$$($(package)_extract_dir)/abseil
endef

define $(package)_config_cmds
  $($(package)_cmake) .
endef

define $(package)_build_cmds
  $(MAKE) protoc && \
  mkdir -p bin include/google/protobuf/compiler && \
  cp protoc bin/ && \
  for proto in any api compiler/plugin cpp_features descriptor duration empty field_mask source_context struct timestamp type wrappers; do \
    cp src/google/protobuf/$$$$proto.proto include/google/protobuf/$$$$proto.proto || exit 1; \
  done && \
  cp go/google/protobuf/go_features.proto java/core/src/main/resources/google/protobuf/java_features.proto include/google/protobuf/
endef
else
define $(package)_extract_cmds
  echo "$($(package)_sha256_hash)  $($(package)_source)" > .$($(package)_file_name).hash && \
  $(build_SHA256SUM) -c .$($(package)_file_name).hash && \
  python3 -m zipfile -e $($(package)_source) .
endef
endif

define $(package)_stage_cmds
  mkdir -p $($(package)_staging_prefix_dir)/bin $($(package)_staging_prefix_dir)/include && \
  cp bin/protoc $($(package)_staging_prefix_dir)/bin/ && \
  chmod 0755 $($(package)_staging_prefix_dir)/bin/protoc && \
  cp -R include/google $($(package)_staging_prefix_dir)/include/
endef
