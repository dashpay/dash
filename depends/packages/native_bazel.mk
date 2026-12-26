package:=native_bazel
$(package)_version:=9.1.0
$(package)_download_path:=https://github.com/bazelbuild/bazel/releases/download/$($(package)_version)

$(package)_platform_aarch64_linux:=linux-arm64
$(package)_sha256_hash_aarch64_linux:=ba933bfc943e4c44f0743a5823aa2312a34b39628532add5dd037e08d8ec27a4
$(package)_platform_x86_64_linux:=linux-x86_64
$(package)_sha256_hash_x86_64_linux:=a667454f3f4f8878df8199136b82c199f6ada8477b337fae3b1ef854f01e4e2f
$(package)_platform_aarch64_darwin:=darwin-arm64
$(package)_sha256_hash_aarch64_darwin:=084a1784fa8f0dcae77fb4e88faa15048d8149a36c947ce198508bffb060e1bb
$(package)_platform_x86_64_darwin:=darwin-x86_64
$(package)_sha256_hash_x86_64_darwin:=666c6c79eda285cada5f5c39c891c6dd7ee0971b20bff365ea87a4b897271433

$(package)_file_name:=bazel-$($(package)_version)-$($(package)_platform_$(build_arch)_$(build_os))
$(package)_sha256_hash:=$($(package)_sha256_hash_$(build_arch)_$(build_os))

ifeq ($($(package)_sha256_hash),)
$(error native_bazel has no prebuilt Bazel $($(package)_version) for $(build_arch)-$(build_os))
endif

define $(package)_extract_cmds
  echo "$($(package)_sha256_hash)  $($(package)_source)" > .$($(package)_file_name).hash && \
  $(build_SHA256SUM) -c .$($(package)_file_name).hash
endef

ifneq ($(GUIX_ENVIRONMENT),)
define $(package)_stage_cmds
  mkdir -p $($(package)_staging_prefix_dir)/bin $($(package)_staging_prefix_dir)/libexec && \
  python3 $(BASEDIR)/set_rpath.py \
    $($(package)_source) \
    $($(package)_staging_prefix_dir)/libexec/bazel \
    $(dir $(realpath $(GUIX_ENVIRONMENT)/lib/libstdc++.so.6)) \
    --member linux-sandbox --member process-wrapper --key-member install_base_key && \
  printf '#!/bin/sh\nLD_LIBRARY_PATH=%s exec "$$$${0%%/*}/../libexec/bazel" "$$$$@"\n' '$(GUIX_ENVIRONMENT)/lib' > $($(package)_staging_prefix_dir)/bin/bazel && \
  chmod 755 $($(package)_staging_prefix_dir)/bin/bazel
endef
else
define $(package)_stage_cmds
  mkdir -p $($(package)_staging_prefix_dir)/bin && \
  cp $($(package)_source) $($(package)_staging_prefix_dir)/bin/bazel && \
  chmod 755 $($(package)_staging_prefix_dir)/bin/bazel
endef
endif
