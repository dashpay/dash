package:=dashpkc
$(package)_version:=0.4.0-beta
$(package)_download_path:=https://github.com/dashpay/base-sdk/archive/refs/tags
$(package)_download_file:=dash-pkc-$($(package)_version).tar.gz
$(package)_file_name:=base-sdk-$($(package)_version).tar.gz
$(package)_sha256_hash:=d0bfe19f937ab1031acb561d6e9b9035c0d422cfe34348bdde05748b2c2fee6a
$(package)_cache_download_path:=https://github.com/dashpay/base-sdk/releases/download/dash-pkc-$($(package)_version)
$(package)_cache_file_name:=dash-pkc-$($(package)_version)-graph.tar.gz
$(package)_cache_sha256_hash:=fe761b524b6478108bccedc7ccd943a676f2d7a8b02ffeaf93cecc35ea6b46a7
$(package)_fetched_id:=$($(package)_cache_sha256_hash)
$(package)_extra_sources:=$($(package)_cache_file_name)
$(package)_dependencies:=native_rust native_bazel rust_stdlib
$(package)_bazel_target:=//pkgs/pkc/ffi/cxx:dashpkc++.install
$(package)_bazel_options:=-c opt --//bazel:portable --//bazel:static

# The Bazel platform of each host.
$(package)_platform_x86_64_linux:=linux_x86_64_glibc
$(package)_platform_aarch64_linux:=linux_arm64_glibc
$(package)_platform_arm_linux:=linux_armv7_glibc
$(package)_platform_powerpc64_linux:=linux_ppc64_glibc
$(package)_platform_riscv64_linux:=linux_riscv64_glibc
$(package)_platform_x86_64_mingw32:=windows_x86_64
$(package)_platform_x86_64_darwin:=macos_x86_64
$(package)_platform_aarch64_darwin:=macos_arm64
$(package)_platform:=$($(package)_platform_$(host_arch)_$(host_os))

ifeq ($($(package)_platform),)
$(error dashpkc: $(host) is not supported)
endif

define $(package)_fetch_cmds
$(call fetch_file,$(package),$($(package)_download_path),$($(package)_download_file),$($(package)_file_name),$($(package)_sha256_hash)) && \
( echo "$($(package)_cache_sha256_hash)  $($(package)_source_dir)/$($(package)_cache_file_name)" | $(build_SHA256SUM) -c >/dev/null 2>&1 || \
  ( rm -f $($(package)_source_dir)/$($(package)_cache_file_name) && \
    $(call fetch_file,$(package),$($(package)_cache_download_path),$($(package)_cache_file_name),$($(package)_cache_file_name),$($(package)_cache_sha256_hash)) ) )
endef

define $(package)_extract_cmds
  echo "$($(package)_sha256_hash)  $($(package)_source)" > .$($(package)_file_name).hash && \
  echo "$($(package)_cache_sha256_hash)  $($(package)_source_dir)/$($(package)_cache_file_name)" >> .$($(package)_file_name).hash && \
  $(build_SHA256SUM) -c .$($(package)_file_name).hash && \
  $(build_TAR) --no-same-owner --strip-components=1 -xf $($(package)_source) && \
  $(build_TAR) --no-same-owner -xf $($(package)_source_dir)/$($(package)_cache_file_name)
endef

# Guix has no /bin/bash and keeps libraries in no conventional path, so build
# actions get the bash and PATH of depends, by value for rules_rust to read.
# The installer shares the build's environment or analyses with no compilers.
define $(package)_set_vars
$(package)_target=$(subst -,_,$(rust_stdlib_target))
$(package)_build_target=$(subst -,_,$(native_rust_build_target))
$(package)_env = HOME=$$($(package)_build_dir)/.home RUSTC="$(build_prefix)/bin/rustc"
$(package)_env += CC_$$($(package)_target)="$$($(package)_cc)" CXX_$$($(package)_target)="$$($(package)_cxx)"
$(package)_env += CFLAGS_$$($(package)_target)="$$($(package)_cppflags) $$($(package)_cflags)"
$(package)_env += CXXFLAGS_$$($(package)_target)="$$($(package)_cppflags) $$($(package)_cxxflags)"
ifneq ($(native_rust_build_target),$(rust_stdlib_target))
$(package)_env += CC_$$($(package)_build_target)="$(build_CC)" CXX_$$($(package)_build_target)="$(build_CXX)"
endif
ifeq ($(host_os),darwin)
$(package)_env += MACOSX_DEPLOYMENT_TARGET=$(OSX_MIN_VERSION)
endif
$(package)_build_env += $$($(package)_env)
$(package)_stage_env += $$($(package)_env)
$(package)_bazel = bazel --batch --nosystem_rc --nohome_rc --output_user_root=$$($(package)_build_dir)/.bazel
$(package)_flags = $($(package)_bazel_options) --platforms=//bazel:$($(package)_platform)
$(package)_flags += --repository_cache=$$($(package)_build_dir)/cache --repo_contents_cache= --repository_disable_download
$(package)_flags += --lockfile_mode=error
$(package)_flags += --action_env=PATH="$(build_prefix)/bin:$(PATH)"
$(package)_flags += --host_action_env=PATH="$(build_prefix)/bin:$(PATH)"
$(package)_flags += --shell_executable=$(shell command -v bash)
endef

define $(package)_build_cmds
  $($(package)_bazel) build $($(package)_flags) $($(package)_bazel_target)
endef

define $(package)_stage_cmds
  $($(package)_bazel) run $($(package)_flags) $($(package)_bazel_target) -- --destdir=$($(package)_staging_prefix_dir) && \
  chmod -R u+w $($(package)_staging_prefix_dir) $($(package)_build_dir)
endef
