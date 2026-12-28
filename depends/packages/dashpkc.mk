package:=dashpkc
$(package)_version:=0.5.0-beta
$(package)_download_path:=https://github.com/dashpay/base-sdk/archive/refs/tags
$(package)_download_file:=dash-pkc-$($(package)_version).tar.gz
$(package)_file_name:=base-sdk-$($(package)_version).tar.gz
$(package)_sha256_hash:=91566d0253bf90fca39aa9a1cb4255f5c775f8fcdead7573c9c9ca5d2a55cef1
$(package)_cache_download_path:=https://github.com/dashpay/base-sdk/releases/download/dash-pkc-$($(package)_version)
$(package)_cache_file_name:=dash-pkc-$($(package)_version)-graph.tar.gz
$(package)_cache_sha256_hash:=4df2954da13719bcb888dfbfc22e0cb2afeb7191ad4cb72d38eb2a1faee19cbe
$(package)_fetched_id:=$($(package)_cache_sha256_hash)
$(package)_extra_sources:=$($(package)_cache_file_name)
$(package)_dependencies:=native_rust $(dashpkc_native_packages) rust_stdlib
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
$(package)_platform_x86_64_freebsd:=freebsd_x86_64
$(package)_platform_aarch64_freebsd:=freebsd_arm64
$(package)_platform:=$($(package)_platform_$(host_arch)_$(host_os))

ifeq ($($(package)_platform),)
$(error dashpkc: $(host) is not supported)
endif

ifeq ($(build_os),freebsd)
ifneq ($(shell bazel --version 2>/dev/null),bazel 9.1.0)
$(error dashpkc: FreeBSD needs Bazel 9.1.0 from an older revision of ports, see doc/build-freebsd.md)
endif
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

# Guix has no standard paths, so build and install steps get bash and PATH from
# depends, and rust-lld is off as it omits the rpath that Guix's linker adds.
# MinGW headers can be symlinks, and Bazel rejects the paths they resolve to.
define $(package)_set_vars
$(package)_cflags_mingw32 += -fno-canonical-system-headers
$(package)_cxxflags_mingw32 += -fno-canonical-system-headers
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
ifeq ($(build_os),freebsd)
$(package)_env += JAVA_HOME=/usr/local/openjdk21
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
ifneq ($(GUIX_ENVIRONMENT),)
ifeq ($(build_arch)_$(build_os),x86_64_linux)
$(package)_flags += --@rules_rust//rust/settings:extra_exec_rustc_flag=-Clinker-features=-lld
endif
endif
endef

define $(package)_build_cmds
  $($(package)_bazel) build $($(package)_flags) $($(package)_bazel_target)
endef

define $(package)_stage_cmds
  $($(package)_bazel) run $($(package)_flags) $($(package)_bazel_target) -- --destdir=$($(package)_staging_prefix_dir) && \
  chmod -R u+w $($(package)_staging_prefix_dir) $($(package)_build_dir)
endef
