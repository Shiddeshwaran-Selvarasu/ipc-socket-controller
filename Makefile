# Thin wrapper around CMake.
#
#   make                 build into ./build
#   make test            build, then run every test
#   make sanitize        the same with AddressSanitizer and UBSan
#   make bench           measure latency and throughput
#   make install         honours PREFIX and DESTDIR
#
# To cross-compile: make CC=aarch64-linux-gnu-gcc BUILD_DIR=build-arm64

BUILD_DIR  ?= build
BUILD_TYPE ?= RelWithDebInfo
PREFIX     ?= /usr/local
JOBS       ?= $(shell nproc)
CMAKE      ?= cmake

CONFIGURE = $(CMAKE) -S . -B $(1) -DCMAKE_BUILD_TYPE=$(2) -DCMAKE_INSTALL_PREFIX=$(PREFIX) $(if $(filter command file,$(origin CC)),-DCMAKE_C_COMPILER=$(CC)) $(3)

all:
	$(call CONFIGURE,$(BUILD_DIR),$(BUILD_TYPE),)
	$(CMAKE) --build $(BUILD_DIR) -j$(JOBS)

test: all
	cd $(BUILD_DIR) && ctest --output-on-failure

sanitize:
	$(call CONFIGURE,$(BUILD_DIR)-sanitize,Debug,-DIPC_SANITIZE=address$(comma)undefined)
	$(CMAKE) --build $(BUILD_DIR)-sanitize -j$(JOBS)
	cd $(BUILD_DIR)-sanitize && ctest --output-on-failure

bench: all
	tests/bench/run.sh $(BUILD_DIR)/bin

install: all
	$(CMAKE) --install $(BUILD_DIR)

clean:
	rm -rf $(BUILD_DIR) $(BUILD_DIR)-sanitize

comma := ,

.PHONY: all test sanitize bench install clean
