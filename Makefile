# Thin wrapper around CMake.
#
#   make                 build into ./build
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

install: all
	$(CMAKE) --install $(BUILD_DIR)

clean:
	rm -rf $(BUILD_DIR)

.PHONY: all install clean
