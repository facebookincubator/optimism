# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is dual-licensed under either the MIT license found in the
# LICENSE-MIT file in the root directory of this source tree or the Apache
# License, Version 2.0 found in the LICENSE-APACHE file in the root directory
# of this source tree. You may select, at your option, one of the above-listed licenses.

CXX ?= g++
CXXFLAGS ?= -std=c++17 -O1 -g -Wall -Wextra -Werror -pedantic
SCENARIOS := $(abspath ../../interop/scenarios)
HEADERS := $(wildcard include/quilt_attribution/*.hpp)
TESTS := build/secrets_test build/memory_test build/interop
SANITIZE_FLAGS := -fsanitize=address,undefined -fno-sanitize-recover=all

.PHONY: all test valgrind asan clean

all: $(TESTS)

build:
	mkdir -p build

build/secrets_test: tests/secrets_test.cpp $(HEADERS) | build
	$(CXX) $(CXXFLAGS) -Iinclude $< -o $@

build/memory_test: tests/memory_test.cpp $(HEADERS) | build
	$(CXX) $(CXXFLAGS) -Iinclude $< -o $@

build/interop: tests/interop.cpp $(HEADERS) | build
	$(CXX) $(CXXFLAGS) -Iinclude -DQUILT_INTEROP_SCENARIOS='"$(SCENARIOS)"' $< -o $@

test: $(TESTS)
	./build/secrets_test
	./build/memory_test
	./build/interop

valgrind: $(TESTS)
	valgrind --error-exitcode=9 --leak-check=full --errors-for-leak-kinds=all -q ./build/secrets_test
	valgrind --error-exitcode=9 --leak-check=full --errors-for-leak-kinds=all -q ./build/memory_test
	valgrind --error-exitcode=9 --leak-check=full --errors-for-leak-kinds=all -q ./build/interop

asan:
	$(MAKE) clean
	$(MAKE) test CXXFLAGS="-std=c++17 -O1 -g -Wall -Wextra -Werror -pedantic $(SANITIZE_FLAGS)"
	$(MAKE) clean

clean:
	rm -rf build
