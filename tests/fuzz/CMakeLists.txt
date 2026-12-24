# Configure with: CC=clang cmake -B build-fuzz -DIPC_BUILD_FUZZERS=ON -DIPC_SANITIZE=address,undefined
# Run with:       build-fuzz/bin/fuzz_broker -max_total_time=60

if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "the fuzzers need clang")
endif()

target_compile_options(ipc_common PRIVATE -fsanitize=fuzzer-no-link)
target_compile_options(ipc_core PRIVATE -fsanitize=fuzzer-no-link)

foreach(name broker json message topic)
    add_executable(fuzz_${name} fuzz_${name}.c)
    target_link_libraries(fuzz_${name} PRIVATE ipc_core)
    target_compile_options(fuzz_${name} PRIVATE -fsanitize=fuzzer -Wno-missing-prototypes)
    target_link_options(fuzz_${name} PRIVATE -fsanitize=fuzzer)
endforeach()
