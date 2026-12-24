cmake_minimum_required(VERSION 3.13)
project(ipc_controller VERSION 2.0.0 LANGUAGES C)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE RelWithDebInfo CACHE STRING "Build type" FORCE)
endif()

option(IPC_BUILD_TESTS "Build the unit tests and the benchmark" ON)
option(IPC_BUILD_FUZZERS "Build the libFuzzer targets (needs clang)" OFF)
option(IPC_WERROR "Treat warnings as errors" OFF)
set(IPC_SANITIZE "" CACHE STRING "Sanitizers to build with, e.g. address,undefined")

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)

include(GNUInstallDirs)

add_compile_definitions(_GNU_SOURCE)
add_compile_options(-Wall -Wextra -Wshadow -Wpointer-arith -Wstrict-prototypes
                    -Wmissing-prototypes -Wformat=2 -Wvla -fstack-protector-strong)
if(IPC_WERROR)
    add_compile_options(-Werror)
endif()
if(IPC_SANITIZE)
    add_compile_options(-fsanitize=${IPC_SANITIZE} -fno-omit-frame-pointer -fno-sanitize-recover=all)
    add_link_options(-fsanitize=${IPC_SANITIZE})
elseif(NOT CMAKE_BUILD_TYPE STREQUAL "Debug")
    add_compile_definitions(_FORTIFY_SOURCE=2)
endif()
add_link_options(-Wl,-z,relro -Wl,-z,now)

# Shared by the broker and the client library.
add_library(ipc_common STATIC
    src/common/logger.c
    src/common/map.c
    src/common/util.c
    src/message/json.c
    src/message/message.c
    src/message/topic.c)
target_include_directories(ipc_common PUBLIC src/include)
target_compile_options(ipc_common PRIVATE -fvisibility=hidden)

# Everything of the broker except main(), so that tests can link it.
add_library(ipc_core STATIC
    src/config/config.c
    src/core/daemon.c
    src/core/event_loop.c
    src/ipc/control.c
    src/ipc/ipc_controller.c
    src/ipc/rpc.c
    src/ipc/session.c
    src/router/router.c
    src/security/acl.c
    src/storage/storage.c)
target_link_libraries(ipc_core PUBLIC ipc_common)

add_executable(ipc_controller src/main.c)
target_link_libraries(ipc_controller PRIVATE ipc_core)

# Only what ipc_client.h declares is visible outside.
add_library(ipc_client SHARED src/client/ipc_client.c)
target_include_directories(ipc_client PUBLIC
    $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/include> $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
target_link_libraries(ipc_client PRIVATE ipc_common)
target_compile_options(ipc_client PRIVATE -fvisibility=hidden)
target_link_options(ipc_client PRIVATE -Wl,--exclude-libs,ALL)
if(NOT IPC_SANITIZE)
    target_link_options(ipc_client PRIVATE -Wl,--no-undefined)
endif()
set_target_properties(ipc_client PROPERTIES VERSION ${PROJECT_VERSION} SOVERSION ${PROJECT_VERSION_MAJOR})

# The tools carry their own copy, so they run from anywhere.
add_library(ipc_client_static STATIC src/client/ipc_client.c)
target_include_directories(ipc_client_static PUBLIC include)
target_link_libraries(ipc_client_static PUBLIC ipc_common)

add_executable(ipcctl tools/ipcctl.c)
target_link_libraries(ipcctl PRIVATE ipc_client_static)

if(IPC_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

if(IPC_BUILD_FUZZERS)
    add_subdirectory(tests/fuzz)
endif()

# ---------------------------------------------------------------- installation

configure_file(tools/ipc_client.pc.in ipc_client.pc @ONLY)
configure_file(packaging/systemd/ipc_controller.service.in ipc_controller.service @ONLY)

install(TARGETS ipc_controller RUNTIME DESTINATION ${CMAKE_INSTALL_SBINDIR})
install(TARGETS ipcctl RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(TARGETS ipc_client LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
install(FILES include/ipc_client.h DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(FILES ${CMAKE_BINARY_DIR}/ipc_client.pc DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)
install(FILES config/ipc_controller.conf DESTINATION ${CMAKE_INSTALL_DOCDIR}/examples)
install(FILES ${CMAKE_BINARY_DIR}/ipc_controller.service packaging/systemd/ipc_controller.socket
        DESTINATION lib/systemd/system)
