cmake_minimum_required(VERSION 3.13)
project(ipc_controller VERSION 2.0.0 LANGUAGES C)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE RelWithDebInfo CACHE STRING "Build type" FORCE)
endif()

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

# ---------------------------------------------------------------- installation

install(TARGETS ipc_controller RUNTIME DESTINATION ${CMAKE_INSTALL_SBINDIR})
install(FILES config/ipc_controller.conf DESTINATION ${CMAKE_INSTALL_DOCDIR}/examples)
