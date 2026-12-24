# Unit tests link the broker's code directly.
foreach(name acl_config event_loop json map message storage topic)
    add_executable(unit_${name} unit/test_${name}.c)
    target_include_directories(unit_${name} PRIVATE unit)
    target_link_libraries(unit_${name} PRIVATE ipc_core)
    add_test(NAME unit_${name} COMMAND unit_${name})
endforeach()

add_executable(test_client client/test_client.c)
target_link_libraries(test_client PRIVATE ipc_client_static)

add_executable(ipc_bench bench/ipc_bench.c)
target_link_libraries(ipc_bench PRIVATE ipc_client_static)

# Integration tests run the real programs.
find_package(Python3 3.9 COMPONENTS Interpreter)
if(IPC_SANITIZE)
    set(patience 5) # such builds are several times slower
else()
    set(patience 1)
endif()
if(Python3_FOUND)
    foreach(name clients descriptors durable lifecycle limits messaging rpc security v1)
        add_test(NAME integration_${name}
                 COMMAND ${Python3_EXECUTABLE} -m unittest test_${name}
                 WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/integration)
        set_tests_properties(integration_${name} PROPERTIES TIMEOUT 600 ENVIRONMENT
            "IPC_BIN_DIR=${CMAKE_BINARY_DIR}/bin;IPC_TEST_PATIENCE=${patience};PYTHONDONTWRITEBYTECODE=1")
    endforeach()
else()
    message(WARNING "Python 3.9 was not found, skipping the integration tests")
endif()
