# OpenGDS - the limits that the clients say in their Hello
# SPDX-License-Identifier: MPL-2.0
add_executable(hello_sink hello_sink.c)
target_include_directories(hello_sink PRIVATE "${PROJECT_SOURCE_DIR}/src")

if(OPENGDS_BUILD_AUDITOR)
    add_test(NAME integration_hello
             COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run_hello.sh" "${PROJECT_BINARY_DIR}"
                     "${CMAKE_CURRENT_BINARY_DIR}/run")
    set_tests_properties(integration_hello PROPERTIES TIMEOUT 120)
endif()
