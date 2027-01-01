# Test peers written like a customer's: on the public API of open62541 alone,
# with nothing of OpenGDS (README.md; check_rule.sh keeps it so).
# SPDX-License-Identifier: MPL-2.0

# the library's file store exists on Linux and Windows, and the suite runs on Linux
if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
    return()
endif()

foreach(t sdk_server sdk_client)
    add_executable(${t} ${t}.c)
    target_link_libraries(${t} PRIVATE open62541::open62541) # and nothing else, ever
    target_compile_definitions(${t} PRIVATE _DEFAULT_SOURCE)
    target_compile_options(${t} PRIVATE -Wall -Wextra $<$<BOOL:${OPENGDS_WERROR}>:-Werror>)
    file(GENERATE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/rule/${t}.txt" CONTENT
"link=$<TARGET_PROPERTY:${t},LINK_LIBRARIES>\ninclude=$<TARGET_PROPERTY:${t},INCLUDE_DIRECTORIES>\nsources=$<TARGET_PROPERTY:${t},SOURCES>\noptions=$<TARGET_PROPERTY:${t},COMPILE_OPTIONS>\ndefinitions=$<TARGET_PROPERTY:${t},COMPILE_DEFINITIONS>\nsanitize=${OPENGDS_SANITIZE}\n")
endforeach()
add_test(NAME sdk_apps_rule
         COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/check_rule.sh" "${CMAKE_CURRENT_SOURCE_DIR}"
                 "${CMAKE_CURRENT_BINARY_DIR}/rule" "${OPEN62541_PREFIX}/include"
                 "${OPENSSL_INCLUDE_DIR}" sdk_server sdk_client)
