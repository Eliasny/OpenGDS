# OpenGDS - T1 pull tracer: gdsaudit and sdk_client against opengdsd
# SPDX-License-Identifier: MPL-2.0
# The codes of the certificate Methods, on two channels with different client
# certificates (step 2b of the script)
add_executable(test_cert_rules test_cert_rules.c)
target_link_libraries(test_cert_rules PRIVATE gds_client)

# The pulling application is sdk_client (tests/sdk, built with
# OPENGDS_BUILD_TESTS)
if(TARGET sdk_client)
    add_test(NAME integration_pull_vs_opengdsd
             COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run_pull_vs_opengdsd.sh" "${PROJECT_BINARY_DIR}"
                     "${CMAKE_CURRENT_BINARY_DIR}/run" "${CMAKE_CURRENT_SOURCE_DIR}/expected/opengds.csv")
    set_tests_properties(integration_pull_vs_opengdsd PROPERTIES TIMEOUT 300 RUN_SERIAL TRUE)
endif()

# The Brainpool, Ed25519 and Ed448 certificate types over the wire
add_executable(test_cert_types test_cert_types.c)
target_link_libraries(test_cert_types PRIVATE gds_client)
add_test(NAME integration_types_vs_opengdsd
         COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run_types_vs_opengdsd.sh" "${PROJECT_BINARY_DIR}"
                 "${CMAKE_CURRENT_BINARY_DIR}/types-run")
set_tests_properties(integration_types_vs_opengdsd PROPERTIES TIMEOUT 300 RUN_SERIAL TRUE)

# The pull agent (examples/pull_agent, built with OPENGDS_BUILD_TESTS) under
# the Auditor's client profile
if(TARGET pull_agent)
    add_executable(pull_probe pull_probe.c)
    target_link_libraries(pull_probe PRIVATE gds_client)
    add_test(NAME client_profile_vs_pull_agent
             COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run_client_profile_agent.sh" "${PROJECT_BINARY_DIR}"
                     "${CMAKE_CURRENT_BINARY_DIR}/agent-run"
                     "${CMAKE_CURRENT_SOURCE_DIR}/expected/pull_agent.csv")
    set_tests_properties(client_profile_vs_pull_agent PROPERTIES TIMEOUT 300)
endif()

# The example again with the steps of its save counted, so that a test can stop
# it at each one (stop_hook.h)
if(TARGET pull_agent)
    add_executable(pull_agent_stop "${PROJECT_SOURCE_DIR}/examples/pull_agent.c")
    target_compile_definitions(pull_agent_stop PRIVATE PULL_AGENT_STOP_TEST)
    target_include_directories(pull_agent_stop PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
    target_link_libraries(pull_agent_stop PRIVATE gds_client)
    # Three parts, each with a GDS of its own, so that they run side by side
    foreach(part 1 2 3)
        add_test(NAME integration_pull_agent_files_${part}
                 COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run_pull_agent_files.sh" "${CMAKE_BINARY_DIR}"
                         "${CMAKE_CURRENT_BINARY_DIR}/files-run-${part}" ${part})
        set_tests_properties(integration_pull_agent_files_${part} PROPERTIES TIMEOUT 300)
    endforeach()
endif()
