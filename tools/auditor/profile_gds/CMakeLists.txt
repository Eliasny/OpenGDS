# GDS profile: the OpenGDS T0 spec test programs and the gdsaudit CLI
# SPDX-License-Identifier: MPL-2.0
add_library(gdsaudit_profile_gds STATIC
    gds_target.c
    gds_ready.c
    gds_audit.c
    gds_jwt.c
    gds_tl.c
    test_spec_access.c
    test_spec_directory.c
    test_spec_certmgr.c
    test_spec_trustlist.c
    test_spec_query.c
    test_spec_revoke.c
    test_spec_keypair.c
    test_spec_tlwrite.c
    test_spec_keycred.c
    test_spec_authz.c
    test_spec_events.c
    test_spec_roles.c
    test_spec_part18.c
    test_spec_model.c)
target_include_directories(gdsaudit_profile_gds PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(gdsaudit_profile_gds PUBLIC gdsaudit_core)

add_executable(gdsaudit ../cli/main.c ../cli/discover.c ../cli/prompts.c)
target_include_directories(gdsaudit PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/../cli")
target_link_libraries(gdsaudit PRIVATE gdsaudit_profile_gds gdsaudit_profile_client gds_version)
# One "call" event per OPC UA service call (cli/calltrace.c): wrap the
# client service functions where the linker can
include(CheckLinkerFlag)
check_linker_flag(C "LINKER:--wrap=gdsaudit_probe" GDSAUDIT_LD_WRAP)
if(GDSAUDIT_LD_WRAP)
    target_sources(gdsaudit PRIVATE ../cli/calltrace.c)
    foreach(svc read write call browse browseNext translateBrowsePathsToNodeIds
            historyRead)
        target_link_options(gdsaudit PRIVATE "LINKER:--wrap=UA_Client_Service_${svc}")
    endforeach()
endif()
# next to mock_gds and the self-test targets
set_target_properties(gdsaudit PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/..")
if(NOT GDSAUDIT_SELFTESTS) # tests and self-test targets: full Linux builds only
    return()
endif()

# gdsaudit --help, --version and a wrong option
gds_test_help_version(gdsaudit)

# The parts that need no GDS: error texts, issuer order, JWT AccessTokens
add_executable(test_gds_units test_gds_units.c)
target_link_libraries(test_gds_units PRIVATE gdsaudit_profile_gds)
add_test(NAME auditor_gds_units COMMAND test_gds_units)

# The mock GDS keeps one record for an ApplicationUri (§6.5.6)
add_executable(test_mock_records test_mock_records.c)
target_link_libraries(test_mock_records PRIVATE gdsaudit_profile_gds)
add_test(NAME auditor_mock_gds_records
         COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run_mock_records.sh"
                 "$<TARGET_FILE_DIR:mock_gds>" "$<TARGET_FILE:test_mock_records>"
                 "${CMAKE_CURRENT_BINARY_DIR}/mock-records" 6252)
set_tests_properties(auditor_mock_gds_records PROPERTIES TIMEOUT 60)
# The verdict on a sign-in between two control sign-ins (gds.p18.*)
add_executable(test_p18_signin test_p18_signin.c)
target_link_libraries(test_p18_signin PRIVATE gdsaudit_profile_gds)
add_test(NAME auditor_p18_signin COMMAND test_p18_signin)

# The spec tests against the mock GDS. The expected verdicts are pinned in
# expected/mock_gds.csv: a verdict that changes (also to Pass) fails CI.
add_test(NAME gds_spec_vs_mock_gds
         COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run_vs_mock.sh"
                 "$<TARGET_FILE_DIR:gdsaudit>" "${CMAKE_CURRENT_BINARY_DIR}/mock-run"
                 "${CMAKE_CURRENT_SOURCE_DIR}/expected/mock_gds.csv")
set_tests_properties(gds_spec_vs_mock_gds PROPERTIES TIMEOUT 180)
# The same run from a plan file (gdsaudit run): the same verdicts
add_test(NAME gds_spec_vs_mock_gds_plan
         COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run_vs_mock.sh"
                 "$<TARGET_FILE_DIR:gdsaudit>" "${CMAKE_CURRENT_BINARY_DIR}/mock-plan-run"
                 "${CMAKE_CURRENT_SOURCE_DIR}/expected/mock_gds.csv")
set_tests_properties(gds_spec_vs_mock_gds_plan PROPERTIES TIMEOUT 180
                     ENVIRONMENT "PLAN=1;GDS_PORT=4983")
# Variants of the mock: a fault each test must catch, and behaviour that the
# specification leaves open, which must not be a Fail
add_test(NAME gds_spec_vs_mock_variants
         COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run_mock_variants.sh"
                 "$<TARGET_FILE_DIR:gdsaudit>" "${CMAKE_CURRENT_BINARY_DIR}/mock-variants"
                 "${CMAKE_CURRENT_SOURCE_DIR}/expected/mock_variants.csv")
set_tests_properties(gds_spec_vs_mock_variants PROPERTIES TIMEOUT 600)
