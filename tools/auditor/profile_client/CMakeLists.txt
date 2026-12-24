# Client profile: the fake GDS, its faults and the CLI-* tests
# SPDX-License-Identifier: MPL-2.0
add_library(gdsaudit_profile_client STATIC
    fake_gds.c
    faults.c
    trigger.c
    probe.c
    csr_check.c
    disc_url.c
    cli_csr.c
    cli_register.c
    cli_pending.c
    cli_renew.c
    cli_trustlist.c
    cli_install.c
    cli_faults.c cli_trust.c
    client_main.c)
target_include_directories(gdsaudit_profile_client PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(gdsaudit_profile_client PUBLIC gdsaudit_core)
if(NOT GDSAUDIT_SELFTESTS) # tests and self-test targets: full Linux builds only
    return()
endif()

add_executable(test_disc_url test_disc_url.c)
target_link_libraries(test_disc_url PRIVATE gdsaudit_profile_client)
add_test(NAME auditor_client_disc_url COMMAND test_disc_url)

# The client profile against the good pull test client (pinned verdicts) and
# against each of its --break mutants (each must trip its own test) and
# allowed variants (which must not get a Fail). The mutants and the slow
# tests run in shards, side by side under ctest -j; each has three ports of
# its own.
add_test(NAME client_profile_vs_pull_test_client
         COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run_client_profile.sh"
                 "$<TARGET_FILE_DIR:gdsaudit>" "${CMAKE_CURRENT_BINARY_DIR}/good-run"
                 "${CMAKE_CURRENT_SOURCE_DIR}/expected" good)
set_tests_properties(client_profile_vs_pull_test_client PROPERTIES
                     TIMEOUT 1500 ENVIRONMENT GDS_PORT=4853)
foreach(k RANGE 1 4)
  math(EXPR port "5878 + 3 * ${k}")
  add_test(NAME client_profile_mutants_${k}
           COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run_client_profile.sh"
                   "$<TARGET_FILE_DIR:gdsaudit>" "${CMAKE_CURRENT_BINARY_DIR}/mutant-run-${k}"
                   "${CMAKE_CURRENT_SOURCE_DIR}/expected" mutants)
  set_tests_properties(client_profile_mutants_${k} PROPERTIES
                       TIMEOUT 1500 ENVIRONMENT "SHARD=${k}/4;GDS_PORT=${port}")
endforeach()
# The slow tests (about 6 minutes one after the other): ctest -L slow
foreach(k RANGE 1 3)
  math(EXPR port "5890 + 3 * ${k}")
  add_test(NAME client_profile_slow_${k}
           COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run_client_profile.sh"
                   "$<TARGET_FILE_DIR:gdsaudit>" "${CMAKE_CURRENT_BINARY_DIR}/slow-run-${k}"
                   "${CMAKE_CURRENT_SOURCE_DIR}/expected" slow)
  set_tests_properties(client_profile_slow_${k} PROPERTIES
                       TIMEOUT 1500 ENVIRONMENT "SHARD=${k}/3;GDS_PORT=${port}" LABELS slow)
endforeach()
