# Server profile: the Auditor plays the CertificateManager of a push-managed
# Server (docs/auditor/server-profile.md)
# SPDX-License-Identifier: MPL-2.0
add_library(gdsaudit_profile_server STATIC
    srv_target.c
    srv_security.c
    srv_capabilities.c
    srv_trustlist.c
    srv_csr.c
    srv_update.c
    srv_transaction.c
    srv_wire.c
    srv_rejected.c
    srv_persistence.c
    srv_setup.c
    srv_audit.c
    srv_keycred.c
    srv_restore.c)
target_include_directories(gdsaudit_profile_server PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(gdsaudit_profile_server PUBLIC gdsaudit_core)
if(NOT GDSAUDIT_SELFTESTS) # tests and self-test targets: full Linux builds only
    return()
endif()

# The server profile against push_test_server: every test against the good
# target with pinned verdicts, then each --break mutant must be caught by
# the test it was written for (expected/mutants.csv).
# Eight shards, each under its own timeout (sanitizer builds are slow); the
# good-target runs are in the first. Every run takes the next port, so a
# shard has 100 of them.
foreach(k RANGE 1 8)
  math(EXPR port "4961 + 100 * ${k}")
  add_test(NAME srv_profile_vs_push_test_server_${k}
           COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run_vs_push.sh"
                   "$<TARGET_FILE_DIR:push_test_server>" "${CMAKE_CURRENT_BINARY_DIR}/push-run-${k}"
                   "${CMAKE_CURRENT_SOURCE_DIR}/expected")
  set_tests_properties(srv_profile_vs_push_test_server_${k} PROPERTIES
                       TIMEOUT 1500 ENVIRONMENT "SHARD=${k}/8;PUSH_PORT=${port}")
endforeach()

# A target with a CA-issued certificate: --target-trust and --target-crl
add_test(NAME srv_profile_ca_issued_target
         COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run_ca_issued.sh"
                 "$<TARGET_FILE_DIR:push_test_server>" "${CMAKE_CURRENT_BINARY_DIR}/ca-issued-run" 5871)
set_tests_properties(srv_profile_ca_issued_target PROPERTIES TIMEOUT 300)

# --admin-cert with an ApplicationUri of its own: the URI of the certificate
# in use is announced
add_test(NAME srv_profile_admin_uri
         COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run_admin_uri.sh"
                 "$<TARGET_FILE_DIR:push_test_server>" "${CMAKE_CURRENT_BINARY_DIR}/admin-uri-run" 6251)
set_tests_properties(srv_profile_admin_uri PROPERTIES TIMEOUT 120)

# The Auditor's own admin session does not open or is lost: Not tested, no Fail
add_test(NAME srv_profile_own_connection
         COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run_own_connection.sh"
                 "$<TARGET_FILE_DIR:push_test_server>" "${CMAKE_CURRENT_BINARY_DIR}/own-connection-run"
                 "${CMAKE_CURRENT_SOURCE_DIR}/expected" 5910)
set_tests_properties(srv_profile_own_connection PROPERTIES TIMEOUT 600)
add_test(NAME srv_profile_own_connection_writes
         COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run_own_connection.sh"
                 "$<TARGET_FILE_DIR:push_test_server>" "${CMAKE_CURRENT_BINARY_DIR}/own-connection-writes"
                 "${CMAKE_CURRENT_SOURCE_DIR}/expected" 5920 writes)
set_tests_properties(srv_profile_own_connection_writes PROPERTIES TIMEOUT 600)

# Behaviour the spec allows that the good target does not have: never a Fail
add_test(NAME srv_profile_variants
         COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run_variants.sh"
                 "$<TARGET_FILE_DIR:push_test_server>" "${CMAKE_CURRENT_BINARY_DIR}/variants-run"
                 "${CMAKE_CURRENT_SOURCE_DIR}/expected" 6260)
set_tests_properties(srv_profile_variants PROPERTIES TIMEOUT 1500)

# Faults and limits the mutant runs do not have, verdicts pinned
add_test(NAME srv_profile_faults
         COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run_faults.sh"
                 "$<TARGET_FILE_DIR:push_test_server>" "${CMAKE_CURRENT_BINARY_DIR}/faults-run"
                 "${CMAKE_CURRENT_SOURCE_DIR}/expected" 6280)
set_tests_properties(srv_profile_faults PROPERTIES TIMEOUT 900)
