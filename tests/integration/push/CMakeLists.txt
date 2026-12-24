# OpenGDS - T2 push tracer: gdsadm push now through opengdsd to push_test_server,
# and gdsadm with a GDS that answers Bad_EntryExists (the Auditor's fake GDS)
# SPDX-License-Identifier: MPL-2.0
add_test(NAME integration_push_vs_opengdsd
         COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run_push_vs_opengdsd.sh" "${PROJECT_BINARY_DIR}"
                 "${CMAKE_CURRENT_BINARY_DIR}/run")
add_test(NAME integration_push_vs_fake_gds
         COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run_push_vs_fake_gds.sh" "${PROJECT_BINARY_DIR}"
                 "${CMAKE_CURRENT_BINARY_DIR}/run-fake")
set_tests_properties(integration_push_vs_opengdsd integration_push_vs_fake_gds
                     PROPERTIES TIMEOUT 300 RUN_SERIAL TRUE)
