# OpenGDS - opengdsd renews its own certificate
# SPDX-License-Identifier: MPL-2.0
add_executable(test_own_renew test_own_renew.c)
target_link_libraries(test_own_renew PRIVATE gds_server gds_client)
# the push engine's device is the Auditor's push_test_server, on port + 1
add_test(NAME integration_own_renew
         COMMAND test_own_renew "$<TARGET_FILE:opengdsd>" "$<TARGET_FILE:opengds-signer>"
                 "$<TARGET_FILE:push_test_server>" "${CMAKE_CURRENT_BINARY_DIR}/run" 6270)
set_tests_properties(integration_own_renew PROPERTIES TIMEOUT 300 RUN_SERIAL TRUE)
