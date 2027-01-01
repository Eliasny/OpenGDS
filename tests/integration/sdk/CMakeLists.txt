# OpenGDS - test servers and clients written like a customer's (tests/sdk)
# against opengdsd, gdsadm and the push engine
# SPDX-License-Identifier: MPL-2.0
add_test(NAME integration_sdk_pull
         COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run_sdk_pull.sh" "${CMAKE_BINARY_DIR}"
                 "${CMAKE_CURRENT_BINARY_DIR}/pull-run")
set_tests_properties(integration_sdk_pull PROPERTIES TIMEOUT 300)

add_test(NAME integration_sdk_push
         COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run_sdk_push.sh" "${CMAKE_BINARY_DIR}"
                 "${CMAKE_CURRENT_BINARY_DIR}/push-run")
set_tests_properties(integration_sdk_push PROPERTIES TIMEOUT 300)

# step 1 asks with gdsaudit what the registration made
if(TARGET gdsaudit)
    add_test(NAME integration_sdk_pair
             COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run_sdk_pair.sh" "${CMAKE_BINARY_DIR}"
                     "${CMAKE_CURRENT_BINARY_DIR}/pair-run")
    set_tests_properties(integration_sdk_pair PROPERTIES TIMEOUT 300)
endif()

if(TARGET gdsaudit)
    add_test(NAME integration_sdk_auditor
             COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run_sdk_auditor.sh" "${CMAKE_BINARY_DIR}"
                     "${CMAKE_CURRENT_BINARY_DIR}/auditor-run")
    set_tests_properties(integration_sdk_auditor PROPERTIES TIMEOUT 300)
endif()
