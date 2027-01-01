# OpenGDS - the Endpoints list of a Role, with gdsadm against opengdsd
# SPDX-License-Identifier: MPL-2.0
add_test(NAME integration_role_endpoints
         COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run_role_endpoints.sh" "${CMAKE_BINARY_DIR}"
                 "${CMAKE_CURRENT_BINARY_DIR}/run")
set_tests_properties(integration_role_endpoints PROPERTIES TIMEOUT 300 RUN_SERIAL TRUE)
