# OpenGDS - gdsadm and opengdsd reached under a name its certificate lacks
# SPDX-License-Identifier: MPL-2.0
add_test(NAME integration_gdsadm_host
         COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run_gdsadm_host.sh" "${CMAKE_BINARY_DIR}"
                 "${CMAKE_CURRENT_BINARY_DIR}/run")
set_tests_properties(integration_gdsadm_host PROPERTIES TIMEOUT 300 RUN_SERIAL TRUE)
