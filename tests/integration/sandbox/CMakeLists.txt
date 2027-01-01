# OpenGDS - every thread of opengdsd is inside its sandbox
# SPDX-License-Identifier: MPL-2.0
add_test(NAME integration_sandbox_threads
         COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run_sandbox_threads.sh" "${PROJECT_BINARY_DIR}"
                 "${CMAKE_CURRENT_BINARY_DIR}/run")
set_tests_properties(integration_sandbox_threads PROPERTIES TIMEOUT 120 RUN_SERIAL TRUE
                     SKIP_RETURN_CODE 77)
