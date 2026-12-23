# OpenGDS frontends' shared base: tests (docs/ui-base.md, "Tests")
# SPDX-License-Identifier: MPL-2.0

if(TARGET ogui_net)
    # The parts without a display: certificate facts, trust list comparison,
    # error texts (names checked against open62541's) and priorities, on the
    # demo's sample certificates
    add_executable(test_ogui_core test_ogui_core.c "${PROJECT_SOURCE_DIR}/src/ui/demo/demo_certs.c")
    target_include_directories(test_ogui_core PRIVATE "${PROJECT_SOURCE_DIR}/tests/unit"
                                                      "${PROJECT_SOURCE_DIR}/src/ui/demo")
    target_link_libraries(test_ogui_core PRIVATE ogui_net)
    add_test(NAME ui_core COMMAND test_ogui_core)

    # The session against a real opengdsd (needs the Auditor's pull client)
    add_executable(test_ogui_session test_ogui_session.c)
    target_include_directories(test_ogui_session PRIVATE "${PROJECT_SOURCE_DIR}/tests/unit")
    target_link_libraries(test_ogui_session PRIVATE ogui_net)
    if(OPENGDS_BUILD_AUDITOR)
        add_test(NAME integration_ui_session
                 COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run_ogui_session.sh" "${CMAKE_BINARY_DIR}"
                         "${CMAKE_CURRENT_BINARY_DIR}/session-run")
        set_tests_properties(integration_ui_session PROPERTIES TIMEOUT 300 RUN_SERIAL TRUE)
    endif()

    # Every part on a real display, and the screenshots of the gallery.
    # GTK keeps allocations until exit: the sanitizer builds suppress leaks
    # inside GTK and the graphics stack, as gdsaudit-gui's gui_smoke does.
    find_program(XVFB_RUN xvfb-run)
    if(XVFB_RUN AND NOT OPENGDS_SANITIZE MATCHES "thread")
        set(_ogui_env "XDG_CONFIG_HOME=${CMAKE_CURRENT_BINARY_DIR}/smoke-config;GSETTINGS_BACKEND=memory;GTK_A11Y=none;NO_AT_BRIDGE=1;GSK_RENDERER=cairo;LSAN_OPTIONS=suppressions=${PROJECT_SOURCE_DIR}/tools/auditor/ui/lsan.supp:print_suppressions=0")
        add_test(NAME ui_smoke COMMAND "${XVFB_RUN}" -a -s "-screen 0 1600x1000x24"
                 "$<TARGET_FILE:ogui-demo>" --smoke)
        add_test(NAME ui_screenshots COMMAND "${XVFB_RUN}" -a -s "-screen 0 1600x1000x24"
                 "$<TARGET_FILE:ogui-demo>" --screenshot "${CMAKE_CURRENT_BINARY_DIR}")
        set_tests_properties(ui_smoke ui_screenshots PROPERTIES TIMEOUT 120 ENVIRONMENT "${_ogui_env}")
        set_tests_properties(ui_screenshots PROPERTIES PASS_REGULAR_EXPRESSION
            "wrote [^\n]*main.png.*wrote [^\n]*certificate.png.*wrote [^\n]*trust.png.*wrote [^\n]*confirm.png.*wrote [^\n]*error.png.*wrote [^\n]*signin.png.*wrote [^\n]*trust-server.png")

        # The OpenGDS Manager against a real opengdsd: every page once, and
        # a picture of each (docs/opengds-manager.md)
        if(TARGET opengds-manager AND OPENGDS_BUILD_AUDITOR)
            add_test(NAME integration_ui_manager
                     COMMAND "${XVFB_RUN}" -a -s "-screen 0 1600x1000x24"
                             sh "${CMAKE_CURRENT_SOURCE_DIR}/run_manager.sh" "${CMAKE_BINARY_DIR}"
                             "${CMAKE_CURRENT_BINARY_DIR}/manager-run" "${CMAKE_CURRENT_BINARY_DIR}/manager-shots")
            set_tests_properties(integration_ui_manager PROPERTIES TIMEOUT 300 RUN_SERIAL TRUE
                                 ENVIRONMENT "LSAN_OPTIONS=suppressions=${PROJECT_SOURCE_DIR}/tools/auditor/ui/lsan.supp:print_suppressions=0"
                                 PASS_REGULAR_EXPRESSION "MANAGER TEST PASSED")
        endif()
    else()
        message(STATUS "frontends: xvfb-run not found, ui_smoke test skipped")
    endif()
endif()
