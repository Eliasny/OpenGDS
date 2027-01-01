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

    # Which new certificate of a trusted server is accepted without a question,
    # on certificates made in the test; no display
    add_executable(test_ogui_pki test_ogui_pki.c)
    target_include_directories(test_ogui_pki PRIVATE "${PROJECT_SOURCE_DIR}/tests/unit")
    target_link_libraries(test_ogui_pki PRIVATE ogui_gtk)
    add_test(NAME ui_pki COMMAND test_ogui_pki)
    set_tests_properties(ui_pki PROPERTIES TIMEOUT 120 ENVIRONMENT
                         "XDG_CONFIG_HOME=${CMAKE_CURRENT_BINARY_DIR}/pki-config")

    # The window's keyboard shortcuts and tools, with the first tool of the
    # OpenGDS Manager's pages; it needs a display (below)
    add_executable(test_ogui_shell test_ogui_shell.c)
    target_include_directories(test_ogui_shell PRIVATE "${PROJECT_SOURCE_DIR}/tests/unit")
    target_link_libraries(test_ogui_shell PRIVATE ogui_gds)

    # The session against a real opengdsd (needs the Auditor's pull client)
    add_executable(test_ogui_session test_ogui_session.c)
    target_include_directories(test_ogui_session PRIVATE "${PROJECT_SOURCE_DIR}/tests/unit")
    target_link_libraries(test_ogui_session PRIVATE ogui_net)
    if(OPENGDS_BUILD_AUDITOR)
        add_test(NAME integration_ui_session
                 COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run_ogui_session.sh" "${PROJECT_BINARY_DIR}"
                         "${CMAKE_CURRENT_BINARY_DIR}/session-run")
        set_tests_properties(integration_ui_session PROPERTIES TIMEOUT 300 RUN_SERIAL TRUE)
    endif()

    # The Manager's data per user; run_manager.sh runs it
    if(TARGET ogui_gds)
        add_executable(test_ogm_rights test_ogm_rights.c)
        target_include_directories(test_ogm_rights PRIVATE "${PROJECT_SOURCE_DIR}/tests/unit")
        target_link_libraries(test_ogm_rights PRIVATE ogui_gds)

        # The same data against a server in this process that has a
        # registration hook; left out under TSan as ui_trust_list is
        add_executable(test_ogm_hook test_ogm_hook.c)
        target_include_directories(test_ogm_hook PRIVATE "${PROJECT_SOURCE_DIR}/tests/unit")
        target_link_libraries(test_ogm_hook PRIVATE ogui_gds gds_server)
        if(NOT OPENGDS_SANITIZE MATCHES "thread")
            add_test(NAME ui_ogm_hook
                     COMMAND test_ogm_hook "${CMAKE_CURRENT_BINARY_DIR}/ogm-hook-run")
            set_tests_properties(ui_ogm_hook PROPERTIES TIMEOUT 120)
        endif()

        # The Manager's forms and pages, driven in the test's own window; it
        # needs a display (below)
        add_executable(test_ogm_pages test_ogm_pages.c)
        target_include_directories(test_ogm_pages PRIVATE "${PROJECT_SOURCE_DIR}/tests/unit")
        target_link_libraries(test_ogm_pages PRIVATE ogui_gds)
    endif()

    # The sign-in dialog against a real opengdsd; it needs a display (below)
    add_executable(test_ogui_signin test_ogui_signin.c)
    target_include_directories(test_ogui_signin PRIVATE "${PROJECT_SOURCE_DIR}/tests/unit"
                                                        "${PROJECT_SOURCE_DIR}/src/ui/gds")
    target_link_libraries(test_ogui_signin PRIVATE ogui_gds)

    # The two programs' command lines, without a display
    # (tests/help_version.cmake)
    if(NOT OPENGDS_SANITIZE MATCHES "thread")
        gds_test_help_version(ogui-demo -DGTK=ON "-DOPTIONS=--screenshot=DIR,--smoke,--version"
                              "-DWITH=--screenshot,d,--screenshot=d,--smoke" -DREFUSED=--smoke=1)
        gds_test_help_version(opengds-manager -DGTK=ON
            "-DOPTIONS=--connect=URL,--user=NAME,--password-file=FILE,--trust=CA.der,--crl=CA.crl,--screenshot=DIR,--smoke,--lost,--version"
            "-DWITH=--connect=opc.tcp://localhost:1,--user,u,--password-file=f,--trust,t,--trust=t,--crl,c,--screenshot=d,--smoke,--lost"
            -DREFUSED=--smoke=1)
        set_tests_properties(help_version_ogui-demo help_version_opengds-manager PROPERTIES
                             ENVIRONMENT "LSAN_OPTIONS=suppressions=${PROJECT_SOURCE_DIR}/tools/auditor/ui/lsan.supp:print_suppressions=0")
    endif()

    # The session's trust list reader against a GDS that returns less, or more,
    # than a Read asks for (tests/unit/fault_gds.c). Left out under TSan: GLib is
    # not instrumented, so every job in the session's queue looks like a race.
    add_executable(test_ogui_trust_list test_ogui_trust_list.c)
    target_link_libraries(test_ogui_trust_list PRIVATE ogui_net fault_gds)
    if(NOT OPENGDS_SANITIZE MATCHES "thread")
        add_test(NAME ui_trust_list
                 COMMAND test_ogui_trust_list "${CMAKE_CURRENT_BINARY_DIR}/trust-list-run")
        set_tests_properties(ui_trust_list PROPERTIES TIMEOUT 120)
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

        # The window's keyboard shortcuts and tools (docs/ui-base.md,
        # "Keyboard shortcuts"): what the shell sets up, and, where xdotool
        # is installed, what real key presses do in text fields and dialogs
        add_test(NAME ui_shell COMMAND "${XVFB_RUN}" -a -s "-screen 0 1600x1000x24"
                 "$<TARGET_FILE:test_ogui_shell>")
        set_tests_properties(ui_shell PROPERTIES TIMEOUT 120 ENVIRONMENT "${_ogui_env}")
        find_program(XDOTOOL xdotool)
        if(XDOTOOL)
            add_test(NAME ui_shell_keys
                     COMMAND "${XVFB_RUN}" -a -s "-screen 0 1600x1000x24"
                             sh "${CMAKE_CURRENT_SOURCE_DIR}/run_ogui_keys.sh"
                             "$<TARGET_FILE:test_ogui_shell>" "${CMAKE_CURRENT_BINARY_DIR}/keys-run")
            # xdotool sends X11 key presses: the window must be on the X display
            set_tests_properties(ui_shell_keys PROPERTIES TIMEOUT 120
                                 ENVIRONMENT "${_ogui_env};GDK_BACKEND=x11"
                                 PASS_REGULAR_EXPRESSION "UI KEYS TEST PASSED")
        else()
            message(STATUS "frontends: xdotool not found, ui_shell_keys test skipped")
        endif()

        add_test(NAME integration_ui_signin
                 COMMAND "${XVFB_RUN}" -a -s "-screen 0 1600x1000x24"
                         sh "${CMAKE_CURRENT_SOURCE_DIR}/run_ogui_signin.sh" "${PROJECT_BINARY_DIR}"
                         "${CMAKE_CURRENT_BINARY_DIR}/signin-run")
        set_tests_properties(integration_ui_signin PROPERTIES TIMEOUT 120 RUN_SERIAL TRUE
                             ENVIRONMENT "${_ogui_env}"
                             PASS_REGULAR_EXPRESSION "UI SIGNIN TEST PASSED")
        # windows and sign-ins that go before their answers; the same server
        add_test(NAME integration_ui_close
                 COMMAND "${XVFB_RUN}" -a -s "-screen 0 1600x1000x24"
                         sh "${CMAKE_CURRENT_SOURCE_DIR}/run_ogui_signin.sh" "${PROJECT_BINARY_DIR}"
                         "${CMAKE_CURRENT_BINARY_DIR}/close-run" close)
        set_tests_properties(integration_ui_close PROPERTIES TIMEOUT 120 RUN_SERIAL TRUE
                             ENVIRONMENT "${_ogui_env}"
                             PASS_REGULAR_EXPRESSION "UI SIGNIN TEST PASSED")

        # a renewed certificate of the trusted server is accepted without a
        # question, one of another CA is not; the same port
        add_test(NAME integration_ui_renewed
                 COMMAND "${XVFB_RUN}" -a -s "-screen 0 1600x1000x24"
                         sh "${CMAKE_CURRENT_SOURCE_DIR}/run_ogui_signin.sh" "${PROJECT_BINARY_DIR}"
                         "${CMAKE_CURRENT_BINARY_DIR}/renewed-run" renew)
        set_tests_properties(integration_ui_renewed PROPERTIES TIMEOUT 120 RUN_SERIAL TRUE
                             ENVIRONMENT "${_ogui_env}"
                             PASS_REGULAR_EXPRESSION "UI SIGNIN TEST PASSED")

        # The OpenGDS Manager against a real opengdsd: every page once, and
        # a picture of each (docs/opengds-manager.md)
        if(TARGET opengds-manager AND OPENGDS_BUILD_AUDITOR)
            add_test(NAME integration_ui_manager
                     COMMAND "${XVFB_RUN}" -a -s "-screen 0 1600x1000x24"
                             sh "${CMAKE_CURRENT_SOURCE_DIR}/run_manager.sh" "${PROJECT_BINARY_DIR}"
                             "${CMAKE_CURRENT_BINARY_DIR}/manager-run" "${CMAKE_CURRENT_BINARY_DIR}/manager-shots")
            set_tests_properties(integration_ui_manager PROPERTIES TIMEOUT 300 RUN_SERIAL TRUE
                                 ENVIRONMENT "LSAN_OPTIONS=suppressions=${PROJECT_SOURCE_DIR}/tools/auditor/ui/lsan.supp:print_suppressions=0"
                                 PASS_REGULAR_EXPRESSION "MANAGER TEST PASSED")
            add_test(NAME integration_ui_pages
                     COMMAND "${XVFB_RUN}" -a -s "-screen 0 1600x1000x24"
                             sh "${CMAKE_CURRENT_SOURCE_DIR}/run_ogm_pages.sh" "${PROJECT_BINARY_DIR}"
                             "${CMAKE_CURRENT_BINARY_DIR}/pages-run")
            set_tests_properties(integration_ui_pages PROPERTIES TIMEOUT 300 RUN_SERIAL TRUE
                                 ENVIRONMENT "${_ogui_env}"
                                 PASS_REGULAR_EXPRESSION "UI PAGES TEST PASSED")
        endif()

        # The Manager's end, also with a server that does not answer: no
        # session thread is left when the program's exit handlers run
        if(TARGET opengds-manager AND XDOTOOL AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
            add_library(atexit_threads MODULE atexit_threads.c)
            target_include_directories(atexit_threads PRIVATE "${PROJECT_SOURCE_DIR}/src")
            target_compile_definitions(atexit_threads PRIVATE _DEFAULT_SOURCE)
            add_test(NAME integration_ui_quit
                     COMMAND "${XVFB_RUN}" -a -s "-screen 0 1600x1000x24"
                             sh "${CMAKE_CURRENT_SOURCE_DIR}/run_ogui_quit.sh" "${PROJECT_BINARY_DIR}"
                             "${CMAKE_CURRENT_BINARY_DIR}/quit-run" "$<TARGET_FILE:atexit_threads>")
            set_tests_properties(integration_ui_quit PROPERTIES TIMEOUT 300 RUN_SERIAL TRUE
                                 ENVIRONMENT "${_ogui_env}"
                                 PASS_REGULAR_EXPRESSION "UI QUIT TEST PASSED")
        endif()
    else()
        message(STATUS "frontends: xvfb-run not found, ui_smoke test skipped")
    endif()
endif()
