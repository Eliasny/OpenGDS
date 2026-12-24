# Desktop UI: gdsaudit-gui (Auditor plan ui/)
# SPDX-License-Identifier: MPL-2.0
# The window is the frontends' shared base (src/ui, docs/ui-base.md):
# without it there is no desktop UI.
if(NOT TARGET ogui_gtk)
    if(OPENGDS_BUILD_AUDITOR_GUI STREQUAL "ON")
        message(FATAL_ERROR "gdsaudit-gui needs the frontends' base (OPENGDS_BUILD_UI)")
    endif()
    message(STATUS "gdsaudit-gui: the frontends' base (src/ui) is not built, desktop UI skipped")
    return()
endif()
add_executable(gdsaudit-gui app.c win_main.c page_target.c page_tests.c page_results.c
               page_compare.c dlg_allow_changes.c dlg_prompt.c
               # compiled in: the GUI-only build has no gds_common
               "${PROJECT_SOURCE_DIR}/src/common/no_prompt.c")
target_include_directories(gdsaudit-gui PRIVATE "${PROJECT_SOURCE_DIR}/src")
target_link_libraries(gdsaudit-gui PRIVATE gdsaudit_avm ogui_gtk PkgConfig::GDSAUDIT_GTK4 gds_hardening
                      gds_version)
# next to gdsaudit, where the UI looks for its engine
set_target_properties(gdsaudit-gui PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/..")
if(WIN32)
    set_target_properties(gdsaudit-gui PROPERTIES WIN32_EXECUTABLE TRUE) # no console window
endif()

# One smoke run of the real window (Auditor plan, "Shared rules"), on a
# virtual display when xvfb-run is there.
# GTK keeps allocations until exit, so the sanitizer builds suppress leaks
# inside GTK and the graphics stack (lsan.supp); under TSan, GLib's own
# threads are not instrumented, so the test is left out there.
find_program(XVFB_RUN xvfb-run)
if(XVFB_RUN AND NOT OPENGDS_SANITIZE MATCHES "thread")
    add_test(NAME gui_smoke COMMAND "${XVFB_RUN}" -a "$<TARGET_FILE:gdsaudit-gui>" --smoke)
    set_tests_properties(gui_smoke PROPERTIES TIMEOUT 60
                         ENVIRONMENT "XDG_CONFIG_HOME=${CMAKE_CURRENT_BINARY_DIR}/smoke-config;XDG_DATA_HOME=${CMAKE_CURRENT_BINARY_DIR}/smoke-data;GSETTINGS_BACKEND=memory;GTK_A11Y=none;NO_AT_BRIDGE=1;GSK_RENDERER=cairo;LSAN_OPTIONS=suppressions=${CMAKE_CURRENT_SOURCE_DIR}/lsan.supp:print_suppressions=0")
else()
    message(STATUS "gdsaudit-gui: xvfb-run not found, gui_smoke test skipped")
endif()

# The program's command line, without a display (tests/help_version.cmake):
# not on Windows, where there always is one.
if(NOT WIN32 AND NOT OPENGDS_SANITIZE MATCHES "thread")
    gds_test_help_version(gdsaudit-gui -DGTK=ON
        "-DOPTIONS=--plan=PLAN.toml,--smoke,--screenshot=DIR,--run=RUNDIR,--compare=OLDER NEWER,--select=TEST-ID,--version"
        "-DWITH=--plan=p.toml,--smoke,--screenshot,d,--run=r,--compare,a,b,--compare=a,b,--select,t"
        -DREFUSED=--smoke=1)
    set_tests_properties(help_version_gdsaudit-gui PROPERTIES
                         ENVIRONMENT "LSAN_OPTIONS=suppressions=${CMAKE_CURRENT_SOURCE_DIR}/lsan.supp:print_suppressions=0")
endif()
