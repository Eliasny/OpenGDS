# OpenGDS frontends: the shared base (docs/ui-base.md). The OpenGDS
# Manager, the UASM Manager (which builds OpenGDS as a subproject) and the
# OpenGDS Auditor use it. Built when GTK 4.12 or newer is found (AUTO),
# always (ON) or never (OFF).
# SPDX-License-Identifier: MPL-2.0
set(OPENGDS_BUILD_UI AUTO CACHE STRING "Build the frontends' shared GTK4 base (AUTO, ON, OFF)")
set_property(CACHE OPENGDS_BUILD_UI PROPERTY STRINGS AUTO ON OFF)
if(OPENGDS_BUILD_UI STREQUAL "OFF")
    return()
endif()
find_package(PkgConfig)
if(PKG_CONFIG_FOUND)
    pkg_check_modules(OGUI_GTK4 IMPORTED_TARGET gtk4>=4.12)
endif()
find_program(GLIB_COMPILE_RESOURCES glib-compile-resources)
if(NOT TARGET OpenSSL::Crypto)
    find_package(OpenSSL QUIET)
endif()
if(NOT OGUI_GTK4_FOUND OR NOT GLIB_COMPILE_RESOURCES OR NOT TARGET OpenSSL::Crypto)
    if(OPENGDS_BUILD_UI STREQUAL "ON")
        message(FATAL_ERROR "the frontends need gtk4 >= 4.12, glib-compile-resources and OpenSSL "
                            "(libgtk-4-dev, libglib2.0-dev-bin, libssl-dev)")
    endif()
    message(STATUS "frontends: gtk4 >= 4.12 not found, shared base not built")
    return()
endif()

# ogui_core: certificate facts, trust list comparison, texts. No GTK; GLib
# for the GBytes of ogui_cert.h.
pkg_check_modules(OGUI_GLIB REQUIRED IMPORTED_TARGET glib-2.0)
add_library(ogui_core STATIC ogui_cert.c ogui_trustdiff.c ogui_text.c)
target_include_directories(ogui_core PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}" "${PROJECT_SOURCE_DIR}/src")
target_compile_definitions(ogui_core PUBLIC _DEFAULT_SOURCE)
target_link_libraries(ogui_core PUBLIC OpenSSL::Crypto PkgConfig::OGUI_GLIB PRIVATE gds_hardening)
if(TARGET gds_common)
    target_link_libraries(ogui_core PRIVATE gds_common)
else() # the Auditor's GUI-only build
    target_sources(ogui_core PRIVATE "${PROJECT_SOURCE_DIR}/src/common/no_prompt.c")
endif()

# The style sheet and the icons as GResources (/org/opengds/ui).
file(GLOB _ogui_icons RELATIVE "${CMAKE_CURRENT_SOURCE_DIR}" CONFIGURE_DEPENDS
     "${CMAKE_CURRENT_SOURCE_DIR}/icons/ogui-*.svg")
list(SORT _ogui_icons)
set(_ogui_xml "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<gresources>\n  <gresource prefix=\"/org/opengds/ui\">\n    <file>ogui.css</file>\n")
foreach(_i IN LISTS _ogui_icons)
    string(APPEND _ogui_xml "    <file preprocess=\"xml-stripblanks\">${_i}</file>\n")
endforeach()
string(APPEND _ogui_xml "  </gresource>\n</gresources>\n")
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/ogui.gresource.xml.in" "${_ogui_xml}")
configure_file("${CMAKE_CURRENT_BINARY_DIR}/ogui.gresource.xml.in"
               "${CMAKE_CURRENT_BINARY_DIR}/ogui.gresource.xml" COPYONLY)
set(_ogui_deps "${CMAKE_CURRENT_SOURCE_DIR}/ogui.css")
foreach(_i IN LISTS _ogui_icons)
    list(APPEND _ogui_deps "${CMAKE_CURRENT_SOURCE_DIR}/${_i}")
endforeach()
foreach(_kind source header)
    if(_kind STREQUAL "source")
        set(_out "${CMAKE_CURRENT_BINARY_DIR}/ogui_resources.c")
    else()
        set(_out "${CMAKE_CURRENT_BINARY_DIR}/ogui_resources.h")
    endif()
    add_custom_command(OUTPUT "${_out}"
        COMMAND "${GLIB_COMPILE_RESOURCES}" --sourcedir "${CMAKE_CURRENT_SOURCE_DIR}"
                --generate-${_kind} --manual-register --c-name ogui --target "${_out}"
                "${CMAKE_CURRENT_BINARY_DIR}/ogui.gresource.xml"
        DEPENDS "${CMAKE_CURRENT_BINARY_DIR}/ogui.gresource.xml" ${_ogui_deps}
        COMMENT "Compiling the frontends' style and icons")
endforeach()
# generated code: compiled without the project's warning flags
add_library(ogui_resources OBJECT "${CMAKE_CURRENT_BINARY_DIR}/ogui_resources.c")
target_link_libraries(ogui_resources PRIVATE PkgConfig::OGUI_GTK4)

# ogui_gtk: the window, its parts, the dialogs and the certificate viewer.
add_library(ogui_gtk STATIC
    ogui_style.c ogui_shell.c ogui_table.c ogui_nav.c ogui_props.c ogui_alarm.c ogui_dialog.c
    ogui_certview.c ogui_pki.c "${CMAKE_CURRENT_BINARY_DIR}/ogui_resources.h"
    $<TARGET_OBJECTS:ogui_resources>)
target_include_directories(ogui_gtk PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
target_link_libraries(ogui_gtk PUBLIC ogui_core PkgConfig::OGUI_GTK4 PRIVATE gds_hardening)
if(NOT WIN32)
    target_link_libraries(ogui_gtk PUBLIC m)
endif()

# ogui_net: the connection to a server and the sign-in dialog, on
# open62541 and libgdsclient (not in the Auditor's GUI-only build).
if(TARGET gds_client)
    add_library(ogui_net STATIC ogui_session.c ogui_signin.c)
    target_compile_definitions(ogui_net PUBLIC OGUI_WITH_SESSION)
    target_link_libraries(ogui_net PUBLIC ogui_gtk gds_client PRIVATE gds_hardening)
    # A gallery of the parts with sample data: for looking at them, for
    # screenshots (--screenshot DIR) and for the smoke test (--smoke).
    add_executable(ogui-demo demo/ogui_demo.c demo/demo_certs.c)
    target_link_libraries(ogui-demo PRIVATE ogui_net gds_hardening gds_version)

    # The OpenGDS Manager's pages (docs/opengds-manager.md), a library so
    # that the UASM Manager shows the same pages, and the program.
    add_library(ogui_gds STATIC
        gds/ogm_data.c gds/ogm_manager.c gds/ogm_apps.c gds/ogm_requests.c gds/ogm_trust.c
        gds/ogm_users.c gds/ogm_audit.c gds/ogm_forms.c)
    target_include_directories(ogui_gds PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/gds")
    target_link_libraries(ogui_gds PUBLIC ogui_net PRIVATE gds_hardening)
    add_executable(opengds-manager manager/main.c)
    target_link_libraries(opengds-manager PRIVATE ogui_gds gds_hardening gds_version)
endif()
