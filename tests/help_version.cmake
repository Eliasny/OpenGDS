# OpenGDS - test of one program's --help, --version and wrong option.
# SPDX-License-Identifier: MPL-2.0
#
#   cmake -DPROGRAM=<file> -DNAME=<program> -DVERSION=<x.y.z> [-DGTK=ON
#         -DOPTIONS=<option>,... -DWITH=<argument>,... -DREFUSED=<argument>]
#         -P help_version.cmake
#
# Every program prints "<program> <version>" for --version and its usage
# for --help and -h, on stdout with exit status 0. The command-line
# programs take them as the first argument, whatever follows. They refuse
# a wrong option as before: that usage on stderr and exit status 2, as
# without arguments.
# GTK: a desktop program. GApplication prints its --help and refuses a
# wrong option with status 1. The help lists each of OPTIONS (as it shows
# them: --connect=URL). WITH are options of the program, some written
# --connect URL and some --connect=URL: the program takes them all, and
# --help and --version work next to them. REFUSED is an option written in
# a way the program does not take: an error, not passed over.
# Nothing here has a display, so nothing tested here may need one.
cmake_minimum_required(VERSION 3.20)

foreach(v PROGRAM NAME VERSION)
    if(NOT DEFINED ${v})
        message(FATAL_ERROR "help_version.cmake: -D${v}=... is missing")
    endif()
endforeach()
string(REPLACE "," ";" OPTIONS "${OPTIONS}")
string(REPLACE "," ";" WITH "${WITH}")
unset(ENV{DISPLAY})
unset(ENV{WAYLAND_DISPLAY})
set(ENV{GDK_BACKEND} x11) # not a Wayland session's default display

# run(<argument>...): PROGRAM's exit status, stdout and stderr in rc, out, err
function(run)
    execute_process(COMMAND "${PROGRAM}" ${ARGN} TIMEOUT 60
                    RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE err)
    set(args "${ARGN}" PARENT_SCOPE)
    set(rc "${rc}" PARENT_SCOPE)
    set(out "${out}" PARENT_SCOPE)
    set(err "${err}" PARENT_SCOPE)
endfunction()

# The last run was wrong: say how, with what it gave. The script goes on
# and ends with an error.
function(wrong what)
    string(REPLACE ";" " " shown "${args}")
    message(SEND_ERROR "${NAME} ${shown}: ${what}\n"
                       "exit status: ${rc}\nstdout: ${out}\nstderr: ${err}")
endfunction()

function(expect_version)
    if(NOT rc STREQUAL "0" OR NOT out STREQUAL "${NAME} ${VERSION}\n" OR NOT err STREQUAL "")
        wrong("expected \"${NAME} ${VERSION}\" on stdout and exit status 0")
    endif()
endfunction()

function(expect_help)
    if(NOT rc STREQUAL "0" OR NOT out STREQUAL help OR NOT err STREQUAL "")
        wrong("expected what --help prints, on stdout, and exit status 0")
    endif()
endfunction()

# a command-line program's answer to a wrong or missing argument
function(expect_usage_error)
    if(NOT rc STREQUAL "2" OR NOT out STREQUAL "" OR NOT err STREQUAL help)
        wrong("expected the usage on stderr and exit status 2")
    endif()
endfunction()

run(--version)
expect_version()

run(--help)
set(help "${out}")
if(NOT rc STREQUAL "0" OR help STREQUAL "" OR NOT err STREQUAL "")
    wrong("expected the usage on stdout and exit status 0")
endif()
run(-h)
expect_help()

if(NOT GTK)
    if(NOT help MATCHES "^usage: ")
        message(SEND_ERROR "${NAME} --help: no usage:\n${help}")
    endif()
    run(--version --no-such-option)
    expect_version()
    run(--help --no-such-option)
    expect_help()
    run(--no-such-option)
    expect_usage_error()
    run()
    expect_usage_error()
else()
    foreach(o IN LISTS OPTIONS)
        string(FIND "${help}" "\n  ${o} " at)
        if(at EQUAL -1)
            message(SEND_ERROR "${NAME} --help does not list ${o}:\n${help}")
        endif()
    endforeach()
    run(--no-such-option)
    if(NOT rc STREQUAL "1" OR NOT out STREQUAL "" OR NOT err MATCHES "--no-such-option")
        wrong("expected GApplication's error message and exit status 1")
    endif()
    # with an option left over it would not get as far as the display
    run(${WITH})
    if(NOT rc STREQUAL "1" OR NOT out STREQUAL "" OR NOT err MATCHES "open display")
        wrong("expected the options taken, then no display and exit status 1")
    endif()
    run(${WITH} --gapplication-service --help)
    expect_help()
    run(${WITH} --gapplication-service --version)
    expect_version()
    run(${REFUSED})
    if(NOT rc STREQUAL "1" OR NOT out STREQUAL "" OR err STREQUAL "" OR err MATCHES "open display")
        wrong("expected an error message and exit status 1")
    endif()
endif()
