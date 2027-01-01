# OpenGDS unit tests
# SPDX-License-Identifier: MPL-2.0
#
# TCP ports. open62541 listens with SO_REUSEPORT: two servers on one port both
# start, and each gets part of the other's connections. So a test that serves
# OPC UA clients has 1000 ports of its own and listens on the first one plus
# its process id modulo 1000. All are below 32768: Linux gives clients the ports
# from there up, and a server cannot listen on a port that a client holds.
# (unit_approvals, unit_owned_nodes and unit_store_slot serve no client and
# let the system choose their port.)
# A new test takes 1000 ports that are not in this list:
#    2000 unit_register_new
#    3000 unit_approval_audit
#    7000 unit_host_check
#    8000 unit_library_patches
#    9000 unit_typed_objects
#   10000 unit_directory_records
#   11000 ui_trust_list (tests/ui)     12000 unit_pull_agent
#   13000 unit_user_executable
#   14000 unit_embed             22000 unit_dca_rights
#   15000 unit_audit             23000 unit_disc_mdns
#   16000 unit_history           24000 unit_dialogs
#   17000 unit_runtime_nodes     25000, 26000 unit_embed_roles
#   18000 unit_keycred_source    27000 unit_peers
#   19000 unit_plugin_tl         28000, 29000 unit_x509_users
#         (up to 20001)          30000 unit_authz
#   21000 unit_alarms            31000 unit_sandbox (31000 and 31001 only)
# and these have fewer than 1000:
#   31100 unit_revoked_app (400)
#   31500, 32000 unit_own_config (500 each)
#   20100 unit_renew_live_exchange, unit_renew_live_connecting (900)
#   32500 unit_lockout (250)
#    4000 unit_push_keycred (500)
#    4600 unit_msg_limits (100), 4700 unit_msg_limits (100)
#    4500 unit_refused_audit (100)
#    6300 unit_server_chain (100)
#    6500 unit_registration_rights (100)
#    6600 ui_ogm_hook (tests/ui) (100)
add_executable(test_store test_store.c)
target_link_libraries(test_store PRIVATE gds_store)
add_test(NAME unit_store COMMAND test_store "${CMAKE_CURRENT_BINARY_DIR}/store-run")
add_executable(test_ca test_ca.c)
target_link_libraries(test_ca PRIVATE gds_ca)
add_test(NAME unit_ca COMMAND test_ca "${CMAKE_CURRENT_BINARY_DIR}/ca-run")
# the CA keys sealed for backups (src/ca/ca_seal.h)
add_executable(test_ca_seal test_ca_seal.c)
target_link_libraries(test_ca_seal PRIVATE gds_ca)
add_test(NAME unit_ca_seal COMMAND test_ca_seal "${CMAKE_CURRENT_BINARY_DIR}/ca-seal-run")

# what a record's certificate will name (common/url_host.h) against the CA
add_executable(test_record_hosts test_record_hosts.c)
target_link_libraries(test_record_hosts PRIVATE gds_ca)
add_test(NAME unit_record_hosts
         COMMAND test_record_hosts "${CMAKE_CURRENT_BINARY_DIR}/record-hosts-run")
# the certificate's subjectPublicKeyInfo copied from the CSR (src/ca/ca_x509.c)
add_executable(test_ca_pubkey test_ca_pubkey.c)
target_link_libraries(test_ca_pubkey PRIVATE gds_ca)
add_test(NAME unit_ca_pubkey COMMAND test_ca_pubkey)
add_executable(test_signer test_signer.c)
target_link_libraries(test_signer PRIVATE gds_signer gds_ca_ipc)
add_test(NAME unit_signer COMMAND test_signer "${CMAKE_CURRENT_BINARY_DIR}/signer-run")
add_test(NAME signer_refuses_bad_args COMMAND opengds-signer --fd 0)
set_tests_properties(signer_refuses_bad_args PROPERTIES WILL_FAIL TRUE)
# --fd and --listen are exclusive; --listen takes an absolute path
add_test(NAME signer_refuses_fd_and_listen
         COMMAND opengds-signer --fd 0 --listen /tmp/x.sock --store /x --ca-dir /x)
add_test(NAME signer_refuses_relative_listen
         COMMAND opengds-signer --listen x.sock --store /x --ca-dir /x)
# a recipients file that does not exist stops the signer before it serves
add_test(NAME signer_refuses_missing_recipients
         COMMAND opengds-signer --fd 0 --store /x --ca-dir /x --export-recipients /nonexistent)
set_tests_properties(signer_refuses_missing_recipients PROPERTIES PASS_REGULAR_EXPRESSION
                     "--export-recipients /nonexistent")
set_tests_properties(signer_refuses_fd_and_listen signer_refuses_relative_listen
                     PROPERTIES PASS_REGULAR_EXPRESSION "usage: opengds-signer")

add_executable(test_signer_hooks test_signer_hooks.c)
target_link_libraries(test_signer_hooks PRIVATE gds_signer_main gds_ca_ipc)
# tests do not run as root, which owns a recipients file (ca_seal.h)
target_link_options(test_signer_hooks PRIVATE -Wl,--wrap=gds_seal_recipients_read)
add_test(NAME unit_signer_hooks COMMAND test_signer_hooks "${CMAKE_CURRENT_BINARY_DIR}/signer-hooks-run")
set_tests_properties(unit_signer_hooks PROPERTIES TIMEOUT 120)
# the UserExecutable attribute of the GDS's methods, per session
add_executable(test_user_executable test_user_executable.c)
target_link_libraries(test_user_executable PRIVATE gds_server)
add_test(NAME unit_user_executable
         COMMAND test_user_executable "${CMAKE_CURRENT_BINARY_DIR}/user-executable-run")
set_tests_properties(unit_user_executable PROPERTIES TIMEOUT 120)
add_executable(test_server test_server.c)
target_link_libraries(test_server PRIVATE gds_server)
add_test(NAME unit_server COMMAND test_server "${CMAKE_CURRENT_BINARY_DIR}/server-run")
# which threads the server has, and from when
add_executable(test_threads test_threads.c)
target_link_libraries(test_threads PRIVATE gds_server)
add_test(NAME unit_threads COMMAND test_threads "${CMAKE_CURRENT_BINARY_DIR}/threads-run")
set_tests_properties(unit_threads PROPERTIES SKIP_RETURN_CODE 77)
add_executable(test_directory_query test_directory_query.c)
target_link_libraries(test_directory_query PRIVATE gds_server)
add_test(NAME unit_directory_query COMMAND test_directory_query
         "${CMAKE_CURRENT_BINARY_DIR}/directory-query-run")
# when a certificate is due (common/renew.h), and the GDS's own at start
add_executable(test_renew test_renew.c)
target_link_libraries(test_renew PRIVATE gds_daemon)
add_test(NAME unit_renew COMMAND test_renew "${CMAKE_CURRENT_BINARY_DIR}/renew-run")
# the GDS's own certificate exchanged while the server runs, over the wire
add_executable(test_renew_live test_renew_live.c)
target_link_libraries(test_renew_live PRIVATE gds_server gds_client)
foreach(t exchange connecting)
    add_test(NAME unit_renew_live_${t}
             COMMAND test_renew_live "${CMAKE_CURRENT_BINARY_DIR}/renew-live-${t}-run" ${t})
    # one port block for both
    set_tests_properties(unit_renew_live_${t} PROPERTIES TIMEOUT 120 RESOURCE_LOCK renew_live_port)
endforeach()
# the CA certificate after the GDS's own in OpenSecureChannel, and reading it
add_executable(test_server_chain test_server_chain.c)
target_link_libraries(test_server_chain PRIVATE gds_server gds_client)
add_test(NAME unit_server_chain
         COMMAND test_server_chain "${CMAKE_CURRENT_BINARY_DIR}/server-chain-run")
set_tests_properties(unit_server_chain PROPERTIES TIMEOUT 120)
# the records of the Directory and who may change them, over the wire
add_executable(test_directory_records test_directory_records.c)
target_link_libraries(test_directory_records PRIVATE gds_server gds_client)
add_test(NAME unit_directory_records COMMAND test_directory_records
         "${CMAKE_CURRENT_BINARY_DIR}/directory-records-run")
set_tests_properties(unit_directory_records PROPERTIES TIMEOUT 120)
# the embedder's registration hook (OPC 10000-12 §6.2, §6.5.6 to §6.5.8)
add_executable(test_registration_rights test_registration_rights.c)
target_link_libraries(test_registration_rights PRIVATE gds_server gds_client)
add_test(NAME unit_registration_rights COMMAND test_registration_rights
         "${CMAKE_CURRENT_BINARY_DIR}/registration-rights-run")
set_tests_properties(unit_registration_rights PROPERTIES TIMEOUT 300)
add_executable(test_daemon_config test_daemon_config.c)
target_link_libraries(test_daemon_config PRIVATE gds_daemon)
add_test(NAME unit_daemon_config COMMAND test_daemon_config)
# opengdsd itself: a refused application_uri stops it before anything exists
add_test(NAME unit_opengdsd_uri
         COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run_config_uri.sh" "${CMAKE_BINARY_DIR}"
                 "${CMAKE_CURRENT_BINARY_DIR}/config-uri-run")
set_tests_properties(unit_opengdsd_uri PROPERTIES TIMEOUT 150)
add_test(NAME gdsadm_refuses_bad_args COMMAND gdsadm apps list)
set_tests_properties(gdsadm_refuses_bad_args PROPERTIES WILL_FAIL TRUE)
# approve without the request id, and with a request id that is not a GUID
add_test(NAME gdsadm_approve_refuses_bad_args
         COMMAND gdsadm approvals approve --url opc.tcp://localhost:1 --user u
                 --password-file /x --trust /x)
add_test(NAME gdsadm_approve_refuses_bad_id
         COMMAND gdsadm approvals approve --url opc.tcp://localhost:1 --user u
                 --password-file /x --trust /x not-a-guid)
set_tests_properties(gdsadm_approve_refuses_bad_args PROPERTIES PASS_REGULAR_EXPRESSION "usage: gdsadm")
set_tests_properties(gdsadm_approve_refuses_bad_id PROPERTIES PASS_REGULAR_EXPRESSION "not a request id")
# the device's host check where there is no device, or no URL to compare
add_test(NAME gdsadm_refuses_device_option
         COMMAND gdsadm apps unregister urn:x --suppress-device-hostname-invalid)
set_tests_properties(gdsadm_refuses_device_option PROPERTIES
                     PASS_REGULAR_EXPRESSION "this command connects to no device")
add_test(NAME gdsadm_refuses_device_option_reverse
         COMMAND gdsadm push now urn:x --reverse-port 4843 --suppress-device-hostname-invalid)
set_tests_properties(gdsadm_refuses_device_option_reverse PROPERTIES
                     PASS_REGULAR_EXPRESSION "does nothing with --reverse-port")
# a device's ApplicationUri of 1024 bytes (GDS_MAX_APPLICATION_URI) gets as far
# as the files, one byte more is refused
string(REPEAT "x" 1020 uri_rest)
set(push_setup gdsadm push setup --server-cert /x --server-url opc.tcp://localhost:1
    --gds opc.tcp://localhost:1 --cert /x --key /x --trust /x --user u --password-file /x)
add_test(NAME gdsadm_takes_longest_device_uri
         COMMAND ${push_setup} --server-uri "urn:${uri_rest}")
set_tests_properties(gdsadm_takes_longest_device_uri PROPERTIES
                     PASS_REGULAR_EXPRESSION "reading the certificate")
add_test(NAME gdsadm_refuses_longer_device_uri
         COMMAND ${push_setup} --server-uri "urn:x${uri_rest}")
set_tests_properties(gdsadm_refuses_longer_device_uri PROPERTIES
                     PASS_REGULAR_EXPRESSION "usage: gdsadm push setup")
add_test(NAME opengdsd_refuses_bad_args COMMAND opengdsd)
set_tests_properties(opengdsd_refuses_bad_args PROPERTIES WILL_FAIL TRUE)
# --help, --version and a wrong option of each command-line program
foreach(p opengdsd opengds-signer gdsadm gdsctl)
    gds_test_help_version(${p})
endforeach()
add_executable(test_plugin_abi test_plugin_abi.c)
target_link_libraries(test_plugin_abi PRIVATE gds_server)
add_test(NAME unit_plugin_abi COMMAND test_plugin_abi "${CMAKE_CURRENT_BINARY_DIR}/plugin-run")

add_executable(test_push_select test_push_select.c)
target_link_libraries(test_push_select PRIVATE gds_push)
add_test(NAME unit_push_select COMMAND test_push_select)
add_executable(test_embed test_embed.c)
target_link_libraries(test_embed PRIVATE gds_server)
add_test(NAME unit_embed COMMAND test_embed "${CMAKE_CURRENT_BINARY_DIR}/embed-run")
add_executable(test_store_slot test_store_slot.c)
target_link_libraries(test_store_slot PRIVATE gds_server)
add_test(NAME unit_store_slot COMMAND test_store_slot "${CMAKE_CURRENT_BINARY_DIR}/slot-run")
add_executable(test_approvals test_approvals.c)
target_link_libraries(test_approvals PRIVATE gds_server)
add_test(NAME unit_approvals COMMAND test_approvals "${CMAKE_CURRENT_BINARY_DIR}/approvals-run")
set_tests_properties(unit_approvals PROPERTIES TIMEOUT 120)
add_executable(test_approval_audit test_approval_audit.c)
target_link_libraries(test_approval_audit PRIVATE gds_server)
add_test(NAME unit_approval_audit
         COMMAND test_approval_audit "${CMAKE_CURRENT_BINARY_DIR}/approval-audit-run")
set_tests_properties(unit_approval_audit PROPERTIES TIMEOUT 120)

add_executable(test_cert_requests test_cert_requests.c)
target_link_libraries(test_cert_requests PRIVATE gds_server)
add_test(NAME unit_cert_requests
         COMMAND test_cert_requests "${CMAKE_CURRENT_BINARY_DIR}/cert-requests-run")
set_tests_properties(unit_cert_requests PROPERTIES TIMEOUT 120)

# the events of refused requests and their limits (src/server/gds_refused.c)
add_executable(test_refused_audit test_refused_audit.c)
target_link_libraries(test_refused_audit PRIVATE gds_server)
add_test(NAME unit_refused_audit
         COMMAND test_refused_audit "${CMAKE_CURRENT_BINARY_DIR}/refused-audit-run")
set_tests_properties(unit_refused_audit PROPERTIES TIMEOUT 120)

add_executable(test_audit test_audit.c)
target_link_libraries(test_audit PRIVATE gds_server)
add_test(NAME unit_audit COMMAND test_audit "${CMAKE_CURRENT_BINARY_DIR}/audit-run")
set_tests_properties(unit_audit PROPERTIES TIMEOUT 120)
add_executable(test_history test_history.c)
target_link_libraries(test_history PRIVATE gds_server)
add_test(NAME unit_history COMMAND test_history "${CMAKE_CURRENT_BINARY_DIR}/history-run")
set_tests_properties(unit_history PROPERTIES TIMEOUT 120 SKIP_RETURN_CODE 77)

add_executable(test_runtime_nodes test_runtime_nodes.c)
target_link_libraries(test_runtime_nodes PRIVATE gds_server)
add_test(NAME unit_runtime_nodes COMMAND test_runtime_nodes "${CMAKE_CURRENT_BINARY_DIR}/runtime-run")
# issue #49: the nodes OpenGDS owns stay out of an embedder's reach
add_executable(test_owned_nodes test_owned_nodes.c)
target_link_libraries(test_owned_nodes PRIVATE gds_server)
add_test(NAME unit_owned_nodes COMMAND test_owned_nodes "${CMAKE_CURRENT_BINARY_DIR}/owned-run")
set_tests_properties(unit_owned_nodes PROPERTIES TIMEOUT 120)
# issue #49: Properties and methods of an embedder's typed objects
add_executable(test_typed_objects test_typed_objects.c)
target_link_libraries(test_typed_objects PRIVATE gds_server)
add_test(NAME unit_typed_objects COMMAND test_typed_objects "${CMAKE_CURRENT_BINARY_DIR}/typed-run")
set_tests_properties(unit_typed_objects PROPERTIES TIMEOUT 120)

add_executable(test_verify_audit test_verify_audit.c)
target_link_libraries(test_verify_audit PRIVATE gds_verify_audit)
add_test(NAME unit_verify_audit
         COMMAND test_verify_audit "${CMAKE_CURRENT_BINARY_DIR}/verify-audit-run" "$<TARGET_FILE:gdsctl>")

add_executable(test_revoke test_revoke.c)
target_link_libraries(test_revoke PRIVATE gds_server)
add_test(NAME unit_revoke COMMAND test_revoke "${CMAKE_CURRENT_BINARY_DIR}/revoke-run")
set_tests_properties(unit_revoke PROPERTIES TIMEOUT 120)
# what a revoked certificate still allows at the GDS (Part 12 §7.9.6)
add_executable(test_revoked_app test_revoked_app.c)
target_link_libraries(test_revoked_app PRIVATE gds_server)
add_test(NAME unit_revoked_app COMMAND test_revoked_app "${CMAKE_CURRENT_BINARY_DIR}/revoked-app-run")
set_tests_properties(unit_revoked_app PROPERTIES TIMEOUT 120)
# and what a revocation does to the trust lists and their LastUpdateTime
add_executable(test_revoked_lists test_revoked_lists.c)
target_link_libraries(test_revoked_lists PRIVATE gds_server)
add_test(NAME unit_revoked_lists COMMAND test_revoked_lists "${CMAKE_CURRENT_BINARY_DIR}/revoked-lists-run")
set_tests_properties(unit_revoked_lists PROPERTIES TIMEOUT 120)
add_executable(test_sandbox test_sandbox.c)
target_link_libraries(test_sandbox PRIVATE gds_common Threads::Threads)
add_test(NAME unit_sandbox COMMAND test_sandbox "${CMAKE_CURRENT_BINARY_DIR}/sandbox-run")

add_executable(test_embed_roles test_embed_roles.c)
target_link_libraries(test_embed_roles PRIVATE gds_server)
add_test(NAME unit_embed_roles COMMAND test_embed_roles "${CMAKE_CURRENT_BINARY_DIR}/roles-run")

add_executable(test_x509_users test_x509_users.c)
target_link_libraries(test_x509_users PRIVATE gds_server gds_client)
add_test(NAME unit_x509_users COMMAND test_x509_users "${CMAKE_CURRENT_BINARY_DIR}/x509-users-run")

# what is left of the GDS's own ServerConfiguration (src/server/gds_own_config.c)
add_executable(test_own_config test_own_config.c)
target_link_libraries(test_own_config PRIVATE gds_server)
add_test(NAME unit_own_config COMMAND test_own_config "${CMAKE_CURRENT_BINARY_DIR}/own-config-run")
set_tests_properties(unit_own_config PROPERTIES TIMEOUT 120)

# OpenSSL asks for no pass phrase at the terminal (src/common/no_prompt.c)
add_executable(test_no_prompt test_no_prompt.c)
target_link_libraries(test_no_prompt PRIVATE gds_common)
add_test(NAME unit_no_prompt COMMAND test_no_prompt)
set_tests_properties(unit_no_prompt PROPERTIES TIMEOUT 60)

# the certificate must name the Server, before anything is sent to it
add_executable(test_host_check test_host_check.c)
target_link_libraries(test_host_check PRIVATE gds_client)
add_test(NAME unit_host_check COMMAND test_host_check)
set_tests_properties(unit_host_check PROPERTIES TIMEOUT 180)

# libgdsclient without a GDS: hosts in URLs, names in a CSR, no trust list
add_executable(test_client test_client.c)
target_link_libraries(test_client PRIVATE gds_client)
add_test(NAME unit_client COMMAND test_client)
# The pull agent against a GDS that loses answers, forgets requests, returns
# short Reads and so on; tests/ui uses the same GDS
add_library(fault_gds STATIC fault_gds.c)
target_include_directories(fault_gds PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(fault_gds PUBLIC gds_server)
add_executable(test_pull_agent test_pull_agent.c)
target_link_libraries(test_pull_agent PRIVATE fault_gds gds_client)
add_test(NAME unit_pull_agent COMMAND test_pull_agent "${CMAKE_CURRENT_BINARY_DIR}/pull-agent-run")
set_tests_properties(unit_pull_agent PROPERTIES TIMEOUT 240)
# FindApplications before RegisterApplication (gdsc_register_new), against that
# GDS
add_executable(test_register_new test_register_new.c)
target_link_libraries(test_register_new PRIVATE fault_gds gds_client)
add_test(NAME unit_register_new
         COMMAND test_register_new "${CMAKE_CURRENT_BINARY_DIR}/register-new-run")
set_tests_properties(unit_register_new PROPERTIES TIMEOUT 120)

add_executable(test_backup test_backup.c)
target_link_libraries(test_backup PRIVATE gds_backup)
# the test looks at every file the backup makes and writes at that moment, and
# removes one between the listing and the open
target_link_options(test_backup PRIVATE
                    "LINKER:--wrap=open,--wrap=openat,--wrap=mkdir,--wrap=mkdirat,--wrap=write")
add_test(NAME unit_backup
         COMMAND test_backup "${CMAKE_CURRENT_BINARY_DIR}/backup-run" "$<TARGET_FILE:gdsctl>")

add_executable(test_alarms test_alarms.c)
target_link_libraries(test_alarms PRIVATE gds_server)
add_test(NAME unit_alarms COMMAND test_alarms "${CMAKE_CURRENT_BINARY_DIR}/alarms-run")
set_tests_properties(unit_alarms PROPERTIES TIMEOUT 120)

add_executable(test_gdsadm_import test_gdsadm_import.c
               "${PROJECT_SOURCE_DIR}/src/daemon/gdsadm_import.c")
target_include_directories(test_gdsadm_import PRIVATE "${PROJECT_SOURCE_DIR}/src/daemon")
target_link_libraries(test_gdsadm_import PRIVATE gds_server)
add_test(NAME unit_gdsadm_import COMMAND test_gdsadm_import)

add_executable(test_registrar test_registrar.c)
target_link_libraries(test_registrar PRIVATE gds_server)
add_test(NAME unit_registrar COMMAND test_registrar "${CMAKE_CURRENT_BINARY_DIR}/registrar-run")
set_tests_properties(unit_registrar PROPERTIES TIMEOUT 120)

add_executable(test_role_boolean test_role_boolean.c)
target_link_libraries(test_role_boolean PRIVATE gds_server)
add_test(NAME unit_role_boolean COMMAND test_role_boolean "${CMAKE_CURRENT_BINARY_DIR}/role-boolean-run")

add_executable(test_peers test_peers.c)
target_link_libraries(test_peers PRIVATE gds_server)
add_test(NAME unit_peers COMMAND test_peers "${CMAKE_CURRENT_BINARY_DIR}/peers-run")

add_executable(test_dca_rights test_dca_rights.c)
target_link_libraries(test_dca_rights PRIVATE gds_server gds_client)
add_test(NAME unit_dca_rights COMMAND test_dca_rights "${CMAKE_CURRENT_BINARY_DIR}/dca-run")
set_tests_properties(unit_dca_rights PROPERTIES TIMEOUT 120)
add_executable(test_trustlist_write test_trustlist_write.c)
target_link_libraries(test_trustlist_write PRIVATE gds_server)
add_test(NAME unit_trustlist_write COMMAND test_trustlist_write
         "${CMAKE_CURRENT_BINARY_DIR}/tlwrite-run")
set_tests_properties(unit_trustlist_write PROPERTIES TIMEOUT 120)

add_executable(test_plugin_tl test_plugin_tl.c)
target_link_libraries(test_plugin_tl PRIVATE gds_server OpenSSL::Crypto)
add_test(NAME unit_plugin_tl COMMAND test_plugin_tl "${CMAKE_CURRENT_BINARY_DIR}/plugin-tl-run")
set_tests_properties(unit_plugin_tl PROPERTIES TIMEOUT 120)

add_executable(test_dialogs test_dialogs.c)
target_link_libraries(test_dialogs PRIVATE gds_server)
add_test(NAME unit_dialogs COMMAND test_dialogs "${CMAKE_CURRENT_BINARY_DIR}/dialogs-run")
set_tests_properties(unit_dialogs PROPERTIES TIMEOUT 120)
add_executable(test_keypair_map test_keypair_map.c)
target_link_libraries(test_keypair_map PRIVATE gds_server)
add_test(NAME unit_keypair_map COMMAND test_keypair_map)

# OpenGDS W3: the push engine's timing rules, the push target list and the
# push-scheduling slot
add_executable(test_push_sched test_push_sched.c)
target_link_libraries(test_push_sched PRIVATE gds_push_engine)
add_test(NAME unit_push_sched COMMAND test_push_sched)
# whom a trust list vouches for (OPC 10000-12 §7.8.2.8, §7.7.2 Table 22)
add_executable(test_push_trust test_push_trust.c)
target_link_libraries(test_push_trust PRIVATE gds_push)
add_test(NAME unit_push_trust COMMAND test_push_trust)
# a KeyCredential whose secret the service encrypts for the device
add_executable(test_push_keycred test_push_keycred.c)
target_link_libraries(test_push_keycred PRIVATE gds_push Threads::Threads)
add_test(NAME unit_push_keycred COMMAND test_push_keycred)
set_tests_properties(unit_push_keycred PROPERTIES TIMEOUT 120)
add_executable(test_push_targets test_push_targets.c)
target_link_libraries(test_push_targets PRIVATE gds_push_engine)
add_test(NAME unit_push_targets COMMAND test_push_targets "${CMAKE_CURRENT_BINARY_DIR}/push-targets-run")
add_executable(test_keycred test_keycred.c)
target_link_libraries(test_keycred PRIVATE gds_server)
add_test(NAME unit_keycred COMMAND test_keycred "${CMAKE_CURRENT_BINARY_DIR}/keycred-run")
set_tests_properties(unit_keycred PROPERTIES TIMEOUT 120)

add_executable(test_keycred_source test_keycred_source.c)
target_link_libraries(test_keycred_source PRIVATE gds_server)
add_test(NAME unit_keycred_source COMMAND test_keycred_source "${CMAKE_CURRENT_BINARY_DIR}/keycred-source-run")
set_tests_properties(unit_keycred_source PROPERTIES TIMEOUT 120)

# failed identity checks and their limits (src/server/gds_lockout.c)
add_executable(test_lockout test_lockout.c)
target_link_libraries(test_lockout PRIVATE gds_server)
# the test counts the passwords the server hashes, and spoils an encrypted one
target_link_options(test_lockout PRIVATE "LINKER:--wrap=PKCS5_PBKDF2_HMAC"
                    "LINKER:--wrap=EVP_PKEY_encrypt")
add_test(NAME unit_lockout COMMAND test_lockout "${CMAKE_CURRENT_BINARY_DIR}/lockout-run")
set_tests_properties(unit_lockout PROPERTIES TIMEOUT 240)

# OpenGDS O5: the AuthorizationService (Part 12 §9.6)
add_executable(test_authz test_authz.c)
target_link_libraries(test_authz PRIVATE gds_server)
add_test(NAME unit_authz COMMAND test_authz "${CMAKE_CURRENT_BINARY_DIR}/authz-run")
set_tests_properties(unit_authz PROPERTIES TIMEOUT 120)
# mDNS announce (OPC 10000-12 Annex C; src/disc/)
if(OPENGDS_WITH_MDNS)
    add_executable(test_disc_mdns test_disc_mdns.c)
    target_link_libraries(test_disc_mdns PRIVATE gds_server)
    add_test(NAME unit_disc_mdns COMMAND test_disc_mdns "${CMAKE_CURRENT_BINARY_DIR}/disc-mdns-run")
    # 77: the host cannot open the mDNS multicast socket
    set_tests_properties(unit_disc_mdns PROPERTIES SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
endif()

# gdsadm watch output (src/daemon/gdsadm_watch.c)
add_executable(test_gdsadm_watch test_gdsadm_watch.c "${PROJECT_SOURCE_DIR}/src/daemon/gdsadm_watch.c")
target_include_directories(test_gdsadm_watch PRIVATE "${PROJECT_SOURCE_DIR}/src/daemon")
target_link_libraries(test_gdsadm_watch PRIVATE gds_client)
add_test(NAME unit_gdsadm_watch COMMAND test_gdsadm_watch)
add_test(NAME gdsadm_watch_refuses_bad_args COMMAND gdsadm watch --url opc.tcp://localhost:1 --count 0)
set_tests_properties(gdsadm_watch_refuses_bad_args PROPERTIES PASS_REGULAR_EXPRESSION "usage: gdsadm watch")

# the carried open62541 patches that nothing of ours uses yet (docs/upstream/)
add_executable(test_library_patches test_library_patches.c)
target_link_libraries(test_library_patches PRIVATE open62541::open62541 gds_hardening)
target_compile_definitions(test_library_patches PRIVATE _DEFAULT_SOURCE)
target_include_directories(test_library_patches PRIVATE "${PROJECT_SOURCE_DIR}/src")
add_test(NAME unit_library_patches COMMAND test_library_patches)
set_tests_properties(unit_library_patches PROPERTIES TIMEOUT 120)

# the limits on a message, and the answers the GDS cuts to fit into one
add_executable(test_msg_limits test_msg_limits.c)
target_link_libraries(test_msg_limits PRIVATE gds_server gds_client)
add_test(NAME unit_msg_limits
         COMMAND test_msg_limits "${CMAKE_CURRENT_BINARY_DIR}/msg-limits-run")
set_tests_properties(unit_msg_limits PROPERTIES TIMEOUT 300)
# every configuration of open62541 in src and tools/auditor gets the limits
add_test(NAME limits_rule
         COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/../limits_rule.sh" "${PROJECT_SOURCE_DIR}")
