/* OpenGDS - opengdsd configuration file.
 *
 * One `key = value` per line; '#' starts a comment line; unknown keys and
 * repeated keys are errors. Paths must be absolute.
 *
 *   application_uri  = urn:example:opengds          (required) a URI: printable
 *                      ASCII without spaces, with a ':', at most
 *                      GDSD_MAX_URI characters; with another value opengdsd
 *                      does not start
 *   application_name = OpenGDS                      (default)
 *   product_uri      = https://opengds.org/opengds  (default)
 *   port             = 58810                        (default; 0 = any)
 *   hostname         = gds.example.com, 192.0.2.7   (the names and addresses the GDS
 *                      is reached at, at most GDSD_MAX_HOSTS, separated by
 *                      commas; default: all interfaces, and the host's name.
 *                      The first is the one in the endpoint URL and of the
 *                      listening address. Every one is in the GDS's own
 *                      certificate (OPC 10000-4 §5.5.1 "Servers shall add all
 *                      possible HostNames"): a certificate that lacks one is
 *                      replaced at the next start)
 *   loopback_only    = false                        (true: listen on 127.0.0.1 only)
 *   data_dir         = /var/lib/opengds             (required: store and own certificate)
 *   users_file       = /etc/opengds/users           (required)
 *   organization     = Example Oy                   (O= in issued certificates)
 *   ca_dir           = /var/lib/opengds-signer/ca   (required)
 *   signer           = /usr/libexec/opengds/opengds-signer  (opengdsd starts the signer itself)
 *   signer_socket    = /run/opengds/signer.sock     (connect to a signer started by systemd,
 *                                                    opengds-signer.socket; production)
 *   (neither: the CA runs in opengdsd, development only)
 *   ca_passphrase_file = /etc/opengds/ca-passphrase (default: $CREDENTIALS_DIRECTORY/ca-passphrase)
 *   approval         = renewals                     (default) which certificate requests
 *                      are approved on arrival: auto (all), renewals (an
 *                      application with a valid certificate in that group),
 *                      manual (none); the others wait for a
 *                      RegistrationAuthorityAdmin (Respond2 on their dialog)
 *   renew_before_days = 30                        (default) GetCertificateStatus asks
 *                      an application for a new certificate (UpdateRequired,
 *                      OPC 10000-12 §7.9.10) this many days before the old one
 *                      expires, 1..3650; a short-lived certificate not before two
 *                      thirds of its lifetime. The GDS's own certificate is
 *                      renewed by the same rule, at start and while it runs
 *   keycred_service  = mqtt urn:example:broker http://opcfoundation.org/UA-Profile/Authentication/mqtt-username
 *                      a KeyCredentialService (OPC 10000-12 §8.5): name,
 *                      ResourceUri and its ProfileUris (comma-separated);
 *                      may be repeated, up to GDSD_MAX_KC times. Requests
 *                      follow `approval` like certificate requests.
 *   authorization_service = false                 (default) true: the AuthorizationService
 *                      (OPC 10000-12 §9.6) issues AccessTokens for registered Servers,
 *                      signed by a key that the CA backend (the signer) holds
 *   authorization_service_uri = urn:...           (ServiceUri; default: application_uri
 *                                                    followed by /AuthorizationService)
 *   access_token_lifetime  = 3600                 (seconds, 60..86400)
 *   refresh_token_lifetime = 86400                (seconds, 0..2592000; 0: no RefreshTokens)
 *
 * The push engine (docs/push.md "Scheduled pushes"; off by default):
 *   push             = true                         (manage the push targets)
 *   push_interval    = 60       seconds between looks for due jobs (1..86400)
 *   push_concurrency = 4        jobs at once (1..64)
 *   push_jitter      = 300      random delay of every job, seconds (0..86400)
 *   push_backoff_min = 60       first retry after a failure, seconds; doubles
 *   push_backoff_max = 21600    up to this (1..2592000, >= push_backoff_min)
 *   push_rejected_interval = 3600  GetRejectedList period, seconds; 0 = never
 *   push_hostname_check = report   (default) a Server whose certificate does not
 *                      name the host of its endpoint is pushed to all the same,
 *                      with a log line and an audit event; enforce: it is not,
 *                      and no certificate is renewed that would not name it
 *   mdns             = false                        (default) true: announce the GDS on
 *                      the MulticastSubnet with capability GDS and answer
 *                      FindServersOnNetwork (OPC 10000-12 Annex C; src/disc/).
 *                      Not with loopback_only. Part 12 §5.2: mDNS is insecure,
 *                      leave it off where hosts can be impersonated
 *   mdns_server_name = OpenGDS                      (default: application_name) the mDNS
 *                      service instance name, at most 63 bytes, no '.'
 *   mdns_interface   = 192.0.2.10                   (default: all) IPv4 address of the
 *                      interface to announce on
 *
 *   password_min_length = 15                       (default) PasswordLength low of the OPC
 *                      10000-18 UserManagement, 8..256 characters (NIST SP
 *                      800-63B-4 §3.1.1.2 asks 15 for a password alone)
 *   single_admin     = false                        (default) true lets one identity hold
 *                      SecurityAdmin, CertificateAuthorityAdmin and
 *                      RegistrationAuthorityAdmin together (Part 18 AddIdentity;
 *                      separation of duties, docs/architecture.md)
 *   max_sessions     = 500                          (default) concurrent Sessions, 1..1000;
 *                      SecureChannels get a tenth more (docs/opengdsd.md)
 *
 * With `signer` or `signer_socket` the CA key never enters opengdsd
 * (decision G1). With `signer` the passphrase file path (not its content)
 * is passed to the child; with `signer_socket` the signer's own unit holds
 * the passphrase and opengdsd never sees it. The two keys are exclusive.
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_DAEMON_CONFIG_H
#define OPENGDS_DAEMON_CONFIG_H

#include <stdbool.h>
#include <stdint.h>

#include "common/compiler.h"
#include "common/errors.h"
#include "common/limits.h"
#include "common/url_host.h"

#define GDSD_MAX_VALUE 1024
#define GDSD_MAX_KC 8          /* keycred_service lines */
#define GDSD_MAX_KC_PROFILES 8 /* ProfileUris per service */
#define GDSD_MAX_HOSTS 8       /* names and addresses in hostname */
/* the longest application_uri: with its NUL it fills GDSD_MAX_VALUE */
#define GDSD_MAX_URI (GDSD_MAX_VALUE - 1)
#define GDSD_URI_SHOWN 80      /* of a refused application_uri */

/* One keycred_service line; the profile URIs are NUL-separated in
 * profiles, profile[i] their offsets. */
typedef struct {
    char name[65];
    char resourceUri[GDSD_MAX_VALUE];
    char profiles[GDSD_MAX_VALUE];
    uint16_t profile[GDSD_MAX_KC_PROFILES];
    uint8_t nProfiles;
} gdsd_keycred;

typedef struct {
    char applicationUri[GDSD_MAX_VALUE];
    char applicationName[GDSD_MAX_VALUE];
    char productUri[GDSD_MAX_VALUE];
    char hostname[GDSD_MAX_VALUE]; /* the first of `hostname`, without brackets */
    char dataDir[GDS_MAX_PATH];
    char usersFile[GDS_MAX_PATH];
    char organization[GDSD_MAX_VALUE];
    char caDir[GDS_MAX_PATH];
    char signer[GDS_MAX_PATH];
    char signerSocket[GDS_MAX_PATH];
    char caPassphraseFile[GDS_MAX_PATH];
    uint16_t port;
    bool loopbackOnly;
    bool singleAdmin;
    uint8_t approval; /* GDSD_APPROVE_* */
    bool push;
    uint32_t pushIntervalS, pushConcurrency, pushJitterS, pushBackoffMinS, pushBackoffMaxS,
        pushRejectedS;
    gdsd_keycred keycred[GDSD_MAX_KC];
    uint8_t nKeycred;
    bool authorizationService;
    char authorizationServiceUri[GDSD_MAX_VALUE];
    uint32_t accessTokenLifetime;  /* seconds */
    uint32_t refreshTokenLifetime; /* seconds; 0: none */
    bool mdns;
    char mdnsServerName[GDSD_MAX_VALUE];
    char mdnsInterface[GDSD_MAX_VALUE];
    uint32_t passwordMinLength;
    uint32_t maxSessions;          /* concurrent Sessions (plan: 500) */
    uint32_t renewBeforeDays;
    char moreHosts[GDSD_MAX_HOSTS - 1][GDS_MAX_HOST + 1]; /* the rest of `hostname` */
    uint8_t nMoreHosts;
    bool pushEnforceHostname; /* push_hostname_check = enforce */
    /* gdsd_config_parse failed on this entry of `hostname`, cut if too long */
    bool hostRefused;
    char refusedHost[GDS_MAX_HOST + 1];
    /* gdsd_config_parse failed on application_uri. refusedUri is the value for
     * a message: '?' for what is not printable ASCII, "..." where it is cut */
    bool uriRefused;
    char refusedUri[GDSD_URI_SHOWN + sizeof("...")];
} gdsd_config;

#define GDSD_PASSWORD_MIN_DEFAULT 15
#define GDSD_PASSWORD_MIN_FLOOR 8
#define GDSD_PASSWORD_MIN_CEIL 256

/* The values of gds_approval_policy (gds_server.h). */
#define GDSD_APPROVE_AUTO 1
#define GDSD_APPROVE_RENEWALS 2
#define GDSD_APPROVE_MANUAL 3

/* Parse a configuration text (len bytes, need not be NUL-terminated). On
 * error, *errLine is the 1-based line at fault. */
GDS_MUST_CHECK gds_status gdsd_config_parse(const char *text, size_t len, gdsd_config *out,
                                            unsigned *errLine);
GDS_MUST_CHECK gds_status gdsd_config_load(const char *path, gdsd_config *out,
                                           unsigned *errLine);

#endif
