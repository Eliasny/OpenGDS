/* What the application of examples/pull_agent does with the files in DIR: it
 * connects to URL with cert.der and key.der and trusts what trustlist.bin
 * says. The Auditor's client profile looks at what was installed this way
 * (run_client_profile_agent.sh, GDSAUDIT_ACTION=probe).
 *
 *   pull_probe DIR APPLICATION-URI URL      exit code 0: a session
 *
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/types.h>

#include <stdio.h>
#include <string.h>

#include "client/gdsc_session.h"
#include "common/buf.h"
#include "common/limits.h"
#include "common/ua_args.h"
#include "common/banned.h"

#define ENTRIES 16

static gds_status read_file(const char *dir, const char *name, size_t max, gds_buf *out) {
    char p[GDS_MAX_PATH];
    gds_status s = gds_path(p, sizeof(p), "%s/%s", dir, name);
    return s == GDS_OK ? gds_file_read(p, max, out) : s;
}

/* Borrowed from the list; more than ENTRIES are left out */
static size_t borrow(const UA_ByteString *from, size_t n, gds_buf *to) {
    size_t k = 0;
    for(; k < n && k < ENTRIES; k++)
        to[k] = (gds_buf){from[k].data, from[k].length};
    return k;
}

int main(int argc, char **argv) {
    if(argc != 4) {
        fprintf(stderr, "usage: pull_probe DIR APPLICATION-URI URL\n");
        return 2;
    }
    gds_buf cert = {0}, key = {0}, list = {0};
    UA_TrustListDataType t;
    UA_TrustListDataType_init(&t);
    gds_status s = read_file(argv[1], "cert.der", GDS_MAX_CERT_SIZE, &cert);
    if(s == GDS_OK)
        s = read_file(argv[1], "key.der", GDS_MAX_KEY_SIZE, &key);
    if(s == GDS_OK)
        s = read_file(argv[1], "trustlist.bin", GDS_MAX_TRUSTLIST_SIZE, &list);
    const UA_ByteString bs = {list.len, list.data};
    UA_StatusCode r = s == GDS_OK ? UA_decodeBinary(&bs, &t, &UA_TYPES[UA_TYPES_TRUSTLISTDATATYPE],
                                                    NULL)
                                  : gds_status_to_ua(s);
    gds_buf trust[ENTRIES], crls[ENTRIES];
    gdsc_session_cfg c;
    memset(&c, 0, sizeof(c));
    c.endpointUrl = argv[3];
    c.applicationUri = argv[2];
    c.cert = &cert;
    c.key = &key;
    c.trust = trust;
    c.trustN = borrow(t.trustedCertificates, t.trustedCertificatesSize, trust);
    c.crls = crls;
    c.crlN = borrow(t.trustedCrls, t.trustedCrlsSize, crls);
    c.identity = GDSC_IDENTITY_APP_CERT;
    c.hostCheck = GDSC_HOST_ENFORCE;
    gdsc_session *session = NULL;
    if(r == UA_STATUSCODE_GOOD)
        r = gdsc_session_open(&c, &session);
    gdsc_session_close(session);
    printf("pull_probe: %s: %s\n", argv[3], UA_StatusCode_name(r));
    UA_TrustListDataType_clear(&t);
    gds_buf_free(&cert);
    gds_buf_free_secret(&key);
    gds_buf_free(&list);
    return r == UA_STATUSCODE_GOOD ? 0 : 1;
}
