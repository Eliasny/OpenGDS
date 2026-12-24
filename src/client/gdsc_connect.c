/* OpenGDS libgdsclient - an administrator's session to a GDS (gdsc_connect.h).
 * SPDX-License-Identifier: MPL-2.0 */
#include "gdsc_connect.h"

#include <open62541/plugin/create_certificate.h>
#include <openssl/crypto.h>

#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "common/limits.h"
#include "gdsc_log.h"
#include "common/banned.h"

#define MAX_PASSWORD 1024
#define CLIENT_URI "urn:opengds:gdsadm"

/* A self-signed certificate for this channel only. */
static UA_StatusCode channel_cert(UA_ByteString *cert, UA_ByteString *key) {
    UA_String subject[] = {UA_STRING_STATIC("CN=gdsadm"), UA_STRING_STATIC("O=OpenGDS")};
    UA_String san[] = {UA_STRING_STATIC("URI:" CLIENT_URI), UA_STRING_STATIC("DNS:localhost")};
    return UA_CreateCertificate(gdsc_log_stderr(), subject, 2, san, 2, UA_CERTIFICATEFORMAT_DER,
                                NULL, key, cert);
}

UA_StatusCode gdsc_admin_connect(const gdsc_admin_cfg *ac, UA_Client **out) {
    *out = NULL;
    if(!ac || !ac->url || !ac->user || !ac->password || !ac->password->len ||
       ac->password->len > MAX_PASSWORD || ac->trustN == 0 || !ac->trust ||
       (ac->crlN && !ac->crls))
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    UA_ByteString cert = UA_BYTESTRING_NULL, key = UA_BYTESTRING_NULL;
    UA_StatusCode r = channel_cert(&cert, &key);
    gdsc_session *s = NULL;
    if(r == UA_STATUSCODE_GOOD) {
        const gds_buf der = {cert.data, cert.length}, k = {key.data, key.length};
        gdsc_session_cfg c;
        memset(&c, 0, sizeof(c));
        c.endpointUrl = ac->url;
        c.serverUri = ac->gdsUri;
        c.applicationUri = CLIENT_URI;
        c.cert = &der;
        c.key = &k;
        c.trust = ac->trust;
        c.trustN = ac->trustN;
        c.crls = ac->crls;
        c.crlN = ac->crlN;
        c.identity = GDSC_IDENTITY_USERNAME;
        c.userName = ac->user;
        c.password = ac->password;
        c.timeoutMs = ac->timeoutMs;
        c.hostCheck = ac->hostCheck;
        c.hostMismatch = ac->hostMismatch;
        r = gdsc_session_open(&c, &s);
    }
    UA_ByteString_clear(&cert);
    if(key.data)
        OPENSSL_cleanse(key.data, key.length);
    UA_ByteString_clear(&key);
    *out = gdsc_session_release(s);
    return r;
}

void gdsc_admin_close(UA_Client *c) {
    if(!c)
        return;
    (void)UA_Client_disconnect(c);
    UA_Client_delete(c);
}
