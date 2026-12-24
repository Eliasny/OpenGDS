/* OpenGDS - the GDS's own application instance certificate.
 *
 * The GDS registers itself in its own store and gets its certificate from
 * its own CA through the same path as every application (record -> request
 * -> CA slot), so the signer's rule "sign only what the store holds" has
 * no exception. The key is generated here and never leaves data_dir/own/.
 * Renewed at start when it is due (common/renew.h, renew_before_days), and
 * when the configuration has a host that it does not name (OPC 10000-4
 * §5.5.1).
 * SPDX-License-Identifier: MPL-2.0 */
#include "own_cert.h"

#include <open62541/nodeids.h>
#include <open62541/nodeids_gds.h>
#include <open62541/types_gds_generated.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#include "ca_ipc.h"
#include "common/ids.h"
#include "common/limits.h"
#include "common/renew.h"
#include "gds_server.h"
#include "common/banned.h"

#define OWN_KEY_BITS 2048

/* Valid now and not yet due; leadDays 0 = the default. */
static bool still_valid(const gds_buf *der, uint32_t leadDays) {
    const unsigned char *p = der->data;
    X509 *x = d2i_X509(NULL, &p, (long)der->len);
    struct tm from, to;
    memset(&from, 0, sizeof(from));
    memset(&to, 0, sizeof(to));
    bool ok = false;
    if(x && ASN1_TIME_to_tm(X509_get0_notBefore(x), &from) == 1 &&
       ASN1_TIME_to_tm(X509_get0_notAfter(x), &to) == 1) {
        int64_t now = (int64_t)time(NULL);
        int64_t notBefore = (int64_t)timegm(&from);
        ok = notBefore <= now &&
             now < gds_renew_at(notBefore, (int64_t)timegm(&to),
                                leadDays ? leadDays : GDS_DEFAULT_RENEW_BEFORE_DAYS);
    }
    X509_free(x);
    return ok;
}

static gds_status make_key_csr(gds_buf *keyDer, gds_buf *csrDer) {
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)OWN_KEY_BITS);
    X509_REQ *req = X509_REQ_new();
    gds_status r = GDS_ECRYPTO;
    unsigned char *k = NULL, *c = NULL;
    int kl = -1, cl = -1;
    if(key && req && X509_REQ_set_pubkey(req, key) == 1 &&
       X509_REQ_sign(req, key, EVP_sha256()) > 0) {
        kl = i2d_PrivateKey(key, &k);
        cl = i2d_X509_REQ(req, &c);
    }
    if(kl > 0 && cl > 0 && gds_buf_dup(k, (size_t)kl, keyDer) == GDS_OK) {
        r = gds_buf_dup(c, (size_t)cl, csrDer);
        if(r != GDS_OK)
            gds_buf_free_secret(keyDer);
    }
    if(k)
        OPENSSL_clear_free(k, (size_t)kl);
    OPENSSL_free(c);
    X509_REQ_free(req);
    EVP_PKEY_free(key);
    return r;
}

#define MAX_OWN_HOSTS (GDSD_MAX_HOSTS + 2) /* and localhost, 127.0.0.1 */
#define OWN_URL_MAX (GDS_MAX_HOST + 32)

/* The hosts the GDS is reached at, host first, each once */
typedef struct {
    const char *host[MAX_OWN_HOSTS];
    size_t n;
} host_list;

static void add_host(host_list *l, const char *h) {
    for(size_t i = 0; i < l->n; i++)
        if(strcasecmp(l->host[i], h) == 0)
            return;
    if(l->n < MAX_OWN_HOSTS)
        l->host[l->n++] = h;
}

static void own_hosts(const gdsd_own_params *p, host_list *l) {
    l->n = 0;
    add_host(l, p->host);
    for(size_t i = 0; i < p->moreHostsN && i < GDSD_MAX_HOSTS - 1; i++)
        add_host(l, p->moreHosts[i]);
    if(p->loopbackOnly) {
        add_host(l, "localhost");
        add_host(l, "127.0.0.1");
    }
}

/* The DiscoveryUrls of the record; the same strings every time */
static gds_status own_urls(const gdsd_own_params *p, char url[MAX_OWN_HOSTS][OWN_URL_MAX],
                           UA_String urls[MAX_OWN_HOSTS], size_t *n) {
    host_list l;
    own_hosts(p, &l);
    for(size_t i = 0; i < l.n; i++) {
        const bool six = strchr(l.host[i], ':') && l.host[i][0] != '['; /* bracketed */
        if(gds_path(url[i], OWN_URL_MAX, "opc.tcp://%s%s%s:%u", six ? "[" : "", l.host[i],
                    six ? "]" : "", (unsigned)p->port) != GDS_OK)
            return GDS_ETOOBIG;
        urls[i] = UA_STRING(url[i]);
    }
    *n = l.n;
    return GDS_OK;
}

static bool same_urls(const UA_ApplicationRecordDataType *rec, const UA_String *urls, size_t n) {
    if(rec->discoveryUrlsSize != n)
        return false;
    for(size_t i = 0; i < n; i++)
        if(!UA_String_equal(&rec->discoveryUrls[i], &urls[i]))
            return false;
    return true;
}

/* The GDS's record, registered on first start. Its DiscoveryUrls are those of
 * the configuration. */
static gds_status own_record(const gdsd_own_params *p, gds_store *st, UA_Guid *id) {
    char url[MAX_OWN_HOSTS][OWN_URL_MAX];
    UA_String urls[MAX_OWN_HOSTS];
    size_t urlsN = 0;
    gds_status r = own_urls(p, url, urls, &urlsN);
    if(r != GDS_OK)
        return r;
    UA_String uri = UA_STRING((char *)(uintptr_t)p->applicationUri);
    UA_ApplicationRecordDataType *found = NULL;
    size_t n = 0;
    r = gds_store_app_find_uri(st, &uri, 1, &found, &n);
    if(r == GDS_OK && n == 1) {
        *id = found[0].applicationId.identifier.guid;
        if(!same_urls(&found[0], urls, urlsN)) {
            UA_ApplicationRecordDataType rec = found[0]; /* borrowed */
            rec.discoveryUrls = urls;
            rec.discoveryUrlsSize = urlsN;
            r = gds_store_app_update(st, id, &rec);
            if(r == GDS_ENOTLEADER)
                r = GDS_OK; /* the primary's to write */
        }
        UA_Array_delete(found, n, &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE]);
        return r;
    }
    UA_Array_delete(found, n, &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE]);
    if(r != GDS_OK && r != GDS_ENOTFOUND)
        return r;

    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    UA_LocalizedText name = UA_LOCALIZEDTEXT("", (char *)(uintptr_t)p->applicationName);
    UA_String cap = UA_STRING("GDS");
    rec.applicationUri = uri;
    rec.applicationType = UA_APPLICATIONTYPE_DISCOVERYSERVER;
    rec.applicationNames = &name;
    rec.applicationNamesSize = 1;
    rec.productUri = UA_STRING((char *)(uintptr_t)p->productUri);
    rec.discoveryUrls = urls;
    rec.discoveryUrlsSize = urlsN;
    rec.serverCapabilities = &cap;
    rec.serverCapabilitiesSize = 1;
    r = gds_guid_random(id);
    if(r == GDS_OK)
        r = gds_store_app_insert(st, id, &rec);
    return r;
}

/* Does the certificate name every host? One that no certificate can name (a
 * host name of the machine that is none in a URL) does not count. */
static bool names_all(const gds_buf *cert, const gdsd_own_params *p) {
    char url[MAX_OWN_HOSTS][OWN_URL_MAX];
    UA_String urls[MAX_OWN_HOSTS];
    size_t n = 0;
    if(own_urls(p, url, urls, &n) != GDS_OK)
        return true;
    for(size_t i = 0; i < n; i++) {
        char host[GDS_MAX_HOST + 1];
        bool isIp = false;
        if(gds_url_host(&urls[i], host, sizeof(host), &isIp) == GDS_OK &&
           !gds_cert_names_host(cert->data, cert->len, host, false))
            return false;
    }
    return true;
}

static gds_status issue(const gdsd_own_params *p, gds_store *st, gds_ca *ca, gds_buf *cert,
                        gds_buf *key) {
    gds_request q;
    memset(&q, 0, sizeof(q));
    q.groupId = UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP;
    q.certType = UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE;
    q.state = GDS_REQ_RECEIVED;
    gds_status r = own_record(p, st, &q.appId);
    if(r == GDS_OK)
        r = gds_guid_random(&q.id);
    if(r == GDS_OK)
        r = make_key_csr(key, &q.csr);
    if(r == GDS_OK)
        r = gds_store_req_insert(st, &q);
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    if(r == GDS_OK)
        r = gds_store_app_get(st, &q.appId, &rec);
    gds_ca_issued is;
    memset(&is, 0, sizeof(is));
    if(r == GDS_OK) {
        gds_ca_subject subj = {&q.id, &rec, q.groupId, q.certType};
        r = gds_ca_sign_csr(ca, &subj, &q.csr, &is);
    }
    if(r == GDS_OK)
        r = gds_store_cert_add(st, &q.appId, q.groupId, q.certType, &is.serial, &is.der,
                               is.notBefore, is.notAfter);
    if(r == GDS_OK)
        r = gds_store_req_set_state(st, &q.id, GDS_REQ_ISSUED, &is.der, UA_STATUSCODE_GOOD);
    if(r == GDS_OK)
        r = gds_store_req_set_state(st, &q.id, GDS_REQ_DELIVERED, &is.der, UA_STATUSCODE_GOOD);
    if(r == GDS_OK) {
        *cert = is.der;
        is.der = (gds_buf){0};
    } else {
        gds_buf_free_secret(key);
    }
    gds_ca_issued_clear(&is);
    UA_ApplicationRecordDataType_clear(&rec);
    gds_request_clear(&q);
    return r;
}

gds_status gdsd_own_cert(const gdsd_own_params *p, gds_store *st, gds_ca *ca, gds_buf *cert,
                         gds_buf *key) {
    char dir[GDS_MAX_PATH], certPath[GDS_MAX_PATH], keyPath[GDS_MAX_PATH];
    gds_status r = gds_path(dir, sizeof(dir), "%s/own", p->dataDir);
    if(r == GDS_OK)
        r = gds_path(certPath, sizeof(certPath), "%s/cert.der", dir);
    if(r == GDS_OK)
        r = gds_path(keyPath, sizeof(keyPath), "%s/key.der", dir);
    if(r == GDS_OK)
        r = gds_mkdirs(dir, 0700);
    if(r != GDS_OK)
        return r;
    if(gds_file_read(certPath, GDS_MAX_CERT_SIZE, cert) == GDS_OK) {
        if(still_valid(cert, p->renewBeforeDays) &&
           gds_file_read(keyPath, GDS_MAX_CERT_SIZE, key) == GDS_OK) {
            UA_Guid id;
            r = own_record(p, st, &id);
            if(r != GDS_OK) {
                gds_buf_free(cert);
                gds_buf_free_secret(key);
                return r;
            }
            if(names_all(cert, p))
                return GDS_OK;
            fprintf(stderr, "opengdsd: the GDS's own certificate does not name every host of "
                            "the configuration\n");
            gds_buf_free_secret(key);
        }
        gds_buf_free(cert);
    }
    fprintf(stderr, "opengdsd: issuing the GDS's own certificate\n");
    r = issue(p, st, ca, cert, key);
    if(r == GDS_OK)
        r = gds_file_write_atomic(keyPath, key->data, key->len, 0600);
    if(r == GDS_OK)
        r = gds_file_write_atomic(certPath, cert->data, cert->len, 0644);
    if(r != GDS_OK) {
        gds_buf_free(cert);
        gds_buf_free_secret(key);
    }
    return r;
}

gds_status gdsd_start_own_cert(const gdsd_own_params *p, gds_store *st, gds_ca *ca,
                               int signerTimeoutMs, gds_buf *cert, gds_buf *key) {
    gds_status r = gdsd_own_cert(p, st, ca, cert, key);
    if(r != GDS_OK && gds_ca_ipc_timed_out(ca))
        fprintf(stderr,
                "opengdsd: the signer did not answer within %d s. At the first start it makes "
                "the keys of the CA, which can take longer on a slow computer: start opengdsd "
                "again\n",
                signerTimeoutMs / 1000);
    else if(r != GDS_OK)
        fprintf(stderr, "opengdsd: own certificate: %s\n", gds_status_name(r));
    return r;
}
