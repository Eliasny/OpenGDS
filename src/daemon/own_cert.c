/* OpenGDS - the GDS's own application instance certificate.
 *
 * The GDS registers itself in its own store and gets its certificate from
 * its own CA through the same path as every application (record -> request
 * -> CA slot), so the signer's rule "sign only what the store holds" has
 * no exception. The key is generated here and never leaves data_dir/own/.
 * A new one is issued at start when it is due (common/renew.h,
 * renew_before_days), when the configuration has a host that it does not name
 * (OPC 10000-4 §5.5.1) or another application_uri than it carries (§6.1.3
 * Table 100, "URI"), when the key is not its own and when this CA did not sign
 * it. While the program runs, own_renew.c renews it.
 * SPDX-License-Identifier: MPL-2.0 */
#include "own_cert.h"

#include <open62541/nodeids.h>
#include <open62541/nodeids_gds.h>
#include <open62541/types_gds_generated.h>
#include <openssl/evp.h>
#include <openssl/x509v3.h>
#include <sys/stat.h>

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#include "ca_ipc.h"
#include "client/gdsc_gds.h"
#include "common/ids.h"
#include "common/limits.h"
#include "common/platform.h"
#include "common/renew.h"
#include "common/url_host.h"
#include "gds_server.h"
#include "common/banned.h"

#define OWN_KEY_BITS 2048

static int64_t unix_of(const ASN1_TIME *t, bool *ok) {
    struct tm tm;
    memset(&tm, 0, sizeof(tm));
    if(ASN1_TIME_to_tm(t, &tm) != 1) {
        *ok = false;
        return 0;
    }
    return (int64_t)timegm(&tm);
}

static X509 *parse(const gds_buf *der) {
    const unsigned char *p = der->data;
    return d2i_X509(NULL, &p, (long)der->len);
}

static bool validity(const gds_buf *der, int64_t *notBefore, int64_t *notAfter) {
    X509 *x = parse(der);
    bool ok = x != NULL;
    if(ok) {
        *notBefore = unix_of(X509_get0_notBefore(x), &ok);
        *notAfter = unix_of(X509_get0_notAfter(x), &ok);
    }
    X509_free(x);
    return ok;
}

int64_t gdsd_own_renew_at(const gds_buf *der, uint32_t leadDays) {
    int64_t notBefore = 0, notAfter = 0;
    if(!validity(der, &notBefore, &notAfter))
        return 0;
    return gds_renew_at(notBefore, notAfter,
                        leadDays ? leadDays : GDS_DEFAULT_RENEW_BEFORE_DAYS);
}

gds_status gdsd_own_not_after(const gds_buf *der, char *out, size_t outLen) {
    int64_t notBefore = 0, notAfter = 0;
    struct tm tm;
    time_t t = 0;
    if(validity(der, &notBefore, &notAfter))
        t = (time_t)notAfter;
    if(t == 0 || !gmtime_r(&t, &tm))
        return GDS_EINVAL;
    return gds_path(out, outLen, "%04d-%02d-%02dT%02d:%02d:%02dZ", tm.tm_year + 1900,
                    tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec);
}

/* Is the key the certificate's? */
static bool fits(const gds_buf *cert, const gds_buf *key) {
    const unsigned char *p = key->data;
    X509 *x = parse(cert);
    EVP_PKEY *k = d2i_AutoPrivateKey(NULL, &p, (long)key->len);
    bool ok = x && k && X509_check_private_key(x, k) == 1;
    X509_free(x);
    EVP_PKEY_free(k);
    return ok;
}

static bool signed_by(const gds_buf *cert, const gds_buf *caCert) {
    X509 *x = parse(cert), *ca = parse(caCert);
    EVP_PKEY *k = ca ? X509_get0_pubkey(ca) : NULL;
    bool ok = x && k && X509_verify(x, k) == 1;
    X509_free(x);
    X509_free(ca);
    return ok;
}

gds_status gdsd_own_key_csr(gds_buf *keyDer, gds_buf *csrDer) {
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

/* A new record of the GDS. It borrows everything it points to. */
typedef struct {
    UA_ApplicationRecordDataType rec;
    UA_LocalizedText name;
    UA_String cap;
} own_app;

static void fill_record(const gdsd_own_params *p, UA_String *urls, size_t urlsN, own_app *a) {
    UA_ApplicationRecordDataType_init(&a->rec);
    a->name = UA_LOCALIZEDTEXT("", (char *)(uintptr_t)p->applicationName);
    a->cap = UA_STRING("GDS");
    a->rec.applicationUri = UA_STRING((char *)(uintptr_t)p->applicationUri);
    a->rec.applicationType = UA_APPLICATIONTYPE_DISCOVERYSERVER;
    a->rec.applicationNames = &a->name;
    a->rec.applicationNamesSize = 1;
    a->rec.productUri = UA_STRING((char *)(uintptr_t)p->productUri);
    a->rec.discoveryUrls = urls;
    a->rec.discoveryUrlsSize = urlsN;
    a->rec.serverCapabilities = &a->cap;
    a->rec.serverCapabilitiesSize = 1;
}

gds_status gdsd_own_sign(const gdsd_own_params *p, gds_server *s, const char *actor,
                         const gds_buf *csrDer, uint32_t timeoutMs, UA_ByteString *cert) {
    char url[MAX_OWN_HOSTS][OWN_URL_MAX];
    UA_String urls[MAX_OWN_HOSTS];
    size_t urlsN = 0;
    gds_status r = own_urls(p, url, urls, &urlsN);
    if(r != GDS_OK)
        return r;
    own_app a;
    fill_record(p, urls, urlsN, &a);
    const UA_ByteString csr = {csrDer->len, csrDer->data};
    return gds_server_sign_own_cert(s, actor, &a.rec, &csr, timeoutMs, cert);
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

    own_app a;
    fill_record(p, urls, urlsN, &a);
    r = gds_guid_random(id);
    if(r == GDS_OK)
        r = gds_store_app_insert(st, id, &a.rec);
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

/* The subjectAltName; NULL: none, or not readable. GENERAL_NAMES_free it. */
static GENERAL_NAMES *alt_names(const gds_buf *cert) {
    X509 *x = parse(cert);
    GENERAL_NAMES *names = x ? X509_get_ext_d2i(x, NID_subject_alt_name, NULL, NULL) : NULL;
    X509_free(x);
    return names;
}

/* The bytes of a URI entry, borrowed; false: another kind of entry */
static bool uri_of(const GENERAL_NAME *g, UA_String *uri) {
    if(g->type != GEN_URI)
        return false;
    uri->data = (UA_Byte *)(uintptr_t)ASN1_STRING_get0_data(g->d.uniformResourceIdentifier);
    uri->length = (size_t)ASN1_STRING_length(g->d.uniformResourceIdentifier);
    return true;
}

/* Byte for byte, as the CA compares the URI of a request */
static bool names_uri(const gds_buf *cert, const char *uri) {
    GENERAL_NAMES *names = alt_names(cert);
    const UA_String want = UA_STRING((char *)(uintptr_t)uri);
    bool found = false;
    for(int i = 0; names && !found && i < sk_GENERAL_NAME_num(names); i++) {
        UA_String has;
        found = uri_of(sk_GENERAL_NAME_value(names, i), &has) && UA_String_equal(&has, &want);
    }
    GENERAL_NAMES_free(names);
    return found;
}

/* Printable ASCII without spaces: fit for the log and for the command in it */
static bool log_safe(const UA_String *s) {
    for(size_t i = 0; i < s->length; i++)
        if(s->data[i] < 0x21 || s->data[i] > 0x7e)
            return false;
    return true;
}

/* A former name that is no URI: FindApplications refuses it (12 §6.5.4), so
 * the command names the record by its ApplicationId. The store does not hold
 * the GDS's namespace index: the namespace goes by its URI */
static void tell_former_id(const UA_String *name, const UA_NodeId *appId) {
    UA_String s = UA_STRING_NULL;
    char id[129] = ""; /* `gdsadm apps unregister --id` takes 128 bytes */
    int n = -1;
    if(UA_NodeId_print(appId, &s) == UA_STATUSCODE_GOOD)
        n = snprintf(id, sizeof(id), "nsu=" GDSC_GDS_NS_URI ";%.*s", (int)s.length,
                     (const char *)s.data);
    UA_String_clear(&s);
    const bool named = log_safe(name);
    const bool command = n > 0 && (size_t)n < sizeof(id) && !strchr(id, '\'');
    fprintf(stderr,
            "opengdsd: application_uri has changed. The record of the former name%s%.*s%s "
            "stays registered with its certificate.%s%s%s\n",
            named ? ", " : "", named ? (int)name->length : 0, (const char *)name->data,
            named ? "," : "",
            command ? " When no client needs it any more, remove it: gdsadm apps unregister "
                      "--id '"
                    : "",
            command ? id : "", command ? "' CONNECTION" : "");
}

/* A certificate of a former application_uri: says that the record of that
 * name is still there. Removing it is the administrator's decision. */
static void tell_former_record(const gdsd_own_params *p, gds_store *st, const gds_buf *cert) {
    if(names_uri(cert, p->applicationUri))
        return;
    GENERAL_NAMES *names = alt_names(cert);
    UA_String uri = UA_STRING_NULL;
    bool got = false;
    for(int i = 0; names && !got && i < sk_GENERAL_NAME_num(names); i++)
        got = uri_of(sk_GENERAL_NAME_value(names, i), &uri);
    UA_ApplicationRecordDataType *found = NULL;
    size_t n = 0;
    if(got && uri.length > 0 && uri.length < GDSD_MAX_VALUE &&
       gds_store_app_find_uri(st, &uri, 1, &found, &n) == GDS_OK && n == 1) {
        if(!gds_uri_text_ok((const char *)uri.data, uri.length))
            tell_former_id(&uri, &found[0].applicationId);
        else if(!log_safe(&uri))
            fprintf(stderr, "opengdsd: application_uri has changed. The record of the former "
                            "name stays registered with its certificate.\n");
        else if(memchr(uri.data, '\'', uri.length)) /* no quoting for the command */
            fprintf(stderr,
                    "opengdsd: application_uri has changed. The record of the former name, "
                    "%.*s, stays registered with its certificate.\n",
                    (int)uri.length, (const char *)uri.data);
        else
            fprintf(stderr,
                    "opengdsd: application_uri has changed. The record of the former name, "
                    "%.*s, stays registered with its certificate. When no client needs it any "
                    "more, remove it: gdsadm apps unregister '%.*s' CONNECTION\n",
                    (int)uri.length, (const char *)uri.data, (int)uri.length,
                    (const char *)uri.data);
    }
    UA_Array_delete(found, n, &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE]);
    GENERAL_NAMES_free(names);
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
        r = gdsd_own_key_csr(key, &q.csr);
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
        /* or the server's signing worker would sign it later, for a key that
         * is gone */
        if(r != GDS_OK && gds_store_req_set_state(st, &q.id, GDS_REQ_FAILED, NULL,
                                                  UA_STATUSCODE_BADINTERNALERROR) != GDS_OK)
            fprintf(stderr, "opengdsd: the refused request stays in the store\n");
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

static gds_status own_paths(const gdsd_own_params *p, char dir[GDS_MAX_PATH],
                            char certPath[GDS_MAX_PATH], char keyPath[GDS_MAX_PATH]) {
    gds_status r = gds_path(dir, GDS_MAX_PATH, "%s/own", p->dataDir);
    if(r == GDS_OK)
        r = gds_path(certPath, GDS_MAX_PATH, "%s/cert.der", dir);
    if(r == GDS_OK)
        r = gds_path(keyPath, GDS_MAX_PATH, "%s/key.der", dir);
    return r;
}

/* The files of a new pair before they take the place of the present one */
typedef struct {
    char cert[GDS_MAX_PATH], key[GDS_MAX_PATH], newCert[GDS_MAX_PATH], newKey[GDS_MAX_PATH];
} own_files;

static gds_status own_file_names(const gdsd_own_params *p, own_files *f) {
    char dir[GDS_MAX_PATH];
    gds_status r = own_paths(p, dir, f->cert, f->key);
    if(r == GDS_OK)
        r = gds_path(f->newCert, sizeof(f->newCert), "%s.new", f->cert);
    if(r == GDS_OK)
        r = gds_path(f->newKey, sizeof(f->newKey), "%s.new", f->key);
    return r;
}

static gds_status there(const char *path, bool *out) {
    struct stat sb;
    *out = stat(path, &sb) == 0;
    return *out || errno == ENOENT ? GDS_OK : GDS_EIO;
}

/* A write that was stopped: with cert.der.new there the new pair is complete
 * and takes the place of the old one; a key.der.new alone has no certificate.
 * *file: the one a failure is about. */
static gds_status finish_write(const own_files *f, const char **file) {
    /* what a stop inside one of the two writes left (gds_file_write_atomic):
     * never complete, and one of them holds a key */
    char part[GDS_MAX_PATH];
    if(gds_path(part, sizeof(part), "%s.tmp", f->newKey) == GDS_OK)
        (void)unlink(part);
    if(gds_path(part, sizeof(part), "%s.tmp", f->newCert) == GDS_OK)
        (void)unlink(part);
    bool cert = false, key = false;
    *file = f->newCert;
    gds_status r = there(f->newCert, &cert);
    if(r == GDS_OK) {
        *file = f->newKey;
        r = there(f->newKey, &key);
    }
    if(r == GDS_OK && key && (cert ? gds_rename_replace(f->newKey, f->key) : unlink(f->newKey)) != 0)
        r = GDS_EIO;
    if(r == GDS_OK && cert) {
        *file = f->newCert;
        if(gds_rename_replace(f->newCert, f->cert) != 0)
            r = GDS_EIO;
    }
    return r;
}

/* Both new files are complete before either takes the place of the old one, so
 * that a stop in between leaves what finish_write can finish */
gds_status gdsd_own_write(const gdsd_own_params *p, const gds_buf *cert, const gds_buf *key) {
    own_files f;
    const char *file = NULL;
    gds_status r = own_file_names(p, &f);
    if(r == GDS_OK)
        r = finish_write(&f, &file); /* of an earlier one that failed */
    if(r != GDS_OK)
        return r;
    r = gds_file_write_atomic(f.newKey, key->data, key->len, 0600);
    if(r == GDS_OK)
        r = gds_file_write_atomic(f.newCert, cert->data, cert->len, 0644);
    if(r == GDS_OK && gds_rename_replace(f.newKey, f.key) != 0)
        r = GDS_EIO;
    if(r != GDS_OK) { /* the old pair is as it was */
        (void)unlink(f.newCert);
        (void)unlink(f.newKey);
        return r;
    }
    /* a failure from here on leaves cert.der.new for the next start */
    return gds_rename_replace(f.newCert, f.cert) == 0 ? GDS_OK : GDS_EIO;
}

typedef struct {
    bool usable; /* it can serve: not expired, its key, signed by this CA */
    bool wanted; /* a new one is to be issued */
} present;

/* What the pair in data_dir/own/ is good for; says why a new one is needed
 * where the dates do not */
static gds_status look_at(const gdsd_own_params *p, gds_ca *ca, const gds_buf *cert,
                          const gds_buf *key, present *out) {
    gds_buf caCert = {0};
    gds_status r = gds_ca_get_ca_cert(ca, &caCert);
    if(r != GDS_OK)
        return r;
    int64_t notBefore = 0, notAfter = 0, now = (int64_t)time(NULL);
    const bool dated = validity(cert, &notBefore, &notAfter);
    const bool mine = fits(cert, key);
    const bool ours = signed_by(cert, &caCert);
    gds_buf_free(&caCert);
    if(!mine)
        fprintf(stderr, "opengdsd: the key in data_dir/own/ is not the certificate's: a new "
                        "certificate is needed\n");
    else if(!ours)
        fprintf(stderr, "opengdsd: the GDS's own certificate is not signed by this CA: a new one "
                        "is needed\n");
    out->usable = dated && mine && ours && now < notAfter;
    out->wanted = !out->usable || notBefore > now ||
                  now >= gdsd_own_renew_at(cert, p->renewBeforeDays);
    return GDS_OK;
}

/* The GDS's record, and whether the present certificate, which can serve, is
 * still what the configuration asks for */
static gds_status serves_configuration(const gdsd_own_params *p, gds_store *st,
                                       const gds_buf *cert, present *now) {
    UA_Guid id;
    gds_status r = own_record(p, st, &id);
    if(r == GDS_OK && !names_all(cert, p)) {
        fprintf(stderr, "opengdsd: the GDS's own certificate does not name every host of "
                        "the configuration\n");
        now->wanted = true;
    }
    if(r == GDS_OK && !names_uri(cert, p->applicationUri)) {
        fprintf(stderr, "opengdsd: the GDS's own certificate carries another ApplicationUri "
                        "than the configuration (application_uri): a new one is needed\n");
        now->wanted = true;
    }
    if(r != GDS_OK && !now->wanted)
        now->usable = false; /* no new one is wanted: the failure ends the start */
    return r;
}

gds_status gdsd_own_cert(const gdsd_own_params *p, gds_store *st, gds_ca *ca, gds_buf *cert,
                         gds_buf *key, bool *later) {
    if(later)
        *later = false;
    char dir[GDS_MAX_PATH], certPath[GDS_MAX_PATH], keyPath[GDS_MAX_PATH];
    gds_status r = own_paths(p, dir, certPath, keyPath);
    if(r == GDS_OK)
        r = gds_mkdirs(dir, 0700);
    if(r != GDS_OK)
        return r;
    own_files f;
    const char *file = NULL;
    r = own_file_names(p, &f);
    if(r != GDS_OK)
        return r;
    r = finish_write(&f, &file);
    if(r != GDS_OK) {
        fprintf(stderr, "opengdsd: finishing the write of %s: %s\n", file, gds_status_name(r));
        return r;
    }
    present now = {false, true};
    const bool had = gds_file_read(certPath, GDS_MAX_CERT_SIZE, cert) == GDS_OK &&
                     gds_file_read(keyPath, GDS_MAX_CERT_SIZE, key) == GDS_OK;
    if(had)
        r = look_at(p, ca, cert, key, &now);
    if(r == GDS_OK && now.usable)
        r = serves_configuration(p, st, cert, &now);
    if(r == GDS_OK && !now.wanted)
        return GDS_OK;
    gds_buf newCert = {0}, newKey = {0};
    if(r == GDS_OK) {
        fprintf(stderr, "opengdsd: issuing the GDS's own certificate\n");
        r = issue(p, st, ca, &newCert, &newKey);
    }
    if(r == GDS_OK)
        r = gdsd_own_write(p, &newCert, &newKey);
    if(r == GDS_OK) {
        if(had) {
            fprintf(stderr, "opengdsd: the GDS has a new certificate. " GDSD_OWN_PINNED "\n");
            tell_former_record(p, st, cert); /* the old one, before it goes */
        }
        gds_buf_free(cert);
        gds_buf_free_secret(key);
        *cert = newCert;
        *key = newKey;
        return GDS_OK;
    }
    gds_buf_free(&newCert);
    gds_buf_free_secret(&newKey);
    if(now.usable) {
        fprintf(stderr, "opengdsd: no new certificate for the GDS (%s): going on with the "
                        "present one, and trying again later\n", gds_status_name(r));
        if(later)
            *later = true;
        return GDS_OK;
    }
    gds_buf_free(cert);
    gds_buf_free_secret(key);
    return r;
}

gds_status gdsd_start_own_cert(const gdsd_own_params *p, gds_store *st, gds_ca *ca,
                               int signerTimeoutMs, gds_buf *cert, gds_buf *key, bool *later) {
    gds_status r = gdsd_own_cert(p, st, ca, cert, key, later);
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
