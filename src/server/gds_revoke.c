/* OpenGDS - RevokeCertificate (OPC 10000-12 §7.9.6) and the revocation done
 * by UnregisterApplication (§6.5.8).
 *
 * Order: the store marks the certificate revoked first, then the CA (in
 * opengdsd: opengds-signer, which revokes only a serial the store marks
 * revoked) puts it on the CRL. Both steps are idempotent, so a call that
 * failed at the CA can simply be made again. From the store's mark on the
 * certificate gives its application no rights here (gds_crl.c). Then the
 * trust lists follow (gds_trustlists_clean): the certificate is taken out,
 * the new CRL is in and LastUpdateTime moves. If that fails, the revocation
 * has still been done and the caller is told so; the log says what is left,
 * and the next revocation, start or promotion makes up for it.
 * UnregisterApplication deletes the record last, and only when no
 * certificate was stored while the CA worked. The requests that still wait
 * are deleted with it; each gets a "rejected" audit event (§7.9.12, §8.5.9),
 * and the dialogs of those that waited for an administrator end.
 *
 * A serial goes on the CRL of the CA whose key signed its certificate and
 * on no other. When this server does not have that CA (its directory is
 * gone, or was made anew), the call fails. Only a store without cert_scan
 * cannot say which CA that is: then every CA here gets the serial, and a
 * certificate of none of them is not noticed (the start says so).
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/server.h>
#include <openssl/x509.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ca_x509.h"
#include "common/limits.h"
#include "common/ua_args.h"
#include "gds_internal.h"
#include "common/banned.h"

/* UnregisterApplication: how often certificates that the signing worker
 * stores in the meantime are looked for again */
#define UNREGISTER_ROUNDS 32
/* and how many waiting requests of each kind get an audit event */
#define UNREGISTER_EVENTS 64

/* Certificates no CA here issued: bit i for the CA of issuer i, which is not
 * there, and NO_CA for none that can be named */
#define NO_CA (1u << GDS_CA_ISSUERS)

typedef struct {
    gds_buf *serials;
    gds_ca_issuer *issuers; /* the CA that issued serials[i] */
    size_t n, cap;
    gds_status err;
    unsigned orphans;    /* NO_CA and the bits of the CAs that are not there */
    bool everyCa;        /* issuers[] says nothing: each serial goes to every CA */
    X509 *const *ca;     /* the scan's: the CAs' certificates */
    UA_Guid app;         /* the scan's filter */
} serial_list;

static bool add_serial(serial_list *l, const gds_buf *serial, gds_ca_issuer issuer) {
    if(l->n == l->cap) {
        size_t cap = l->cap ? l->cap * 2 : 4;
        gds_buf *p = realloc(l->serials, cap * sizeof(*p));
        if(p)
            l->serials = p;
        gds_ca_issuer *q = p ? realloc(l->issuers, cap * sizeof(*q)) : NULL;
        if(!q) {
            l->err = GDS_ENOMEM;
            return false;
        }
        l->issuers = q;
        l->cap = cap;
    }
    l->err = gds_buf_dup(serial->data, serial->len, &l->serials[l->n]);
    if(l->err != GDS_OK)
        return false;
    l->issuers[l->n++] = issuer;
    return true;
}

/* revoke_app's visit: the serials alone. The issuer is a placeholder until
 * the scan, or everyCa without one. */
static bool collect_serial(void *ctx, const gds_buf *serial) {
    return add_serial(ctx, serial, GDS_CA_ISSUER_RSA);
}

/* The orphan bit of a certificate that no CA here signed: a curve's CA has a
 * key of that curve (docs/ca.md), so the key names the one that is gone or
 * was made anew. */
static unsigned orphan_of(X509 *x) {
    EVP_PKEY *k = x ? X509_get0_pubkey(x) : NULL;
    for(unsigned i = GDS_CA_ISSUER_P256; k && i < GDS_CA_ISSUERS; i++)
        if(cax_key_fits(k, (gds_ca_issuer)i)) // NOLINT(clang-analyzer-optin.core.EnumCastOutOfRange): i < GDS_CA_ISSUERS
            return 1u << i;
    return NO_CA;
}

/* The CA that signed `der` in *out and 0; else the orphan bit. *out comes
 * in as the CA to try first. */
static unsigned issuer_of_cert(X509 *const *ca, const gds_buf *der, gds_ca_issuer *out) {
    const unsigned char *p = der->data;
    X509 *x = der->len ? d2i_X509(NULL, &p, (long)der->len) : NULL;
    unsigned orphan = gds_signed_by(ca, x, out) ? 0 : orphan_of(x);
    X509_free(x);
    return orphan;
}

static unsigned issuer_of_row(X509 *const *ca, const gds_cert_row *row, gds_ca_issuer *out) {
    gds_ca_issuer type = GDS_CA_ISSUER_RSA;
    if(gds_ca_issuer_of(row->certType, &type))
        *out = type;
    return issuer_of_cert(ca, &row->der, out);
}

/* With cert_scan: the revoked certificates of the application and the CA
 * that signed each. */
static bool collect_row(void *ctx, const gds_cert_row *row) {
    serial_list *l = ctx;
    gds_ca_issuer issuer = GDS_CA_ISSUER_RSA;
    if(!row->revoked || !UA_Guid_equal(&row->appId, &l->app))
        return true;
    unsigned orphan = issuer_of_row(l->ca, row, &issuer);
    l->orphans |= orphan;
    return orphan || add_serial(l, &row->serial, issuer);
}

/* One line for each CA in bits */
static void log_orphans(unsigned bits) {
    if(bits & NO_CA)
        gds_ca_missing(GDS_CA_ISSUER_RSA);
    for(unsigned i = 0; i < GDS_CA_ISSUERS; i++)
        if(bits & (1u << i))
            gds_ca_missing((gds_ca_issuer)i); // NOLINT(clang-analyzer-optin.core.EnumCastOutOfRange): i < GDS_CA_ISSUERS
}

static void serial_list_clear(serial_list *l) {
    for(size_t i = 0; i < l->n; i++)
        gds_buf_free(&l->serials[i]);
    free(l->serials);
    free(l->issuers);
    memset(l, 0, sizeof(*l));
}

/* Marks every certificate of appId revoked. l gets them with their
 * issuers, *n how many the store has. */
static gds_status revoked_of(gds_server *s, const UA_Guid *appId, serial_list *l, size_t *n) {
    gds_lock(s);
    gds_status st = gds_store_cert_revoke_app(s->store, appId, collect_serial, l);
    if(st == GDS_OK)
        st = l->err;
    *n = l->n;
    if(st == GDS_OK) {
        X509 *ca[GDS_CA_ISSUERS];
        gds_cas_parse(s, ca);
        serial_list scan;
        memset(&scan, 0, sizeof(scan));
        scan.app = *appId;
        scan.ca = ca;
        gds_status sc = gds_store_cert_scan(s->store, collect_row, &scan);
        if(sc == GDS_OK)
            sc = scan.err;
        if(sc == GDS_OK) {
            serial_list_clear(l);
            *l = scan;
        } else {
            serial_list_clear(&scan);
            if(sc == GDS_EUNSUPPORTED) {
                /* as for a serial with neither certificate nor type (serial_cas) */
                l->everyCa = true;
            } else {
                st = sc;
            }
        }
        gds_cas_free(ca);
    }
    gds_unlock(s);
    return st;
}

/* A CA refusal is never the caller's fault: the store has already checked
 * the certificate. */
static UA_StatusCode ca_status(gds_status st) {
    if(st == GDS_EUNSUPPORTED)
        return UA_STATUSCODE_BADNOTSUPPORTED; /* a CA backend without revoke */
    if(st == GDS_ENOTLEADER || st == GDS_ESTATE)
        return UA_STATUSCODE_BADINVALIDSTATE;
    return UA_STATUSCODE_BADINTERNALERROR;
}

static gds_status revoke_one(gds_server *s, const serial_list *l, size_t i) {
    if(!l->everyCa)
        return gds_ca_revoke_issuer(s->ca, l->issuers[i], &l->serials[i]);
    gds_status st = GDS_OK;
    for(unsigned c = 0; st == GDS_OK && c < GDS_CA_ISSUERS; c++)
        if(s->issuerCert[c].len)
            st = gds_ca_revoke_issuer(s->ca, (gds_ca_issuer)c, &l->serials[i]); // NOLINT(clang-analyzer-optin.core.EnumCastOutOfRange): c < GDS_CA_ISSUERS
    return st;
}

/* The CA's part, and what follows from it once it is done. GDS_ENOTFOUND,
 * after the others have been revoked, when a certificate's CA is not here
 * (l->orphans; the caller logs it). */
static gds_status revoke_at_ca(gds_server *s, const serial_list *l) {
    gds_status st = GDS_OK;
    if(l->n > 0) {
        UA_DateTime before = gds_trustlist_time(s);
        /* outside storeLock: the signer reads the store */
        for(size_t i = 0; st == GDS_OK && i < l->n; i++)
            st = revoke_one(s, l, i);
        gds_crl_changed(s); /* also when it failed: it may have got half way */
        if(st == GDS_OK)
            gds_trustlists_clean(s, before);
    }
    return st == GDS_OK && l->orphans ? GDS_ENOTFOUND : st;
}

static UA_StatusCode revoke_app_certs(gds_server *s, const UA_Guid *appId, size_t *n) {
    serial_list l;
    memset(&l, 0, sizeof(l));
    gds_status st = revoked_of(s, appId, &l, n);
    if(st != GDS_OK) {
        serial_list_clear(&l);
        return gds_status_to_ua(st);
    }
    st = revoke_at_ca(s, &l);
    log_orphans(l.orphans);
    serial_list_clear(&l);
    if(st != GDS_OK) {
        fprintf(stderr, "opengds: revoking the certificates of an application: %s\n",
                gds_status_name(st));
        return ca_status(st);
    }
    return UA_STATUSCODE_GOOD;
}

static bool count_serial(void *ctx, const gds_buf *serial) {
    (void)serial;
    (*(size_t *)ctx)++;
    return true;
}

/* The application's requests that wait when its record is deleted, as far
 * as their audit events and their approval dialogs need them. */
typedef struct {
    UA_Guid app;
    gds_request cert[UNREGISTER_EVENTS];
    gds_kc_request kc[UNREGISTER_EVENTS];
    size_t nCert, nKc, missed; /* missed: waiting, but not copied */
    UA_String uri;             /* the ApplicationUri, for the KeyCredential events */
    /* every request with a dialog, not only those with an event */
    UA_Guid dialog[GDS_MAX_PENDING_APPROVALS];
    size_t nDialogs, dialogsLeft;
} waiting;

static void collect_dialog(waiting *w, const UA_Guid *reqId) {
    if(w->nDialogs < GDS_MAX_PENDING_APPROVALS)
        w->dialog[w->nDialogs++] = *reqId;
    else
        w->dialogsLeft++;
}

static bool collect_request(void *ctx, const gds_request *r) {
    waiting *w = ctx;
    if(!UA_Guid_equal(&r->appId, &w->app))
        return true;
    if(r->state == GDS_REQ_PENDING)
        collect_dialog(w, &r->id);
    if(w->nCert == UNREGISTER_EVENTS || r->csr.len > GDS_MAX_CSR_SIZE) {
        w->missed++;
        return true;
    }
    gds_request *c = &w->cert[w->nCert];
    *c = *r;
    c->csr = (gds_buf){0}; /* stays empty for a key pair request */
    c->cert = (gds_buf){0};
    if(r->csr.len > 0 && gds_buf_dup(r->csr.data, r->csr.len, &c->csr) != GDS_OK)
        w->missed++;
    else
        w->nCert++;
    return true;
}

static bool collect_kc_request(void *ctx, const gds_kc_request *r) {
    waiting *w = ctx;
    if(!UA_Guid_equal(&r->appId, &w->app))
        return true;
    if(r->state == GDS_KC_PENDING)
        collect_dialog(w, &r->id);
    if(w->nKc == UNREGISTER_EVENTS || r->publicKey.len > GDS_MAX_CERT_SIZE) {
        w->missed++;
        return true;
    }
    gds_kc_request *c = &w->kc[w->nKc];
    *c = *r;
    c->service[GDS_MAX_KC_SERVICE] = '\0';
    c->publicKey = (gds_buf){0};
    if(r->publicKey.len > 0 &&
       gds_buf_dup(r->publicKey.data, r->publicKey.len, &c->publicKey) != GDS_OK)
        w->missed++;
    else
        w->nKc++;
    return true;
}

static void drop_requests(waiting *w) {
    for(size_t i = 0; i < w->nCert; i++)
        gds_request_clear(&w->cert[i]);
    w->nCert = 0;
}

static void drop_kc_requests(waiting *w) {
    for(size_t i = 0; i < w->nKc; i++)
        gds_kc_request_clear(&w->kc[i]);
    w->nKc = 0;
}

static void scan_failed(const char *what, gds_status st) {
    if(st != GDS_EUNSUPPORTED) /* a store backend without the scan: no events */
        fprintf(stderr, "opengds: UnregisterApplication: no audit events for waiting %s: %s\n",
                what, gds_status_name(st));
}

/* Under storeLock, before the record is deleted. A certificate request waits
 * for an administrator or for the signer, a KeyCredential request for an
 * administrator or for FinishRequest. */
static void collect_waiting(gds_server *s, waiting *w) {
    gds_status st = gds_store_req_scan(s->store, GDS_REQ_PENDING, collect_request, w);
    if(st == GDS_OK)
        st = gds_store_req_scan(s->store, GDS_REQ_RECEIVED, collect_request, w);
    if(st != GDS_OK) {
        scan_failed("certificate requests", st);
        drop_requests(w);
        w->missed = 0;
    }
    const size_t missed = w->missed;
    st = gds_store_kc_req_scan(s->store, GDS_KC_PENDING, collect_kc_request, w);
    if(st == GDS_OK)
        st = gds_store_kc_req_scan(s->store, GDS_KC_APPROVED, collect_kc_request, w);
    if(st != GDS_OK) {
        scan_failed("KeyCredential requests", st);
        drop_kc_requests(w);
        w->missed = missed;
    }
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    if(w->nKc > 0 && gds_store_app_get(s->store, &w->app, &rec) == GDS_OK) {
        w->uri = rec.applicationUri;
        rec.applicationUri = UA_STRING_NULL;
    }
    UA_ApplicationRecordDataType_clear(&rec);
}

/* Their requests are gone: no answer is recorded, the events say what
 * happened. Server thread, not under storeLock. */
static void end_dialogs(gds_server *s, const waiting *w) {
    for(size_t i = 0; i < w->nDialogs; i++)
        gds_approvals_withdraw(s, &w->dialog[i]);
    if(w->dialogsLeft > 0)
        fprintf(stderr, "opengds: UnregisterApplication: %zu approval dialogs remain\n",
                w->dialogsLeft);
}

/* Not under storeLock. */
static void audit_waiting(gds_server *s, const char *actor, const waiting *w) {
    static const char reason[] = "the application was unregistered";
    for(size_t i = 0; i < w->nCert; i++)
        gds_audit_rejected(s, actor, &w->cert[i], reason);
    for(size_t i = 0; i < w->nKc; i++)
        gds_keycred_audit_rejected(s, actor, &w->kc[i], &w->uri, reason);
    if(w->missed > 0)
        fprintf(stderr, "opengds: UnregisterApplication: %zu waiting requests got no audit event\n",
                w->missed);
}

/* §6.5.8: the application's certificates "shall be revoked". Deleting the
 * record deletes their rows, after which the signer could not check them,
 * so it goes last. The signing worker may store one more while the CA
 * revokes (storeLock is not held then): the record is deleted under the
 * same lock that finds no new one, and a request without its application
 * cannot be issued any more (gds_store_cert_issue). */
static UA_StatusCode revoke_and_delete(gds_server *s, const UA_Guid *appId, waiting *w) {
    for(unsigned i = 0; i < UNREGISTER_ROUNDS; i++) {
        size_t revoked = 0, stored = 0;
        UA_StatusCode r = revoke_app_certs(s, appId, &revoked);
        if(r != UA_STATUSCODE_GOOD)
            return r;
        gds_lock(s);
        gds_status st = gds_store_cert_revoke_app(s->store, appId, count_serial, &stored);
        bool all = stored == revoked;
        if(st == GDS_OK && all) {
            if(w)
                collect_waiting(s, w);
            st = gds_store_app_delete(s->store, appId);
        }
        gds_unlock(s);
        if(st != GDS_OK || all)
            return gds_status_to_ua(st);
    }
    fprintf(stderr, "opengds: UnregisterApplication: certificates are still being issued\n");
    return UA_STATUSCODE_BADINTERNALERROR;
}

UA_StatusCode gds_revoke_and_delete_app(gds_server *s, const UA_Guid *appId, const char *actor) {
    waiting *w = calloc(1, sizeof(*w));
    if(w)
        w->app = *appId;
    else
        fprintf(stderr, "opengds: UnregisterApplication: no memory for the audit events and "
                        "dialogs of waiting requests\n");
    UA_StatusCode r = revoke_and_delete(s, appId, w);
    if(w) {
        if(r == UA_STATUSCODE_GOOD) {
            end_dialogs(s, w);
            audit_waiting(s, actor, w);
        }
        drop_requests(w);
        drop_kc_requests(w);
        UA_String_clear(&w->uri);
        free(w);
    }
    return r;
}

/* RevokeCertificate(ApplicationId, Certificate): CertificateAuthorityAdmin
 * only. Bad_NotFound for an unknown application, Bad_InvalidArgument for a
 * certificate this CertificateManager did not issue to it. */
static UA_StatusCode revoke_impl(gds_server *s, void *sessionContext, size_t inputSize,
                                 const UA_Variant *input) {
    if(gds_refuse_on_standby(s) != UA_STATUSCODE_GOOD)
        return UA_STATUSCODE_BADINVALIDSTATE;
    if(!gds_session_has(sessionContext, GDS_ROLE_CERTIFICATE_AUTHORITY_ADMIN))
        return UA_STATUSCODE_BADUSERACCESSDENIED;
    UA_Guid appId;
    UA_StatusCode r = gds_in_guid(s, inputSize, input, 0, &appId);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    UA_ApplicationRecordDataType rec;
    r = gds_load_app(s, &appId, &rec); /* Bad_NotFound if not registered */
    if(r != UA_STATUSCODE_GOOD)
        return r;
    UA_ApplicationRecordDataType_clear(&rec);
    const UA_ByteString *cert = NULL;
    if(inputSize < 2)
        return UA_STATUSCODE_BADARGUMENTSMISSING;
    if(gds_arg_bytes(&input[1], GDS_MAX_CERT_SIZE, &cert) != UA_STATUSCODE_GOOD ||
       cert->length == 0)
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    gds_buf der = {cert->data, cert->length}, serial = {0};
    gds_lock(s);
    gds_status st = gds_store_cert_revoke(s->store, &appId, &der, &serial);
    gds_unlock(s);
    if(st == GDS_ENOTFOUND)
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    if(st != GDS_OK)
        return gds_status_to_ua(st);
    gds_ca_issuer issuer = GDS_CA_ISSUER_RSA;
    X509 *ca[GDS_CA_ISSUERS];
    gds_cas_parse(s, ca);
    unsigned orphan = issuer_of_cert(ca, &der, &issuer);
    gds_cas_free(ca);
    const serial_list one = {.serials = &serial, .issuers = &issuer, .n = orphan ? 0 : 1,
                             .orphans = orphan};
    st = revoke_at_ca(s, &one);
    log_orphans(orphan);
    gds_buf_free(&serial);
    if(st != GDS_OK) {
        fprintf(stderr, "opengds: RevokeCertificate: %s\n", gds_status_name(st));
        return ca_status(st);
    }
    return UA_STATUSCODE_GOOD;
}

/* CertificateRevokedAuditEventType is "the result of a RevokeCertificate
 * Method completing successfully" (§7.9.14). A call that failed is audited
 * as what it is, a failed Method call. */
static GDS_METHOD(revoke_certificate) {
    GDS_METHOD_UNUSED;
    (void)output;
    gds_server *s = gds_ctx(methodContext);
    UA_StatusCode r = revoke_impl(s, sessionContext, inputSize, input);
    if(gds_audit_result(r)) {
        bool ok = r == UA_STATUSCODE_GOOD;
        char msg[96];
        int n = snprintf(msg, sizeof(msg), "RevokeCertificate: %s", UA_StatusCode_name(r));
        if(n < 0 || (size_t)n >= sizeof(msg))
            msg[0] = '\0';
        gds_status a = gds_method_audit(
            s, gds_session_actor(sessionContext), ok ? UA_GDSID_CERTIFICATEREVOKEDAUDITEVENTTYPE : 0,
            UA_GDSID_DIRECTORY_REVOKECERTIFICATE, UA_GDSID_WELLKNOWNROLE_CERTIFICATEAUTHORITYADMIN,
            NULL, 0, input, inputSize < 2 ? inputSize : 2, ok, ok ? "certificate revoked" : msg);
        if(a != GDS_OK && a != GDS_EUNSUPPORTED)
            fprintf(stderr, "opengds: audit of a revocation: %s\n", gds_status_name(a));
    }
    return r;
}

/* serial_cas's visit: the stored certificate with this serial */
typedef struct {
    X509 *const *ca;
    const gds_buf *serial;
    bool found;
    unsigned orphan;
    gds_ca_issuer issuer;
} one_serial;

static bool row_of_serial(void *ctx, const gds_cert_row *row) {
    one_serial *o = ctx;
    if(row->serial.len != o->serial->len ||
       memcmp(row->serial.data, o->serial->data, o->serial->len) != 0)
        return true;
    o->found = true;
    o->orphan = issuer_of_row(o->ca, row, &o->issuer);
    return false;
}

/* Which CAs gds_server_revoke_serial's serial goes to: the one that signed
 * the certificate, given or else stored under the serial (a certificate that
 * no CA here signed is an orphan, and the call fails); where the store has no
 * row for the serial, or no cert_scan, the type's; with neither certificate
 * nor type, every one. l->issuers has room for all. */
static gds_status serial_cas(gds_server *s, const UA_ByteString *certificate,
                             const UA_NodeId *certificateType, serial_list *l) {
    gds_ca_issuer type = GDS_CA_ISSUER_RSA;
    if(!certificate && certificateType &&
       (certificateType->namespaceIndex != 0 ||
        certificateType->identifierType != UA_NODEIDTYPE_NUMERIC ||
        !gds_ca_issuer_of(certificateType->identifier.numeric, &type)))
        return GDS_EINVAL;
    if(!certificate && !certificateType) {
        for(unsigned i = 0; i < GDS_CA_ISSUERS; i++)
            if(s->issuerCert[i].len)
                l->issuers[l->n++] = (gds_ca_issuer)i; // NOLINT(clang-analyzer-optin.core.EnumCastOutOfRange): i < GDS_CA_ISSUERS
        if(l->n == 0)
            l->n = 1; /* a CA slot that names no issuer: the RSA one */
        return GDS_OK;
    }
    X509 *ca[GDS_CA_ISSUERS];
    gds_cas_parse(s, ca);
    gds_status st = GDS_OK;
    if(certificate) {
        gds_buf der = {certificate->data, certificate->length};
        l->orphans = issuer_of_cert(ca, &der, &l->issuers[0]);
    } else {
        one_serial o = {.ca = ca, .serial = &l->serials[0]};
        gds_lock(s);
        st = gds_store_cert_scan(s->store, row_of_serial, &o);
        gds_unlock(s);
        if(st == GDS_EUNSUPPORTED)
            st = GDS_OK;
        if(o.found) {
            l->issuers[0] = o.issuer;
            l->orphans = o.orphan;
        } else {
            l->issuers[0] = type;
            if(type != GDS_CA_ISSUER_RSA && s->issuerCert[type].len == 0)
                l->orphans = 1u << type;
        }
    }
    gds_cas_free(ca);
    l->n = l->orphans ? 0 : 1;
    return st;
}

/* gds_server_revoke_serial's own line: its caller named the certificate or
 * the type, nothing says the store holds any of it. */
static void log_no_ca(const UA_ByteString *certificate, const UA_NodeId *certificateType) {
    gds_ca_issuer type = GDS_CA_ISSUER_RSA;
    const char *dir = !certificate && certificateType &&
                              gds_ca_issuer_of(certificateType->identifier.numeric, &type)
                          ? gds_ca_issuer_dir(type)
                          : NULL;
    if(dir)
        fprintf(stderr, "opengds: gds_server_revoke_serial: this server has no CA for "
                        "ca_dir/%s, which the certificate type needs\n", dir);
    else
        fprintf(stderr, "opengds: gds_server_revoke_serial: this server has no CA for the "
                        "certificate\n");
}

gds_status gds_server_revoke_serial(gds_server *s, const UA_ByteString *serial,
                                    const UA_ByteString *certificate,
                                    const UA_NodeId *certificateType) {
    if(!s || !serial || !serial->data || serial->length == 0 ||
       serial->length > GDS_MAX_SERIAL_SIZE)
        return GDS_EINVAL;
    if(certificate && (!certificate->data || certificate->length == 0 ||
                       certificate->length > GDS_MAX_CERT_SIZE))
        return GDS_EINVAL;
    if(gds_server_role(s) == GDS_NODE_STANDBY)
        return GDS_ESTATE;
    gds_buf sn[GDS_CA_ISSUERS]; /* the serial, once for each CA to revoke it */
    gds_ca_issuer issuers[GDS_CA_ISSUERS] = {GDS_CA_ISSUER_RSA};
    serial_list l = {.serials = sn, .issuers = issuers};
    for(size_t i = 0; i < GDS_CA_ISSUERS; i++) {
        sn[i].data = serial->data;
        sn[i].len = serial->length;
    }
    gds_status st = serial_cas(s, certificate, certificateType, &l);
    if(st != GDS_OK)
        return st;
    st = revoke_at_ca(s, &l);
    if(l.orphans)
        log_no_ca(certificate, certificateType);
    return st;
}

/* gds_report_missing_cas's visit */
static bool note_row(void *ctx, const gds_cert_row *row) {
    serial_list *l = ctx;
    gds_ca_issuer issuer = GDS_CA_ISSUER_RSA;
    l->orphans |= issuer_of_row(l->ca, row, &issuer);
    return true;
}

void gds_report_missing_cas(gds_server *s) {
    X509 *ca[GDS_CA_ISSUERS];
    gds_cas_parse(s, ca);
    serial_list l = {.ca = ca};
    gds_lock(s);
    gds_status st = gds_store_cert_scan(s->store, note_row, &l);
    gds_unlock(s);
    gds_cas_free(ca);
    if(st == GDS_OK)
        log_orphans(l.orphans);
    else if(st == GDS_EUNSUPPORTED)
        fprintf(stderr, "opengds: the store (no cert_scan) cannot say which CA issued a "
                        "certificate: an application's certificates are put on the revocation "
                        "lists of all CAs of this server, and a certificate of a CA that is no "
                        "longer here, or that was made anew, is not noticed\n");
    else
        fprintf(stderr, "opengds: checking the store's certificates against the CAs: %s\n",
                gds_status_name(st));
}

UA_StatusCode gds_revoke_install(gds_server *s) {
    static const gds_method_entry m[] = {
        {UA_GDSID_DIRECTORY_REVOKECERTIFICATE, revoke_certificate, GDS_CALLERS_ROLES,
         GDS_ROLE_CERTIFICATE_AUTHORITY_ADMIN},
    };
    /* Optional on CertificateDirectoryType (§7.9.6): not in the nodeset */
    static const gds_method_arg in[] = {{"ApplicationId", UA_NS0ID_NODEID, false},
                                        {"Certificate", UA_NS0ID_BYTESTRING, false}};
    UA_StatusCode r = gds_add_directory_method(s, UA_GDSID_DIRECTORY_REVOKECERTIFICATE,
                                               "RevokeCertificate", in, 2, NULL, 0);
    return r == UA_STATUSCODE_GOOD ? gds_install_methods(s, m, GDS_ARRAY_SIZE(m)) : r;
}

/* Only through a signer: the in-process CA would need recipients from the
 * embedder, which is what the signer's own file rules out. */
gds_status gds_server_export_ca_keys(gds_server *s, UA_ByteString *out) {
    if(out)
        UA_ByteString_init(out);
    if(!s || !out)
        return GDS_EINVAL;
    gds_buf b = {0};
    gds_status r = gds_ca_export_keys(s->ca, NULL, 0, &b);
    if(r == GDS_EINVAL)
        r = GDS_EUNSUPPORTED; /* the in-process CA: it wants recipients */
    if(r != GDS_OK)
        return r;
    if(UA_ByteString_allocBuffer(out, b.len) != UA_STATUSCODE_GOOD)
        r = GDS_ENOMEM;
    else
        memcpy(out->data, b.data, b.len);
    gds_buf_free(&b);
    return r;
}
