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
 * certificate was stored while the CA worked.
 *
 * A serial goes on the CRL of the CA that issued its certificate and on no
 * other. When this server does not have that CA (its directory is gone),
 * the call fails.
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

/* Certificates no CA here issued: bit i for the CA of issuer i, which is not
 * there, and this one for none that can be named */
#define NO_CA (1u << GDS_CA_ISSUERS)

typedef struct {
    gds_buf *serials;
    gds_ca_issuer *issuers; /* the CA that issued serials[i] */
    size_t n, cap;
    gds_status err;
    unsigned orphans;    /* NO_CA and the bits of the CAs that are not there */
    const gds_server *s; /* the scan's: which CAs there are */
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

/* revoke_app's visit: the serials alone, for a store without cert_scan;
 * every certificate issued then was RSA. */
static bool collect_serial(void *ctx, const gds_buf *serial) {
    return add_serial(ctx, serial, GDS_CA_ISSUER_RSA);
}

/* With cert_scan: the revoked certificates of the application and the CA
 * of each one's CertificateType. */
static bool collect_row(void *ctx, const gds_cert_row *row) {
    serial_list *l = ctx;
    gds_ca_issuer issuer = GDS_CA_ISSUER_RSA;
    if(!row->revoked || !UA_Guid_equal(&row->appId, &l->app))
        return true;
    if(!gds_ca_issuer_of(row->certType, &issuer)) {
        l->orphans |= NO_CA;
        return true;
    }
    if(l->s->issuerCert[issuer].len == 0) {
        l->orphans |= 1u << issuer;
        return true;
    }
    return add_serial(l, &row->serial, issuer);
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
        serial_list scan;
        memset(&scan, 0, sizeof(scan));
        scan.app = *appId;
        scan.s = s;
        gds_status sc = gds_store_cert_scan(s->store, collect_row, &scan);
        if(sc == GDS_OK)
            sc = scan.err;
        if(sc == GDS_OK) {
            serial_list_clear(l);
            *l = scan;
        } else {
            serial_list_clear(&scan);
            if(sc != GDS_EUNSUPPORTED)
                st = sc;
        }
    }
    gds_unlock(s);
    return st;
}

/* The orphan bit of a certificate that no CA here issued: its CA has a key
 * of its own kind (docs/ca.md), so the key names one that is not there. */
static unsigned orphan_of(const gds_server *s, X509 *x) {
    EVP_PKEY *k = x ? X509_get0_pubkey(x) : NULL;
    for(unsigned i = GDS_CA_ISSUER_P256; k && i < GDS_CA_ISSUERS; i++)
        if(s->issuerCert[i].len == 0 &&
           cax_key_fits(k, (gds_ca_issuer)i)) // NOLINT(clang-analyzer-optin.core.EnumCastOutOfRange): i < GDS_CA_ISSUERS
            return 1u << i;
    return NO_CA;
}

/* The CA that issued `der`, by its issuer name, in *out and 0; else the
 * orphan bit. */
static unsigned issuer_of_cert(const gds_server *s, const gds_buf *der, gds_ca_issuer *out) {
    const unsigned char *p = der->data;
    X509 *x = d2i_X509(NULL, &p, (long)der->len);
    bool found = false;
    for(unsigned i = 0; x && !found && i < GDS_CA_ISSUERS; i++) {
        const unsigned char *q = s->issuerCert[i].data;
        X509 *ca = s->issuerCert[i].len ? d2i_X509(NULL, &q, (long)s->issuerCert[i].len) : NULL;
        found = ca && X509_NAME_cmp(X509_get_issuer_name(x), X509_get_subject_name(ca)) == 0;
        if(found)
            *out = (gds_ca_issuer)i; // NOLINT(clang-analyzer-optin.core.EnumCastOutOfRange): i < GDS_CA_ISSUERS
        X509_free(ca);
    }
    unsigned orphan = found ? 0 : orphan_of(s, x);
    X509_free(x);
    return orphan;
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

/* The CA's part, and what follows from it once it is done. GDS_ENOTFOUND,
 * after the others have been revoked, when a certificate's CA is not here. */
static gds_status revoke_at_ca(gds_server *s, const serial_list *l) {
    gds_status st = GDS_OK;
    if(l->n > 0) {
        UA_DateTime before = gds_trustlist_time(s);
        /* outside storeLock: the signer reads the store */
        for(size_t i = 0; st == GDS_OK && i < l->n; i++)
            st = gds_ca_revoke_issuer(s->ca, l->issuers[i], &l->serials[i]);
        gds_crl_changed(s); /* also when it failed: it may have got half way */
        if(st == GDS_OK)
            gds_trustlists_clean(s, before);
    }
    log_orphans(l->orphans);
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

/* §6.5.8: the application's certificates "shall be revoked". Deleting the
 * record deletes their rows, after which the signer could not check them,
 * so it goes last. The signing worker may store one more while the CA
 * revokes (storeLock is not held then): the record is deleted under the
 * same lock that finds no new one, and a request without its application
 * cannot be issued any more (gds_store_cert_issue). */
UA_StatusCode gds_revoke_and_delete_app(gds_server *s, const UA_Guid *appId) {
    for(unsigned i = 0; i < UNREGISTER_ROUNDS; i++) {
        size_t revoked = 0, stored = 0;
        UA_StatusCode r = revoke_app_certs(s, appId, &revoked);
        if(r != UA_STATUSCODE_GOOD)
            return r;
        gds_lock(s);
        gds_status st = gds_store_cert_revoke_app(s->store, appId, count_serial, &stored);
        bool all = stored == revoked;
        if(st == GDS_OK && all)
            st = gds_store_app_delete(s->store, appId);
        gds_unlock(s);
        if(st != GDS_OK || all)
            return gds_status_to_ua(st);
    }
    fprintf(stderr, "opengds: UnregisterApplication: certificates are still being issued\n");
    return UA_STATUSCODE_BADINTERNALERROR;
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
    unsigned orphan = issuer_of_cert(s, &der, &issuer);
    const serial_list one = {.serials = &serial, .issuers = &issuer, .n = orphan ? 0 : 1,
                             .orphans = orphan};
    st = revoke_at_ca(s, &one);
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

/* Which CAs gds_server_revoke_serial's serial goes to: the certificate's,
 * else the type's, else every one. l->issuers has room for all. */
static gds_status serial_cas(const gds_server *s, const UA_ByteString *certificate,
                             const UA_NodeId *certificateType, serial_list *l) {
    if(certificate) {
        gds_buf der = {certificate->data, certificate->length};
        l->orphans = issuer_of_cert(s, &der, &l->issuers[0]);
        l->n = l->orphans ? 0 : 1;
    } else if(certificateType) {
        if(certificateType->namespaceIndex != 0 ||
           certificateType->identifierType != UA_NODEIDTYPE_NUMERIC ||
           !gds_ca_issuer_of(certificateType->identifier.numeric, &l->issuers[0]))
            return GDS_EINVAL;
        if(l->issuers[0] != GDS_CA_ISSUER_RSA && s->issuerCert[l->issuers[0]].len == 0)
            l->orphans = 1u << l->issuers[0];
        l->n = l->orphans ? 0 : 1;
    } else {
        for(unsigned i = 0; i < GDS_CA_ISSUERS; i++)
            if(s->issuerCert[i].len)
                l->issuers[l->n++] = (gds_ca_issuer)i; // NOLINT(clang-analyzer-optin.core.EnumCastOutOfRange): i < GDS_CA_ISSUERS
        if(l->n == 0)
            l->n = 1; /* a CA slot that names no issuer: the RSA one */
    }
    return GDS_OK;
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
    return st == GDS_OK ? revoke_at_ca(s, &l) : st;
}

/* gds_report_missing_cas's visit */
static bool note_row(void *ctx, const gds_cert_row *row) {
    serial_list *l = ctx;
    gds_ca_issuer issuer = GDS_CA_ISSUER_RSA;
    if(!gds_ca_issuer_of(row->certType, &issuer))
        l->orphans |= NO_CA;
    else if(issuer != GDS_CA_ISSUER_RSA && l->s->issuerCert[issuer].len == 0)
        l->orphans |= 1u << issuer;
    return true;
}

void gds_report_missing_cas(gds_server *s) {
    serial_list l = {.s = s};
    gds_lock(s);
    gds_status st = gds_store_cert_scan(s->store, note_row, &l);
    gds_unlock(s);
    if(st == GDS_OK)
        log_orphans(l.orphans);
    else if(st != GDS_EUNSUPPORTED) /* a store without cert_scan cannot be asked */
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
