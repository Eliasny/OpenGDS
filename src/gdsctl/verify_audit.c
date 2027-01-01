/* OpenGDS - gdsctl verify-audit (UASM ask A8, issue #19).
 * SPDX-License-Identifier: MPL-2.0 */
#include "verify_audit.h"

#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "common/banned.h"

#define MAX_ENTRIES ((size_t)1 << 26) /* 64 M issuances */

typedef struct {
    uint8_t serial[GDS_JOURNAL_MAX_SERIAL];
    size_t serialLen;
    uint8_t derSha256[GDS_AUDIT_HASH];
    UA_Guid requestId;
    size_t journal;
    int64_t seq;
    bool matched;
} entry;

typedef struct {
    entry *e;
    size_t n, cap;
    size_t journal; /* while reading */
    gds_status err;
    gds_va_report report;
    void *ctx;
    gds_va_summary *sum;
} state;

typedef struct {
    X509_CRL *crl[GDS_VA_MAX_CRL_FILES];
    char crlPath[GDS_VA_MAX_CRL_FILES][GDS_MAX_PATH]; /* for the message */
    size_t nCrls;
    X509 *ca[GDS_VA_MAX_CRL_FILES];
    size_t nCas;
    gds_va_crl_result *res;
} pki;

/* The CA directory and the sub-directories of its other issuers (docs/ca.md). */
static const char *const issuerDirs[] = {
    "", "nistP256/", "nistP384/", "brainpoolP256r1/", "brainpoolP384r1/", "curve25519/",
    "curve448/"};

static void found(state *st, const gds_va_finding *f) {
    st->sum->findings++;
    st->report(st->ctx, f);
}

static int cmp_serial(const uint8_t *a, size_t an, const uint8_t *b, size_t bn) {
    if(an != bn)
        return an < bn ? -1 : 1;
    return memcmp(a, b, an);
}

static int cmp_entry(const void *a, const void *b) {
    const entry *x = a, *y = b;
    int c = cmp_serial(x->serial, x->serialLen, y->serial, y->serialLen);
    if(c != 0)
        return c;
    if(x->journal != y->journal)
        return x->journal < y->journal ? -1 : 1;
    return x->seq < y->seq ? -1 : (x->seq > y->seq);
}

static bool keep(void *ctx, const gds_journal_entry *je) {
    state *st = ctx;
    if(!je->issued)
        return true;
    if(st->n == st->cap) {
        size_t cap = st->cap ? st->cap * 2 : 256;
        entry *grown = cap <= MAX_ENTRIES ? realloc(st->e, cap * sizeof(*grown)) : NULL;
        if(!grown) {
            st->err = cap <= MAX_ENTRIES ? GDS_ENOMEM : GDS_ETOOBIG;
            return false;
        }
        st->e = grown;
        st->cap = cap;
    }
    entry *e = &st->e[st->n++];
    memset(e, 0, sizeof(*e));
    memcpy(e->serial, je->serial, je->serialLen);
    e->serialLen = je->serialLen;
    memcpy(e->derSha256, je->derSha256, GDS_AUDIT_HASH);
    e->requestId = je->requestId;
    e->journal = st->journal;
    e->seq = je->seq;
    st->sum->issued++;
    return true;
}

static gds_status read_journals(state *st, const char *const *journals, size_t n) {
    for(size_t i = 0; i < n; i++) {
        st->journal = i;
        int64_t bad = 0;
        gds_status r = gds_journal_read(journals[i], keep, st, &bad);
        if(st->err != GDS_OK)
            return st->err;
        if(r == GDS_ESTATE) {
            gds_va_finding f;
            memset(&f, 0, sizeof(f));
            f.kind = GDS_VA_JOURNAL_BROKEN;
            f.journal = i;
            f.seq = bad;
            found(st, &f);
        } else if(r != GDS_OK) {
            return r;
        }
    }
    return GDS_OK;
}

/* First entry with this serial, or n. */
static size_t lower_bound(const state *st, const gds_buf *serial) {
    size_t lo = 0, hi = st->n;
    while(lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if(cmp_serial(st->e[mid].serial, st->e[mid].serialLen, serial->data, serial->len) < 0)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo;
}

static gds_va_finding about(gds_va_kind kind, const entry *e) {
    gds_va_finding f;
    memset(&f, 0, sizeof(f));
    f.kind = kind;
    f.journal = e->journal;
    f.seq = e->seq;
    f.serial = e->serial;
    f.serialLen = e->serialLen;
    f.requestId = e->requestId;
    return f;
}

static bool check_cert(void *ctx, const gds_cert_row *row) {
    state *st = ctx;
    st->sum->certificates++;
    uint8_t d[GDS_AUDIT_HASH];
    unsigned int dl = 0;
    if(EVP_Digest(row->der.data, row->der.len, d, &dl, EVP_sha256(), NULL) != 1 ||
       dl != GDS_AUDIT_HASH) {
        st->err = GDS_ECRYPTO;
        return false;
    }
    size_t first = lower_bound(st, &row->serial), last = first;
    while(last < st->n && cmp_serial(st->e[last].serial, st->e[last].serialLen,
                                     row->serial.data, row->serial.len) == 0)
        last++;
    if(first == last) {
        gds_va_finding f;
        memset(&f, 0, sizeof(f));
        f.kind = GDS_VA_NOT_JOURNALLED;
        f.serial = row->serial.data;
        f.serialLen = row->serial.len;
        f.appId = row->appId;
        found(st, &f);
        return true;
    }
    for(size_t i = first; i < last; i++) {
        entry *e = &st->e[i];
        e->matched = true;
        gds_va_finding f = about(GDS_VA_SEVERAL_ENTRIES, e);
        f.appId = row->appId;
        if(last - first > 1)
            found(st, &f);
        if(memcmp(e->derSha256, d, sizeof(d)) != 0) {
            f.kind = GDS_VA_DIGEST_MISMATCH;
            found(st, &f);
        }
    }
    return true;
}

static gds_status bad_file(pki *k, const char *path, const char *why, gds_status r) {
    if(gds_path(k->res->badFile, sizeof(k->res->badFile), "%s", path) != GDS_OK)
        k->res->badFile[0] = '?';
    k->res->why = why;
    return r;
}

/* A whole file. optional: a file that is not there gives GDS_OK, no data. */
static gds_status read_der(pki *k, const char *path, size_t max, bool optional, gds_buf *out) {
    /* before it is opened: opening a FIFO of that name would wait for ever */
    struct stat sb;
    if(lstat(path, &sb) == 0 && !S_ISREG(sb.st_mode))
        return bad_file(k, path, "not a regular file (a link is not followed)", GDS_EINVAL);
    gds_status r = gds_file_read(path, max, out);
    if(r == GDS_OK || (r == GDS_ENOTFOUND && optional))
        return GDS_OK;
    return bad_file(k, path,
                    r == GDS_ENOTFOUND ? "no such file"
                    : r == GDS_ETOOBIG ? "too large"
                                       : "cannot be read (a link is not followed)",
                    r);
}

static gds_status load_crl(pki *k, const char *path, bool optional) {
    gds_buf b = {0};
    gds_status r = read_der(k, path, GDS_MAX_CRL_SIZE, optional, &b);
    if(r != GDS_OK || !b.data)
        return r;
    const unsigned char *p = b.data;
    X509_CRL *crl = d2i_X509_CRL(NULL, &p, (long)b.len);
    if(!crl || p != b.data + b.len)
        r = bad_file(k, path, "not a CRL in DER", GDS_EINVAL);
    else if(k->nCrls == GDS_VA_MAX_CRL_FILES)
        r = bad_file(k, path, "too many CRLs", GDS_ETOOBIG);
    else
        r = gds_path(k->crlPath[k->nCrls], GDS_MAX_PATH, "%s", path);
    if(r == GDS_OK)
        k->crl[k->nCrls++] = crl;
    else
        X509_CRL_free(crl);
    gds_buf_free(&b);
    return r;
}

static gds_status load_ca(pki *k, const char *path, bool optional) {
    gds_buf b = {0};
    gds_status r = read_der(k, path, GDS_MAX_CERT_SIZE, optional, &b);
    if(r != GDS_OK || !b.data)
        return r;
    const unsigned char *p = b.data;
    X509 *x = d2i_X509(NULL, &p, (long)b.len);
    if(!x || p != b.data + b.len)
        r = bad_file(k, path, "not a certificate in DER", GDS_EINVAL);
    /* RFC 5280: a CRL is signed by a CA; where it has a keyUsage, with cRLSign */
    else if(X509_check_ca(x) != 1 || !(X509_get_key_usage(x) & KU_CRL_SIGN))
        r = bad_file(k, path, "not a CA certificate that may sign CRLs", GDS_EINVAL);
    else if(k->nCas == GDS_VA_MAX_CRL_FILES)
        r = bad_file(k, path, "too many CA certificates", GDS_ETOOBIG);
    if(r == GDS_OK)
        k->ca[k->nCas++] = x;
    else
        X509_free(x);
    gds_buf_free(&b);
    return r;
}

/* load for the file `name` of each issuer's directory beside each journal. */
static gds_status beside(pki *k, const char *const *journals, size_t nJournals, const char *name,
                         gds_status (*load)(pki *, const char *, bool)) {
    for(size_t i = 0; i < nJournals; i++) {
        const char *slash = strrchr(journals[i], '/');
        size_t dir = slash ? (size_t)(slash - journals[i]) + 1 : 0;
        for(size_t s = 0; s < GDS_ARRAY_SIZE(issuerDirs); s++) {
            char path[GDS_MAX_PATH];
            if(dir >= GDS_MAX_PATH || gds_path(path, sizeof(path), "%.*s%s%s", (int)dir,
                                               journals[i], issuerDirs[s], name) != GDS_OK)
                return bad_file(k, journals[i], "the path is too long", GDS_ETOOBIG);
            gds_status r = load(k, path, true);
            if(r != GDS_OK)
                return r;
        }
    }
    return GDS_OK;
}

/* Signed by one of the CA certificates, under that certificate's name. */
static bool signed_by_a_ca(const pki *k, X509_CRL *crl) {
    bool ok = false;
    for(size_t i = 0; !ok && i < k->nCas; i++) {
        EVP_PKEY *pub = X509_get0_pubkey(k->ca[i]);
        ok = pub &&
             X509_NAME_cmp(X509_CRL_get_issuer(crl), X509_get_subject_name(k->ca[i])) == 0 &&
             X509_CRL_verify(crl, pub) == 1;
    }
    ERR_clear_error();
    return ok;
}

/* Every CRL of files, each one verified. */
static gds_status load_pki(pki *k, const gds_va_crl_files *f, const char *const *journals,
                           size_t nJournals) {
    gds_status r = GDS_OK;
    for(size_t i = 0; r == GDS_OK && i < f->nCrls; i++)
        r = load_crl(k, f->crls[i], false);
    if(r == GDS_OK && f->besideJournals)
        r = beside(k, journals, nJournals, "ca.crl", load_crl);
    for(size_t i = 0; r == GDS_OK && i < f->nCaCerts; i++)
        r = load_ca(k, f->caCerts[i], false);
    /* without a CRL there is nothing to verify */
    if(r == GDS_OK && f->besideJournals && k->nCrls > 0)
        r = beside(k, journals, nJournals, "ca.der", load_ca);
    for(size_t i = 0; r == GDS_OK && i < k->nCrls; i++)
        if(!signed_by_a_ca(k, k->crl[i]))
            r = bad_file(k, k->crlPath[i], "no CA certificate verifies this CRL", GDS_ECRYPTO);
    return r;
}

static void pki_free(pki *k) {
    if(!k)
        return;
    for(size_t i = 0; i < k->nCrls; i++)
        X509_CRL_free(k->crl[i]);
    for(size_t i = 0; i < k->nCas; i++)
        X509_free(k->ca[i]);
    free(k);
}

/* Is the entry's serial on one of the CRLs? */
static gds_status on_a_crl(const pki *k, const entry *e, bool *listed) {
    *listed = false;
    if(!k || k->nCrls == 0)
        return GDS_OK;
    BIGNUM *bn = BN_bin2bn(e->serial, (int)e->serialLen, NULL);
    ASN1_INTEGER *num = bn ? BN_to_ASN1_INTEGER(bn, NULL) : NULL;
    for(size_t i = 0; num && !*listed && i < k->nCrls; i++) {
        X509_REVOKED *rev = NULL;
        *listed = X509_CRL_get0_by_serial(k->crl[i], &rev, num) == 1;
    }
    gds_status r = num ? GDS_OK : GDS_ENOMEM;
    ASN1_INTEGER_free(num);
    BN_free(bn);
    return r;
}

static void check_store_audit(state *st, gds_store *store) {
    int64_t rows = 0, bad = 0;
    gds_status r = gds_store_audit_verify(store, &rows, &bad);
    st->sum->auditRows = r == GDS_EUNSUPPORTED ? -1 : rows;
    if(r == GDS_OK || r == GDS_EUNSUPPORTED)
        return;
    gds_va_finding f;
    memset(&f, 0, sizeof(f));
    f.kind = GDS_VA_STORE_AUDIT_BROKEN;
    f.seq = bad;
    found(st, &f);
}

/* The check itself; k NULL: without CRLs. */
static gds_status run(gds_store *store, const char *const *journals, size_t nJournals,
                      const pki *k, gds_va_report report, void *ctx, gds_va_summary *sum,
                      int64_t *revoked) {
    state st;
    memset(&st, 0, sizeof(st));
    st.report = report;
    st.ctx = ctx;
    st.sum = sum;
    st.err = GDS_OK;
    check_store_audit(&st, store);
    gds_status r = read_journals(&st, journals, nJournals);
    if(r == GDS_OK && st.n > 1)
        qsort(st.e, st.n, sizeof(*st.e), cmp_entry);
    if(r == GDS_OK)
        r = gds_store_cert_scan(store, check_cert, &st);
    if(r == GDS_OK)
        r = st.err;
    for(size_t i = 0; r == GDS_OK && i < st.n; i++) {
        if(st.e[i].matched)
            continue;
        bool listed = false;
        r = on_a_crl(k, &st.e[i], &listed);
        if(r != GDS_OK)
            break;
        if(listed) {
            (*revoked)++;
            continue;
        }
        gds_va_finding f = about(GDS_VA_SIGNED_NOT_COMMITTED, &st.e[i]);
        found(&st, &f);
    }
    free(st.e);
    return r;
}

gds_status gds_verify_audit_crl(gds_store *store, const char *const *journals, size_t nJournals,
                                const gds_va_crl_files *files, gds_va_report report, void *ctx,
                                gds_va_summary *sum, gds_va_crl_result *res) {
    memset(sum, 0, sizeof(*sum));
    memset(res, 0, sizeof(*res));
    if(!store || !report || (nJournals && !journals) ||
       (files && ((files->nCrls && !files->crls) || (files->nCaCerts && !files->caCerts))))
        return GDS_EINVAL;
    pki *k = NULL;
    gds_status r = GDS_OK;
    if(files) {
        k = calloc(1, sizeof(*k));
        if(!k)
            return GDS_ENOMEM;
        k->res = res;
        r = load_pki(k, files, journals, nJournals);
    }
    if(r == GDS_OK) {
        res->crls = k ? k->nCrls : 0;
        r = run(store, journals, nJournals, k, report, ctx, sum, &res->revoked);
    }
    pki_free(k);
    return r;
}

gds_status gds_verify_audit(gds_store *store, const char *const *journals, size_t nJournals,
                            gds_va_report report, void *ctx, gds_va_summary *sum) {
    gds_va_crl_result res;
    return gds_verify_audit_crl(store, journals, nJournals, NULL, report, ctx, sum, &res);
}
