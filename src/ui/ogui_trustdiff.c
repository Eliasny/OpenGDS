/* OpenGDS frontends, shared base - trust list comparison (ogui_trustdiff.h).
 * SPDX-License-Identifier: MPL-2.0 */
#include "ogui_trustdiff.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "common/banned.h"

typedef struct {
    ogui_blob blob;
    bool isCrl;
    ogui_tl_part part;
    bool parsed;
    ogui_cert_info cert;
    ogui_crl_info crl;
    bool matched;
} entry;

typedef struct {
    entry *e;
    size_t n;
} entries;

static bool add_part(entries *l, const ogui_blob *b, size_t n, bool isCrl, ogui_tl_part part) {
    for(size_t i = 0; i < n; i++) {
        entry *e = &l->e[l->n++];
        memset(e, 0, sizeof(*e));
        e->blob = b[i];
        e->isCrl = isCrl;
        e->part = part;
        e->parsed = isCrl ? ogui_crl_parse(b[i].data, b[i].len, &e->crl)
                          : ogui_cert_parse(b[i].data, b[i].len, &e->cert);
    }
    return true;
}

static bool load(const ogui_trust_list *t, entries *l) {
    size_t n = t->trustedCertsN + t->trustedCrlsN + t->issuerCertsN + t->issuerCrlsN;
    l->n = 0;
    l->e = calloc(n ? n : 1, sizeof(entry));
    if(!l->e)
        return false;
    add_part(l, t->trustedCerts, t->trustedCertsN, false, OGUI_TL_TRUSTED);
    add_part(l, t->trustedCrls, t->trustedCrlsN, true, OGUI_TL_TRUSTED);
    add_part(l, t->issuerCerts, t->issuerCertsN, false, OGUI_TL_ISSUER);
    add_part(l, t->issuerCrls, t->issuerCrlsN, true, OGUI_TL_ISSUER);
    return true;
}

static bool same_bytes(const ogui_blob *a, const ogui_blob *b) {
    return a->len == b->len && (a->len == 0 || memcmp(a->data, b->data, a->len) == 0);
}

/* The same entry: the same certificate, or a CRL of the same issuer. */
static bool same_entry(const entry *a, const entry *b) {
    if(a->isCrl != b->isCrl)
        return false;
    if(!a->parsed || !b->parsed)
        return same_bytes(&a->blob, &b->blob);
    if(a->isCrl)
        return strcmp(a->crl.issuer, b->crl.issuer) == 0;
    return strcmp(a->cert.sha256, b->cert.sha256) == 0;
}

/* >0: a newer, <0: b newer, 0: the same version */
static int crl_order(const entry *a, const entry *b) {
    if(same_bytes(&a->blob, &b->blob))
        return 0;
    if(a->crl.hasCrlNumber && b->crl.hasCrlNumber && a->crl.crlNumber != b->crl.crlNumber)
        return a->crl.crlNumber > b->crl.crlNumber ? 1 : -1;
    if(a->crl.thisUpdate != b->crl.thisUpdate)
        return a->crl.thisUpdate > b->crl.thisUpdate ? 1 : -1;
    return 0;
}

static void row_from(ogui_diff_row *r, const entry *e) {
    r->isCrl = e->isCrl;
    r->part = e->part;
    r->parsed = e->parsed;
    if(e->isCrl)
        r->crl = e->crl;
    else
        r->cert = e->cert;
}

bool ogui_trust_diff_compute(const ogui_trust_list *ta, const ogui_trust_list *tb,
                             ogui_trust_diff *out) {
    memset(out, 0, sizeof(*out));
    entries a = {0}, b = {0};
    if(!load(ta, &a) || !load(tb, &b)) {
        free(a.e);
        free(b.e);
        return false;
    }
    out->rows = calloc(a.n + b.n + 1, sizeof(ogui_diff_row));
    if(!out->rows) {
        free(a.e);
        free(b.e);
        return false;
    }
    for(int part = OGUI_TL_TRUSTED; part <= OGUI_TL_ISSUER; part++) {
        for(int crl = 0; crl <= 1; crl++) {
            for(size_t i = 0; i < a.n; i++) {
                entry *ea = &a.e[i];
                if((int)ea->part != part || (int)ea->isCrl != crl)
                    continue;
                ogui_diff_row *r = &out->rows[out->n++];
                row_from(r, ea);
                r->a = ea->blob;
                entry *eb = NULL;
                for(size_t j = 0; j < b.n && !eb; j++)
                    if(!b.e[j].matched && same_entry(ea, &b.e[j]))
                        eb = &b.e[j];
                if(!eb) {
                    r->state = OGUI_DIFF_ONLY_A;
                    out->onlyA++;
                    continue;
                }
                eb->matched = true;
                r->b = eb->blob;
                if(crl) {
                    r->crlB = eb->crl;
                    int o = crl_order(ea, eb);
                    r->state = o > 0 ? OGUI_DIFF_A_NEWER : o < 0 ? OGUI_DIFF_B_NEWER : OGUI_DIFF_SAME;
                } else {
                    r->state = ea->part == eb->part ? OGUI_DIFF_SAME : OGUI_DIFF_MOVED;
                }
                if(r->state == OGUI_DIFF_SAME)
                    out->same++;
                else
                    out->changed++;
            }
            for(size_t j = 0; j < b.n; j++) {
                entry *eb = &b.e[j];
                if((int)eb->part != part || (int)eb->isCrl != crl || eb->matched)
                    continue;
                /* left for the second pass: an entry A has elsewhere */
                bool inA = false;
                for(size_t i = 0; i < a.n && !inA; i++)
                    inA = same_entry(&a.e[i], eb);
                if(inA)
                    continue;
                eb->matched = true;
                ogui_diff_row *r = &out->rows[out->n++];
                row_from(r, eb);
                r->b = eb->blob;
                r->state = OGUI_DIFF_ONLY_B;
                out->onlyB++;
            }
        }
    }
    /* B entries matching an A entry that was already paired (a duplicate in
     * B): shown as only in B, so nothing is hidden */
    for(size_t j = 0; j < b.n; j++) {
        entry *eb = &b.e[j];
        if(eb->matched)
            continue;
        ogui_diff_row *r = &out->rows[out->n++];
        row_from(r, eb);
        r->b = eb->blob;
        r->state = OGUI_DIFF_ONLY_B;
        out->onlyB++;
    }
    free(a.e);
    free(b.e);
    return true;
}

void ogui_trust_diff_clear(ogui_trust_diff *d) {
    free(d->rows);
    memset(d, 0, sizeof(*d));
}

const char *ogui_diff_state_text(ogui_diff_state s, const char *nameA, const char *nameB, char *buf,
                                 size_t bufLen) {
    switch(s) {
    case OGUI_DIFF_SAME:
        (void)snprintf(buf, bufLen, "Same");
        break;
    case OGUI_DIFF_ONLY_A:
        (void)snprintf(buf, bufLen, "Only at %s", nameA);
        break;
    case OGUI_DIFF_ONLY_B:
        (void)snprintf(buf, bufLen, "Only at %s", nameB);
        break;
    case OGUI_DIFF_A_NEWER:
        (void)snprintf(buf, bufLen, "Newer at %s", nameA);
        break;
    case OGUI_DIFF_B_NEWER:
        (void)snprintf(buf, bufLen, "Newer at %s", nameB);
        break;
    case OGUI_DIFF_MOVED:
        (void)snprintf(buf, bufLen, "Trusted at one, issuer only at the other");
        break;
    }
    return buf;
}
