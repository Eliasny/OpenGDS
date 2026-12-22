/* OpenGDS frontends' shared base: the parts without a display.
 * - ogui_cert: names, key, signature, SANs, CA flags, validity texts, CRL
 *   facts, a CRL that lists a serial, PEM as well as DER, garbage refused;
 * - ogui_trustdiff: the demo's GDS and device lists (same, only at one
 *   side, a newer CRL), identical lists, an empty side;
 * - ogui_text: every name in the table is open62541's name for its code,
 *   unknown codes, the one-line form, the Severity to priority bands.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/types.h>

#include <stdio.h>
#include <string.h>

#include "check.h"
#include "demo_certs.h"
#include "ogui_cert.h"
#include "ogui_text.h"
#include "ogui_trustdiff.h"

#include "common/banned.h"

static const unsigned char *data(GBytes *b, size_t *len) {
    gsize l = 0;
    const unsigned char *d = g_bytes_get_data(b, &l);
    *len = l;
    return d;
}

static void test_cert(demo_certs *d) {
    size_t len;
    const unsigned char *der = data(d->plc1, &len);
    ogui_cert_info c;
    CHECK(ogui_cert_parse(der, len, &c));
    CHECK(strcmp(c.subject, "CN=PLC 1, O=Plant 1") == 0);
    CHECK(strcmp(c.issuer, "CN=Plant 1 CA (RSA), O=Plant 1") == 0);
    CHECK(strcmp(c.commonName, "PLC 1") == 0);
    CHECK(strcmp(c.key, "RSA 2048") == 0 && c.keyKind == OGUI_KEY_RSA);
    CHECK(strcmp(c.signature, "SHA-256") == 0);
    CHECK(strcmp(c.applicationUri, "urn:plant1:line1:plc1") == 0);
    CHECK(c.dnsN == 1 && strcmp(c.dns[0], "plc1") == 0);
    CHECK(strcmp(c.serial, "4F 1A 9C") == 0);
    CHECK(!c.isCa && !c.selfSigned && c.digitalSignature && c.keyEncipherment && !c.keyCertSign);
    CHECK(strlen(c.sha1) == 20 * 3 - 1 && strlen(c.sha256) == 32 * 3 - 1);

    /* validity: made 102 days ago for 365 days */
    char t[64];
    time_t now = time(NULL);
    ogui_validity_text(&c, now, 30, t, sizeof(t));
    CHECK(strcmp(t, "Valid") == 0);
    ogui_validity_text(&c, c.notAfter - 6 * 86400 - 100, 30, t, sizeof(t));
    CHECK(strcmp(t, "Expires in 6 days") == 0);
    ogui_validity_text(&c, c.notAfter + 3 * 86400 + 100, 30, t, sizeof(t));
    CHECK(strcmp(t, "Expired 3 days ago") == 0);
    ogui_validity_text(&c, c.notBefore - 10, 30, t, sizeof(t));
    CHECK(strcmp(t, "Not valid yet") == 0);

    /* the CA: self-signed authority */
    const unsigned char *ca = data(d->plantCa, &len);
    ogui_cert_info a;
    CHECK(ogui_cert_parse(ca, len, &a));
    CHECK(a.isCa && a.selfSigned && a.keyCertSign && a.crlSign);

    /* PEM of the same certificate */
    char *b64 = g_base64_encode(der, g_bytes_get_size(d->plc1));
    char *pem = g_strdup_printf("-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n", b64);
    ogui_cert_info p;
    CHECK(ogui_cert_parse((const unsigned char *)pem, strlen(pem), &p));
    CHECK(strcmp(p.sha256, c.sha256) == 0);
    g_free(pem);
    g_free(b64);

    /* garbage, a truncated certificate, nothing */
    static const unsigned char junk[] = "not a certificate";
    CHECK(!ogui_cert_parse(junk, sizeof(junk), &p) && p.subject[0] == '\0');
    CHECK(!ogui_cert_parse(der, len / 2, &p));
    CHECK(!ogui_cert_parse(NULL, 0, &p));
}

static void test_crl(demo_certs *d) {
    /* the GDS's newer RSA CRL (number 2, serial 3B 07 E1 revoked) */
    GBytes *crl = d->gds[1]->pdata[0];
    size_t len, clen;
    const unsigned char *der = data(crl, &len);
    ogui_crl_info c;
    CHECK(ogui_crl_parse(der, len, &c));
    CHECK(c.hasCrlNumber && c.crlNumber == 2 && c.entries == 1);
    CHECK(strcmp(c.issuerCommonName, "Plant 1 CA (RSA)") == 0);
    CHECK(c.nextUpdate > c.thisUpdate);
    const unsigned char *ca = data(d->plantCa, &clen);
    CHECK(ogui_crl_issued_by(der, len, ca, clen));
    size_t plen;
    const unsigned char *plc = data(d->plc1, &plen);
    CHECK(!ogui_crl_lists(der, len, plc, plen)); /* PLC 1 is not revoked */
    CHECK(!ogui_crl_parse(ca, clen, &c));        /* a certificate is no CRL */
}

static ogui_blob *blobs(GPtrArray *a) {
    ogui_blob *b = g_new0(ogui_blob, a->len + 1);
    for(guint i = 0; i < a->len; i++) {
        gsize l = 0;
        b[i].data = g_bytes_get_data(a->pdata[i], &l);
        b[i].len = l;
    }
    return b;
}

static void test_diff(demo_certs *d) {
    ogui_trust_list a, b;
    ogui_blob *pa[4], *pb[4];
    demo_certs_list(d, FALSE, &a, pa);
    demo_certs_list(d, TRUE, &b, pb);
    ogui_trust_diff diff;
    CHECK(ogui_trust_diff_compute(&a, &b, &diff));
    /* GDS: Plant RSA, Plant P-256, Vendor CA, laptop; CRLs RSA#2, P-256, Vendor; issuer root.
     * Device: the same CAs, an old laptop; CRLs RSA#1, P-256, Vendor; issuer root. */
    CHECK(diff.n == 9);
    CHECK(diff.same == 6 && diff.onlyA == 1 && diff.onlyB == 1 && diff.changed == 1);
    size_t newer = 0, onlyA = 0, onlyB = 0;
    for(size_t i = 0; i < diff.n; i++) {
        const ogui_diff_row *r = &diff.rows[i];
        if(r->state == OGUI_DIFF_A_NEWER) {
            newer++;
            CHECK(r->isCrl && r->crl.crlNumber == 2 && r->crlB.crlNumber == 1);
        }
        if(r->state == OGUI_DIFF_ONLY_A) {
            onlyA++;
            CHECK(!r->isCrl && strcmp(r->cert.commonName, "Test bench laptop") == 0);
        }
        if(r->state == OGUI_DIFF_ONLY_B) {
            onlyB++;
            CHECK(!r->isCrl && strcmp(r->cert.commonName, "Old engineering laptop") == 0);
        }
    }
    CHECK(newer == 1 && onlyA == 1 && onlyB == 1);
    /* order: trusted certificates, trusted CRLs, then issuers */
    CHECK(!diff.rows[0].isCrl && diff.rows[0].part == OGUI_TL_TRUSTED);
    CHECK(diff.rows[diff.n - 1].part == OGUI_TL_ISSUER);
    char t[96];
    CHECK(strcmp(ogui_diff_state_text(OGUI_DIFF_A_NEWER, "GDS", "PLC 5", t, sizeof(t)),
                 "Newer at GDS") == 0);
    ogui_trust_diff_clear(&diff);

    /* the same list on both sides */
    CHECK(ogui_trust_diff_compute(&a, &a, &diff));
    CHECK(diff.n == 8 && diff.same == 8 && diff.onlyA == 0 && diff.onlyB == 0 && diff.changed == 0);
    ogui_trust_diff_clear(&diff);

    /* an empty side: everything is only at the other */
    ogui_trust_list empty;
    memset(&empty, 0, sizeof(empty));
    CHECK(ogui_trust_diff_compute(&empty, &b, &diff));
    CHECK(diff.n == 8 && diff.onlyB == 8);
    ogui_trust_diff_clear(&diff);

    /* a certificate trusted at one side and issuer-only at the other */
    ogui_blob *ca = blobs(d->gds[0]);
    ogui_trust_list t1 = {ca, 1, NULL, 0, NULL, 0, NULL, 0};
    ogui_trust_list t2 = {NULL, 0, NULL, 0, ca, 1, NULL, 0};
    CHECK(ogui_trust_diff_compute(&t1, &t2, &diff));
    CHECK(diff.n == 1 && diff.rows[0].state == OGUI_DIFF_MOVED && diff.changed == 1);
    ogui_trust_diff_clear(&diff);
    g_free(ca);
    for(int i = 0; i < 4; i++) {
        g_free(pa[i]);
        g_free(pb[i]);
    }
}

static void test_text(void) {
    /* every named code matches open62541's name */
    static const uint32_t codes[] = {
        0x80830000u, 0x80AC0000u, 0x80AE0000u, 0x80AD0000u, 0x80860000u, 0x808A0000u, 0x800D0000u,
        0x800A0000u, 0x80050000u, 0x80820000u, 0x80550000u, 0x80E60000u, 0x801A0000u, 0x80120000u,
        0x80140000u, 0x801D0000u, 0x801B0000u, 0x80170000u, 0x80160000u, 0x80180000u, 0x810D0000u,
        0x80130000u, 0x80200000u, 0x80210000u, 0x801F0000u, 0x80250000u, 0x80260000u, 0x80560000u,
        0x80AB0000u, 0x80AF0000u, 0x80E40000u, 0x800F0000u, 0x81130000u, 0x803E0000u, 0x80340000u,
        0x803D0000u, 0x80750000u, 0x81150000u, 0x80CD0000u, 0x80CF0000u, 0x80990000u, 0x809A0000u,
        0x80E80000u, 0x80B80000u, 0x80B90000u, 0x80080000u, 0x80100000u, 0x80EE0000u, 0x80040000u,
        0x800E0000u, 0x800C0000u, 0x80030000u, 0x80020000u, 0x809F0000u,
    };
    for(size_t i = 0; i < sizeof(codes) / sizeof(codes[0]); i++) {
        ogui_status_text t = ogui_status_describe(codes[i]);
        const char *ua = UA_StatusCode_name(codes[i]);
        if(!t.name || strcmp(t.name, ua) != 0)
            printf("0x%08X: table %s, open62541 %s\n", codes[i], t.name ? t.name : "-", ua);
        CHECK(t.name && strcmp(t.name, ua) == 0);
        CHECK(t.what && *t.what && t.todo);
    }
    /* info bits are ignored */
    CHECK(strcmp(ogui_status_describe(0x801F0400u).name, "BadUserAccessDenied") == 0);
    ogui_status_text unknown = ogui_status_describe(0x80FF0000u);
    CHECK(unknown.name == NULL && strstr(unknown.what, "refused"));
    char line[256];
    ogui_status_line(0x801F0000u, "Approve the request", line, sizeof(line));
    CHECK(strcmp(line, "Approve the request failed: Your user may not do this. Ask a SecurityAdmin "
                       "for the role that allows it. (BadUserAccessDenied)") == 0);
    ogui_status_line(0x80FF0000u, NULL, line, sizeof(line));
    CHECK(strstr(line, "(0x80FF0000)") != NULL);
    /* priority bands */
    CHECK(ogui_priority_from_severity(1000) == 1 && ogui_priority_from_severity(801) == 1);
    CHECK(ogui_priority_from_severity(800) == 2 && ogui_priority_from_severity(601) == 2);
    CHECK(ogui_priority_from_severity(600) == 3 && ogui_priority_from_severity(500) == 3);
    CHECK(ogui_priority_from_severity(401) == 3 && ogui_priority_from_severity(400) == 0);
    CHECK(ogui_priority_from_severity(1) == 0);
}

int main(void) {
    demo_certs *d = demo_certs_new();
    test_cert(d);
    test_crl(d);
    test_diff(d);
    test_text();
    demo_certs_free(d);
    return CHECK_DONE();
}
