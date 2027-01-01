/* OpenGDS Auditor server profile: transactions (srv_transaction.c).
 * ConformanceUnit: Server PushManagement Transactions; SRV-TXN-03: Push
 * Model for Global Certificate and TrustList Management.
 * Catalogue: docs/auditor/server-profile.md, "Transactions".
 * SPDX-License-Identifier: MPL-2.0 */
#include <string.h>

#include <open62541/client_highlevel.h>

#include "srv_target.h"
#include "srv_tests.h"
#include "common/banned.h"

static bool same(const gds_buf *a, const gds_buf *b) {
    return a->len == b->len && a->len && memcmp(a->data, b->data, a->len) == 0;
}

#define LUT_NODE UA_NS0ID_SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_TRUSTLIST_LASTUPDATETIME
#define TL_OBJ UA_NS0ID_SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_TRUSTLIST
#define TL_M(x) UA_NS0ID_SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_TRUSTLIST_##x

static UA_NodeId ns0(UA_UInt32 id) {
    return UA_NODEID_NUMERIC(0, id);
}

/* The new list of SRV-TXN-02/-03: the applied list of SRV-TL-02 plus
 * peer-good, queued in the admin session next to t-good. */
static UA_StatusCode queue_new_list(srv_target *t, ga_ctx *ctx) {
    UA_TrustListDataType_clear(&t->queued);
    UA_StatusCode r = st_list_copy_add(&t->pushed, &t->peerCert, NULL, &t->queued);
    bool acr = false;
    if(r == UA_STATUSCODE_GOOD)
        r = st_write_trustlist(t->client, &t->queued, 4096, &acr, ctx);
    t->listQueued = r == UA_STATUSCODE_GOOD;
    return r;
}

static bool session_live(UA_Client *c) {
    if(!c)
        return false;
    UA_SecureChannelState cs;
    UA_SessionState ss;
    UA_StatusCode st;
    UA_Client_getState(c, &cs, &ss, &st);
    return ss == UA_SESSIONSTATE_ACTIVATED;
}

/* SupportsTransactions TRUE, else Not supported (the Transactions CU) */
static bool transactions(ga_ctx *ctx, srv_target *t) {
    if(!st_admin_or_not_tested(ctx, t))
        return false;
    bool present = false, value = false;
    st_supports_transactions(t->client, &present, &value);
    if(!present || !value)
        ga_not_supported(ctx, "SupportsTransactions is %s", present ? "FALSE" : "absent");
    return present && value;
}

/* The state after SRV-TXN-03: t-good and t->queued in use */
static bool after_apply(ga_ctx *ctx, srv_target *t) {
    if(!transactions(ctx, t))
        return false;
    if(!t->applied) {
        ga_not_tested(ctx, "builds on SRV-TXN-03 (t-good and the new trust list in use)");
        return false;
    }
    return true;
}

static UA_StatusCode last_update(UA_Client *c, UA_DateTime *out) {
    *out = 0;
    UA_Variant v;
    UA_Variant_init(&v);
    UA_StatusCode r = st_seen(c, UA_Client_readValueAttribute(c, ns0(LUT_NODE), &v), "Read LastUpdateTime");
    if(r == UA_STATUSCODE_GOOD && UA_Variant_hasScalarType(&v, &UA_TYPES[UA_TYPES_DATETIME]))
        *out = *(UA_DateTime *)v.data;
    else if(r == UA_STATUSCODE_GOOD)
        r = UA_STATUSCODE_BADTYPEMISMATCH;
    UA_Variant_clear(&v);
    return r;
}

static UA_StatusCode cancel(UA_Client *c) {
    return st_cancel(c);
}

/* t-good2: another certificate from the test CA for the active key */
static UA_StatusCode t_good2(srv_target *t, gds_buf *cert) {
    gds_buf csr = {0};
    UA_StatusCode r = st_csr(t, t->client, false, NULL, &csr);
    if(r == UA_STATUSCODE_GOOD)
        r = gds_status_to_ua(testca_sign_csr(&t->ca, &csr, t->targetUri, TESTCA_MAX_DAYS, cert));
    gds_buf_free(&csr);
    return r;
}

/* What a fresh connection sees: does the
 * endpoint present `cert`, and is `list` the trust list in use? */
static void observe(srv_target *t, const gds_buf *cert, const UA_TrustListDataType *list,
                    bool *certSeen, bool *listSeen) {
    *certSeen = *listSeen = false;
    gds_buf now = {0};
    if(st_presented(t, &now) == UA_STATUSCODE_GOOD)
        *certSeen = same(&now, cert);
    gds_buf_free(&now);
    UA_Client *c = NULL; /* trusts the pinned certificate and the test CA */
    if(st_admin_fresh(t, true, &c) != UA_STATUSCODE_GOOD)
        return;
    UA_TrustListDataType back;
    if(st_read_trustlist(c, ST_MASK_ALL, &back) == UA_STATUSCODE_GOOD) {
        char why[8];
        *listSeen = st_lists_equal(list, &back, why, sizeof(why));
        UA_TrustListDataType_clear(&back);
    }
    st_client_free(c);
}

/* ---------------- SRV-TXN-01 ---------------- */

static void t_acr_always(ga_ctx *ctx, void *p) {
    srv_target *t = p;
    if(!transactions(ctx, t))
        return;
    const st_acr_log *l = st_acr();
    if(l->calls == 0)
        ga_not_tested(ctx, "no Good UpdateCertificate or CloseAndUpdate earlier in the run");
    else if(l->falses)
        ga_fail(ctx, "ApplyChangesRequired FALSE in %zu of %zu calls (first: %s) with "
                     "SupportsTransactions TRUE",
                l->falses, l->calls, l->firstFalse ? l->firstFalse : "?");
    else
        ga_pass(ctx, "ApplyChangesRequired TRUE in all %zu UpdateCertificate and CloseAndUpdate "
                     "calls so far",
                l->calls);
}

/* ---------------- SRV-TXN-02 ---------------- */

static void t_not_early(ga_ctx *ctx, void *p) {
    srv_target *t = p;
    if(!transactions(ctx, t))
        return;
    if(!t->certQueued || !session_live(t->client)) {
        ga_not_tested(ctx, "builds on SRV-UPD-01 (t-good queued in the admin session)");
        return;
    }
    UA_StatusCode r = queue_new_list(t, ctx);
    if(r != UA_STATUSCODE_GOOD) {
        ga_not_tested(ctx, "setup: queueing the new trust list -> %s", UA_StatusCode_name(r));
        return;
    }
    bool certSeen = false, newListSeen = false, oldCert = false, oldList = false;
    observe(t, &t->tGood, &t->queued, &certSeen, &newListSeen);
    observe(t, &t->snapCert, &t->pushed, &oldCert, &oldList);
    if(certSeen || newListSeen)
        ga_fail(ctx, "before ApplyChanges a second session sees the queued %s",
                certSeen && newListSeen ? "certificate and trust list"
                                        : (certSeen ? "certificate" : "trust list"));
    else if(!oldList)
        ga_not_tested(ctx, "the second session could not read the applied trust list back");
    else
        ga_pass(ctx, "a second session sees the old certificate%s and the old trust list",
                oldCert ? "" : " (not the snapshot one)");
}

/* The endpoint presents t-good and a new connection reads t->queued; the
 * verdict of SRV-TXN-03 (decision D7 for the time it took). */
static void both_in_use(ga_ctx *ctx, srv_target *t, long firstSec) {
    long certSec = 0, listSec = 0;
    st_close(t); /* no session idles through the waits; a new one reads */
    bool cert = st_wait_presented(t, &t->tGood, &certSec);
    char tp[X509_THUMBPRINT_LEN] = "?";
    if(x509_thumbprint(&t->tGood, tp) != GDS_OK)
        tp[0] = '\0';
    if(!cert) {
        ga_fail(ctx, "after ApplyChanges the endpoint does not present t-good after %ld s",
                certSec);
        return;
    }
    char why[160] = "";
    bool list = st_wait_trustlist(t, &t->queued, &listSec, why, sizeof(why));
    long sec = certSec > listSec ? certSec : listSec;
    sec = firstSec > sec ? firstSec : sec;
    if(!list) {
        ga_fail(ctx, "t-good presented, but the trust list is not the one queued after %ld s: %s",
                listSec, why);
        return;
    }
    t->applied = true;
    if(sec > ST_SLOW_SEC)
        ga_warn(ctx, "t-good and the new trust list were in use only after %ld s", sec);
    else
        ga_pass(ctx, "t-good presented (%s) and the new trust list in use", tp);
}

/* SRV-TXN-03 (12 §7.10.9): t-good of SRV-UPD-01 and a new trust list (the
 * applied list plus peer-good). With SupportsTransactions TRUE both are
 * queued in one transaction and applied together; otherwise one change after
 * the other, each finished on its own, since §7.10.9 leaves several changes
 * in one ApplyChanges undefined then. */
static void t_apply_both(ga_ctx *ctx, void *p) {
    srv_target *t = p;
    if(!t->certQueued || st_admin(t) != UA_STATUSCODE_GOOD) {
        ga_not_tested(ctx, "builds on SRV-UPD-01 (t-good)");
        return;
    }
    bool present = false, txn = false;
    st_supports_transactions(t->client, &present, &txn);
    txn = present && txn;
    UA_StatusCode r = UA_STATUSCODE_GOOD;
    long firstSec = 0; /* without transactions: t-good, finished on its own */
    if(txn && !st_apply_pending(t->client)) {
        ga_not_tested(ctx, "the admin session that queued t-good was lost");
        return;
    }
    if(!txn) {
        if((r = st_finish(t, ctx, t->client)) != UA_STATUSCODE_GOOD) {
            ga_fail(ctx, "ApplyChanges for t-good -> %s", UA_StatusCode_name(r));
            return;
        }
        st_close(t);
        if(!st_wait_presented(t, &t->tGood, &firstSec)) {
            ga_fail(ctx, "the endpoint does not present t-good after %ld s", firstSec);
            return;
        }
        r = st_admin(t);
    }
    if(r == UA_STATUSCODE_GOOD && !t->listQueued)
        r = queue_new_list(t, ctx);
    if(r != UA_STATUSCODE_GOOD) {
        ga_not_tested(ctx, "setup: queueing the new trust list -> %s (SRV-TL-02 checks it)",
                      UA_StatusCode_name(r));
        return;
    }
    r = st_finish(t, ctx, t->client);
    if(r != UA_STATUSCODE_GOOD) {
        ga_fail(ctx, "ApplyChanges with a queued certificate and trust list -> %s",
                UA_StatusCode_name(r));
        return;
    }
    both_in_use(ctx, t, firstSec);
}

/* ---------------- SRV-TXN-04: CancelChanges ---------------- */

/* Queue t-good2 and `list` on c. */
static UA_StatusCode queue_both(srv_target *t, UA_Client *c, const gds_buf *cert,
                                const UA_TrustListDataType *list, ga_ctx *ctx) {
    bool acr = false;
    UA_StatusCode r = st_update_cert(t, c, cert, &t->caDer, 1, &acr);
    if(r == UA_STATUSCODE_GOOD)
        r = st_write_trustlist(c, list, 4096, &acr, ctx);
    return r;
}

static void t_cancel(ga_ctx *ctx, void *p) {
    srv_target *t = p;
    if(!after_apply(ctx, t))
        return;
    UA_NodeId m;
    if(st_seen(t->client, uac_find_child(t->client, ns0(UA_NS0ID_SERVERCONFIGURATION), "CancelChanges", &m), "Browse for CancelChanges") !=
       UA_STATUSCODE_GOOD) {
        UA_NodeId_clear(&m);
        ga_not_supported(ctx, "ServerConfiguration has no CancelChanges");
        return;
    }
    UA_NodeId_clear(&m);
    gds_buf g2 = {0};
    UA_DateTime before = 0, after = 0;
    UA_StatusCode r = last_update(t->client, &before);
    if(r == UA_STATUSCODE_GOOD)
        r = t_good2(t, &g2);
    if(r == UA_STATUSCODE_GOOD)
        r = queue_both(t, t->client, &g2, &t->pushed, ctx);
    if(r != UA_STATUSCODE_GOOD) {
        gds_buf_free(&g2);
        ga_not_tested(ctx, "setup: LastUpdateTime, t-good2 and a trust list queued -> %s",
                      UA_StatusCode_name(r));
        return;
    }
    r = cancel(t->client);
    bool g2Seen = false, listKept = false;
    observe(t, &g2, &t->queued, &g2Seen, &listKept);
    UA_StatusCode lr = last_update(t->client, &after);
    gds_buf_free(&g2);
    if(r != UA_STATUSCODE_GOOD)
        ga_fail(ctx, "CancelChanges -> %s", UA_StatusCode_name(r));
    else if(g2Seen || !listKept)
        ga_fail(ctx, "after CancelChanges %s in use", g2Seen ? "t-good2 is" : "another trust list is");
    else if(lr != UA_STATUSCODE_GOOD || after != before)
        ga_fail(ctx, "after CancelChanges LastUpdateTime moved (%s)", UA_StatusCode_name(lr));
    else
        ga_pass(ctx, "Good; t-good and the old trust list in use, LastUpdateTime unchanged");
}

/* ---------------- SRV-TXN-05: a transaction ends with its Session ---------------- */

static void t_session_end(ga_ctx *ctx, void *p) {
    srv_target *t = p;
    if(!after_apply(ctx, t))
        return;
    gds_buf g2 = {0};
    UA_Client *a = NULL, *b = NULL;
    UA_StatusCode r = t_good2(t, &g2);
    if(r == UA_STATUSCODE_GOOD)
        r = st_admin_fresh(t, true, &a);
    if(r == UA_STATUSCODE_GOOD)
        r = queue_both(t, a, &g2, &t->pushed, ctx);
    st_client_free(a); /* closes the Session: its transaction goes (§7.10.2) */
    if(r == UA_STATUSCODE_GOOD)
        r = st_admin_fresh(t, false, &b);
    if(r != UA_STATUSCODE_GOOD) {
        gds_buf_free(&g2);
        ga_not_tested(ctx, "setup: queue on session A, close it, connect B -> %s",
                      UA_StatusCode_name(r));
        return;
    }
    r = st_apply(b);
    st_client_free(b);
    bool g2Seen = false, listKept = false;
    observe(t, &g2, &t->queued, &g2Seen, &listKept);
    gds_buf_free(&g2);
    if(r == UA_STATUSCODE_GOOD || g2Seen || !listKept)
        ga_fail(ctx, "after session A closed, ApplyChanges on B -> %s; %s", UA_StatusCode_name(r),
                g2Seen || !listKept ? "A's changes are in use" : "nothing changed");
    else if(r == UA_STATUSCODE_BADNOTHINGTODO)
        ga_pass(ctx, "ApplyChanges on a new Session -> Bad_NothingToDo; the old state in use");
    else
        ga_warn(ctx, "ApplyChanges on a new Session -> %s (Bad_NothingToDo expected); the old "
                     "state in use",
                UA_StatusCode_name(r));
}

/* ---------------- SRV-TXN-06, -07: another Session ---------------- */

/* Session A (the admin session) holds a transaction with t->pushed queued. */
static bool hold(ga_ctx *ctx, srv_target *t, UA_Client **b) {
    *b = NULL;
    if(!after_apply(ctx, t))
        return false;
    bool acr = false;
    UA_StatusCode r = st_write_trustlist(t->client, &t->pushed, 4096, &acr, ctx);
    if(r == UA_STATUSCODE_GOOD)
        r = st_admin_fresh(t, true, b);
    if(r != UA_STATUSCODE_GOOD) {
        (void)cancel(t->client);
        ga_not_tested(ctx, "setup: transaction on session A and a session B -> %s",
                      UA_StatusCode_name(r));
        return false;
    }
    return true;
}

/* B's call: Bad_TransactionPending passes; counts the others */
static void pending(ga_ctx *ctx, const char *what, UA_StatusCode r, size_t *good, size_t *other) {
    ga_note(ctx, "session B %s -> %s", what, UA_StatusCode_name(r));
    if(r == UA_STATUSCODE_GOOD)
        (*good)++;
    else if(r != UA_STATUSCODE_BADTRANSACTIONPENDING)
        (*other)++;
}

static void t_interleave(ga_ctx *ctx, void *p) {
    srv_target *t = p;
    UA_Client *b = NULL;
    if(!hold(ctx, t, &b))
        return;
    size_t good = 0, other = 0;
    bool acr = false;
    pending(ctx, "UpdateCertificate(t-good)", st_update_cert(t, b, &t->tGood, &t->caDer, 1, &acr),
            &good, &other);
    UA_Byte mode = ST_OPEN_WRITE_ERASE;
    UA_Variant in[2];
    UA_Variant_setScalar(&in[0], &mode, &UA_TYPES[UA_TYPES_BYTE]);
    size_t outN = 0;
    UA_Variant *out = NULL;
    UA_StatusCode r = st_seen(b, UA_Client_call(b, ns0(TL_OBJ), ns0(TL_M(OPEN)), 1, in, &outN, &out), "Open");
    UA_Array_delete(out, outN, &UA_TYPES[UA_TYPES_VARIANT]);
    pending(ctx, "Open(Write|EraseExisting)", r, &good, &other);
    UA_ByteString pc = {t->peerCert.len, t->peerCert.data};
    UA_Boolean tr = true;
    UA_Variant_setScalar(&in[0], &pc, &UA_TYPES[UA_TYPES_BYTESTRING]);
    UA_Variant_setScalar(&in[1], &tr, &UA_TYPES[UA_TYPES_BOOLEAN]);
    out = NULL;
    outN = 0;
    r = st_seen(b, UA_Client_call(b, ns0(TL_OBJ), ns0(TL_M(ADDCERTIFICATE)), 2, in, &outN, &out), "AddCertificate");
    UA_Array_delete(out, outN, &UA_TYPES[UA_TYPES_VARIANT]);
    pending(ctx, "AddCertificate(peer-good)", r, &good, &other);
    st_discard(b);
    (void)cancel(t->client);
    if(good)
        ga_fail(ctx, "%zu of 3 calls of session B succeeded during A's transaction", good);
    else if(other)
        ga_warn(ctx, "%zu of 3 calls of session B refused with another code than "
                     "Bad_TransactionPending",
                other);
    else
        ga_pass(ctx, "UpdateCertificate, Open and AddCertificate of session B -> "
                     "Bad_TransactionPending");
}

static void t_other_apply(ga_ctx *ctx, void *p) {
    srv_target *t = p;
    UA_Client *b = NULL;
    if(!hold(ctx, t, &b))
        return;
    UA_StatusCode ra = st_apply(b);
    UA_StatusCode rc = cancel(b);
    st_client_free(b);
    (void)cancel(t->client);
    ga_note(ctx, "session B ApplyChanges -> %s, CancelChanges -> %s", UA_StatusCode_name(ra),
            UA_StatusCode_name(rc));
    bool listKept = false, unused = false;
    observe(t, &t->tGood, &t->queued, &unused, &listKept);
    if(ra == UA_STATUSCODE_GOOD || rc == UA_STATUSCODE_GOOD || !listKept)
        ga_fail(ctx, "session B could act on A's transaction (ApplyChanges %s, CancelChanges %s)",
                UA_StatusCode_name(ra), UA_StatusCode_name(rc));
    else if(ra == UA_STATUSCODE_BADSESSIONIDINVALID && rc == UA_STATUSCODE_BADSESSIONIDINVALID)
        ga_pass(ctx, "ApplyChanges and CancelChanges of session B -> Bad_SessionIdInvalid");
    else
        ga_warn(ctx, "refused with ApplyChanges %s, CancelChanges %s (Bad_SessionIdInvalid "
                     "expected)",
                UA_StatusCode_name(ra), UA_StatusCode_name(rc));
}

/* ---------------- SRV-TXN-08: ApplyChanges while a TrustList is open ---------------- */

static void t_apply_open(ga_ctx *ctx, void *p) {
    srv_target *t = p;
    UA_StatusCode r = st_admin(t);
    if(r != UA_STATUSCODE_GOOD || !t->applied) {
        ga_not_tested(ctx, "builds on SRV-TXN-03 (%s)", UA_StatusCode_name(r));
        return;
    }
    bool present = false, txn = false;
    st_supports_transactions(t->client, &present, &txn);
    if(!(present && txn)) {
        ga_not_tested(ctx, "SupportsTransactions is not TRUE: §7.10.2 leaves a second change "
                           "before ApplyChanges undefined, so none is queued");
        return;
    }
    /* a transaction (t->pushed queued), then a second list written, still open */
    bool acr = false;
    UA_UInt32 h = 0;
    r = st_write_trustlist(t->client, &t->pushed, 4096, &acr, ctx);
    if(r == UA_STATUSCODE_GOOD && !acr) {
        ga_not_tested(ctx, "ApplyChangesRequired FALSE: no change waits for ApplyChanges");
        return;
    }
    if(r == UA_STATUSCODE_GOOD)
        r = st_tl_open_write(t->client, &t->queued, 4096, &h, ctx);
    if(r != UA_STATUSCODE_GOOD) {
        (void)cancel(t->client);
        ga_not_tested(ctx, "setup: a queued list and an open write handle -> %s",
                      UA_StatusCode_name(r));
        return;
    }
    UA_StatusCode first = st_apply(t->client);
    bool unused = false, untouched = false;
    if(first != UA_STATUSCODE_GOOD)
        observe(t, &t->tGood, &t->queued, &unused, &untouched);
    UA_StatusCode cu = st_tl_finish(t->client, h, true, &acr, ctx);
    UA_StatusCode second = cu == UA_STATUSCODE_GOOD ? st_apply(t->client) : cu;
    bool applied = false;
    long sec = 0;
    char why[160] = "";
    if(second == UA_STATUSCODE_GOOD) {
        st_close(t);
        applied = st_wait_trustlist(t, &t->queued, &sec, why, sizeof(why));
    }
    ga_note(ctx, "ApplyChanges with the handle open -> %s; CloseAndUpdate -> %s; ApplyChanges -> %s",
            UA_StatusCode_name(first), UA_StatusCode_name(cu), UA_StatusCode_name(second));
    if(first == UA_STATUSCODE_GOOD || !untouched)
        ga_fail(ctx, "ApplyChanges with a TrustList open for writing changed the state (%s)",
                UA_StatusCode_name(first));
    else if(second != UA_STATUSCODE_GOOD || !applied)
        ga_fail(ctx, "after CloseAndUpdate, ApplyChanges -> %s; list in use: %s",
                UA_StatusCode_name(second), applied ? "yes" : "no");
    else if(first != UA_STATUSCODE_BADINVALIDSTATE)
        ga_warn(ctx, "first ApplyChanges refused with %s (Bad_InvalidState expected)",
                UA_StatusCode_name(first));
    else if(sec > ST_SLOW_SEC)
        ga_warn(ctx, "the list was in use only %ld s after ApplyChanges", sec);
    else
        ga_pass(ctx, "Bad_InvalidState with nothing applied, then applied after CloseAndUpdate");
}

/* ---------------- SRV-TXN-09 ---------------- */

static void t_nothing(ga_ctx *ctx, void *p) {
    srv_target *t = p;
    if(!st_admin_or_not_tested(ctx, t))
        return;
    UA_Client *c = NULL;
    UA_StatusCode r = st_admin_fresh(t, true, &c);
    if(r != UA_STATUSCODE_GOOD) {
        ga_not_tested(ctx, "setup: fresh admin session -> %s", UA_StatusCode_name(r));
        return;
    }
    r = st_apply(c);
    st_client_free(c);
    if(r == UA_STATUSCODE_BADNOTHINGTODO)
        ga_pass(ctx, "ApplyChanges without a transaction -> Bad_NothingToDo");
    else if(r == UA_STATUSCODE_GOOD)
        ga_fail(ctx, "ApplyChanges without a transaction -> Good");
    else
        ga_warn(ctx, "ApplyChanges without a transaction -> %s (Bad_NothingToDo expected)",
                UA_StatusCode_name(r));
}

/* ---------------- SRV-TXN-10, -11: one transaction, several calls ---------------- */

static void t_fail_keeps(ga_ctx *ctx, void *p) {
    srv_target *t = p;
    if(!after_apply(ctx, t))
        return;
    gds_buf wk = {0}, wkKey = {0};
    gds_status gs = testca_issue(&t->ca, "t-wrongkey", t->targetUri, "localhost", TESTCA_MAX_DAYS,
                                 &wk, &wkKey);
    gds_buf_free_secret(&wkKey);
    bool acr = false;
    UA_StatusCode r = gds_status_to_ua(gs);
    if(r == UA_STATUSCODE_GOOD)
        r = st_write_trustlist(t->client, &t->pushed, 4096, &acr, ctx);
    if(r != UA_STATUSCODE_GOOD) {
        gds_buf_free(&wk);
        st_close(t); /* what is queued goes with the Session (§7.10.2) */
        ga_not_tested(ctx, "setup: t-wrongkey and a queued trust list -> %s", UA_StatusCode_name(r));
        return;
    }
    UA_StatusCode bad = st_update_cert(t, t->client, &wk, &t->caDer, 1, &acr);
    gds_buf_free(&wk);
    if(bad == UA_STATUSCODE_GOOD) {
        ga_note(ctx, "CancelChanges -> %s", UA_StatusCode_name(cancel(t->client)));
        /* CancelChanges may be missing or refused: a later ApplyChanges on
         * this Session would put the wrong certificate in use (§7.10.2) */
        st_close(t);
        ga_not_tested(ctx, "UpdateCertificate(t-wrongkey) was accepted (SRV-UPD-02 reports it)");
        return;
    }
    const char *unclear = st_unclear(t->client, bad);
    if(unclear) { /* ApplyChanges only after a refusal of the target */
        st_drop_queued(t);
        ga_not_tested(ctx, "UpdateCertificate(t-wrongkey) -> %s: %s, so it may have been accepted; "
                           "ApplyChanges not called",
                      UA_StatusCode_name(bad), unclear);
        return;
    }
    r = st_apply(t->client);
    bool applied = false;
    long sec = 0;
    char why[160] = "";
    if(r == UA_STATUSCODE_GOOD) {
        st_close(t);
        st_wait_server(t);
        applied = st_wait_trustlist(t, &t->pushed, &sec, why, sizeof(why));
    }
    if(r == UA_STATUSCODE_GOOD && applied) {
        UA_TrustListDataType_clear(&t->queued); /* t->pushed is now in use */
        if(UA_TrustListDataType_copy(&t->pushed, &t->queued) != UA_STATUSCODE_GOOD)
            t->applied = false;
        if(sec > ST_SLOW_SEC)
            ga_warn(ctx, "the trust list was in use only %ld s after ApplyChanges", sec);
        else
            ga_pass(ctx, "UpdateCertificate(t-wrongkey) -> %s; ApplyChanges applied the trust list",
                    UA_StatusCode_name(bad));
    } else
        ga_fail(ctx, "after a failed UpdateCertificate (%s), ApplyChanges -> %s and the queued "
                     "trust list is not in use",
                UA_StatusCode_name(bad), UA_StatusCode_name(r));
}

static void t_partial(ga_ctx *ctx, void *p) {
    srv_target *t = p;
    if(!after_apply(ctx, t))
        return;
    gds_buf g2 = {0};
    UA_Client *c = NULL;
    bool acr = false;
    UA_StatusCode r = t_good2(t, &g2);
    if(r == UA_STATUSCODE_GOOD)
        r = st_admin_fresh(t, true, &c);
    if(r == UA_STATUSCODE_GOOD) /* the snapshot list: without ca */
        r = st_write_trustlist(c, &t->snap, 4096, &acr, ctx);
    if(r != UA_STATUSCODE_GOOD) {
        gds_buf_free(&g2);
        st_discard(c);
        ga_not_tested(ctx, "setup: t-good2 and the trust list without ca queued -> %s",
                      UA_StatusCode_name(r));
        return;
    }
    UA_StatusCode ru = st_update_cert(t, c, &g2, &t->caDer, 1, &acr);
    if(ru != UA_STATUSCODE_GOOD) {
        const char *unclear = st_unclear(c, ru);
        st_discard(c); /* the queued list goes with the session */
        gds_buf_free(&g2);
        if(unclear)
            ga_not_tested(ctx, "UpdateCertificate(t-good2) -> %s: %s", UA_StatusCode_name(ru),
                          unclear);
        else
            ga_pass(ctx, "UpdateCertificate(t-good2) refused (%s): its issuer is not in the "
                         "queued trust list",
                    UA_StatusCode_name(ru));
        return;
    }
    UA_StatusCode ra = st_apply(c);
    st_client_free(c);
    if(ra == UA_STATUSCODE_GOOD) {
        st_close(t);
        st_wait_server(t);
        long sec = 0;
        if(!st_wait_presented(t, &g2, &sec))
            ga_note(ctx, "t-good2 not presented after %ld s", sec);
    }
    bool g2Seen = false, newList = false, oldCert = false, oldList = false;
    observe(t, &g2, &t->snap, &g2Seen, &newList);
    observe(t, &t->tGood, &t->queued, &oldCert, &oldList);
    gds_buf_free(&g2);
    if(ra != UA_STATUSCODE_GOOD && oldList && !g2Seen)
        ga_pass(ctx, "ApplyChanges -> %s with nothing applied", UA_StatusCode_name(ra));
    else if(ra == UA_STATUSCODE_GOOD && g2Seen && newList)
        ga_warn(ctx, "ApplyChanges applied both: the endpoint presents t-good2, which its own "
                     "trust list cannot validate");
    else
        ga_fail(ctx, "ApplyChanges -> %s and only some changes are in use (t-good2 %s, the list "
                     "without ca %s)",
                UA_StatusCode_name(ra), g2Seen ? "yes" : "no", newList ? "yes" : "no");
}

/* ---------------- SRV-TXN-12, -13: TransactionDiagnostics (12 §7.10.17) ---------------- */

typedef struct {
    UA_DataValue start, end, result, tls, groups, errors;
} diag_values;

static void diag_clear(diag_values *d) {
    UA_DataValue *v[] = {&d->start, &d->end, &d->result, &d->tls, &d->groups, &d->errors};
    for(size_t i = 0; i < GDS_ARRAY_SIZE(v); i++)
        UA_DataValue_clear(v[i]);
}

/* The DataValue of one diagnostics Property, status included */
static UA_StatusCode diag_one(UA_Client *c, const UA_NodeId *diag, const char *name,
                              UA_DataValue *out) {
    UA_DataValue_init(out);
    UA_NodeId n;
    UA_StatusCode r = st_seen(c, uac_find_child(c, *diag, name, &n), "Browse for a member");
    if(r != UA_STATUSCODE_GOOD)
        return r;
    UA_ReadValueId rv;
    UA_ReadValueId_init(&rv);
    rv.nodeId = n;
    rv.attributeId = UA_ATTRIBUTEID_VALUE;
    UA_ReadRequest req;
    UA_ReadRequest_init(&req);
    req.nodesToRead = &rv;
    req.nodesToReadSize = 1;
    UA_ReadResponse resp = UA_Client_Service_read(c, req);
    r = st_seen(c, resp.responseHeader.serviceResult, "Read TransactionDiagnostics");
    if(r == UA_STATUSCODE_GOOD && resp.resultsSize != 1)
        r = UA_STATUSCODE_BADUNEXPECTEDERROR;
    if(r == UA_STATUSCODE_GOOD)
        r = UA_DataValue_copy(&resp.results[0], out);
    UA_ReadResponse_clear(&resp);
    UA_NodeId_clear(&n);
    return r;
}

static UA_StatusCode diag_read(UA_Client *c, const UA_NodeId *diag, diag_values *d) {
    memset(d, 0, sizeof(*d));
    UA_StatusCode r = diag_one(c, diag, "StartTime", &d->start);
    if(r == UA_STATUSCODE_GOOD)
        r = diag_one(c, diag, "EndTime", &d->end);
    if(r == UA_STATUSCODE_GOOD)
        r = diag_one(c, diag, "Result", &d->result);
    if(r == UA_STATUSCODE_GOOD)
        r = diag_one(c, diag, "AffectedTrustLists", &d->tls);
    if(r == UA_STATUSCODE_GOOD)
        r = diag_one(c, diag, "AffectedCertificateGroups", &d->groups);
    if(r == UA_STATUSCODE_GOOD)
        r = diag_one(c, diag, "Errors", &d->errors);
    return r;
}

static bool dv_ok(const UA_DataValue *v) {
    return v->hasValue && (!v->hasStatus || v->status == UA_STATUSCODE_GOOD);
}

static bool dv_time(const UA_DataValue *v, UA_DateTime *out) {
    if(!dv_ok(v) || !(UA_Variant_hasScalarType(&v->value, &UA_TYPES[UA_TYPES_UTCTIME]) ||
                      UA_Variant_hasScalarType(&v->value, &UA_TYPES[UA_TYPES_DATETIME])))
        return false;
    *out = *(UA_DateTime *)v->value.data;
    return true;
}

static bool dv_status(const UA_DataValue *v, UA_StatusCode *out) {
    if(!dv_ok(v) || !UA_Variant_hasScalarType(&v->value, &UA_TYPES[UA_TYPES_STATUSCODE]))
        return false;
    *out = *(UA_StatusCode *)v->value.data;
    return true;
}

static bool dv_has_node(const UA_DataValue *v, UA_UInt32 id) {
    if(!dv_ok(v) || v->value.type != &UA_TYPES[UA_TYPES_NODEID])
        return false;
    const UA_NodeId *n = v->value.data;
    size_t len = UA_Variant_isScalar(&v->value) ? 1 : v->value.arrayLength;
    UA_NodeId want = ns0(id);
    for(size_t i = 0; i < len; i++)
        if(UA_NodeId_equal(&n[i], &want))
            return true;
    return false;
}

/* TransactionDiagnostics present, and the state after SRV-TXN-03 */
static bool diag_node(ga_ctx *ctx, srv_target *t, UA_NodeId *diag) {
    *diag = UA_NODEID_NULL;
    if(!transactions(ctx, t))
        return false;
    if(st_seen(t->client, uac_find_child(t->client, ns0(UA_NS0ID_SERVERCONFIGURATION), "TransactionDiagnostics",
                      diag), "Browse for TransactionDiagnostics") != UA_STATUSCODE_GOOD) {
        UA_NodeId_clear(diag);
        ga_not_supported(ctx, "ServerConfiguration has no TransactionDiagnostics");
        return false;
    }
    if(!t->applied) {
        UA_NodeId_clear(diag);
        ga_not_tested(ctx, "builds on SRV-TXN-03 (t-good and the new trust list in use)");
        return false;
    }
    return true;
}

/* One complaint, or none: what contradicts §7.10.17 during a transaction */
static const char *diag_during(const diag_values *d) {
    UA_DateTime st = 0, et = 1;
    if(!d->result.hasStatus || d->result.status != UA_STATUSCODE_BADINVALIDSTATE)
        return "Result does not have status Bad_InvalidState";
    if(!dv_time(&d->start, &st) || st == 0)
        return "StartTime is not a time";
    if(!dv_time(&d->end, &et) || et != 0)
        return "EndTime is not DateTime.MinValue";
    if(!dv_has_node(&d->tls, UA_NS0ID_SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_TRUSTLIST))
        return "AffectedTrustLists does not list the queued TrustList";
    return NULL;
}

static const char *diag_after(const diag_values *d, UA_StatusCode applied) {
    UA_DateTime st = 0, et = 0;
    UA_StatusCode res = 0;
    if(!dv_status(&d->result, &res))
        return "Result is not Good with a StatusCode value";
    if(res != applied)
        return "Result is not the code ApplyChanges returned";
    if(!dv_time(&d->start, &st) || !dv_time(&d->end, &et) || et == 0 || st > et)
        return "StartTime is not before EndTime";
    /* "Empty if no errors occurred" (§7.10.17); a null array is empty */
    if(applied == UA_STATUSCODE_GOOD &&
       (!dv_ok(&d->errors) || (!UA_Variant_isEmpty(&d->errors.value) &&
                               (UA_Variant_isScalar(&d->errors.value) ||
                                d->errors.value.arrayLength))))
        return "Errors is not empty";
    return NULL;
}

static void t_diag(ga_ctx *ctx, void *p) {
    srv_target *t = p;
    UA_NodeId diag;
    if(!diag_node(ctx, t, &diag))
        return;
    bool acr = false; /* the list in use again: nothing changes */
    UA_StatusCode r = st_write_trustlist(t->client, &t->queued, 4096, &acr, ctx);
    diag_values during, after;
    memset(&during, 0, sizeof(during));
    memset(&after, 0, sizeof(after));
    if(r == UA_STATUSCODE_GOOD)
        r = diag_read(t->client, &diag, &during);
    UA_StatusCode applied = r == UA_STATUSCODE_GOOD ? st_apply(t->client) : r;
    if(r == UA_STATUSCODE_GOOD && applied == UA_STATUSCODE_GOOD) {
        st_close(t);
        st_wait_server(t);
    }
    if(r == UA_STATUSCODE_GOOD && (r = st_admin(t)) == UA_STATUSCODE_GOOD)
        r = diag_read(t->client, &diag, &after);
    UA_NodeId_clear(&diag);
    if(r != UA_STATUSCODE_GOOD) {
        if(t->client)
            (void)cancel(t->client);
        ga_not_tested(ctx, "setup: queue the trust list in use and read the diagnostics -> %s",
                      UA_StatusCode_name(r));
    } else {
        ga_note(ctx, "ApplyChanges -> %s", UA_StatusCode_name(applied));
        const char *bad = diag_during(&during);
        const char *bad2 = bad ? NULL : diag_after(&after, applied);
        if(bad)
            ga_fail(ctx, "during the transaction: %s", bad);
        else if(bad2)
            ga_fail(ctx, "after ApplyChanges: %s", bad2);
        else
            ga_pass(ctx, "Bad_InvalidState during the transaction with the TrustList listed; "
                         "after ApplyChanges Result %s, StartTime <= EndTime, no Errors",
                    UA_StatusCode_name(applied));
    }
    diag_clear(&during);
    diag_clear(&after);
}

static void t_diag_cancel(ga_ctx *ctx, void *p) {
    srv_target *t = p;
    UA_NodeId diag, m;
    if(!diag_node(ctx, t, &diag))
        return;
    if(st_seen(t->client, uac_find_child(t->client, ns0(UA_NS0ID_SERVERCONFIGURATION), "CancelChanges", &m), "Browse for CancelChanges") !=
       UA_STATUSCODE_GOOD) {
        UA_NodeId_clear(&diag);
        ga_not_supported(ctx, "ServerConfiguration has no CancelChanges");
        return;
    }
    UA_NodeId_clear(&m);
    bool acr = false;
    UA_StatusCode r = st_write_trustlist(t->client, &t->queued, 4096, &acr, ctx);
    UA_StatusCode rc = r == UA_STATUSCODE_GOOD ? cancel(t->client) : r;
    diag_values d;
    memset(&d, 0, sizeof(d));
    if(r == UA_STATUSCODE_GOOD && rc == UA_STATUSCODE_GOOD)
        r = diag_read(t->client, &diag, &d);
    UA_NodeId_clear(&diag);
    UA_StatusCode res = UA_STATUSCODE_GOOD;
    if(r != UA_STATUSCODE_GOOD || rc != UA_STATUSCODE_GOOD)
        ga_not_tested(ctx, "setup: queue a trust list, CancelChanges -> %s, read -> %s",
                      UA_StatusCode_name(rc), UA_StatusCode_name(r));
    else if(!dv_status(&d.result, &res))
        ga_fail(ctx, "after CancelChanges Result has no StatusCode value (status %s)",
                UA_StatusCode_name(d.result.status));
    else if(res != UA_STATUSCODE_BADREQUESTCANCELLEDBYCLIENT)
        ga_fail(ctx, "after CancelChanges Result is %s, not Bad_RequestCancelledByClient",
                UA_StatusCode_name(res));
    else
        ga_pass(ctx, "after CancelChanges Result is Bad_RequestCancelledByClient");
    diag_clear(&d);
}

const ga_test srv_transaction_tests[] = {
    {"SRV-TXN-01", "12 §7.10.2", "ApplyChangesRequired is always TRUE with transactions", true,
     false, t_acr_always},
    {"SRV-TXN-02", "12 §7.10.2, §7.8.2.5", "Queued changes are not visible before ApplyChanges",
     true, false, t_not_early},
    {"SRV-TXN-03", "12 §7.10.9",
     "ApplyChanges puts the queued certificate and trust list in use together", true, false,
     t_apply_both},
    {"SRV-TXN-04", "12 §7.10.2, §7.10.11", "CancelChanges discards the whole transaction", true,
     false, t_cancel},
    {"SRV-TXN-05", "12 §7.10.2, §7.10.9", "A transaction ends with its Session", true, false,
     t_session_end},
    {"SRV-TXN-06", "12 §7.10.2, §7.10.5, §7.8.2.2, §7.8.2.6",
     "Another Session gets Bad_TransactionPending", true, false, t_interleave},
    {"SRV-TXN-07", "12 §7.10.9, §7.10.11", "Another Session cannot apply or cancel", true, false,
     t_other_apply},
    {"SRV-TXN-08", "12 §7.10.9", "ApplyChanges refuses while a TrustList is open for writing",
     true, false, t_apply_open},
    {"SRV-TXN-09", "12 §7.10.9", "ApplyChanges without a transaction is Bad_NothingToDo", true,
     false, t_nothing},
    {"SRV-TXN-10", "12 §7.10.2", "A failed call keeps the transaction", true, false,
     t_fail_keeps},
    {"SRV-TXN-11", "12 §7.10.2", "ApplyChanges applies all or nothing", true, false, t_partial},
    {"SRV-TXN-12", "12 §7.10.17", "TransactionDiagnostics during and after a transaction", true,
     false, t_diag},
    {"SRV-TXN-13", "12 §7.10.17", "TransactionDiagnostics after CancelChanges", true, false,
     t_diag_cancel},
};
const size_t srv_transaction_count = GDS_ARRAY_SIZE(srv_transaction_tests);
