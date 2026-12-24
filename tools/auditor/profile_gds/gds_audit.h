/* OpenGDS Auditor GDS profile - audit events as the administrator's Session
 * receives them: the subscription, and what a missing event means.
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef GDSAUDIT_GDS_AUDIT_H
#define GDSAUDIT_GDS_AUDIT_H

#include "gds_target.h"

typedef struct {
    size_t hits, good, bad; /* events; with Status TRUE; with Status FALSE */
    bool groupOk;           /* the second field was wantGroup on every hit */
    UA_NodeId wantGroup;    /* null: not checked */
    bool strOk;             /* the second field was the same String on every hit */
    UA_String *wantStr;     /* that String, set by the first hit (NULL: not checked) */
} gev_sink;

typedef struct {
    UA_UInt32 sub;
    gev_sink sink;
    bool ok;
} gev_watch;

/* Setup of an audit test: the administrator's Session (else Not tested and
 * false); *on is Server.Auditing. The tests watch either way: events raised
 * while it is FALSE are gds.ev.auditing_flag. */
bool gev_auditing(ga_ctx *ctx, gds_target *t, bool *on);

/* Subscribe to the events of type and its subtypes on the Server Object,
 * selecting Status and, when given, a second field. */
GDS_MUST_CHECK UA_StatusCode gev_start(gds_target *t, UA_NodeId type,
                                       const UA_QualifiedName *second, gev_watch *w);
/* The verdict when gev_start returned r */
void gev_refused(ga_ctx *ctx, bool on, UA_StatusCode r);
/* Wait until want events arrived, at most 3 seconds. */
void gev_wait(gds_target *t, gev_watch *w, size_t want);
void gev_end(gds_target *t, gev_watch *w);

/* The action was done and hits events came. None at all is no fault when
 * Server.Auditing is FALSE (Not supported), nor when this Session has seen no
 * audit event of any type: a GDS reports them only "to users authorized to
 * view security related audit events" (12 §9.6.10), so nothing was tested.
 * Then the verdict is recorded and the result is true. */
bool gev_silent(ga_ctx *ctx, gds_target *t, bool on, size_t hits);
/* Ends the Fail text for a missing event of a type whose clause has that
 * sentence (12 §8.5.8, §9.6.10, §9.6.11). */
#define GEV_RIGHTS " (unless --user may view other audit events but not these)"

#endif
