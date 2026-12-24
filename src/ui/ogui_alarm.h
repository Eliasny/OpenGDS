/* OpenGDS frontends, shared base - alarm markers, the event list and the
 * active alarm list (docs/ui-base.md, "Alarms and events").
 *
 * The marker is the one sign of an abnormal state in every frontend: a
 * numbered shape per priority (1 red square, 2 yellow triangle, 3 orange
 * circle; ogui_text.h maps OPC UA Severity to priority), so a person who
 * cannot tell red from orange still reads the number and the shape.
 *
 * OguiEvent is an OPC UA event as the lists need it, without open62541
 * types: the session (ogui_session.h) makes them from the Server's events,
 * and the Auditor can make them from its own.
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_UI_OGUI_ALARM_H
#define OPENGDS_UI_OGUI_ALARM_H

#include <gtk/gtk.h>

G_BEGIN_DECLS

/* ---- marker ---- */

GtkWidget *ogui_alarm_marker_new(int priority); /* 0: empty, takes the space */
void ogui_alarm_marker_set(GtkWidget *marker, int priority);
/* A marker followed by a count, for the status bar: "[2] 1". */
GtkWidget *ogui_alarm_count_new(int priority);
void ogui_alarm_count_set(GtkWidget *count, guint n); /* 0 hides it */

/* ---- events ---- */

typedef struct {
    gint64 time;          /* Unix microseconds, UTC */
    guint16 severity;     /* 1..1000 */
    char *eventType;      /* BrowseName of the EventType, "AuditUpdateMethodEventType" */
    char *sourceName;     /* "Approvals", "urn:plant1:line3:plc7" */
    char *message;
    char *clientUserId;   /* audit events: who did it; NULL otherwise */
    /* Conditions (OPC 10000-9) */
    char *conditionId;    /* NodeId text, NULL for a plain event */
    char *conditionName;
    gboolean retain, enabled, active, acked;
    gboolean hasActive, hasAcked; /* the type has the state at all */
    gboolean refresh;     /* sent by ConditionRefresh, not new */
    gboolean statusKnown, status; /* audit events: the call succeeded */
    GBytes *eventId;      /* for Acknowledge and Respond */
} OguiEvent;

#define OGUI_TYPE_EVENT (ogui_event_get_type())
GType ogui_event_get_type(void);
OguiEvent *ogui_event_new(void);
OguiEvent *ogui_event_copy(const OguiEvent *e);
void ogui_event_free(OguiEvent *e);
int ogui_event_priority(const OguiEvent *e); /* from severity; 0 for audit events */
/* AuditEventType and its subtypes by name: "Audit..." (OPC 10000-5) or
 * "...AuditEventType" (OPC 10000-12, e.g. CertificateDeliveredAuditEventType) */
gboolean ogui_event_is_audit(const char *eventType);
/* "10:42:16" today, "21.12. 10:42" on another day, local time */
char *ogui_event_time_text(const OguiEvent *e);

/* The event list ("Events" panel): newest first, at most `max` rows.
 * Columns: marker, Time, Source, Message, User. The rows are in the order of
 * the events' Time, whatever order they are added in. */
GtkWidget *ogui_event_list_new(guint max);
void ogui_event_list_add(GtkWidget *list, const OguiEvent *e);
void ogui_event_list_clear(GtkWidget *list);

/* The active alarm list ("Active alarms" panel): one row per Condition,
 * keyed by ConditionId. An event with Retain FALSE removes its row (the
 * Condition no longer needs anyone, OPC 10000-9 §5.5.2), any other
 * replaces it. Columns: marker, Time, Source, Alarm, State; State is
 * "Active", "Active, acknowledged", "Returned, not acknowledged" or
 * "Waiting for an answer" (a dialog). Plain events are ignored.
 * `onChange` runs after every change, e.g. to update the status bar. */
GtkWidget *ogui_alarm_list_new(void);
void ogui_alarm_list_update(GtkWidget *list, const OguiEvent *e);
guint ogui_alarm_list_count(GtkWidget *list, int priority); /* 0: all */
typedef void (*OguiListChanged)(GtkWidget *list, gpointer data);
void ogui_alarm_list_on_change(GtkWidget *list, OguiListChanged onChange, gpointer data);
/* The event (a copy kept by the list) of the selected row, or NULL. */
const OguiEvent *ogui_alarm_list_selected(GtkWidget *list);

G_END_DECLS

#endif
