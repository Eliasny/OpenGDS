/* OpenGDS frontends, shared base - alarm markers and lists (ogui_alarm.h).
 * SPDX-License-Identifier: MPL-2.0 */
#include "ogui_alarm.h"

#include <math.h>
#include <string.h>

#include "ogui_table.h"
#include "ogui_text.h"

#include "common/banned.h"

/* ---- marker ---- */

#define MARKER_W 18
#define MARKER_H 16

static void hex_rgb(cairo_t *cr, const char *hex) {
    GdkRGBA c;
    if(gdk_rgba_parse(&c, hex))
        cairo_set_source_rgb(cr, c.red, c.green, c.blue);
}

static void draw_marker(GtkDrawingArea *a, cairo_t *cr, int w, int h, gpointer data) {
    (void)data;
    int p = GPOINTER_TO_INT(g_object_get_data(G_OBJECT(a), "ogui-priority"));
    if(p < 1 || p > 3)
        return;
    double x = (w - 16) / 2.0, y = (h - 16) / 2.0;
    const char *text = "#ffffff";
    switch(p) {
    case 1: /* square */
        hex_rgb(cr, "#c8102e");
        cairo_rectangle(cr, x, y, 16, 16);
        break;
    case 2: /* triangle, point up */
        hex_rgb(cr, "#f2b600");
        cairo_move_to(cr, x + 8, y);
        cairo_line_to(cr, x + 17, y + 16);
        cairo_line_to(cr, x - 1, y + 16);
        cairo_close_path(cr);
        text = "#231a00";
        break;
    default: /* circle */
        hex_rgb(cr, "#e07b00");
        cairo_arc(cr, x + 8, y + 8, 8, 0, 2 * G_PI);
        break;
    }
    cairo_fill(cr);
    char num[2] = {(char)('0' + p), '\0'};
    PangoLayout *l = gtk_widget_create_pango_layout(GTK_WIDGET(a), num);
    PangoFontDescription *fd = pango_font_description_from_string("Sans Bold 7.5");
    pango_layout_set_font_description(l, fd);
    pango_font_description_free(fd);
    int tw = 0, th = 0;
    pango_layout_get_pixel_size(l, &tw, &th);
    hex_rgb(cr, text);
    cairo_move_to(cr, x + (16 - tw) / 2.0, y + (16 - th) / 2.0 + (p == 2 ? 2.5 : 0));
    pango_cairo_show_layout(cr, l);
    g_object_unref(l);
}

void ogui_alarm_marker_set(GtkWidget *m, int priority) {
    if(priority < 0 || priority > 3)
        priority = 0;
    g_object_set_data(G_OBJECT(m), "ogui-priority", GINT_TO_POINTER(priority));
    gtk_accessible_update_property(GTK_ACCESSIBLE(m), GTK_ACCESSIBLE_PROPERTY_LABEL,
                                   priority ? ogui_priority_name(priority) : "", -1);
    gtk_widget_set_tooltip_text(m, priority ? ogui_priority_name(priority) : NULL);
    gtk_widget_queue_draw(m);
}

GtkWidget *ogui_alarm_marker_new(int priority) {
    GtkWidget *a = gtk_drawing_area_new();
    gtk_drawing_area_set_content_width(GTK_DRAWING_AREA(a), MARKER_W);
    gtk_drawing_area_set_content_height(GTK_DRAWING_AREA(a), MARKER_H);
    gtk_drawing_area_set_draw_func(GTK_DRAWING_AREA(a), draw_marker, NULL, NULL);
    gtk_widget_set_valign(a, GTK_ALIGN_CENTER);
    gtk_widget_set_halign(a, GTK_ALIGN_START);
    gtk_widget_add_css_class(a, "ogui-marker");
    ogui_alarm_marker_set(a, priority);
    return a;
}

GtkWidget *ogui_alarm_count_new(int priority) {
    GtkWidget *b = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 5);
    gtk_box_append(GTK_BOX(b), ogui_alarm_marker_new(priority));
    GtkWidget *l = gtk_label_new("0");
    gtk_box_append(GTK_BOX(b), l);
    g_object_set_data(G_OBJECT(b), "ogui-count", l);
    gtk_widget_set_visible(b, FALSE);
    return b;
}

void ogui_alarm_count_set(GtkWidget *count, guint n) {
    GtkLabel *l = g_object_get_data(G_OBJECT(count), "ogui-count");
    char t[16];
    (void)g_snprintf(t, sizeof(t), "%u", n);
    if(l)
        gtk_label_set_text(l, t);
    gtk_widget_set_visible(count, n > 0);
    GtkWidget *seg = gtk_widget_get_parent(count);
    if(seg && gtk_widget_has_css_class(seg, "ogui-status-segment"))
        gtk_widget_set_visible(seg, n > 0);
}

/* ---- events ---- */

OguiEvent *ogui_event_new(void) {
    return g_new0(OguiEvent, 1);
}

OguiEvent *ogui_event_copy(const OguiEvent *e) {
    OguiEvent *c = g_new0(OguiEvent, 1);
    *c = *e;
    c->eventType = g_strdup(e->eventType);
    c->sourceName = g_strdup(e->sourceName);
    c->message = g_strdup(e->message);
    c->clientUserId = g_strdup(e->clientUserId);
    c->conditionId = g_strdup(e->conditionId);
    c->conditionName = g_strdup(e->conditionName);
    c->eventId = e->eventId ? g_bytes_ref(e->eventId) : NULL;
    return c;
}

void ogui_event_free(OguiEvent *e) {
    if(!e)
        return;
    g_free(e->eventType);
    g_free(e->sourceName);
    g_free(e->message);
    g_free(e->clientUserId);
    g_free(e->conditionId);
    g_free(e->conditionName);
    if(e->eventId)
        g_bytes_unref(e->eventId);
    g_free(e);
}

/* by hand: G_DEFINE_BOXED_TYPE passes its functions through a GNU
 * transparent union under gcc, which -Wpedantic refuses */
static gpointer event_copy(gpointer e) {
    return ogui_event_copy(e);
}

static void event_free(gpointer e) {
    ogui_event_free(e);
}

GType ogui_event_get_type(void) {
    static gsize type;
    if(g_once_init_enter(&type))
        g_once_init_leave(&type, g_boxed_type_register_static(g_intern_static_string("OguiEvent"),
                                                              event_copy, event_free));
    return (GType)type;
}

gboolean ogui_event_is_audit(const char *eventType) {
    return eventType && (strncmp(eventType, "Audit", 5) == 0 ||
                         g_str_has_suffix(eventType, "AuditEventType"));
}

int ogui_event_priority(const OguiEvent *e) {
    /* audit events record what someone did: information, not an alarm */
    if(ogui_event_is_audit(e->eventType))
        return 0;
    return ogui_priority_from_severity(e->severity);
}

char *ogui_event_time_text(const OguiEvent *e) {
    if(e->time <= 0) /* none, or before 1970 (a server that left Time unset) */
        return g_strdup("");
    GDateTime *t = g_date_time_new_from_unix_utc_usec(e->time);
    if(!t)
        return g_strdup("");
    GDateTime *l = g_date_time_to_local(t);
    GDateTime *now = g_date_time_new_now_local();
    gboolean today = l && now && g_date_time_get_year(l) == g_date_time_get_year(now) &&
                     g_date_time_get_day_of_year(l) == g_date_time_get_day_of_year(now);
    char *s = l ? g_date_time_format(l, today ? "%H:%M:%S" : "%d.%m. %H:%M") : g_strdup("");
    g_date_time_unref(t);
    if(l)
        g_date_time_unref(l);
    if(now)
        g_date_time_unref(now);
    return s;
}

enum { EV_MARK = 0, EV_TIME, EV_SOURCE, EV_MESSAGE, EV_USER, EV_N };

static OguiRow *event_row(const OguiEvent *e, const char *id, const char *last) {
    char *time = ogui_event_time_text(e);
    const char *texts[EV_N] = {"", time, e->sourceName, e->message, last};
    OguiRow *r = ogui_row_new(id, texts, EV_N);
    ogui_row_set_priority(r, ogui_event_priority(e));
    ogui_row_set_data(r, ogui_event_copy(e), (GDestroyNotify)ogui_event_free);
    g_free(time);
    return r;
}

GtkWidget *ogui_event_list_new(guint max) {
    static const ogui_column cols[] = {
        {"", 34, OGUI_COL_MARKER, EV_MARK},   {"Time", 92, OGUI_COL_TEXT, EV_TIME},
        {"Source", 190, OGUI_COL_TEXT, EV_SOURCE}, {"Message", 0, OGUI_COL_TEXT, EV_MESSAGE},
        {"User", 110, OGUI_COL_TEXT, EV_USER},
    };
    GtkWidget *t = ogui_table_new(cols, G_N_ELEMENTS(cols));
    g_object_set_data(G_OBJECT(t), "ogui-max", GUINT_TO_POINTER(max ? max : 1000));
    return t;
}

void ogui_event_list_add(GtkWidget *list, const OguiEvent *e) {
    GListStore *st = ogui_table_store(list);
    guint max = GPOINTER_TO_UINT(g_object_get_data(G_OBJECT(list), "ogui-max"));
    OguiRow *r = event_row(e, NULL, e->clientUserId ? e->clientUserId : "");
    /* newest first, also when a ConditionRefresh replays them oldest first:
     * above the first one that is not newer */
    guint n = g_list_model_get_n_items(G_LIST_MODEL(st)), at = 0;
    for(; at < n; at++) { /* n is at most max */
        OguiRow *other = g_list_model_get_item(G_LIST_MODEL(st), at);
        const OguiEvent *o = ogui_row_get_data(other);
        g_object_unref(other); /* the store keeps it */
        if(o->time <= e->time)
            break;
    }
    g_list_store_insert(st, at, r);
    g_object_unref(r);
    if(at == 0)
        gtk_column_view_scroll_to(ogui_table_view(list), 0, NULL, GTK_LIST_SCROLL_NONE, NULL);
    n++;
    if(n > max)
        g_list_store_splice(st, max, n - max, NULL, 0);
}

void ogui_event_list_clear(GtkWidget *list) {
    g_list_store_remove_all(ogui_table_store(list));
}

/* ---- active alarms ---- */

static const char *alarm_state(const OguiEvent *e) {
    if(e->eventType && strstr(e->eventType, "Dialog"))
        return "Waiting for an answer";
    if(!e->hasActive)
        return e->hasAcked && !e->acked ? "Not acknowledged" : "Active";
    if(e->active)
        return e->hasAcked && e->acked ? "Active, acknowledged" : "Active";
    return e->hasAcked && !e->acked ? "Returned, not acknowledged" : "Returned";
}

typedef struct {
    OguiListChanged cb;
    gpointer data;
} change_cb;

GtkWidget *ogui_alarm_list_new(void) {
    static const ogui_column cols[] = {
        {"", 34, OGUI_COL_MARKER, EV_MARK},   {"Time", 92, OGUI_COL_TEXT, EV_TIME},
        {"Source", 150, OGUI_COL_TEXT, EV_SOURCE}, {"Alarm", 0, OGUI_COL_TEXT, EV_MESSAGE},
        {"State", 170, OGUI_COL_TEXT, EV_USER},
    };
    GtkWidget *t = ogui_table_new(cols, G_N_ELEMENTS(cols));
    g_object_set_data_full(G_OBJECT(t), "ogui-change", g_new0(change_cb, 1), g_free);
    return t;
}

void ogui_alarm_list_on_change(GtkWidget *list, OguiListChanged onChange, gpointer data) {
    change_cb *c = g_object_get_data(G_OBJECT(list), "ogui-change");
    c->cb = onChange;
    c->data = data;
}

/* Highest priority first, then newest first. */
static int compare_rows(gconstpointer a, gconstpointer b, gpointer data) {
    (void)data;
    OguiRow *ra = OGUI_ROW((gpointer)(uintptr_t)a), *rb = OGUI_ROW((gpointer)(uintptr_t)b);
    int pa = ogui_row_get_priority(ra), pb = ogui_row_get_priority(rb);
    pa = pa ? pa : 9;
    pb = pb ? pb : 9;
    if(pa != pb)
        return pa - pb;
    const OguiEvent *ea = ogui_row_get_data(ra), *eb = ogui_row_get_data(rb);
    gint64 ta = ea ? ea->time : 0, tb = eb ? eb->time : 0;
    return ta < tb ? 1 : ta > tb ? -1 : 0;
}

void ogui_alarm_list_update(GtkWidget *list, const OguiEvent *e) {
    if(!e->conditionId)
        return;
    GListStore *st = ogui_table_store(list);
    guint pos = 0;
    OguiRow *old = ogui_table_find(list, e->conditionId, &pos);
    if(old)
        g_list_store_remove(st, pos);
    if(e->retain) {
        OguiRow *r = event_row(e, e->conditionId, alarm_state(e));
        /* dialogs carry a severity too; an audit-only event never gets here */
        g_list_store_insert_sorted(st, r, compare_rows, NULL);
        g_object_unref(r);
    }
    change_cb *c = g_object_get_data(G_OBJECT(list), "ogui-change");
    if(c && c->cb)
        c->cb(list, c->data);
}

guint ogui_alarm_list_count(GtkWidget *list, int priority) {
    GListModel *m = G_LIST_MODEL(ogui_table_store(list));
    guint n = g_list_model_get_n_items(m), k = 0;
    for(guint i = 0; i < n; i++) {
        OguiRow *r = g_list_model_get_item(m, i);
        if(!priority || ogui_row_get_priority(r) == priority)
            k++;
        g_object_unref(r);
    }
    return k;
}

const OguiEvent *ogui_alarm_list_selected(GtkWidget *list) {
    OguiRow *r = ogui_table_selected(list);
    return r ? ogui_row_get_data(r) : NULL;
}
