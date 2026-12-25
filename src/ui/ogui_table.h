/* OpenGDS frontends, shared base - lists of records (docs/ui-base.md,
 * "Tables"): a GtkColumnView over rows of text, the way every list in the
 * drawings is made (applications, requests, trust list entries, events).
 *
 * A row (OguiRow) holds an id, one text per column, an alarm priority for
 * the marker column and a pointer for the program's own record. Columns are
 * declared once with a kind: plain text, an identifier in the mono font
 * (URIs, thumbprints), a URI in that font cut in the middle, dimmed text (a normal state such as "Valid") or the
 * alarm marker. Update a row with ogui_row_set_text: the view follows.
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_UI_OGUI_TABLE_H
#define OPENGDS_UI_OGUI_TABLE_H

#include <gtk/gtk.h>

G_BEGIN_DECLS

#define OGUI_TYPE_ROW (ogui_row_get_type())
G_DECLARE_FINAL_TYPE(OguiRow, ogui_row, OGUI, ROW, GObject)

#define OGUI_ROW_MAX_COLUMNS 12

/* A new row with `n` texts (NULL texts are empty). */
OguiRow *ogui_row_new(const char *id, const char *const *texts, guint n);
const char *ogui_row_get_id(OguiRow *r);
const char *ogui_row_get_text(OguiRow *r, guint column);
void ogui_row_set_text(OguiRow *r, guint column, const char *text);
int ogui_row_get_priority(OguiRow *r);
void ogui_row_set_priority(OguiRow *r, int priority); /* 0 = no marker */
/* Show this row in the group-header style ("Trusted", "Issuers only"). */
void ogui_row_set_group(OguiRow *r, gboolean group);
gboolean ogui_row_get_group(OguiRow *r);
/* Dim some texts of this row only, as a normal state ("Valid") next to
 * rows whose same column is not normal ("Expires in 6 days"): bit i is
 * text i; OGUI_ROW_DIM_ALL dims the whole row (a disabled user). */
#define OGUI_ROW_DIM_ALL 0xffffffffu
void ogui_row_set_dimmed(OguiRow *r, guint32 textMask);
/* The program's own record, freed with `destroy` with the row. */
void ogui_row_set_data(OguiRow *r, gpointer data, GDestroyNotify destroy);
gpointer ogui_row_get_data(OguiRow *r);

typedef enum {
    OGUI_COL_TEXT = 0,
    OGUI_COL_MONO,   /* identifiers: URIs, thumbprints, addresses */
    OGUI_COL_DIM,    /* normal-state text, greyed */
    OGUI_COL_MARKER, /* the alarm marker of the row's priority; no text */
    OGUI_COL_URI     /* as OGUI_COL_MONO, cut in the middle: URIs end apart */
} ogui_col_kind;

typedef struct {
    const char *title;
    int width;          /* fixed width in px; 0 = takes the rest */
    ogui_col_kind kind;
    guint text;         /* which text of the row it shows */
} ogui_column;

/* A table in a scrolled window. The model is a GListStore of OguiRow
 * behind a single selection. */
GtkWidget *ogui_table_new(const ogui_column *cols, guint n);
GListStore *ogui_table_store(GtkWidget *table);
GtkColumnView *ogui_table_view(GtkWidget *table);
/* The selected row (borrowed) or NULL; select by id (FALSE if not there). */
OguiRow *ogui_table_selected(GtkWidget *table);
gboolean ogui_table_select(GtkWidget *table, const char *id);
OguiRow *ogui_table_find(GtkWidget *table, const char *id, guint *position);
/* Called with the row when the selection changes (NULL: none) and when a
 * row is activated (double click, Enter). */
typedef void (*OguiRowFunc)(GtkWidget *table, OguiRow *row, gpointer data);
void ogui_table_on_select(GtkWidget *table, OguiRowFunc f, gpointer data);
void ogui_table_on_activate(GtkWidget *table, OguiRowFunc f, gpointer data);

G_END_DECLS

#endif
