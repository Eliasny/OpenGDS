/* OpenGDS frontends, shared base - the property grid (docs/ui-base.md,
 * "Properties"): groups of name and value rows ("Application", "Certificate",
 * "Trust list"), as in the right panel of the drawings. Values are
 * selectable so a person can copy a URI or thumbprint.
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_UI_OGUI_PROPS_H
#define OPENGDS_UI_OGUI_PROPS_H

#include <gtk/gtk.h>

G_BEGIN_DECLS

typedef enum {
    OGUI_PROP_TEXT = 0,
    OGUI_PROP_MONO = 1 << 0,  /* identifiers */
    OGUI_PROP_DIM = 1 << 1,   /* normal state */
    OGUI_PROP_OK = 1 << 2,    /* a check mark in front: "Chain complete" */
    OGUI_PROP_FAIL = 1 << 3,  /* a cross in front, the fail colour */
    OGUI_PROP_WRAP = 1 << 4   /* long text: wrap instead of ellipsize */
} ogui_prop_flags;

GtkWidget *ogui_props_new(void);
void ogui_props_clear(GtkWidget *props);
void ogui_props_group(GtkWidget *props, const char *title);
/* A row in the last group. Returns the value label, to update it later. */
GtkLabel *ogui_props_row(GtkWidget *props, const char *name, const char *value,
                         ogui_prop_flags flags);
/* A row holding any widget as its value (a check box, a button). */
void ogui_props_row_widget(GtkWidget *props, const char *name, GtkWidget *value);
/* A line of text across both columns, e.g. an explanation under a group. */
void ogui_props_note(GtkWidget *props, const char *text);

G_END_DECLS

#endif
