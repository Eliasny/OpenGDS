/* OpenGDS frontends, shared base - the look (docs/ui-base.md, "Style").
 *
 * One style for the OpenGDS Manager, the UASM Manager and the OpenGDS
 * Auditor, as drawn in the approved screens (December 2026): the layout of
 * engineering tools (project tree, tabs, properties, event list) and the
 * ISA-101 practice for operator screens: grey when all is normal, strong
 * colour only for alarms and faults, and every alarm also has a number and
 * a shape so colour is never the only cue.
 *
 * ogui_style_init loads the style sheet and the icons (Lucide, ISC licence,
 * src/ui/icons) from the library's resources. Call it once, after
 * gtk_init or in the GtkApplication "startup" handler.
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_UI_OGUI_STYLE_H
#define OPENGDS_UI_OGUI_STYLE_H

#include <gtk/gtk.h>

G_BEGIN_DECLS

/* The palette (also in ogui.css): use these, not new colours. */
#define OGUI_COLOR_TEXT "#1e2328"
#define OGUI_COLOR_TEXT_DIM "#69737b"
#define OGUI_COLOR_ICON "#4a545e"
#define OGUI_COLOR_BACKGROUND "#d4d7da"
#define OGUI_COLOR_PANEL "#f4f5f6"
#define OGUI_COLOR_BORDER "#b4babf"
#define OGUI_COLOR_SELECTION "#cfe0ee"
#define OGUI_COLOR_ACCENT "#2f6390" /* active tab, primary button, progress */
/* abnormal states only (ISA-101) */
#define OGUI_COLOR_PRIORITY1 "#c8102e" /* red: square */
#define OGUI_COLOR_PRIORITY2 "#f2b600" /* yellow: triangle */
#define OGUI_COLOR_PRIORITY3 "#e07b00" /* orange: circle */
#define OGUI_COLOR_FAIL "#c8102e"
#define OGUI_COLOR_WARNING "#a86500"
#define OGUI_COLOR_RUNNING "#2f6390"

void ogui_style_init(void);

/* A 16 px icon from the frontends' set: "check", "plug-zap", ... (the
 * Lucide names in src/ui/icons/names.txt). light: the white variant for a
 * primary button. */
GtkWidget *ogui_icon(const char *name, gboolean light);

/* Add a style class from ogui.css to a widget, e.g. "ogui-mono" for
 * identifiers (URIs, thumbprints), "ogui-dim" for normal-state values
 * that need no attention. */
void ogui_add_class(GtkWidget *w, const char *cls);

G_END_DECLS

#endif
