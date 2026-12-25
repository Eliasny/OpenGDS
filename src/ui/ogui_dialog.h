/* OpenGDS frontends, shared base - confirmations and error messages
 * (docs/ui-base.md, "Confirmations" and "Error texts").
 *
 * Rules for every frontend:
 * - A step that changes a device, a certificate, a trust list, a user or the
 *   cluster is confirmed in a dialog that says what will happen in plain
 *   words, before anything is sent. A view or refresh is never confirmed.
 * - The confirm button says the action ("Revoke", "Approve"), never "OK" or
 *   "Yes". For a step that cannot be undone the focus starts on Cancel, and
 *   the dialog may ask to type the object's name.
 * - A comment, when asked for, goes to the audit log, and the dialog says
 *   so.
 * - An error says what happened and what to do (ogui_text.h), with the
 *   OPC UA code last for the support case.
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_UI_OGUI_DIALOG_H
#define OPENGDS_UI_OGUI_DIALOG_H

#include <gtk/gtk.h>

G_BEGIN_DECLS

typedef enum {
    OGUI_COMMENT_NONE = 0,
    OGUI_COMMENT_OPTIONAL,
    OGUI_COMMENT_REQUIRED
} ogui_comment;

typedef struct {
    const char *title;        /* a question: "Revoke the certificate of PLC 4?" */
    const char *body;         /* what happens, in plain words (markup) */
    const char *confirm;      /* the action: "Revoke" */
    const char *confirmIcon;  /* optional icon name */
    gboolean cannotUndo;      /* adds "This cannot be undone.", focus on Cancel */
    ogui_comment comment;     /* a comment for the audit log */
    const char *typeToConfirm; /* NULL, or a name the person must type */
    int priority;             /* 0, or the alarm marker shown at the left */
} ogui_confirm_spec;

/* Called once: confirmed FALSE when cancelled or closed. `comment` is the
 * text (possibly empty), valid during the call only. */
typedef void (*OguiConfirmFunc)(gboolean confirmed, const char *comment, gpointer data);

/* Show the dialog, modal to parent, and return at once. */
void ogui_confirm(GtkWindow *parent, const ogui_confirm_spec *spec, OguiConfirmFunc done,
                  gpointer data);

/* An error message for a failed step: `action` ("Approve the request") and
 * the OPC UA StatusCode. Modal to parent; returns at once. */
void ogui_show_error(GtkWindow *parent, const char *action, guint32 status);
/* The same with the caller's heading and sentence instead of the table's. */
void ogui_show_error_text(GtkWindow *parent, const char *heading, const char *text,
                          guint32 status);
/* The same with an own text (no StatusCode). */
void ogui_show_message(GtkWindow *parent, const char *title, const char *text);

/* Escape closes w, as its close button does: for a modal window that is
 * cancelled that way. */
void ogui_dialog_escape(GtkWindow *w);

/* Writes bytes to f, a file the user chose (g_file_replace_contents). On
 * failure shows "The file was not written" with the error's text on parent
 * (NULL allowed) and returns FALSE. */
gboolean ogui_save_bytes(GFile *f, GBytes *bytes, GtkWindow *parent);

G_END_DECLS

#endif
