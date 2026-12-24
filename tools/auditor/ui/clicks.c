/* OpenGDS Auditor desktop UI - gdsaudit-gui --clicks DIR, the test of the
 * window (CTest gui_clicks, run_gui_clicks.sh): steps on a timer use it as a
 * person would, against a push_test_server, and check what it shows.
 *
 * Buttons, cards and check boxes are pressed with press(), which does nothing
 * to a locked or hidden one. Never set a check box or emit "clicked" here:
 * both work on a control the user cannot reach.
 * SPDX-License-Identifier: MPL-2.0 */
#include "clicks.h"

#include "aud.h"
#include "win_main.h"

#include "common/banned.h"

/* longer than GTK holds an activated button down before it emits "clicked" */
#define TICK_MS 350
#define MAX_TICKS 200 /* one step waits at most this long */

static struct {
    Aud *a;
    GtkWindow *win;
    const char *dir;
    int *result;
    guint step, ticks, failed;
} c;

static void check(gboolean ok, const char *what, int line) {
    if(ok)
        return;
    c.failed++;
    g_printerr("clicks: FAIL line %d: %s\n", line, what);
}

#define CHECK(x) check((x) ? TRUE : FALSE, #x, __LINE__)

/* ---- steps ---- */

/* A step returns FALSE to be called again at the next tick. */
typedef gboolean (*step_fn)(void);

static gboolean every_tab(void) {
    GtkNotebook *nb = ogui_shell_tabs(c.a->shell);
    for(int i = 0; i < AUD_TAB_COUNT; i++) {
        aud_show_tab(c.a, (AudTab)i);
        CHECK(gtk_notebook_get_current_page(nb) == i && c.a->tab == (AudTab)i);
    }
    return TRUE;
}

static const step_fn steps[] = {
    every_tab,
};

static gboolean tick(gpointer data) {
    (void)data;
    if(c.step < G_N_ELEMENTS(steps)) {
        if(steps[c.step]()) {
            c.step++;
            c.ticks = 0;
            return G_SOURCE_CONTINUE;
        }
        if(++c.ticks < MAX_TICKS)
            return G_SOURCE_CONTINUE;
        g_printerr("clicks: FAIL step %u of %zu did not end\n", c.step + 1, G_N_ELEMENTS(steps));
        c.failed++;
    }
    g_print("clicks: %u of %zu steps, %u checks failed\n", c.step, G_N_ELEMENTS(steps), c.failed);
    *c.result = c.failed ? 1 : 0;
    gtk_window_destroy(c.win);
    return G_SOURCE_REMOVE;
}

void clicks_start(GtkWindow *win, const char *dir, int *result) {
    c.a = aud_from_window(win);
    c.win = win;
    c.dir = dir;
    c.result = result;
    g_timeout_add(TICK_MS, tick, NULL);
}
