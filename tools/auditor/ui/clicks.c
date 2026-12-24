/* OpenGDS Auditor desktop UI - gdsaudit-gui --clicks DIR, the test of the
 * window (CTest gui_clicks, run_gui_clicks.sh): steps on a timer use it as a
 * person would, against a push_test_server, and check what it shows.
 *
 * Buttons, cards and check boxes are pressed with press(), which does nothing
 * to a locked or hidden one. Never set a check box or emit "clicked" here:
 * both work on a control the user cannot reach.
 * SPDX-License-Identifier: MPL-2.0 */
#include "clicks.h"

#include <glib/gstdio.h>
#include <string.h>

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
    guint warnings;  /* "cannot keep the plan" */
    char *file;      /* a file's bytes before a step that must not write it */
    const AvmRun *run;
} c;

static void check(gboolean ok, const char *what, int line) {
    if(ok)
        return;
    c.failed++;
    g_printerr("clicks: FAIL line %d: %s\n", line, what);
}

#define CHECK(x) check((x) ? TRUE : FALSE, #x, __LINE__)

/* ---- finding widgets ---- */

/* The widget after w below root, depth first; NULL at the end. */
static GtkWidget *next_widget(GtkWidget *root, GtkWidget *w) {
    GtkWidget *n = gtk_widget_get_first_child(w);
    while(!n && w != root) {
        n = gtk_widget_get_next_sibling(w);
        w = gtk_widget_get_parent(w);
    }
    return n;
}

/* The first label below root that holds text and is on screen. */
static GtkWidget *find_label(GtkWidget *root, const char *text) {
    for(GtkWidget *w = root; w; w = next_widget(root, w))
        if(GTK_IS_LABEL(w) && gtk_widget_get_mapped(w) &&
           strstr(gtk_label_get_text(GTK_LABEL(w)), text))
            return w;
    return NULL;
}

/* The button below root with this label. */
static GtkWidget *find_button(GtkWidget *root, const char *label) {
    for(GtkWidget *w = root; w; w = next_widget(root, w)) {
        if(!GTK_IS_LABEL(w) || strcmp(gtk_label_get_text(GTK_LABEL(w)), label) != 0)
            continue;
        GtkWidget *b = gtk_widget_get_ancestor(w, GTK_TYPE_BUTTON);
        if(b && gtk_widget_get_mapped(b))
            return b;
    }
    return NULL;
}

/* The radio button of the card with this title. */
static GtkWidget *card(AudTab tab, const char *title) {
    GtkWidget *root = c.a->page[tab];
    for(GtkWidget *w = root; w; w = next_widget(root, w))
        if(GTK_IS_LABEL(w) && !strcmp(gtk_label_get_text(GTK_LABEL(w)), title))
            return gtk_widget_get_first_child(gtk_widget_get_parent(gtk_widget_get_parent(w)));
    return NULL;
}

static GtkWidget *find_entry(GtkWidget *root) {
    for(GtkWidget *w = root; w; w = next_widget(root, w))
        if(GTK_IS_ENTRY(w) && gtk_widget_get_mapped(w))
            return w;
    return NULL;
}

/* Another window than the main one, by its title. */
static GtkWidget *dialog(const char *title) {
    GListModel *tops = gtk_window_get_toplevels();
    GtkWidget *found = NULL;
    for(guint i = 0; i < g_list_model_get_n_items(tops) && !found; i++) {
        GtkWindow *t = g_list_model_get_item(tops, i);
        if(t != c.win && gtk_widget_get_mapped(GTK_WIDGET(t)) &&
           !g_strcmp0(gtk_window_get_title(t), title))
            found = GTK_WIDGET(t);
        g_object_unref(t);
    }
    return found;
}

static gboolean any_dialog(void) {
    GListModel *tops = gtk_window_get_toplevels();
    gboolean found = FALSE;
    for(guint i = 0; i < g_list_model_get_n_items(tops) && !found; i++) {
        GtkWindow *t = g_list_model_get_item(tops, i);
        found = t != c.win && gtk_widget_get_mapped(GTK_WIDGET(t));
        g_object_unref(t);
    }
    return found;
}

/* A user's click: FALSE and nothing done when w cannot be reached. */
static gboolean press(GtkWidget *w) {
    if(!w || !gtk_widget_get_mapped(w) || !gtk_widget_is_sensitive(w))
        return FALSE;
    return gtk_widget_activate(w);
}

static void action(const char *name) {
    g_action_group_activate_action(G_ACTION_GROUP(c.win), name, NULL);
}

static gboolean enabled(const char *name) {
    return g_action_group_get_action_enabled(G_ACTION_GROUP(c.win), name);
}

/* The message the last step opened holds text; it is closed. */
static void message(const char *title, const char *text, int line) {
    GtkWidget *d = dialog(title);
    check(d && find_label(d, text), text, line);
    if(d)
        gtk_window_destroy(GTK_WINDOW(d));
}

#define MESSAGE(title, text) message(title, text, __LINE__)

/* ---- files ---- */

/* <dir>/name; g_free it. */
static char *file_of(const char *name) {
    return g_build_filename(c.dir, name, NULL);
}

static char *config_file(const char *name) {
    return g_build_filename(g_get_user_config_dir(), "gdsaudit", name, NULL);
}

/* The bytes of path as text, "" when there is none; g_free it. */
static char *text_of_file(const char *path) {
    char *data = NULL;
    return g_file_get_contents(path, &data, NULL, NULL) ? data : g_strdup("");
}

static void open_plan(const char *name) {
    char *path = file_of(name);
    GError *e = NULL;
    CHECK(win_main_open_plan(c.win, path, &e));
    g_clear_error(&e);
    g_free(path);
}

static void open_run(const char *name) {
    char *path = g_build_filename(g_get_user_data_dir(), "gdsaudit", "runs", name, NULL);
    GError *e = NULL;
    CHECK(win_main_show_run(c.win, path, &e));
    g_clear_error(&e);
    g_free(path);
}

static gboolean run_ended(void) {
    return c.a->run && !avm_run_is_running(c.a->run);
}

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

/* ---- "no test chosen" ---- */

#define NONE_SENTENCE "No test is chosen. Choose at least one test on the Tests tab, then save."

static gboolean none_open(void) {
    open_plan("line3.toml");
    aud_show_tab(c.a, AUD_TAB_TESTS);
    return TRUE;
}

static gboolean none_press(void) {
    CHECK(press(find_button(c.a->page[AUD_TAB_TESTS], "Choose none")));
    return TRUE;
}

static gboolean none_save(void) {
    CHECK(page_tests_chosen_count(c.a) == 0);
    CHECK(!enabled("start"));
    char *plan = file_of("line3.toml");
    c.file = text_of_file(plan);
    g_free(plan);
    action("save-plan");
    return TRUE;
}

static gboolean none_saved(void) {
    char *plan = file_of("line3.toml");
    char *now = text_of_file(plan);
    CHECK(strcmp(now, c.file) == 0);
    g_free(now);
    g_free(plan);
    MESSAGE("The plan was not saved", NONE_SENTENCE);
    action("save-plan-as");
    return TRUE;
}

static gboolean none_saved_as(void) {
    MESSAGE("The plan was not saved", NONE_SENTENCE);
    CHECK(!any_dialog()); /* no file dialog either */
    aud_plan_changed(c.a); /* Save target, Use this endpoint, a loaded target */
    CHECK(c.a->plan.noTests && page_tests_chosen_count(c.a) == 0);
    action("save-target");
    return TRUE;
}

static gboolean none_target_name(void) {
    GtkWidget *d = dialog("Save target");
    CHECK(d != NULL);
    GtkWidget *name = d ? find_entry(d) : NULL;
    if(name)
        gtk_editable_set_text(GTK_EDITABLE(name), "Nothing");
    CHECK(d && press(find_button(d, "Save target")));
    return TRUE;
}

static gboolean none_target(void) {
    MESSAGE("The target was not saved", NONE_SENTENCE);
    GtkWidget *d = dialog("Save target");
    if(d)
        gtk_window_destroy(GTK_WINDOW(d));
    char *ini = config_file("targets.ini");
    char *now = text_of_file(ini);
    CHECK(!strstr(now, "[Nothing]"));
    g_free(now);
    g_free(ini);
    open_run("20260101-000000-server");
    return TRUE;
}

static gboolean none_select(void) {
    if(!run_ended())
        return FALSE;
    win_main_select_test(c.win, "SRV-SEC-01");
    return TRUE;
}

static gboolean none_again(void) {
    char *last = config_file("last-plan.toml");
    g_free(c.file);
    c.file = text_of_file(last);
    g_free(last);
    c.warnings = 0;
    CHECK(press(find_button(c.a->propsBox, "Test again")));
    return TRUE;
}

static gboolean none_ran(void) {
    if(!run_ended() || c.a->replaying)
        return FALSE;
    CHECK(avm_run_results(c.a->run)->n == 1); /* the one test ran */
    char *last = config_file("last-plan.toml");
    char *now = text_of_file(last);
    CHECK(strcmp(now, c.file) == 0);
    CHECK(c.warnings == 0);
    g_free(now);
    g_free(last);
    aud_show_tab(c.a, AUD_TAB_RUN);
    return TRUE;
}

static gboolean none_after(void) {
    /* the Run tab lists what ran, no test that waits for its turn */
    CHECK(!find_label(c.a->page[AUD_TAB_RUN], "Waiting"));
    aud_plan_changed(c.a);
    CHECK(c.a->plan.noTests && page_tests_chosen_count(c.a) == 0);
    c.run = c.a->run;
    aud_start(c.a, NULL);
    CHECK(c.a->run == c.run && !any_dialog() && c.warnings == 0);
    aud_show_tab(c.a, AUD_TAB_TESTS);
    return TRUE;
}

static gboolean none_all(void) {
    CHECK(press(find_button(c.a->page[AUD_TAB_TESTS], "Choose all shown")));
    return TRUE;
}

static gboolean none_all_saved(void) {
    CHECK(!c.a->plan.noTests && enabled("start"));
    action("save-plan");
    CHECK(!any_dialog());
    return TRUE;
}

/* ---- a card pressed during a run ---- */

static gboolean status_is(const char *text) {
    return !strcmp(gtk_label_get_text(c.a->stState), text);
}

static gboolean running_start(void) {
    open_plan("full.toml");
    action("start");
    return TRUE;
}

static gboolean running_allow(void) {
    GtkWidget *d = dialog("Allow changes?");
    CHECK(d && press(find_button(d, "Allow changes and start")));
    return TRUE;
}

static gboolean running_pause(void) {
    if(!c.a->run || c.a->replaying || !avm_run_results(c.a->run)->profile)
        return FALSE;
    action("pause");
    return TRUE;
}

static gboolean running_paused(void) {
    if(!status_is("Paused"))
        return FALSE;
    aud_show_tab(c.a, AUD_TAB_TARGET);
    return TRUE;
}

static gboolean running_card(void) {
    CHECK(press(card(AUD_TAB_TARGET, "An application that uses a GDS")));
    action("pause"); /* resume */
    return TRUE;
}

static gboolean running_resumed(void) {
    if(status_is("Paused") || status_is("Resuming"))
        return FALSE;
    CHECK(status_is("Changes allowed")); /* the run's, not the new plan's */
    action("stop");
    return TRUE;
}

static gboolean running_stop(void) {
    GtkWidget *d = dialog("Stop and restore");
    CHECK(d && press(find_button(d, "Stop and restore")));
    return TRUE;
}

static gboolean running_ended(void) {
    return run_ended();
}

static const step_fn steps[] = {
    every_tab,
    none_open, none_press, none_save, none_saved, none_saved_as, none_target_name, none_target,
    none_select, none_again, none_ran, none_after, none_all, none_all_saved,
    running_start, running_allow, running_pause, running_paused, running_card, running_resumed,
    running_stop, running_ended,
};

static void on_log(const gchar *domain, GLogLevelFlags level, const gchar *text, gpointer data) {
    if(strstr(text, "cannot keep the plan"))
        c.warnings++;
    g_log_default_handler(domain, level, text, data);
}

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
    g_clear_pointer(&c.file, g_free);
    *c.result = c.failed ? 1 : 0;
    gtk_window_destroy(c.win);
    return G_SOURCE_REMOVE;
}

void clicks_start(GtkWindow *win, const char *dir, int *result) {
    c.a = aud_from_window(win);
    c.win = win;
    c.dir = dir;
    c.result = result;
    g_log_set_default_handler(on_log, NULL);
    g_timeout_add(TICK_MS, tick, NULL);
}
