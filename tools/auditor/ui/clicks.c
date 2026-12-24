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

/* between the end of one step and the next, for the window to draw */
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
    char *url; /* the saved target's */
    GtkWidget *held; /* a pressed button that has not clicked yet (a reference) */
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
    if(GTK_IS_BUTTON(w))
        g_set_object(&c.held, w);
    return gtk_widget_activate(w);
}

/* GTK holds an activated button down for a moment, then emits "clicked". */
static gboolean held(void) {
    if(c.held && (gtk_widget_get_state_flags(c.held) & GTK_STATE_FLAG_ACTIVE))
        return TRUE;
    g_clear_object(&c.held);
    return FALSE;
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
    CHECK(!aud_own_name(c.a)); /* the restored plan is no file and no target */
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

/* ---- what follows the choice, the target and its name ---- */

/* A label below root that says exactly text, on screen. */
static gboolean says(GtkWidget *root, const char *text) {
    for(GtkWidget *w = root; w; w = next_widget(root, w))
        if(GTK_IS_LABEL(w) && gtk_widget_get_mapped(w) &&
           !strcmp(gtk_label_get_text(GTK_LABEL(w)), text))
            return TRUE;
    return FALSE;
}

/* "3 of 60" in the properties: the plan's "Tests chosen" */
static gboolean says_chosen(guint n) {
    char *s = g_strdup_printf("%u of %u", n, c.a->tests->len);
    gboolean ok = says(c.a->propsBox, s);
    g_free(s);
    return ok;
}

/* The widget below root that has this data: an ogui table or tree. */
static GtkWidget *find_data(GtkWidget *root, const char *key) {
    for(GtkWidget *w = root; w; w = next_widget(root, w))
        if(g_object_get_data(G_OBJECT(w), key))
            return w;
    return NULL;
}

/* The check box of the n-th test row on screen, and its test's id. */
static GtkWidget *test_box(guint n, const char **id) {
    GtkWidget *root = c.a->page[AUD_TAB_TESTS];
    for(GtkWidget *w = root; w; w = next_widget(root, w)) {
        OguiRow *r = GTK_IS_CHECK_BUTTON(w) ? g_object_get_data(G_OBJECT(w), "aud-row") : NULL;
        if(!r || ogui_row_get_group(r) || !gtk_widget_get_mapped(w) || n-- > 0)
            continue;
        if(id)
            *id = ogui_row_get_id(r);
        return w;
    }
    return NULL;
}

static GtkWidget *targets(void) {
    return find_data(c.a->navTargets, "ogui-nav");
}

static gboolean marked(const char *id) {
    return !g_strcmp0(ogui_nav_selected(targets()), id);
}

/* A click on a tree item: nothing happens when it is marked already. */
static void pick(const char *id) {
    CHECK(ogui_nav_select(targets(), id));
}

static gboolean file_name_is(const char *want) {
    char *got = aud_plan_file_name(c.a);
    gboolean ok = !strcmp(got, want);
    g_free(got);
    return ok;
}

/* The Target tab's entry with this placeholder. */
static GtkEditable *field(const char *placeholder) {
    GtkWidget *root = c.a->page[AUD_TAB_TARGET];
    for(GtkWidget *w = root; w; w = next_widget(root, w))
        if(GTK_IS_ENTRY(w) &&
           !g_strcmp0(gtk_entry_get_placeholder_text(GTK_ENTRY(w)), placeholder))
            return GTK_EDITABLE(w);
    return NULL;
}

static void type_address(const char *url) {
    GtkEditable *e = field("opc.tcp://host:4840");
    CHECK(e != NULL);
    if(e)
        gtk_editable_set_text(e, url);
}

static gboolean plan_open(void) {
    open_plan("line3.toml");
    aud_show_tab(c.a, AUD_TAB_TARGET);
    return TRUE;
}

static gboolean plan_tests(void) {
    CHECK(marked("saved"));
    aud_show_tab(c.a, AUD_TAB_TESTS);
    return TRUE;
}

#define SLOW_OFF "except the slow ones (tests.slow is off in this plan)"

/* The root of the tests tree starts with who. */
static gboolean tree_of(const char *who) {
    char *s = g_strdup_printf("%s (server profile)", who);
    gboolean ok = find_label(c.a->navPlan, s) != NULL;
    g_free(s);
    return ok;
}

/* A plan opened while the Tests tab is shown. */
static gboolean plan_replaced(void) {
    CHECK(says(c.a->propsBox, "No") && !says(c.a->propsBox, "Yes"));
    CHECK(tree_of("Line 3") && !find_label(c.a->propsBox, SLOW_OFF));
    open_plan("cert.toml"); /* changes allowed, and no tests.slow */
    CHECK(find_label(c.a->propsBox, SLOW_OFF) != NULL);
    CHECK(find_label(c.a->page[AUD_TAB_TESTS], "Slow tests off") != NULL);
    open_plan("full.toml");
    CHECK(says(c.a->propsBox, "Full run") && says(c.a->propsBox, "Yes"));
    CHECK(find_label(c.a->propsBox, SLOW_OFF) != NULL);
    CHECK(!find_label(c.a->page[AUD_TAB_TESTS], "Slow tests off"));
    const char *tip = gtk_widget_get_tooltip_text(card(AUD_TAB_TESTS, "Full run"));
    CHECK(tip && strstr(tip, SLOW_OFF));
    CHECK(tree_of(c.a->plan.url)); /* a plan without a name */
    return TRUE;
}

static gboolean row_shown(void) {
    const char *id = NULL;
    CHECK(test_box(0, &id) != NULL);
    CHECK(id && ogui_table_select(find_data(c.a->page[AUD_TAB_TESTS], "ogui-table"), id));
    return TRUE;
}

/* A test's properties do not outlast its list: another profile's plan. */
static gboolean plan_of_client(void) {
    CHECK(says(c.a->propsBox, "Test id"));
    open_plan("client.toml");
    CHECK(!says(c.a->propsBox, "Test id") && says(c.a->propsBox, "Quick read-only check"));
    open_plan("line3.toml");
    CHECK(says(c.a->propsBox, "No") && !says(c.a->propsBox, "Yes"));
    return TRUE;
}

/* A plan file's name stays through the tabs and a save. */
static gboolean plan_saved(void) {
    /* "Save plan as": the properties name the file */
    char *other = file_of("line4.toml");
    win_main_save_plan(c.win, other);
    CHECK(says(c.a->propsBox, other));
    g_free(other);
    other = file_of("line3.toml");
    win_main_save_plan(c.win, other);
    CHECK(says(c.a->propsBox, other));
    g_free(other);
    action("save-plan");
    CHECK(!any_dialog());
    char *plan = file_of("line3.toml");
    char *text = text_of_file(plan);
    CHECK(strstr(text, "name = \"Line 3\"") != NULL);
    CHECK(file_name_is("Line 3.toml"));
    g_free(text);
    g_free(plan);
    CHECK(press(find_button(c.a->page[AUD_TAB_TESTS], "Choose none")));
    return TRUE;
}

static gboolean panel_none(void) {
    CHECK(says_chosen(0));
    CHECK(says(c.a->propsBox, "No"));
    CHECK(press(card(AUD_TAB_TESTS, "Full run")));
    return TRUE;
}

static gboolean panel_preset(void) {
    CHECK(says(c.a->propsBox, "Yes") && says(c.a->propsBox, "Full run"));
    /* pressed by hand, a full run takes the slow tests */
    CHECK(c.a->plan.slow && !find_label(c.a->propsBox, SLOW_OFF));
    CHECK(press(test_box(0, NULL)));
    return TRUE;
}

static gboolean panel_one(void) {
    CHECK(says_chosen(1));
    const char *id = NULL;
    CHECK(test_box(1, &id) != NULL);
    CHECK(id && ogui_table_select(find_data(c.a->page[AUD_TAB_TESTS], "ogui-table"), id));
    return TRUE;
}

static gboolean panel_test(void) {
    CHECK(says(c.a->propsBox, "Test id"));
    CHECK(press(test_box(1, NULL)));
    CHECK(press(test_box(2, NULL)));
    return TRUE;
}

static gboolean panel_stays(void) {
    CHECK(says(c.a->propsBox, "Test id")); /* the test's, not the plan's */
    CHECK(page_tests_chosen_count(c.a) == 3);
    aud_show_tab(c.a, AUD_TAB_TARGET);
    return TRUE;
}

static gboolean kind_card(void) {
    CHECK(c.a->planFile != NULL);
    CHECK(find_label(c.a->propsBox, "Trusted on first use") != NULL);
    CHECK(press(card(AUD_TAB_TARGET, "An application that uses a GDS")));
    return TRUE;
}

static gboolean kind_new_plan(void) {
    const AvmPlan *p = &c.a->plan;
    CHECK(p->profile == AVM_PROFILE_CLIENT && p->preset == AVM_PRESET_QUICK && !p->allowChanges);
    CHECK(!*p->name && !avm_plan_only(p) && !p->noTests);
    CHECK(c.a->tests && page_tests_chosen_count(c.a) == c.a->tests->len && enabled("start"));
    CHECK(!c.a->planFile && strstr(gtk_window_get_title(c.win), "New test"));
    CHECK(file_name_is("plan.toml"));
    CHECK(find_label(c.a->propsBox, "has no device certificate to pin") != NULL);
    pick("t:Push box");
    return TRUE;
}

static gboolean name_loaded(void) {
    CHECK(file_name_is("Push box.toml") && !strcmp(aud_target_name(c.a), "Push box"));
    c.url = g_strdup(c.a->plan.url);
    type_address("opc.tcp://127.0.0.1:1");
    CHECK(marked("saved") && !c.a->targetName && file_name_is("plan.toml"));
    CHECK(!aud_own_name(c.a) && strstr(aud_target_name(c.a), "127.0.0.1:1"));
    pick("t:Push box");
    return TRUE;
}

static gboolean name_again(void) {
    CHECK(!strcmp(c.a->plan.url, c.url) && marked("t:Push box"));
    pick("t:Bench client");
    return TRUE;
}

static gboolean port_loaded(void) {
    GtkWidget *root = c.a->page[AUD_TAB_TARGET], *port = NULL;
    for(GtkWidget *w = root; w && !port; w = next_widget(root, w))
        if(GTK_IS_SPIN_BUTTON(w) && gtk_widget_get_mapped(w))
            port = w;
    CHECK(port != NULL && c.a->plan.listenPort == 4999);
    if(port)
        gtk_spin_button_set_value(GTK_SPIN_BUTTON(port), 5001);
    CHECK(marked("saved") && !c.a->targetName);
    pick("t:Bench client");
    return TRUE;
}

static gboolean port_again(void) {
    CHECK(c.a->plan.listenPort == 4999);
    pick("t:Push box");
    action("save-target");
    return TRUE;
}

static gboolean save_as_new(void) {
    GtkWidget *d = dialog("Save target");
    GtkWidget *name = d ? find_entry(d) : NULL;
    CHECK(name && !strcmp(gtk_editable_get_text(GTK_EDITABLE(name)), "Push box"));
    if(name)
        gtk_editable_set_text(GTK_EDITABLE(name), "Push box 2");
    CHECK(d && press(find_button(d, "Save target")));
    return TRUE;
}

static gboolean saved_new(void) {
    CHECK(!any_dialog() && marked("t:Push box 2"));
    CHECK(file_name_is("Push box 2.toml") && !*c.a->plan.name);
    GtkWidget *root = c.a->navTargets, *del = NULL;
    for(GtkWidget *w = root; w && !del; w = next_widget(root, w))
        if(GTK_IS_BUTTON(w) && !g_strcmp0(gtk_widget_get_tooltip_text(w),
                                          "Delete the selected saved target"))
            del = w;
    CHECK(press(del));
    return TRUE;
}

static gboolean delete_it(void) {
    GtkWidget *d = dialog("Delete");
    CHECK(d && press(find_button(d, "Delete")));
    return TRUE;
}

static gboolean deleted(void) {
    CHECK(!c.a->targetName && marked("saved"));
    pick("t:Push box");
    return TRUE;
}

static gboolean find_endpoints(void) {
    CHECK(press(find_button(c.a->page[AUD_TAB_TARGET], "Find endpoints")));
    return TRUE;
}

static gboolean use_endpoint(void) {
    return press(find_button(c.a->page[AUD_TAB_TARGET], "Use this endpoint"));
}

static gboolean endpoint_used(void) {
    CHECK(!c.a->targetName && marked("saved"));
    pick("t:Push box");
    return TRUE;
}

static gboolean card_over_target(void) {
    CHECK(c.a->targetName != NULL);
    CHECK(press(card(AUD_TAB_TARGET, "An application that uses a GDS")));
    return TRUE;
}

static gboolean target_left(void) {
    CHECK(!c.a->targetName && marked("saved") && file_name_is("plan.toml"));
    pick("t:Push box");
    return TRUE;
}

static gboolean plan_over_target(void) {
    CHECK(file_name_is("Push box.toml"));
    open_plan("line3.toml");
    CHECK(file_name_is("Line 3.toml") && marked("saved"));
    action("save-target");
    return TRUE;
}

static gboolean no_prefill(void) {
    GtkWidget *d = dialog("Save target");
    GtkWidget *name = d ? find_entry(d) : NULL;
    CHECK(name && !*gtk_editable_get_text(GTK_EDITABLE(name)));
    if(d)
        gtk_window_destroy(GTK_WINDOW(d));
    pick("t:Push box");
    open_run("20260101-000000-server");
    return TRUE;
}

/* The Results headline starts with who. */
static gboolean headline_of(const char *who) {
    GtkWidget *root = c.a->page[AUD_TAB_RESULTS], *w = root;
    while(w && !gtk_widget_has_css_class(w, "aud-headline-title"))
        w = next_widget(root, w);
    return w && g_str_has_prefix(gtk_label_get_text(GTK_LABEL(w)), who);
}

static gboolean head_target(void) {
    if(!run_ended())
        return FALSE;
    CHECK(headline_of("Push box"));
    open_plan("line3.toml");
    aud_show_tab(c.a, AUD_TAB_TARGET);
    aud_show_tab(c.a, AUD_TAB_RESULTS);
    CHECK(headline_of("Line 3"));
    aud_show_tab(c.a, AUD_TAB_TARGET);
    type_address("opc.tcp://127.0.0.1:1");
    aud_show_tab(c.a, AUD_TAB_RESULTS);
    CHECK(headline_of(c.url)); /* the run's address */
    return TRUE;
}

/* The CRL field of the Target tab. */
static GtkEntry *crl_field(void) {
    GtkWidget *root = c.a->page[AUD_TAB_TARGET];
    for(GtkWidget *w = root; w; w = next_widget(root, w))
        if(GTK_IS_LABEL(w) && !strcmp(gtk_label_get_text(GTK_LABEL(w)), "CA revocation list"))
            return GTK_ENTRY(gtk_label_get_mnemonic_widget(GTK_LABEL(w)));
    return NULL;
}

static gboolean crls_open(void) {
    aud_show_tab(c.a, AUD_TAB_TARGET);
    open_plan("gds.toml");
    return TRUE;
}

/* Several CRLs have no place in the field: it says what the plan holds. */
static gboolean crls_shown(void) {
    GtkEntry *e = crl_field();
    CHECK(e && !*gtk_editable_get_text(GTK_EDITABLE(e)));
    CHECK(e && !g_strcmp0(gtk_entry_get_placeholder_text(e), "2 CRLs from the plan: a.crl, b.crl"));
    aud_show_tab(c.a, AUD_TAB_TESTS);
    CHECK(find_label(c.a->propsBox, "/a.crl") && find_label(c.a->propsBox, "/b.crl"));
    aud_show_tab(c.a, AUD_TAB_TARGET);
    return TRUE;
}

static gboolean crls_dropped(void) {
    CHECK(press(card(AUD_TAB_TARGET, "A device managed by a GDS")));
    CHECK(press(card(AUD_TAB_TARGET, "A GDS")));
    GtkEntry *e = crl_field();
    CHECK(e && !g_strcmp0(gtk_entry_get_placeholder_text(e), "optional"));
    return TRUE;
}

static const step_fn steps[] = {
    every_tab,
    none_open, none_press, none_save, none_saved, none_saved_as, none_target_name, none_target,
    none_select, none_again, none_ran, none_after, none_all, none_all_saved,
    running_start, running_allow, running_pause, running_paused, running_card, running_resumed,
    running_stop, running_ended,
    plan_open, plan_tests, plan_replaced, row_shown, plan_of_client, plan_saved, panel_none,
    panel_preset, panel_one, panel_test, panel_stays,
    kind_card, kind_new_plan, name_loaded, name_again, port_loaded, port_again, save_as_new,
    saved_new, delete_it, deleted, find_endpoints, use_endpoint, endpoint_used,
    card_over_target, target_left, plan_over_target, no_prefill, head_target,
    crls_open, crls_shown, crls_dropped,
};

static void on_log(const gchar *domain, GLogLevelFlags level, const gchar *text, gpointer data) {
    if(strstr(text, "cannot keep the plan"))
        c.warnings++;
    g_log_default_handler(domain, level, text, data);
}

static void finish(void) {
    g_print("clicks: %u of %zu steps, %u checks failed\n", c.step, G_N_ELEMENTS(steps), c.failed);
    g_clear_pointer(&c.file, g_free);
    g_clear_pointer(&c.url, g_free);
    g_clear_object(&c.held);
    *c.result = c.failed ? 1 : 0;
    gtk_window_destroy(c.win);
}

/* One step, then the timer anew: a step that took long is not followed at
 * once by the next, before the window has drawn what it did. */
static gboolean tick(gpointer data) {
    if(c.step < G_N_ELEMENTS(steps) && !held() && steps[c.step]()) {
        c.step++;
        c.ticks = 0;
    } else if(c.step < G_N_ELEMENTS(steps) && ++c.ticks >= MAX_TICKS) {
        g_printerr("clicks: FAIL step %u of %zu did not end\n", c.step + 1, G_N_ELEMENTS(steps));
        c.failed++;
        finish();
        return G_SOURCE_REMOVE;
    }
    if(c.step < G_N_ELEMENTS(steps))
        g_timeout_add(TICK_MS, tick, data);
    else
        finish();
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
