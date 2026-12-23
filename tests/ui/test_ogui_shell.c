/* OpenGDS frontends' shared base: the window's keyboard shortcuts and its
 * tools (docs/ui-base.md, "Keyboard shortcuts"), on a display.
 *
 * Without arguments, what ogui_shell_new sets up:
 *   1. Ctrl+Q, Ctrl+F and F5 are the application's keys of app.quit,
 *      win.find and win.refresh; a key the program set before is kept
 *   2. Ctrl+C is no application accelerator, which GTK would handle before
 *      a text field sees the key: it is a shortcut of the window for
 *      win.copy, handled after the widgets, and the Edit menu shows it
 *   3. win.find is the shell's: off until the search field is shown, then
 *      it puts the cursor there and selects nothing; a program's own
 *      win.find takes its place
 *   4. ogui_shell_set_tool changes a tool in place, and the tool is greyed
 *      out with its new action
 *   5. the first tool of the OpenGDS Manager's pages (ogm.h): in a window
 *      of their own it is Connect without a session, with app.connect on
 *      and app.disconnect off; an embedder's app.connect, app.disconnect
 *      and win.refresh stay as it sets them, and the first tool is its
 *      Disconnect (run_manager.sh checks the first case with a session)
 *
 * With --keys the window waits for real key presses, which
 * run_ogui_keys.sh sends with xdotool. The program has a win.copy, a
 * win.refresh and an app.quit of its own, and checks after each step (F12):
 *   1. Ctrl+C in an entry copies the entry's selection, not win.copy
 *   2. Ctrl+C in a property's value (a selectable label) copies its
 *      selection
 *   3. Ctrl+C on a table row runs win.copy
 *   4. typing, Ctrl+F, typing, Ctrl+F again, typing: no character is lost
 *      and none is replaced
 *   5. F5 and Ctrl+Q reach win.refresh and app.quit from a text field
 *   6. in a dialog (ogui_confirm) F5, Ctrl+F and Ctrl+Q do nothing, what is
 *      typed stays, and Ctrl+C copies the dialog's own text
 * Usage: test_ogui_shell [--keys]
 * SPDX-License-Identifier: MPL-2.0 */
#include <gtk/gtk.h>

#include <stdio.h>
#include <string.h>

#include "check.h"
#include "ogm.h"
#include "ogui_dialog.h"
#include "ogui_props.h"
#include "ogui_shell.h"
#include "ogui_table.h"

#include "common/banned.h"

#define PRODUCT "Shortcut test"
#define WIDGETS_MAX 100000u

/* ---- helpers ---- */

static gboolean key_is(GtkApplication *app, const char *accel, const char *action) {
    char **bound = gtk_application_get_actions_for_accel(app, accel);
    gboolean found = bound && g_strv_contains((const char *const *)bound, action);
    g_strfreev(bound);
    return found;
}

static gboolean stop_loop(gpointer loop) {
    g_main_loop_quit(loop);
    return G_SOURCE_REMOVE;
}

static void run_for(guint ms) {
    GMainLoop *loop = g_main_loop_new(NULL, FALSE);
    g_timeout_add(ms, stop_loop, loop);
    g_main_loop_run(loop);
    g_main_loop_unref(loop);
}

typedef gboolean (*widget_test)(GtkWidget *w);

static gboolean is_label(GtkWidget *w) {
    return GTK_IS_LABEL(w);
}

static gboolean is_entry(GtkWidget *w) {
    return GTK_IS_ENTRY(w);
}

/* The first widget in `root` that passes, parents before their children. */
static GtkWidget *first_widget(GtkWidget *root, widget_test test) {
    GtkWidget *w = root;
    for(guint n = 0; w && n < WIDGETS_MAX; n++) {
        if(test(w))
            return w;
        GtkWidget *next = gtk_widget_get_first_child(w);
        while(!next && w != root) {
            next = gtk_widget_get_next_sibling(w);
            w = gtk_widget_get_parent(w);
        }
        w = next;
    }
    return NULL;
}

static gboolean focus_in(GtkWindow *win, GtkWidget *w) {
    GtkWidget *f = gtk_window_get_focus(win);
    return f && (f == w || gtk_widget_is_ancestor(f, w));
}

static int counted, clicked;

static void count(GSimpleAction *a, GVariant *v, gpointer n) {
    (void)a, (void)v;
    (*(int *)n)++;
}

static GSimpleAction *add_counter(GActionMap *map, const char *name, int *n) {
    GSimpleAction *a = g_simple_action_new(name, NULL);
    g_signal_connect(a, "activate", G_CALLBACK(count), n);
    g_action_map_add_action(map, G_ACTION(a));
    g_object_unref(a); /* the map keeps it */
    return a;
}

/* ---- 1. the application's keys ---- */

static void test_accels(GtkApplication *app, OguiShell **first, OguiShell **second) {
    printf("=== 1. the application's keys\n");
    /* a key of the program's own, set before its window is made */
    const char *const own[] = {"<Control>r", NULL};
    const char *const none[] = {NULL};
    gtk_application_set_accels_for_action(app, "win.refresh", own);
    *first = ogui_shell_new(app, PRODUCT);
    CHECK(key_is(app, "<Control>q", "app.quit"));
    CHECK(key_is(app, "<Control>f", "win.find"));
    CHECK(key_is(app, "<Control>r", "win.refresh") && !key_is(app, "F5", "win.refresh"));
    /* without one, a window gives Refresh the standard key */
    gtk_application_set_accels_for_action(app, "win.refresh", none);
    *second = ogui_shell_new(app, PRODUCT);
    CHECK(key_is(app, "F5", "win.refresh") && !key_is(app, "<Control>r", "win.refresh"));
    CHECK(key_is(app, "<Control>q", "app.quit") && key_is(app, "<Control>f", "win.find"));
}

/* ---- 2. Copy ---- */

typedef struct {
    guint n;                   /* shortcuts of the window with the key */
    GtkPropagationPhase phase; /* of the last one found */
    GtkShortcutScope scope;
    GtkShortcutAction *action; /* borrowed from the window */
} found_key;

static void find_in_controller(GtkEventController *c, GtkShortcutTrigger *want, found_key *f) {
    GListModel *shortcuts = G_LIST_MODEL(c);
    for(guint i = 0; i < g_list_model_get_n_items(shortcuts); i++) {
        GObject *o = g_list_model_get_item(shortcuts, i);
        if(GTK_IS_SHORTCUT(o) &&
           gtk_shortcut_trigger_equal(gtk_shortcut_get_trigger(GTK_SHORTCUT(o)), want)) {
            f->n++;
            f->phase = gtk_event_controller_get_propagation_phase(c);
            f->scope = gtk_shortcut_controller_get_scope(GTK_SHORTCUT_CONTROLLER(c));
            f->action = gtk_shortcut_get_action(GTK_SHORTCUT(o));
        }
        g_object_unref(o);
    }
}

/* Every shortcut for `accel` among the window's controllers; the
 * application's accelerators are among them. */
static found_key window_key(GtkWindow *win, const char *accel) {
    found_key f = {0, GTK_PHASE_NONE, GTK_SHORTCUT_SCOPE_LOCAL, NULL};
    GtkShortcutTrigger *want = gtk_shortcut_trigger_parse_string(accel);
    GListModel *controllers = gtk_widget_observe_controllers(GTK_WIDGET(win));
    for(guint i = 0; want && i < g_list_model_get_n_items(controllers); i++) {
        GtkEventController *c = g_list_model_get_item(controllers, i);
        if(GTK_IS_SHORTCUT_CONTROLLER(c))
            find_in_controller(c, want, &f);
        g_object_unref(c);
    }
    g_object_unref(controllers);
    g_clear_object(&want);
    return f;
}

static char *section_accel(GMenuModel *section, const char *action) {
    char *accel = NULL;
    for(int i = 0; !accel && i < g_menu_model_get_n_items(section); i++) {
        char *a = NULL;
        if(g_menu_model_get_item_attribute(section, i, G_MENU_ATTRIBUTE_ACTION, "s", &a) &&
           strcmp(a, action) == 0 &&
           !g_menu_model_get_item_attribute(section, i, "accel", "s", &accel))
            accel = g_strdup("");
        g_free(a);
    }
    return accel;
}

/* The key the menu bar shows for `action` by itself: NULL if no item has
 * the action, "" if its item has no key of its own. */
static char *menu_accel(GMenuModel *bar, const char *action) {
    char *accel = NULL;
    for(int i = 0; !accel && i < g_menu_model_get_n_items(bar); i++) {
        GMenuModel *menu = g_menu_model_get_item_link(bar, i, G_MENU_LINK_SUBMENU);
        for(int k = 0; menu && !accel && k < g_menu_model_get_n_items(menu); k++) {
            GMenuModel *section = g_menu_model_get_item_link(menu, k, G_MENU_LINK_SECTION);
            if(section)
                accel = section_accel(section, action);
            g_clear_object(&section);
        }
        g_clear_object(&menu);
    }
    return accel;
}

static void test_copy(GtkApplication *app, OguiShell *s) {
    printf("=== 2. Copy\n");
    GtkWindow *win = ogui_shell_window(s);
    char **bound = gtk_application_get_actions_for_accel(app, "<Control>c");
    CHECK(bound && g_strv_length(bound) == 0);
    g_strfreev(bound);
    found_key f = window_key(win, "<Control>c");
    CHECK_EQ_INT(f.n, 1);
    CHECK(f.phase == GTK_PHASE_BUBBLE && f.scope == GTK_SHORTCUT_SCOPE_LOCAL);
    CHECK(f.action && GTK_IS_NAMED_ACTION(f.action) &&
          strcmp(gtk_named_action_get_action_name(GTK_NAMED_ACTION(f.action)), "win.copy") == 0);
    /* an accelerator is handled on the way down to the widget with the focus */
    found_key q = window_key(win, "<Control>q");
    CHECK(q.n >= 1 && q.phase == GTK_PHASE_CAPTURE);

    char *shown = menu_accel(G_MENU_MODEL(ogui_shell_menu(s)), "win.copy");
    CHECK(shown && strcmp(shown, "<Control>c") == 0);
    g_free(shown);
    /* the others need no key of their own in the menu: GTK shows the accelerator */
    shown = menu_accel(G_MENU_MODEL(ogui_shell_menu(s)), "win.find");
    CHECK(shown && !*shown);
    g_free(shown);

    /* no program action: the key is left alone; with one, it runs */
    CHECK(f.action && !gtk_shortcut_action_activate(f.action, 0, GTK_WIDGET(win), NULL));
    counted = 0;
    add_counter(G_ACTION_MAP(win), "copy", &counted);
    CHECK(f.action && gtk_shortcut_action_activate(f.action, 0, GTK_WIDGET(win), NULL));
    CHECK_EQ_INT(counted, 1);
}

/* ---- 3. Find ---- */

static void test_find(OguiShell *s) {
    printf("=== 3. Find\n");
    GtkWindow *win = ogui_shell_window(s);
    GActionGroup *actions = G_ACTION_GROUP(win);
    CHECK(g_action_group_has_action(actions, "find"));
    CHECK(!g_action_group_get_action_enabled(actions, "find"));
    GtkWidget *search = GTK_WIDGET(ogui_shell_search(s, "Find thing"));
    CHECK(g_action_group_get_action_enabled(actions, "find"));

    GtkWidget *entry = gtk_entry_new();
    ogui_shell_add_tab(s, NULL, "Text", entry, FALSE);
    gtk_window_present(win);
    run_for(300);
    gtk_widget_grab_focus(entry);
    CHECK(focus_in(win, entry));
    gtk_editable_set_text(GTK_EDITABLE(search), "abc");
    g_action_group_activate_action(actions, "find", NULL);
    CHECK(focus_in(win, search));
    /* what is typed there stays and is not selected: the next key adds to it */
    CHECK(strcmp(gtk_editable_get_text(GTK_EDITABLE(search)), "abc") == 0);
    CHECK(!gtk_editable_get_selection_bounds(GTK_EDITABLE(search), NULL, NULL));
    g_action_group_activate_action(actions, "find", NULL); /* again, from the field itself */
    CHECK(focus_in(win, search));
    CHECK(!gtk_editable_get_selection_bounds(GTK_EDITABLE(search), NULL, NULL));

    gtk_widget_set_visible(search, FALSE);
    CHECK(!g_action_group_get_action_enabled(actions, "find"));
    gtk_widget_set_visible(search, TRUE);
    CHECK(g_action_group_get_action_enabled(actions, "find"));

    /* a program's own Find takes the shell's place, and the shell lets it be */
    counted = 0;
    add_counter(G_ACTION_MAP(win), "find", &counted);
    g_action_group_activate_action(actions, "find", NULL);
    CHECK_EQ_INT(counted, 1);
    gtk_widget_set_visible(search, FALSE);
    CHECK(g_action_group_get_action_enabled(actions, "find"));
    gtk_widget_set_visible(search, TRUE);
}

/* ---- 4. a tool that follows a state ---- */

static const char *tool_label(GtkWidget *tool) {
    GtkWidget *l = first_widget(tool, is_label);
    return l ? gtk_label_get_text(GTK_LABEL(l)) : "";
}

static void test_tool(GtkApplication *app, OguiShell *s) {
    printf("=== 4. a tool that follows a state\n");
    clicked = 0;
    GSimpleAction *connect = add_counter(G_ACTION_MAP(app), "connect", &clicked);
    add_counter(G_ACTION_MAP(app), "disconnect", &clicked);
    g_simple_action_set_enabled(connect, FALSE);
    GtkWidget *tool = ogui_shell_add_tool(s, "plug", "Disconnect", "app.disconnect", "Close the session");
    CHECK(strcmp(tool_label(tool), "Disconnect") == 0 && gtk_widget_is_sensitive(tool));

    ogui_shell_set_tool(tool, "plug-zap", "Connect", "app.connect", "Sign in to a server");
    CHECK(strcmp(tool_label(tool), "Connect") == 0);
    CHECK(g_strcmp0(gtk_actionable_get_action_name(GTK_ACTIONABLE(tool)), "app.connect") == 0);
    CHECK(g_strcmp0(gtk_widget_get_tooltip_text(tool), "Sign in to a server") == 0);
    CHECK(!gtk_widget_is_sensitive(tool)); /* app.connect is off */
    g_simple_action_set_enabled(connect, TRUE);
    CHECK(gtk_widget_is_sensitive(tool));
    g_signal_emit_by_name(tool, "clicked");
    CHECK_EQ_INT(clicked, 1);

    /* without an action the tool is the program's to handle, and not greyed out */
    g_simple_action_set_enabled(connect, FALSE);
    CHECK(!gtk_widget_is_sensitive(tool));
    ogui_shell_set_tool(tool, NULL, "Plain", NULL, NULL);
    CHECK(strcmp(tool_label(tool), "Plain") == 0 && gtk_widget_is_sensitive(tool));
    CHECK(!gtk_actionable_get_action_name(GTK_ACTIONABLE(tool)) && !gtk_widget_get_tooltip_text(tool));
}

/* ---- 5. the first tool of the Manager's pages ---- */

static gboolean is_tool(GtkWidget *w) {
    return gtk_widget_has_css_class(w, "ogui-tool");
}

static gboolean first_tool_is(OguiShell *s, const char *label, const char *action) {
    GtkWidget *tool = first_widget(GTK_WIDGET(ogui_shell_window(s)), is_tool);
    return tool && gtk_widget_is_sensitive(tool) && strcmp(tool_label(tool), label) == 0 &&
           g_strcmp0(gtk_actionable_get_action_name(GTK_ACTIONABLE(tool)), action) == 0;
}

static void test_pages(GtkApplication *app) {
    printf("=== 5. the first tool of the Manager's pages\n");
    GBytes *none = g_bytes_new(NULL, 0); /* no certificate: nothing connects here */
    OguiSession *session = ogui_session_new(none, none);
    g_bytes_unref(none);
    GAction *connect = G_ACTION(add_counter(G_ACTION_MAP(app), "connect", &clicked));
    GAction *disconnect = G_ACTION(add_counter(G_ACTION_MAP(app), "disconnect", &clicked));

    OguiShell *own = ogui_shell_new(app, PRODUCT);
    OgmManager *m = ogm_manager_new(app, own, session);
    CHECK(first_tool_is(own, "Connect", "app.connect"));
    CHECK(g_action_get_enabled(connect) && !g_action_get_enabled(disconnect));
    CHECK(ogm_manager_open(m, "audit")); /* every page starts with the same tool */
    CHECK(first_tool_is(own, "Connect", "app.connect"));
    gtk_window_destroy(ogui_shell_window(own));

    /* an embedder that keeps its three actions on, whatever the session does */
    g_simple_action_set_enabled(G_SIMPLE_ACTION(disconnect), TRUE);
    OguiShell *other = ogui_shell_new(app, PRODUCT);
    GAction *refresh =
        G_ACTION(add_counter(G_ACTION_MAP(ogui_shell_window(other)), "refresh", &clicked));
    GtkWidget *nav = ogui_nav_new(), *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    OgmFrame frame = {.props = ogui_props_new(),
                      .propsPanel = ogui_panel_new("Properties", box),
                      .propsFooter = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8)};
    gtk_box_append(GTK_BOX(box), frame.props);
    gtk_box_append(GTK_BOX(box), frame.propsFooter);
    ogui_shell_set_navigation(other, ogui_panel_new("Plant", nav));
    ogui_shell_set_properties(other, frame.propsPanel);
    OgmManager *e = ogm_manager_embed(app, other, session, nav, &frame);
    CHECK(ogm_manager_open(e, "apps"));
    CHECK(first_tool_is(other, "Disconnect", "app.disconnect"));
    ogm_manager_disconnected(e);
    CHECK(first_tool_is(other, "Disconnect", "app.disconnect"));
    CHECK(g_action_get_enabled(connect) && g_action_get_enabled(disconnect) &&
          g_action_get_enabled(refresh));
    gtk_window_destroy(ogui_shell_window(other));
    g_object_unref(session);
}

static void on_activate(GtkApplication *app, gpointer data) {
    (void)data;
    OguiShell *first = NULL, *second = NULL;
    test_accels(app, &first, &second);
    test_copy(app, first);
    test_find(first);
    test_tool(app, first);
    test_pages(app);
    gtk_window_destroy(ogui_shell_window(second));
    gtk_window_destroy(ogui_shell_window(first));
}

/* ---- --keys: real key presses ---- */

#define STEPS 6
#define BEFORE "not copied"
#define BY_ACTION "copied by win.copy"

typedef struct {
    GtkApplication *app;
    GtkWindow *win, *dialog;
    GtkWidget *entry, *table, *search;
    GtkLabel *value; /* a property's value */
    int step;        /* the one whose keys are awaited */
    gboolean done;   /* every step was checked */
    int copies, refreshes, quits;
} keys_run;

static keys_run K;

static void on_copy(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v, (void)data;
    K.copies++;
    gdk_clipboard_set_text(gtk_widget_get_clipboard(GTK_WIDGET(K.win)), BY_ACTION);
}

static void on_answer(gboolean confirmed, const char *comment, gpointer data) {
    (void)confirmed, (void)comment, (void)data;
}

static gboolean on_next_key(GtkWidget *w, GVariant *args, gpointer data);

static void open_dialog(void) {
    ogui_confirm_spec spec = {.title = "Unregister PLC 4?",
                              .body = "A dialog of the base, for the keys that must not reach it.",
                              .confirm = "Unregister",
                              .typeToConfirm = "PLC 4"};
    ogui_confirm(K.win, &spec, on_answer, NULL);
    GListModel *tops = gtk_window_get_toplevels();
    for(guint i = 0; i < g_list_model_get_n_items(tops) && !K.dialog; i++) {
        GtkWindow *t = g_list_model_get_item(tops, i);
        if(gtk_window_get_transient_for(t) == K.win)
            K.dialog = t;
        g_object_unref(t);
    }
    if(!CHECK(K.dialog != NULL))
        return;
    /* the dialog is no window of the application: F12 needs a shortcut here */
    GtkEventController *c = gtk_shortcut_controller_new();
    gtk_shortcut_controller_add_shortcut(
        GTK_SHORTCUT_CONTROLLER(c), gtk_shortcut_new(gtk_keyval_trigger_new(GDK_KEY_F12, 0),
                                                     gtk_callback_action_new(on_next_key, NULL, NULL)));
    gtk_widget_add_controller(GTK_WIDGET(K.dialog), c);
}

/* Set the window up for the keys of K.step and tell the script. */
static void prepare(void) {
    gdk_clipboard_set_text(gtk_widget_get_clipboard(GTK_WIDGET(K.win)), BEFORE);
    switch(K.step) {
    case 1:
        gtk_editable_set_text(GTK_EDITABLE(K.entry), "hello world");
        gtk_widget_grab_focus(K.entry);
        gtk_editable_select_region(GTK_EDITABLE(K.entry), 0, 5);
        break;
    case 2:
        gtk_widget_grab_focus(GTK_WIDGET(K.value));
        gtk_label_select_region(K.value, 0, 3);
        break;
    case 3:
        CHECK(ogui_table_select(K.table, "plc1"));
        gtk_widget_grab_focus(GTK_WIDGET(ogui_table_view(K.table)));
        break;
    case 4:
        gtk_editable_set_text(GTK_EDITABLE(K.entry), "");
        gtk_widget_grab_focus(K.entry);
        break;
    case 5: gtk_widget_grab_focus(K.entry); break;
    case 6: open_dialog(); break;
    default: break;
    }
    printf("READY %d\n", K.step);
    fflush(stdout);
}

/* Step 6: the keys pressed in the dialog stayed there. */
static void check_dialog(const char *clipboard, const char *search) {
    GtkWidget *typed = K.dialog ? first_widget(GTK_WIDGET(K.dialog), is_entry) : NULL;
    CHECK(K.refreshes == 1 && K.quits == 1 && K.copies == 1);
    CHECK(strcmp(search, "defg") == 0 && focus_in(K.win, K.entry));
    CHECK(typed && strcmp(gtk_editable_get_text(GTK_EDITABLE(typed)), "abcd") == 0);
    CHECK(strcmp(clipboard, "abcd") == 0);
}

/* What the keys of K.step did. */
static void check_step(const char *clipboard) {
    const char *entry = gtk_editable_get_text(GTK_EDITABLE(K.entry));
    const char *search = gtk_editable_get_text(GTK_EDITABLE(K.search));
    printf("step %d: clipboard \"%s\", entry \"%s\", search \"%s\", win.copy %d, win.refresh %d, "
           "app.quit %d\n",
           K.step, clipboard, entry, search, K.copies, K.refreshes, K.quits);
    switch(K.step) {
    case 1: CHECK(strcmp(clipboard, "hello") == 0 && K.copies == 0); break;
    case 2: CHECK(strcmp(clipboard, "urn") == 0 && K.copies == 0); break;
    case 3: CHECK(strcmp(clipboard, BY_ACTION) == 0 && K.copies == 1); break;
    case 4:
        CHECK(strcmp(entry, "abc") == 0 && strcmp(search, "defg") == 0);
        CHECK(focus_in(K.win, K.search));
        break;
    case 5: CHECK(K.refreshes == 1 && K.quits == 1); break;
    case 6: check_dialog(clipboard, search); break;
    default: break;
    }
}

static void on_clipboard(GObject *src, GAsyncResult *res, gpointer data) {
    (void)data;
    char *text = gdk_clipboard_read_text_finish(GDK_CLIPBOARD(src), res, NULL);
    check_step(text ? text : "");
    g_free(text);
    if(K.step < STEPS) {
        K.step++;
        prepare();
        return;
    }
    K.done = TRUE;
    if(K.dialog)
        gtk_window_destroy(K.dialog);
    gtk_window_destroy(K.win);
}

/* F12: the keys of this step have all arrived. */
static void next_step(void) {
    gdk_clipboard_read_text_async(gtk_widget_get_clipboard(GTK_WIDGET(K.win)), NULL, on_clipboard,
                                  NULL);
}

static void on_next(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v, (void)data;
    next_step();
}

static gboolean on_next_key(GtkWidget *w, GVariant *args, gpointer data) {
    (void)w, (void)args, (void)data;
    next_step();
    return TRUE;
}

static GtkWidget *keys_page(void) {
    static const ogui_column cols[] = {{"Name", 160, OGUI_COL_TEXT, 0},
                                       {"Application URI", 0, OGUI_COL_MONO, 1}};
    GtkWidget *page = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    K.entry = gtk_entry_new();
    gtk_box_append(GTK_BOX(page), K.entry);
    K.table = ogui_table_new(cols, G_N_ELEMENTS(cols));
    const char *const texts[] = {"PLC 1", "urn:plant1:line1:plc1"};
    OguiRow *row = ogui_row_new("plc1", texts, G_N_ELEMENTS(texts));
    g_list_store_append(ogui_table_store(K.table), row);
    g_object_unref(row);
    gtk_widget_set_vexpand(K.table, TRUE);
    gtk_box_append(GTK_BOX(page), K.table);
    return page;
}

static void on_activate_keys(GtkApplication *app, gpointer data) {
    (void)data;
    K.app = app;
    OguiShell *s = ogui_shell_new(app, PRODUCT);
    K.win = ogui_shell_window(s);
    K.search = GTK_WIDGET(ogui_shell_search(s, "Find thing"));
    ogui_shell_add_tab(s, NULL, "Things", keys_page(), FALSE);
    GtkWidget *props = ogui_props_new();
    ogui_props_group(props, "Application");
    K.value = ogui_props_row(props, "Application URI", "urn:plant1:line1:plc1", OGUI_PROP_MONO);
    ogui_shell_set_properties(s, ogui_panel_new("Properties", props));

    /* the program's own actions, all on: none may take a key from a text field */
    GSimpleAction *copy = g_simple_action_new("copy", NULL);
    g_signal_connect(copy, "activate", G_CALLBACK(on_copy), NULL);
    g_action_map_add_action(G_ACTION_MAP(K.win), G_ACTION(copy));
    g_object_unref(copy);
    add_counter(G_ACTION_MAP(K.win), "refresh", &K.refreshes);
    add_counter(G_ACTION_MAP(app), "quit", &K.quits);
    GSimpleAction *next = g_simple_action_new("next", NULL);
    g_signal_connect(next, "activate", G_CALLBACK(on_next), NULL);
    g_action_map_add_action(G_ACTION_MAP(K.win), G_ACTION(next));
    g_object_unref(next);
    const char *const f12[] = {"F12", NULL};
    gtk_application_set_accels_for_action(app, "win.next", f12);

    gtk_window_present(K.win);
    K.step = 1;
    prepare();
}

int main(int argc, char **argv) {
    gboolean keys = argc > 1 && strcmp(argv[1], "--keys") == 0;
    GtkApplication *app = gtk_application_new("org.opengds.ui.ShellTest", G_APPLICATION_NON_UNIQUE);
    g_signal_connect(app, "activate", G_CALLBACK(keys ? on_activate_keys : on_activate), NULL);
    int rc = g_application_run(G_APPLICATION(app), 1, argv);
    g_object_unref(app);
    if(keys && !K.done) {
        printf("the keys of step %d did not arrive\n", K.step);
        rc = 1;
    }
    int failed = CHECK_DONE();
    return failed ? failed : rc;
}
