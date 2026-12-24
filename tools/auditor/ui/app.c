/* OpenGDS Auditor desktop UI - gdsaudit-gui (Auditor plan ui/app.c).
 *
 *   gdsaudit-gui [PLAN.toml]   the desktop app, with a plan file opened
 *   gdsaudit-gui --smoke       build the window, open every tab and dialog,
 *                              check them and quit (tests)
 *   gdsaudit-gui --clicks DIR  use the window as a person would, check it and
 *                              quit (CTest gui_clicks, ui/clicks.c)
 *   gdsaudit-gui --screenshot DIR [--plan PLAN.toml] [--run RUNDIR]
 *                [--compare OLDER NEWER] [--select TEST-ID]
 *                              write target.png, tests.png, run.png,
 *                              results.png, compare.png, allow.png and
 *                              prompt.png into DIR and quit; the run and
 *                              comparison are real run folders, so the
 *                              pictures show what the engine reported
 *   gdsaudit-gui --help | --version
 *                              the options, or "gdsaudit-gui <version>";
 *                              neither needs a display
 * A value may also be written --name=VALUE.
 *
 * The engine is the gdsaudit binary next to this one ($GDSAUDIT_ENGINE
 * overrides it). The window is the frontends' shell (src/ui).
 * SPDX-License-Identifier: MPL-2.0 */
#include <string.h>

#include "aud.h"
#include "clicks.h"
#include "win_main.h"

#include "common/no_prompt.h"
#include "common/banned.h"

static struct {
    gboolean smoke;
    const char *shotDir, *clicks, *plan, *run, *cmpA, *cmpB, *select;
    int result;
    int step, tries;
    gboolean noPicture;
    GtkWindow *win;
} opt = {.result = 1};

static void ignore_answer(ga_answer ans, const char *note, gpointer user) {
    (void)ans;
    (void)note;
    (void)user; /* never pressed here */
}

static void ignore_allow(gboolean allowed, gpointer user) {
    (void)allowed;
    (void)user;
}

static gboolean has_toplevel(const char *title) {
    GListModel *tops = gtk_window_get_toplevels();
    gboolean found = FALSE;
    for(guint i = 0; i < g_list_model_get_n_items(tops) && !found; i++) {
        GtkWindow *t = g_list_model_get_item(tops, i);
        found = g_strcmp0(gtk_window_get_title(t), title) == 0;
        g_object_unref(t);
    }
    return found;
}

static void close_others(GtkWindow *main) {
    GListModel *tops = gtk_window_get_toplevels();
    GPtrArray *close = g_ptr_array_new();
    for(guint i = 0; i < g_list_model_get_n_items(tops); i++) {
        GtkWindow *t = g_list_model_get_item(tops, i);
        if(t != main)
            g_ptr_array_add(close, t);
        g_object_unref(t);
    }
    for(guint i = 0; i < close->len; i++)
        gtk_window_destroy(g_ptr_array_index(close, i));
    g_ptr_array_unref(close);
}

/* Every tab, then the operator step and the allow-changes dialog over
 * the window: all are built and have their titles. */
static gboolean smoke_check(gpointer data) {
    GtkWindow *win = data;
    gboolean ok = win_main_check(win);
    (void)dlg_prompt_present(win, 1, "SRV-X-01", "smoke", "Press the reset button", ignore_answer,
                             NULL);
    dlg_allow_changes_run(win, "PLC 7", "opc.tcp://plc7:4840", "9E4107B8", FALSE, ignore_allow,
                          NULL);
    gboolean prompt = has_toplevel("Operator step"), allow = has_toplevel("Allow changes?");
    gboolean title = g_str_has_suffix(gtk_window_get_title(win), "OpenGDS Auditor");
    GListModel *tops = gtk_window_get_toplevels();
    for(guint i = 0; i < g_list_model_get_n_items(tops); i++) {
        GtkWindow *t = g_list_model_get_item(tops, i);
        if(t != win)
            ok = win_main_check_letters(win, GTK_WIDGET(t)) && ok;
        g_object_unref(t);
    }
    if(!ok || !prompt || !allow || !title)
        g_printerr("smoke: window %d, operator step %d, allow changes %d, title %d\n", ok, prompt,
                   allow, title);
    close_others(win);
    opt.result = ok && prompt && allow && title ? 0 : 1;
    gtk_window_destroy(win);
    return G_SOURCE_REMOVE;
}

/* ---- screenshots ---- */

/* FALSE: the window waits for its next frame and has nothing to show yet.
 * The caller tries again at its next step. */
static gboolean snap(GtkWidget *w, const char *name) {
    int W = gtk_widget_get_width(w), H = gtk_widget_get_height(w);
    if(W <= 0 || H <= 0)
        return FALSE;
    GdkPaintable *p = gtk_widget_paintable_new(w);
    GtkSnapshot *s = gtk_snapshot_new();
    gdk_paintable_snapshot(p, s, W, H);
    GskRenderNode *node = gtk_snapshot_free_to_node(s);
    GskRenderer *r = gtk_native_get_renderer(gtk_widget_get_native(w));
    gboolean drawn = node && r;
    if(drawn) {
        graphene_rect_t rect = GRAPHENE_RECT_INIT(0, 0, (float)W, (float)H);
        GdkTexture *t = gsk_renderer_render_texture(r, node, &rect);
        char *path = g_build_filename(opt.shotDir, name, NULL);
        if(gdk_texture_save_to_png(t, path))
            g_print("wrote %s\n", path);
        else
            g_printerr("gdsaudit-gui: cannot write %s\n", path);
        g_free(path);
        g_object_unref(t);
    }
    if(node)
        gsk_render_node_unref(node);
    g_object_unref(p);
    return drawn;
}

/* The picture of what the last step opened. FALSE: w is not there or not
 * drawn yet, and this step comes again. */
static gboolean shot(GtkWindow *w, const char *name) {
    if(w && snap(GTK_WIDGET(w), name)) {
        opt.tries = 0;
        return TRUE;
    }
    if(++opt.tries <= 60) {
        opt.step--;
        return FALSE;
    }
    g_printerr("gdsaudit-gui: no picture %s: the window is not drawn\n", name);
    opt.tries = 0;
    opt.noPicture = TRUE;
    return TRUE;
}

static GtkWindow *top_dialog(GtkWindow *main) {
    GListModel *l = gtk_window_get_toplevels();
    GtkWindow *found = NULL;
    for(guint i = 0; i < g_list_model_get_n_items(l) && !found; i++) {
        GtkWindow *t = g_list_model_get_item(l, i);
        if(t != main && gtk_widget_get_visible(GTK_WIDGET(t)))
            found = t;
        g_object_unref(t);
    }
    return found;
}

static gboolean shot_step(gpointer data) {
    (void)data;
    GtkWindow *w = opt.win;
    GError *e = NULL;
    switch(opt.step++) {
    case 0: win_main_show_tab(w, 0); return G_SOURCE_CONTINUE;
    case 1:
        if(shot(w, "target.png"))
            win_main_show_tab(w, 1);
        return G_SOURCE_CONTINUE;
    case 2:
        if(!shot(w, "tests.png"))
            return G_SOURCE_CONTINUE;
        dlg_allow_changes_run(w, "PLC 7", "opc.tcp://plc7.bench:4840",
                              "9E4107B8532CD06F11A4C2D3E4F5061728394A5B", FALSE, ignore_allow,
                              NULL);
        return G_SOURCE_CONTINUE;
    case 3:
        if(!shot(top_dialog(w), "allow.png"))
            return G_SOURCE_CONTINUE;
        close_others(w);
        if(opt.run && !win_main_show_run(w, opt.run, &e)) {
            g_printerr("gdsaudit-gui: %s: %s\n", opt.run, e ? e->message : "");
            g_clear_error(&e);
        }
        return G_SOURCE_CONTINUE;
    case 4: /* the stored run is replayed from the main loop */
        win_main_show_tab(w, 2);
        return G_SOURCE_CONTINUE;
    case 5:
        if(!shot(w, "run.png"))
            return G_SOURCE_CONTINUE;
        (void)dlg_prompt_present(w, 1, "SRV-PER-01", "Applied changes survive a restart",
                                 "Restart the device: switch its power off and on. The test goes "
                                 "on when the device answers again.",
                                 ignore_answer, NULL);
        return G_SOURCE_CONTINUE;
    case 6:
        if(!shot(top_dialog(w), "prompt.png"))
            return G_SOURCE_CONTINUE;
        close_others(w);
        win_main_show_tab(w, 3);
        if(opt.select)
            win_main_select_test(w, opt.select);
        return G_SOURCE_CONTINUE;
    case 7:
        if(!shot(w, "results.png"))
            return G_SOURCE_CONTINUE;
        if(opt.cmpA && opt.cmpB && !win_main_compare(w, opt.cmpA, opt.cmpB, &e)) {
            g_printerr("gdsaudit-gui: compare: %s\n", e ? e->message : "");
            g_clear_error(&e);
        } else if(!opt.cmpA) {
            win_main_show_tab(w, 4);
        }
        return G_SOURCE_CONTINUE;
    case 8:
        if(!shot(w, "compare.png"))
            return G_SOURCE_CONTINUE;
        opt.result = opt.noPicture ? 1 : 0;
        gtk_window_destroy(w);
        return G_SOURCE_REMOVE;
    default: return G_SOURCE_REMOVE;
    }
}

static void on_startup(GtkApplication *app, gpointer data) {
    (void)app;
    (void)data;
    ogui_style_init();
}

static void on_activate(GtkApplication *app, gpointer data) {
    (void)data;
    GtkWindow *win = win_main_new(app);
    opt.win = win;
    if(opt.plan) {
        GError *e = NULL;
        if(!win_main_open_plan(win, opt.plan, &e))
            g_printerr("gdsaudit-gui: %s: %s\n", opt.plan, e ? e->message : "");
        g_clear_error(&e);
    }
    gtk_window_present(win);
    if(opt.smoke)
        g_timeout_add(500, smoke_check, win);
    else if(opt.clicks)
        clicks_start(win, opt.clicks, &opt.result);
    else if(opt.shotDir)
        g_timeout_add(700, shot_step, NULL);
}

/* ---- command line ---- */

/* Is argv[*i] the option `name` with its value, written "--name VALUE" or
 * "--name=VALUE" (as --help shows it)? If so, *value is the value. */
static gboolean option_value(int argc, char **argv, int *i, const char *name, const char **value) {
    const char *a = argv[*i];
    size_t n = strlen(name);
    if(strncmp(a, name, n) != 0)
        return FALSE;
    if(a[n] == '=')
        *value = a + n + 1;
    else if(a[n] == '\0' && *i + 1 < argc)
        *value = argv[++*i];
    else
        return FALSE;
    return TRUE;
}

/* --compare takes two values: the first may be in the same argument */
static const char compareEq[] = "--compare=";

/* The program's options, for GApplication's --help. main() takes them out
 * of the command line before GApplication reads it, so GApplication itself
 * finds only --version and what main() left: an option with a value too
 * many or too few. */
static const GOptionEntry options[] = {
    {"plan", 0, 0, G_OPTION_ARG_FILENAME, NULL,
     "Open this plan file, as PLAN.toml alone does", "PLAN.toml"},
    {"smoke", 0, 0, G_OPTION_ARG_NONE, NULL, "Open every tab and dialog, check them, quit", NULL},
    {"clicks", 0, 0, G_OPTION_ARG_FILENAME, NULL, "Test the window with its test's files, quit",
     "DIR"},
    {"screenshot", 0, 0, G_OPTION_ARG_FILENAME, NULL,
     "Write a picture of every tab and dialog, quit", "DIR"},
    {"run", 0, 0, G_OPTION_ARG_FILENAME, NULL, "With --screenshot: the run folder to show", "RUNDIR"},
    {"compare", 0, 0, G_OPTION_ARG_FILENAME, NULL,
     "With --screenshot: the two run folders to compare", "OLDER NEWER"},
    {"select", 0, 0, G_OPTION_ARG_STRING, NULL, "With --screenshot: the test to select", "TEST-ID"},
    {"version", 0, 0, G_OPTION_ARG_NONE, NULL, "Print the program's name and version, exit", NULL},
    G_OPTION_ENTRY_NULL,
};

/* Before the display is opened: 0 or more ends the program with that status. */
static int on_local_options(GApplication *app, GVariantDict *found, gpointer data) {
    (void)app;
    (void)data;
    if(g_variant_dict_contains(found, "version")) {
        g_print("gdsaudit-gui %s\n", OPENGDS_VERSION); /* the project's, from CMake */
        opt.result = 0; /* also beside --smoke, --clicks or --screenshot */
        return 0;
    }
    for(const GOptionEntry *e = options; e->long_name; e++)
        if(g_variant_dict_contains(found, e->long_name)) {
            g_printerr("gdsaudit-gui: --%s: wrong number of values (see --help)\n", e->long_name);
            return 1;
        }
    return -1;
}

int main(int argc, char **argv) {
    gds_no_prompt();
    int keep = 1;
    for(int i = 1; i < argc; i++) {
        const char *a = argv[i];
        const char *v = NULL;
        if(!strcmp(a, "--smoke"))
            opt.smoke = TRUE;
        else if(option_value(argc, argv, &i, "--clicks", &v))
            opt.clicks = v;
        else if(option_value(argc, argv, &i, "--screenshot", &v))
            opt.shotDir = v;
        else if(option_value(argc, argv, &i, "--plan", &v))
            opt.plan = v;
        else if(option_value(argc, argv, &i, "--run", &v))
            opt.run = v;
        else if(option_value(argc, argv, &i, "--select", &v))
            opt.select = v;
        else if(!strcmp(a, "--compare") && i + 2 < argc) {
            opt.cmpA = argv[++i];
            opt.cmpB = argv[++i];
        } else if(!strncmp(a, compareEq, sizeof(compareEq) - 1) && i + 1 < argc) {
            opt.cmpA = a + sizeof(compareEq) - 1;
            opt.cmpB = argv[++i];
        } else if(a[0] != '-' && !opt.plan)
            opt.plan = a;
        else
            argv[keep++] = argv[i];
    }
    argc = keep;
    GtkApplication *app = gtk_application_new("org.opengds.Auditor", G_APPLICATION_NON_UNIQUE);
    g_application_add_main_option_entries(G_APPLICATION(app), options);
    g_application_set_option_context_parameter_string(G_APPLICATION(app), "[PLAN.toml]");
    g_signal_connect(app, "handle-local-options", G_CALLBACK(on_local_options), NULL);
    g_signal_connect(app, "startup", G_CALLBACK(on_startup), NULL);
    g_signal_connect(app, "activate", G_CALLBACK(on_activate), NULL);
    int rc = g_application_run(G_APPLICATION(app), argc, argv);
    g_object_unref(app);
    if(opt.smoke || opt.clicks || opt.shotDir)
        return rc != 0 ? rc : opt.result;
    return rc;
}
