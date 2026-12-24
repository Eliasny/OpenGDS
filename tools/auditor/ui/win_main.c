/* OpenGDS Auditor desktop UI - the main window (aud.h): the shell, menus
 * and toolbar, the tree and properties panels, the run log, the status bar,
 * and running the headless engine.
 *
 * The window holds no test logic: it builds the headless command line from
 * the plan (avm/avm_plan.c), runs it (avm/avm_run.c) and shows the events.
 * SPDX-License-Identifier: MPL-2.0 */
#include "win_main.h"

#include <string.h>

#include "aud.h"

#include "common/banned.h"

/* ---- shared look ---- */

static const char *const verdictIcons[GA_VERDICT_COUNT] = {"circle-check", "circle-x",
                                                           "triangle-alert", "ban",
                                                           "circle-minus"};
static const char *const verdictTexts[GA_VERDICT_COUNT] = {"Pass", "Fail", "Warning",
                                                           "Not supported", "Not tested"};

const char *aud_verdict_icon(int v) {
    if(v == -1)
        return "loader";
    if(v >= 0 && v < GA_VERDICT_COUNT)
        return verdictIcons[v];
    return "circle-dashed";
}

const char *aud_verdict_text(int v) {
    if(v == -1)
        return "Running";
    if(v >= 0 && v < GA_VERDICT_COUNT)
        return verdictTexts[v];
    return "Waiting";
}

const char *aud_verdict_class(int v) {
    switch(v) {
    case GA_FAIL: return "aud-fail";
    case GA_WARN: return "aud-warn";
    case -1: return "aud-running";
    case GA_NOT_SUPPORTED:
    case GA_NOT_TESTED:
    case -2: return "aud-dim";
    default: return NULL;
    }
}

char *aud_local_time(const char *iso) {
    GDateTime *t = iso && *iso ? g_date_time_new_from_iso8601(iso, NULL) : NULL;
    if(!t)
        return g_strdup(iso && *iso ? iso : "unknown time");
    GDateTime *l = g_date_time_to_local(t);
    char *s = g_date_time_format(l, "%d.%m.%Y %H:%M");
    g_date_time_unref(l);
    g_date_time_unref(t);
    return s;
}

char *aud_count_text(size_t n, const char *one, const char *many) {
    return g_strdup_printf("%zu %s", n, n == 1 ? one : many);
}

static void load_css(void) {
    static gboolean done;
    if(done)
        return;
    done = TRUE;
    GtkCssProvider *css = gtk_css_provider_new();
    /* only the palette of ogui_style.h; colour for abnormal states only */
    gtk_css_provider_load_from_string(
        css, ".ogui .aud-fail { color: " OGUI_COLOR_FAIL "; }\n"
             ".ogui .aud-warn { color: " OGUI_COLOR_WARNING "; }\n"
             ".ogui .aud-running { color: " OGUI_COLOR_RUNNING "; }\n"
             ".ogui .aud-dim { color: " OGUI_COLOR_TEXT_DIM "; }\n"
             ".ogui .aud-page { background: #f4f5f6; }\n"
             ".ogui .aud-question { font-size: 14.5px; font-weight: 600; padding: 12px 16px 6px; }\n"
             ".ogui .aud-cards { padding: 4px 16px 12px; }\n"
             ".ogui .aud-card { background: #ffffff; border: 1px solid " OGUI_COLOR_BORDER
             "; padding: 10px 14px; }\n"
             ".ogui .aud-card.aud-card-on { border: 2px solid " OGUI_COLOR_TEXT
             "; padding: 9px 13px; }\n"
             ".ogui .aud-card-title { font-weight: 600; }\n"
             ".ogui .aud-headline { background: #ffffff; padding: 10px 16px; "
             "border-bottom: 1px solid " OGUI_COLOR_BORDER "; }\n"
             ".ogui .aud-headline-title { font-size: 14.5px; font-weight: 600; }\n"
             ".ogui .aud-filter { padding: 6px 12px; border-bottom: 1px solid " OGUI_COLOR_BORDER
             "; }\n"
             ".ogui .aud-progress-row { padding: 8px 16px; }\n"
             ".ogui .aud-progress-row label.aud-group { font-size: 14.5px; font-weight: 600; }\n"
             ".ogui progressbar.aud-progress > trough { min-height: 12px; background: #e6e8ea; "
             "border: 1px solid " OGUI_COLOR_BORDER "; border-radius: 0; }\n"
             ".ogui progressbar.aud-progress > trough > progress { min-height: 12px; "
             "background: " OGUI_COLOR_ACCENT "; border-radius: 0; }\n"
             ".ogui .aud-note { padding: 6px 16px; color: " OGUI_COLOR_TEXT_DIM "; }\n"
             ".ogui .aud-form { padding: 8px 16px; }\n"
             ".ogui .aud-prompt-title { font-size: 14.5px; font-weight: 600; }\n");
    gtk_style_context_add_provider_for_display(gdk_display_get_default(), GTK_STYLE_PROVIDER(css),
                                               GTK_STYLE_PROVIDER_PRIORITY_APPLICATION + 1);
    g_object_unref(css);
}

/* verdict column: icon and word */
typedef struct {
    guint text;
} vcol;

static void vcol_update(GtkWidget *box, OguiRow *r, const vcol *c) {
    GtkWidget *img = gtk_widget_get_first_child(box);
    GtkWidget *lab = gtk_widget_get_next_sibling(img);
    const char *t = ogui_row_get_text(r, c->text);
    gboolean empty = !t || !*t || ogui_row_get_group(r);
    gtk_widget_set_visible(img, !empty);
    gtk_widget_set_visible(lab, !empty);
    if(empty)
        return;
    int v = (int)g_ascii_strtoll(t, NULL, 10);
    char *icon = g_strdup_printf("ogui-%s", aud_verdict_icon(v));
    gtk_image_set_from_icon_name(GTK_IMAGE(img), icon);
    g_free(icon);
    gtk_label_set_text(GTK_LABEL(lab), aud_verdict_text(v));
    static const char *const all[] = {"aud-fail", "aud-warn", "aud-running", "aud-dim"};
    for(size_t i = 0; i < G_N_ELEMENTS(all); i++)
        gtk_widget_remove_css_class(lab, all[i]);
    const char *cls = aud_verdict_class(v);
    if(cls)
        gtk_widget_add_css_class(lab, cls);
}

static void vcol_changed(OguiRow *r, gpointer box) {
    vcol_update(box, r, g_object_get_data(G_OBJECT(box), "vcol"));
}

static void vcol_setup(GtkSignalListItemFactory *f, GObject *o, gpointer data) {
    (void)f;
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    GtkWidget *img = gtk_image_new();
    gtk_image_set_pixel_size(GTK_IMAGE(img), 15);
    GtkWidget *lab = gtk_label_new(NULL);
    gtk_label_set_xalign(GTK_LABEL(lab), 0);
    gtk_box_append(GTK_BOX(box), img);
    gtk_box_append(GTK_BOX(box), lab);
    g_object_set_data(G_OBJECT(box), "vcol", data);
    gtk_list_item_set_child(GTK_LIST_ITEM(o), box);
}

static void vcol_bind(GtkSignalListItemFactory *f, GObject *o, gpointer data) {
    (void)f;
    GtkWidget *box = gtk_list_item_get_child(GTK_LIST_ITEM(o));
    OguiRow *r = gtk_list_item_get_item(GTK_LIST_ITEM(o));
    vcol_update(box, r, data);
    gulong h = g_signal_connect(r, "changed", G_CALLBACK(vcol_changed), box);
    g_object_set_data(G_OBJECT(o), "aud-handler", GSIZE_TO_POINTER(h));
}

static void unbind_changed(GtkSignalListItemFactory *f, GObject *o, gpointer data) {
    (void)f;
    (void)data;
    OguiRow *r = gtk_list_item_get_item(GTK_LIST_ITEM(o));
    gulong h = GPOINTER_TO_SIZE(g_object_get_data(G_OBJECT(o), "aud-handler"));
    if(r && h)
        g_signal_handler_disconnect(r, h);
    g_object_set_data(G_OBJECT(o), "aud-handler", NULL);
}

void aud_table_add_verdict_column(GtkWidget *table, const char *title, guint text, int width,
                                  guint position) {
    vcol *c = g_new0(vcol, 1);
    c->text = text;
    GtkListItemFactory *f = gtk_signal_list_item_factory_new();
    g_signal_connect(f, "setup", G_CALLBACK(vcol_setup), c);
    g_signal_connect(f, "bind", G_CALLBACK(vcol_bind), c);
    g_signal_connect(f, "unbind", G_CALLBACK(unbind_changed), c);
    g_object_set_data_full(G_OBJECT(f), "vcol", c, g_free);
    GtkColumnViewColumn *col = gtk_column_view_column_new(title, f);
    gtk_column_view_column_set_fixed_width(col, width);
    gtk_column_view_insert_column(ogui_table_view(table), position, col);
    g_object_unref(col);
}

/* check box column */
typedef struct {
    guint text;
    AudToggleFunc f;
    gpointer data;
} ccol;

static void ccol_changed(OguiRow *r, gpointer cb) {
    const ccol *c = g_object_get_data(G_OBJECT(cb), "ccol");
    g_object_set_data(G_OBJECT(cb), "aud-quiet", GINT_TO_POINTER(1));
    gtk_check_button_set_active(cb, !g_strcmp0(ogui_row_get_text(r, c->text), "1"));
    gtk_widget_set_visible(cb, !ogui_row_get_group(r));
    g_object_set_data(G_OBJECT(cb), "aud-quiet", NULL);
}

static void ccol_toggled(GtkCheckButton *cb, gpointer data) {
    const ccol *c = data;
    if(g_object_get_data(G_OBJECT(cb), "aud-quiet"))
        return;
    OguiRow *r = g_object_get_data(G_OBJECT(cb), "aud-row");
    if(r)
        c->f(r, gtk_check_button_get_active(cb), c->data);
}

static void ccol_setup(GtkSignalListItemFactory *f, GObject *o, gpointer data) {
    (void)f;
    GtkWidget *cb = gtk_check_button_new();
    g_object_set_data(G_OBJECT(cb), "ccol", data);
    g_signal_connect(cb, "toggled", G_CALLBACK(ccol_toggled), data);
    gtk_list_item_set_child(GTK_LIST_ITEM(o), cb);
}

static void ccol_bind(GtkSignalListItemFactory *f, GObject *o, gpointer data) {
    (void)f;
    (void)data;
    GtkWidget *cb = gtk_list_item_get_child(GTK_LIST_ITEM(o));
    OguiRow *r = gtk_list_item_get_item(GTK_LIST_ITEM(o));
    g_object_set_data(G_OBJECT(cb), "aud-row", r);
    ccol_changed(r, cb);
    gulong h = g_signal_connect(r, "changed", G_CALLBACK(ccol_changed), cb);
    g_object_set_data(G_OBJECT(o), "aud-handler", GSIZE_TO_POINTER(h));
}

void aud_table_add_check_column(GtkWidget *table, guint text, AudToggleFunc f, gpointer data) {
    ccol *c = g_new0(ccol, 1);
    c->text = text;
    c->f = f;
    c->data = data;
    GtkListItemFactory *fac = gtk_signal_list_item_factory_new();
    g_signal_connect(fac, "setup", G_CALLBACK(ccol_setup), c);
    g_signal_connect(fac, "bind", G_CALLBACK(ccol_bind), c);
    g_signal_connect(fac, "unbind", G_CALLBACK(unbind_changed), c);
    g_object_set_data_full(G_OBJECT(fac), "ccol", c, g_free);
    GtkColumnViewColumn *col = gtk_column_view_column_new("", fac);
    gtk_column_view_column_set_fixed_width(col, 40);
    gtk_column_view_insert_column(ogui_table_view(table), 0, col);
    g_object_unref(col);
}

static void card_toggled(GtkCheckButton *b, gpointer card) {
    if(gtk_check_button_get_active(b))
        gtk_widget_add_css_class(card, "aud-card-on");
    else
        gtk_widget_remove_css_class(card, "aud-card-on");
}

static void card_clicked(GtkGestureClick *g, int n, double x, double y, gpointer radio) {
    (void)g;
    (void)n;
    (void)x;
    (void)y;
    if(gtk_widget_is_sensitive(radio))
        gtk_check_button_set_active(radio, TRUE);
}

GtkWidget *aud_card_new(GtkCheckButton *group, const char *title, const char *line,
                        GtkCheckButton **radio) {
    GtkWidget *card = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
    gtk_widget_add_css_class(card, "aud-card");
    gtk_widget_set_hexpand(card, TRUE);
    GtkWidget *rb = gtk_check_button_new();
    if(group)
        gtk_check_button_set_group(GTK_CHECK_BUTTON(rb), group);
    gtk_widget_set_valign(rb, GTK_ALIGN_START);
    gtk_accessible_update_property(GTK_ACCESSIBLE(rb), GTK_ACCESSIBLE_PROPERTY_LABEL, title, -1);
    GtkWidget *text = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
    GtkWidget *t = gtk_label_new(title);
    gtk_label_set_xalign(GTK_LABEL(t), 0);
    gtk_widget_add_css_class(t, "aud-card-title");
    GtkWidget *l = gtk_label_new(line);
    gtk_label_set_xalign(GTK_LABEL(l), 0);
    gtk_label_set_ellipsize(GTK_LABEL(l), PANGO_ELLIPSIZE_END);
    gtk_widget_set_tooltip_text(l, line);
    gtk_widget_add_css_class(l, "aud-dim");
    gtk_box_append(GTK_BOX(text), t);
    gtk_box_append(GTK_BOX(text), l);
    gtk_box_append(GTK_BOX(card), rb);
    gtk_box_append(GTK_BOX(card), text);
    /* a click anywhere on the card picks it */
    GtkGesture *click = gtk_gesture_click_new();
    g_signal_connect(click, "released", G_CALLBACK(card_clicked), rb);
    gtk_widget_add_controller(card, GTK_EVENT_CONTROLLER(click));
    g_signal_connect(rb, "toggled", G_CALLBACK(card_toggled), card);
    *radio = GTK_CHECK_BUTTON(rb);
    return card;
}

/* ---- log ---- */

enum { L_TIME = 0, L_TEST, L_WHAT, L_DETAIL, L_N };

void aud_log(Aud *a, const char *test, const char *what, const char *detail) {
    char *time = NULL;
    if(!a->replaying) { /* when the window received it; a stored run has no times */
        GDateTime *now = g_date_time_new_now_local();
        time = g_date_time_format(now, "%H:%M:%S");
        g_date_time_unref(now);
    }
    const char *texts[L_N] = {time, test, what, detail};
    char id[24];
    GListStore *st = ogui_table_store(a->log);
    g_snprintf(id, sizeof(id), "%u", g_list_model_get_n_items(G_LIST_MODEL(st)));
    OguiRow *r = ogui_row_new(id, texts, L_N);
    /* newest first, as the frontends' event lists, and kept in view */
    g_list_store_insert(st, 0, r);
    g_object_unref(r);
    gtk_column_view_scroll_to(ogui_table_view(a->log), 0, NULL, GTK_LIST_SCROLL_NONE, NULL);
    g_free(time);
}

void aud_log_clear(Aud *a) {
    g_list_store_remove_all(ogui_table_store(a->log));
}

/* ---- window state ---- */

Aud *aud_from_window(GtkWindow *win) {
    return win ? g_object_get_data(G_OBJECT(win), "gdsaudit-aud") : NULL;
}

void aud_status(Aud *a, const char *text) {
    gtk_label_set_text(a->stState, text ? text : "");
    gtk_widget_set_visible(gtk_widget_get_parent(GTK_WIDGET(a->stState)), text && *text);
}

gboolean aud_running(const Aud *a) {
    return a->run && avm_run_is_running(a->run) && !a->replaying;
}

const char *aud_own_name(const Aud *a) {
    if(a->targetName)
        return a->targetName;
    return a->plan.name && *a->plan.name ? a->plan.name : NULL;
}

char *aud_plan_file_name(const Aud *a) {
    const char *name = aud_own_name(a);
    return g_strdup_printf("%s.toml", name ? name : "plan");
}

const char *aud_target_name(const Aud *a) {
    if(aud_own_name(a))
        return aud_own_name(a);
    if(a->plan.profile == AVM_PROFILE_CLIENT)
        return "the client";
    return a->plan.url && *a->plan.url ? a->plan.url : "the target";
}

void aud_props_show(Aud *a, const char *title, GtkWidget *content) {
    ogui_panel_set_title(a->propsPanel, title);
    GtkWidget *c;
    while((c = gtk_widget_get_first_child(a->propsBox)))
        gtk_box_remove(GTK_BOX(a->propsBox), c);
    if(content) {
        gtk_widget_set_vexpand(content, TRUE);
        gtk_box_append(GTK_BOX(a->propsBox), content);
    }
}

static void set_action(Aud *a, const char *name, gboolean on) {
    GAction *act = g_action_map_lookup_action(G_ACTION_MAP(a->win), name);
    if(act)
        g_simple_action_set_enabled(G_SIMPLE_ACTION(act), on);
}

static void update_title(Aud *a) {
    char *base = a->planFile ? g_path_get_basename(a->planFile) : NULL;
    ogui_shell_set_context(a->shell, base ? base : "New test");
    g_free(base);
}

static void sync_actions(Aud *a) {
    gboolean running = aud_running(a);
    gboolean shown = a->run && !avm_run_is_running(a->run);
    set_action(a, "start", !running && a->tests && page_tests_chosen_count(a) > 0);
    set_action(a, "pause", running);
    set_action(a, "stop", running && !a->aborting);
    set_action(a, "open-plan", !running);
    set_action(a, "save-plan", !running);
    set_action(a, "save-plan-as", !running);
    set_action(a, "open-results", !running);
    set_action(a, "find-endpoints", !running && a->plan.profile != AVM_PROFILE_CLIENT);
    set_action(a, "save-target", !running);
    set_action(a, "export", shown);
    set_action(a, "open-report", shown);
    set_action(a, "copy-bug", shown && a->tab == AUD_TAB_RESULTS);
    set_action(a, "next-tests", !running);
}

static void build_tools(Aud *a);

static void update_endpoint_status(Aud *a) {
    const char *t = a->plan.profile == AVM_PROFILE_CLIENT ? NULL : a->plan.url;
    char *s = a->plan.profile == AVM_PROFILE_CLIENT
                  ? g_strdup_printf("Fake GDS on port %u", a->plan.listenPort)
                  : g_strdup(t && *t ? t : "No address");
    gtk_label_set_text(a->stEndpoint, s);
    g_free(s);
}

static void set_label(GtkLabel *l, char *owned) {
    gtk_label_set_text(l, owned ? owned : "");
    gtk_widget_set_visible(gtk_widget_get_parent(GTK_WIDGET(l)), owned && *owned);
    g_free(owned);
}

void aud_set_counts(Aud *a, char *tests, char *pass, char *fail, char *warn, char *other) {
    set_label(a->stTests, tests);
    set_label(a->stPass, pass);
    set_label(a->stFail, fail);
    set_label(a->stWarn, warn);
    set_label(a->stOther, other);
    set_label(a->stElapsed, NULL);
}

static void update_elapsed(Aud *a) {
    gint64 us = a->runElapsed;
    if(aud_running(a))
        us = g_get_monotonic_time() - a->runStarted;
    if(!a->run || a->replaying || us <= 0) {
        set_label(a->stElapsed, NULL);
        return;
    }
    gint64 s = us / G_USEC_PER_SEC;
    set_label(a->stElapsed, g_strdup_printf("Elapsed %02" G_GINT64_FORMAT ":%02" G_GINT64_FORMAT,
                                            s / 60, s % 60));
}

/* The counts at the right of the status bar: the run shown, or the plan. */
static void update_counts(Aud *a) {
    update_endpoint_status(a);
    if(a->tab == AUD_TAB_COMPARE) /* page_compare sets its own */
        return;
    if(!a->run) {
        guint n = a->tests ? page_tests_chosen_count(a) : 0;
        set_label(a->stTests, a->tests ? aud_count_text(n, "test in plan", "tests in plan")
                                       : NULL);
        set_label(a->stPass, NULL);
        set_label(a->stFail, NULL);
        set_label(a->stWarn, NULL);
        set_label(a->stOther, a->tab == AUD_TAB_TARGET ? g_strdup("No run yet") : NULL);
        update_elapsed(a);
        return;
    }
    const ga_results *r = avm_run_results(a->run);
    size_t done = 0;
    for(size_t i = 0; i < GA_VERDICT_COUNT; i++)
        done += r->counts[i];
    set_label(a->stTests, avm_run_is_running(a->run)
                              ? g_strdup_printf("%zu of %zu tests", done, r->planned)
                              : aud_count_text(done, "test", "tests"));
    set_label(a->stPass, g_strdup_printf("%zu pass", r->counts[GA_PASS]));
    set_label(a->stFail, r->counts[GA_FAIL] ? g_strdup_printf("%zu fail", r->counts[GA_FAIL])
                                            : NULL);
    set_label(a->stWarn, r->counts[GA_WARN]
                             ? aud_count_text(r->counts[GA_WARN], "warning", "warnings")
                             : NULL);
    size_t other = r->counts[GA_NOT_SUPPORTED] + r->counts[GA_NOT_TESTED];
    set_label(a->stOther, other ? g_strdup_printf("%zu not tested or supported", other) : NULL);
    update_elapsed(a);
}

static gboolean on_tick(gpointer data) {
    Aud *a = data;
    update_elapsed(a);
    return G_SOURCE_CONTINUE;
}

/* ---- tabs and panels ---- */

void aud_show_tab(Aud *a, AudTab tab) {
    gtk_notebook_set_current_page(ogui_shell_tabs(a->shell), (int)tab);
}

static void on_tab(GtkNotebook *nb, GtkWidget *page, guint n, gpointer data) {
    (void)page;
    Aud *a = data;
    /* the notebook switches pages while it is taken apart */
    if(n >= AUD_TAB_COUNT || (nb && gtk_widget_in_destruction(GTK_WIDGET(nb))) ||
       !gtk_widget_get_root(GTK_WIDGET(ogui_shell_tabs(a->shell))))
        return;
    if(a->tab == AUD_TAB_TARGET && n != AUD_TAB_TARGET)
        page_target_read(a);
    a->tab = (AudTab)n;
    GtkWidget *nav = n == AUD_TAB_TARGET ? a->navTargets
                     : n == AUD_TAB_COMPARE ? a->navRuns
                                            : a->navPlan;
    ogui_shell_set_navigation(a->shell, nav);
    build_tools(a);
    switch(a->tab) {
    case AUD_TAB_TARGET: page_target_selected(a); break;
    case AUD_TAB_TESTS: page_tests_selected(a); break;
    case AUD_TAB_RUN:
    case AUD_TAB_RESULTS: page_results_selected(a); break;
    case AUD_TAB_COMPARE: page_compare_selected(a); break;
    case AUD_TAB_COUNT: break;
    }
    sync_actions(a);
    update_counts(a);
}

static void load_tests(Aud *a) {
    g_clear_pointer(&a->tests, g_ptr_array_unref);
    g_clear_pointer(&a->testsError, g_free);
    GError *e = NULL;
    a->tests = avm_tests_list(a->engine, a->plan.profile, &e);
    if(!a->tests) {
        a->testsError = g_strdup_printf("The engine did not list its tests (%s): %s", a->engine,
                                        e ? e->message : "no output");
        g_clear_error(&e);
    }
}

void aud_refresh(Aud *a) {
    update_title(a);
    sync_actions(a);
    update_counts(a);
}

void aud_plan_changed(Aud *a) {
    if(!a->tests || a->testsProfile != (int)a->plan.profile) {
        load_tests(a);
        a->testsProfile = (int)a->plan.profile;
        page_tests_reload(a);
    } else {
        page_tests_sync(a);
    }
    aud_refresh(a);
}

/* ---- running ---- */

static void close_prompt(Aud *a) {
    if(a->promptDlg)
        gtk_window_destroy(a->promptDlg); /* the weak pointer clears it */
    a->promptSeq = 0;
}

static void on_prompt_answer(ga_answer ans, const char *note, gpointer user) {
    Aud *a = user;
    GError *e = NULL;
    size_t seq = a->promptSeq;
    a->promptSeq = 0;
    if(!avm_run_answer(a->run, seq, ans, note, &e)) {
        char *m = g_strdup_printf("The answer was not sent: %s", e->message);
        ogui_show_message(a->win, "The answer was not sent", m);
        g_free(m);
    }
    g_clear_error(&e);
}

static void show_prompt(Aud *a, const ga_event *ev) {
    close_prompt(a);
    const ga_results *res = avm_run_results(a->run);
    const ga_result *x = ev->n >= 1 && ev->n <= res->n ? &res->items[ev->n - 1] : NULL;
    a->promptSeq = ev->seq;
    aud_show_tab(a, AUD_TAB_RUN);
    a->promptDlg = dlg_prompt_present(a->win, ev->seq, x ? x->id : NULL, x ? x->title : NULL,
                                      ev->text, on_prompt_answer, a);
    g_object_add_weak_pointer(G_OBJECT(a->promptDlg), (gpointer *)&a->promptDlg);
}

static const char *test_of(Aud *a, size_t n) {
    const ga_results *res = avm_run_results(a->run);
    return n >= 1 && n <= res->n ? res->items[n - 1].id : NULL;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity): one case per event kind
static void on_run_event(AvmRun *run, const ga_event *ev, void *user) {
    (void)run;
    Aud *a = user;
    page_results_event(a, ev);
    char *t = NULL;
    switch(ev->kind) {
    case GA_EV_RUN_STARTED:
        t = g_strdup_printf("%s profile, %zu tests, %s", ev->profile ? ev->profile : "?",
                            ev->planned, ev->allowChanges ? "changes allowed" : "read only");
        aud_log(a, NULL, "Run started", t);
        break;
    case GA_EV_TEST_STARTED:
        aud_log(a, ev->id, "Test started", ev->title);
        break;
    case GA_EV_NOTE:
        aud_log(a, test_of(a, ev->n), "Note", ev->text);
        break;
    case GA_EV_VERDICT:
        aud_log(a, ev->id, ga_verdict_label(ev->verdict), ev->text);
        break;
    case GA_EV_PAUSED:
        aud_log(a, NULL, "Paused", "The run waits before its next test.");
        aud_status(a, "Paused");
        break;
    case GA_EV_RESUMED:
        aud_log(a, NULL, "Resumed", NULL);
        /* what this run may do, not what the form says by now */
        aud_status(a, avm_run_results(a->run)->allowChanges ? "Changes allowed" : "Read only");
        break;
    case GA_EV_PROMPT:
        aud_log(a, test_of(a, ev->n), "Operator step", ev->text);
        if(!a->replaying)
            show_prompt(a, ev);
        break;
    case GA_EV_PROMPT_ANSWERED:
        t = g_strdup_printf("%s%s%s", ga_answer_name(ev->answer), ev->text && *ev->text ? ": " : "",
                            ev->text ? ev->text : "");
        aud_log(a, test_of(a, ev->n), "Operator answered", t);
        if(ev->seq == a->promptSeq || !a->promptSeq)
            close_prompt(a);
        break;
    case GA_EV_RUN_FINISHED:
        aud_log(a, NULL, ev->aborted ? "Run stopped" : "Run finished", NULL);
        break;
    case GA_EV_CALL: /* what the engine sent and got back, nothing decoded */
        t = g_strdup_printf("%s%s%s%s%s, %.0f ms", ev->node ? ev->node : "",
                            ev->node ? ": " : "", ev->status, ev->result ? ", operation " : "",
                            ev->result ? ev->result : "", ev->ms);
        aud_log(a, test_of(a, ev->n), ev->service, t);
        break;
    }
    g_free(t);
    page_tests_update_tree(a);
    update_counts(a);
}

static void on_run_log(AvmRun *run, const char *line, void *user) {
    (void)run;
    Aud *a = user;
    /* the engine's own messages ("# restore: ..."); TAP result lines repeat
     * the verdicts already in the list */
    if(line[0] == '#' && line[1] == ' ')
        aud_log(a, NULL, "Engine", line + 2);
    else if(!g_str_has_prefix(line, "ok ") && !g_str_has_prefix(line, "not ok ") &&
            !g_str_has_prefix(line, "TAP ") && !g_str_has_prefix(line, "1..") &&
            !g_str_has_prefix(line, "  ") && strcmp(line, "---") != 0 && *line)
        aud_log(a, NULL, "Engine", line);
}

static void on_run_finished(AvmRun *run, int exitCode, const char *error, void *user) {
    (void)run;
    Aud *a = user;
    close_prompt(a);
    if(a->tick) {
        g_source_remove(a->tick);
        a->tick = 0;
    }
    if(!a->replaying)
        a->runElapsed = g_get_monotonic_time() - a->runStarted;
    a->aborting = FALSE;
    a->paused = FALSE;
    const ga_results *res = avm_run_results(a->run);
    if(!res->profile) {
        char *m = g_strdup_printf("The engine ended (exit %d) before the run began%s%s. The log "
                                  "at the bottom has its messages.",
                                  exitCode, error ? ": " : "", error ? error : "");
        aud_log(a, NULL, "Engine", m);
        ogui_show_message(a->win, "The run did not start", m);
        g_free(m);
    } else if(error) {
        aud_log(a, NULL, "Engine", error);
    }
    aud_status(a, res->profile ? ga_results_outcome(res) : "Did not run");
    page_results_finished(a);
    page_tests_update_tree(a);
    page_compare_reload(a);
    build_tools(a);
    sync_actions(a);
    update_counts(a);
    if(res->profile && !a->replaying && a->tab == AUD_TAB_RUN)
        aud_show_tab(a, AUD_TAB_RESULTS);
    if(a->closeWhenDone)
        gtk_window_destroy(a->win);
}

static void begin_run(Aud *a, AvmRun *run, gboolean replay) {
    avm_run_free(a->run);
    a->run = run;
    a->replaying = replay;
    a->paused = a->aborting = FALSE;
    a->runElapsed = 0;
    aud_log_clear(a);
    page_results_clear(a);
    if(!replay) {
        a->runStarted = g_get_monotonic_time();
        a->tick = g_timeout_add_seconds(1, on_tick, a);
        aud_status(a, a->plan.allowChanges && a->plan.profile != AVM_PROFILE_CLIENT
                          ? "Changes allowed"
                          : "Read only");
    }
    build_tools(a);
    sync_actions(a);
    update_counts(a);
}

/* only: run these tests instead of the plan's (Test again) */
static void start_now(Aud *a, const char *only) {
    char *dir = avm_new_run_dir(avm_profile_name(a->plan.profile));
    char *reportDir = g_build_filename(dir, "report", NULL);
    GError *e = NULL;
    AvmPlan *p = &a->plan;
    char *keep = only ? g_strdup(avm_plan_only(p)) : NULL;
    gboolean none = p->noTests;
    if(only)
        avm_plan_set_only(p, only);
    char **argv = avm_plan_argv(p, a->engine, AVM_EVENTS_FD, reportDir, &e);
    if(only)
        avm_plan_set_only(p, none ? "" : keep);
    g_free(keep);
    AvmRun *run = NULL;
    if(argv) {
        AvmRunCallbacks cb = {on_run_event, on_run_log, on_run_finished};
        run = avm_run_start(argv, dir, &cb, a, &e);
    }
    if(run) {
        begin_run(a, run, FALSE);
        aud_show_tab(a, AUD_TAB_RUN);
    } else {
        char *m = g_strdup_printf("%s could not be started: %s", a->engine,
                                  e ? e->message : "unknown error");
        ogui_show_message(a->win, "The run did not start", m);
        g_free(m);
    }
    g_clear_error(&e);
    g_strfreev(argv);
    g_free(reportDir);
    g_free(dir);
}

typedef struct {
    Aud *a;
    char *only;
} pending_start;

static void on_allowed(gboolean allowed, gpointer user) {
    pending_start *s = user;
    if(allowed)
        start_now(s->a, s->only);
    else
        aud_status(s->a, "Not started: changes were not allowed");
    g_free(s->only);
    g_free(s);
}

void aud_start(Aud *a, const char *only) {
    if(aud_running(a) || (!only && a->plan.noTests))
        return;
    if(a->tab == AUD_TAB_TARGET)
        page_target_read(a);
    char *problem = avm_plan_check(&a->plan);
    if(problem) {
        ogui_show_message(a->win, "The run cannot start yet", problem);
        g_free(problem);
        return;
    }
    if(!a->plan.noTests) { /* "Test again": the file keeps what it had */
        char *saved = avm_plan_default_path();
        GError *e = NULL;
        if(!avm_plan_save(&a->plan, saved, &e))
            g_warning("cannot keep the plan in %s: %s", saved, e ? e->message : "");
        g_clear_error(&e);
        g_free(saved);
    }
    if(a->plan.allowChanges && a->plan.profile != AVM_PROFILE_CLIENT) {
        char *thumb = avm_plan_thumbprint(&a->plan);
        pending_start *s = g_new0(pending_start, 1);
        s->a = a;
        s->only = g_strdup(only);
        dlg_allow_changes_run(a->win, aud_target_name(a), a->plan.url, thumb, a->plan.tofu,
                              on_allowed, s);
        g_free(thumb);
        return;
    }
    start_now(a, only);
}

/* ---- actions ---- */

#define ACT(name) static void act_##name(GSimpleAction *act, GVariant *v, gpointer data)
#define UNUSED_ACT (void)act; (void)v

ACT(start) {
    UNUSED_ACT;
    aud_start(data, NULL);
}

ACT(pause) {
    UNUSED_ACT;
    Aud *a = data;
    if(!aud_running(a))
        return;
    a->paused = !a->paused;
    avm_run_pause(a->run, a->paused);
    aud_status(a, a->paused ? "Pausing after the test in progress" : "Resuming");
    build_tools(a);
}

static void on_stop_confirmed(gboolean ok, const char *comment, gpointer data) {
    (void)comment;
    Aud *a = data;
    if(!ok || !aud_running(a))
        return;
    a->aborting = TRUE;
    avm_run_abort(a->run);
    aud_status(a, "Stopping: the test in progress finishes, then the target is restored");
    sync_actions(a);
}

ACT(stop) {
    UNUSED_ACT;
    Aud *a = data;
    if(!aud_running(a))
        return;
    char *title = g_strdup_printf("Stop the run on %s?", aud_target_name(a));
    ogui_confirm_spec spec = {
        .title = title,
        .body = "The test in progress finishes first. The tests after it are Not tested, and "
                "the device's certificate and trust list are put back as they were before the "
                "run.",
        .confirm = "Stop and restore",
        .confirmIcon = "circle-stop",
    };
    ogui_confirm(a->win, &spec, on_stop_confirmed, a);
    g_free(title);
}

static GtkFileFilter *toml_filter(void) {
    GtkFileFilter *f = gtk_file_filter_new();
    gtk_file_filter_set_name(f, "Auditor plans (*.toml)");
    gtk_file_filter_add_pattern(f, "*.toml");
    return f;
}

static GtkFileDialog *plan_dialog(const char *title) {
    GtkFileDialog *d = gtk_file_dialog_new();
    gtk_file_dialog_set_title(d, title);
    gtk_file_dialog_set_modal(d, TRUE);
    GtkFileFilter *f = toml_filter();
    gtk_file_dialog_set_default_filter(d, f);
    g_object_unref(f);
    return d;
}

gboolean win_main_open_plan(GtkWindow *win, const char *path, GError **error) {
    Aud *a = aud_from_window(win);
    if(!a || aud_running(a)) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_BUSY, "A run is going");
        return FALSE;
    }
    AvmPlan p;
    avm_plan_init(&p);
    if(!avm_plan_load_file(&p, path, error)) {
        avm_plan_clear(&p);
        return FALSE;
    }
    avm_plan_clear(&a->plan);
    a->plan = p; /* the window takes the loaded plan whole */
    g_free(a->planFile);
    a->planFile = g_strdup(path);
    g_clear_pointer(&a->targetName, g_free);
    page_target_sync(a);
    aud_plan_changed(a);
    return TRUE;
}

static void on_plan_opened(GObject *src, GAsyncResult *res, gpointer data) {
    Aud *a = data;
    GError *e = NULL;
    GFile *f = gtk_file_dialog_open_finish(GTK_FILE_DIALOG(src), res, &e);
    if(!f) {
        g_clear_error(&e);
        return;
    }
    char *path = g_file_get_path(f);
    g_object_unref(f);
    if(path && !win_main_open_plan(a->win, path, &e)) {
        char *m = g_strdup_printf("%s: %s", path, e ? e->message : "cannot be read");
        ogui_show_message(a->win, "The plan was not opened", m);
        g_free(m);
    }
    g_clear_error(&e);
    g_free(path);
}

ACT(open_plan) {
    UNUSED_ACT;
    Aud *a = data;
    GtkFileDialog *d = plan_dialog("Open a test plan");
    gtk_file_dialog_open(d, a->win, NULL, on_plan_opened, a);
    g_object_unref(d);
}

gboolean aud_refuse_no_tests(const Aud *a, GtkWindow *parent, const char *title) {
    if(a->plan.noTests)
        ogui_show_message(parent, title,
                          "No test is chosen. Choose at least one test on the Tests tab, then "
                          "save.");
    return a->plan.noTests;
}

static void save_to(Aud *a, const char *path) {
    if(aud_refuse_no_tests(a, a->win, "The plan was not saved"))
        return;
    GError *e = NULL;
    if(avm_plan_save_file(&a->plan, path, &e)) {
        char *keep = g_strdup(path); /* path may be a->planFile (Save) */
        g_free(a->planFile);
        a->planFile = keep;
        update_title(a);
        page_tests_update_props(a); /* they name the file */
        char *m = g_strdup_printf("Saved. The same run headless: gdsaudit run %s", keep);
        aud_log(a, NULL, "Plan saved", m);
        g_free(m);
    } else {
        char *m = g_strdup_printf("%s: %s", path, e ? e->message : "cannot be written");
        ogui_show_message(a->win, "The plan was not saved", m);
        g_free(m);
    }
    g_clear_error(&e);
}

void win_main_save_plan(GtkWindow *win, const char *path) {
    Aud *a = aud_from_window(win);
    if(a)
        save_to(a, path);
}

static void on_plan_saved(GObject *src, GAsyncResult *res, gpointer data) {
    Aud *a = data;
    GError *e = NULL;
    GFile *f = gtk_file_dialog_save_finish(GTK_FILE_DIALOG(src), res, &e);
    g_clear_error(&e);
    if(!f)
        return;
    char *path = g_file_get_path(f);
    g_object_unref(f);
    if(path)
        save_to(a, path);
    g_free(path);
}

ACT(save_plan_as) {
    UNUSED_ACT;
    Aud *a = data;
    if(a->tab == AUD_TAB_TARGET)
        page_target_read(a);
    if(aud_refuse_no_tests(a, a->win, "The plan was not saved"))
        return;
    GtkFileDialog *d = plan_dialog("Save the test plan");
    char *name = aud_plan_file_name(a);
    gtk_file_dialog_set_initial_name(d, name);
    g_free(name);
    gtk_file_dialog_save(d, a->win, NULL, on_plan_saved, a);
    g_object_unref(d);
}

ACT(save_plan) {
    Aud *a = data;
    if(a->tab == AUD_TAB_TARGET)
        page_target_read(a);
    if(a->planFile)
        save_to(a, a->planFile);
    else
        act_save_plan_as(act, v, data);
}

gboolean win_main_show_run(GtkWindow *win, const char *dir, GError **error) {
    Aud *a = aud_from_window(win);
    if(!a || aud_running(a)) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_BUSY, "A run is going: wait for it or stop it.");
        return FALSE;
    }
    AvmRunCallbacks cb = {on_run_event, on_run_log, on_run_finished};
    a->replaying = TRUE; /* before the first event arrives */
    AvmRun *run = avm_run_open(dir, &cb, a, error);
    if(!run)
        return FALSE;
    begin_run(a, run, TRUE);
    aud_show_tab(a, AUD_TAB_RESULTS);
    return TRUE;
}

static void on_results_folder(GObject *src, GAsyncResult *res, gpointer data) {
    Aud *a = data;
    GError *e = NULL;
    GFile *f = gtk_file_dialog_select_folder_finish(GTK_FILE_DIALOG(src), res, &e);
    g_clear_error(&e);
    if(!f)
        return;
    char *dir = g_file_get_path(f);
    g_object_unref(f);
    if(dir && !win_main_show_run(a->win, dir, &e)) {
        char *m = g_strdup_printf("%s: %s", dir, e ? e->message : "cannot be read");
        ogui_show_message(a->win, "The results were not opened", m);
        g_free(m);
    }
    g_clear_error(&e);
    g_free(dir);
}

ACT(open_results) {
    UNUSED_ACT;
    Aud *a = data;
    GtkFileDialog *d = gtk_file_dialog_new();
    gtk_file_dialog_set_title(d, "Open a results folder (with events.jsonl)");
    gtk_file_dialog_set_modal(d, TRUE);
    gtk_file_dialog_select_folder(d, a->win, NULL, on_results_folder, a);
    g_object_unref(d);
}

static void on_export_folder(GObject *src, GAsyncResult *res, gpointer data) {
    Aud *a = data;
    GError *e = NULL;
    GFile *f = gtk_file_dialog_select_folder_finish(GTK_FILE_DIALOG(src), res, &e);
    g_clear_error(&e);
    if(!f)
        return;
    char *dir = g_file_get_path(f);
    g_object_unref(f);
    if(dir && a->run && avm_run_export(a->run, dir, &e)) {
        char *m = g_strdup_printf("report.html, junit.xml, report.json, report.tap and "
                                  "events.jsonl in %s",
                                  dir);
        aud_log(a, NULL, "Report exported", m);
        g_free(m);
    } else {
        char *m = g_strdup_printf("%s", e ? e->message : "no folder");
        ogui_show_message(a->win, "The report was not exported", m);
        g_free(m);
    }
    g_clear_error(&e);
    g_free(dir);
}

ACT(export) {
    UNUSED_ACT;
    Aud *a = data;
    if(!a->run || avm_run_is_running(a->run))
        return;
    GtkFileDialog *d = gtk_file_dialog_new();
    gtk_file_dialog_set_title(d, "Export the report to a folder");
    gtk_file_dialog_set_modal(d, TRUE);
    gtk_file_dialog_select_folder(d, a->win, NULL, on_export_folder, a);
    g_object_unref(d);
}

static void on_launched(GObject *src, GAsyncResult *res, gpointer data) {
    GError *e = NULL;
    if(!gtk_file_launcher_launch_finish(GTK_FILE_LAUNCHER(src), res, &e))
        ogui_show_message(data, "The report was not opened", e ? e->message : "");
    g_clear_error(&e);
}

ACT(open_report) {
    UNUSED_ACT;
    Aud *a = data;
    if(!a->run)
        return;
    char *rp = g_build_filename(avm_run_dir(a->run), "report", "report.html", NULL);
    GFile *f = g_file_new_for_path(rp);
    GtkFileLauncher *l = gtk_file_launcher_new(f);
    gtk_file_launcher_launch(l, a->win, NULL, on_launched, a->win);
    g_object_unref(l);
    g_object_unref(f);
    g_free(rp);
}

ACT(copy_bug) {
    UNUSED_ACT;
    Aud *a = data;
    char *text = page_results_bug_report(a);
    if(!text) {
        ogui_show_message(a->win, "Choose a test first",
                          "Select a test in the Results list, then copy its bug report.");
        return;
    }
    gdk_clipboard_set_text(gtk_widget_get_clipboard(GTK_WIDGET(a->win)), text);
    aud_status(a, "Bug report copied");
    g_free(text);
}

ACT(find_endpoints) {
    UNUSED_ACT;
    Aud *a = data;
    aud_show_tab(a, AUD_TAB_TARGET);
    page_target_find(a);
}

ACT(save_target) {
    UNUSED_ACT;
    Aud *a = data;
    aud_show_tab(a, AUD_TAB_TARGET);
    page_target_save(a);
}

ACT(next_tests) {
    UNUSED_ACT;
    aud_show_tab(data, AUD_TAB_TESTS);
}

ACT(compare) {
    UNUSED_ACT;
    aud_show_tab(data, AUD_TAB_COMPARE);
}

ACT(quit) {
    UNUSED_ACT;
    Aud *a = data;
    gtk_window_close(a->win);
}

ACT(about) {
    UNUSED_ACT;
    Aud *a = data;
    ogui_show_message(a->win, "OpenGDS Auditor",
                      "Tests OPC UA servers, clients and GDSs against OPC 10000-12 (Global "
                      "Discovery and Certificate Management). A self-test: not OPC Foundation "
                      "certification.\n\nMPL 2.0. The same plan gives the same verdicts in the "
                      "headless tool: gdsaudit run PLAN.toml");
}

static void add_actions(Aud *a) {
    static const struct {
        const char *name;
        void (*f)(GSimpleAction *, GVariant *, gpointer);
    } acts[] = {
        {"start", act_start},           {"pause", act_pause},
        {"stop", act_stop},             {"open-plan", act_open_plan},
        {"save-plan", act_save_plan},   {"save-plan-as", act_save_plan_as},
        {"open-results", act_open_results}, {"export", act_export},
        {"open-report", act_open_report}, {"copy-bug", act_copy_bug},
        {"find-endpoints", act_find_endpoints}, {"save-target", act_save_target},
        {"next-tests", act_next_tests}, {"compare", act_compare},
        {"quit", act_quit},             {"about", act_about},
    };
    for(size_t i = 0; i < G_N_ELEMENTS(acts); i++) {
        GSimpleAction *s = g_simple_action_new(acts[i].name, NULL);
        g_signal_connect(s, "activate", G_CALLBACK(acts[i].f), a);
        g_action_map_add_action(G_ACTION_MAP(a->win), G_ACTION(s));
        g_object_unref(s);
    }
}

/* The keys of the Auditor's own actions; Find and Copy have the shell's
 * (docs/ui-base.md, "Keyboard shortcuts"). Only the keys every desktop
 * program has for the same step: the steps of a run have none. Quit is the
 * window's here, so it gets the key the shell gives app.quit. */
static void add_shortcuts(Aud *a) {
    static const char *const keys[][2] = {{"win.open-plan", "<Control>o"},
                                          {"win.save-plan", "<Control>s"},
                                          {"win.save-plan-as", "<Control><Shift>s"},
                                          {"win.quit", "<Control>q"}};
    for(size_t i = 0; i < G_N_ELEMENTS(keys); i++) {
        const char *const accels[] = {keys[i][1], NULL};
        gtk_application_set_accels_for_action(a->app, keys[i][0], accels);
    }
}

/* For the smoke test: is `key` the key of the window's action `name`? */
static gboolean key_reaches(Aud *a, const char *key, const char *name) {
    char *action = g_strconcat("win.", name, NULL);
    char **bound = gtk_application_get_actions_for_accel(a->app, key);
    gboolean ok = bound && g_strv_contains((const char *const *)bound, action) &&
                  g_action_group_has_action(G_ACTION_GROUP(a->win), name);
    if(!ok)
        g_printerr("gdsaudit-gui: %s is not the key of %s\n", key, action);
    g_strfreev(bound);
    g_free(action);
    return ok;
}

/* Replace the first section of a menu of the shell's bar (File, View). */
static void replace_section(GMenu *bar, int index, GMenu *section) {
    GMenuModel *m = g_menu_model_get_item_link(G_MENU_MODEL(bar), index, G_MENU_LINK_SUBMENU);
    if(!m)
        return;
    g_menu_remove(G_MENU(m), 0);
    g_menu_prepend_section(G_MENU(m), NULL, G_MENU_MODEL(section));
    g_object_unref(m);
}

static GMenu *items(const char *const *list) {
    GMenu *m = g_menu_new();
    for(size_t i = 0; list[i]; i += 2)
        g_menu_append(m, list[i], list[i + 1]);
    return m;
}

static void build_menus(Aud *a) {
    GMenu *bar = ogui_shell_menu(a->shell);
    static const char *const file[] = {"_Open plan…", "win.open-plan", "_Save plan", "win.save-plan",
                                       "Save plan _as…", "win.save-plan-as",
                                       "Open _results folder…", "win.open-results", NULL};
    GMenu *m = items(file);
    replace_section(bar, 0, m); /* File: plans instead of Connect / Disconnect */
    g_object_unref(m);
    static const char *const view[] = {"_Navigation", "win.show-navigation", "_Properties",
                                       "win.show-properties", "_Log", "win.show-bottom", NULL};
    m = items(view);
    replace_section(bar, 2, m);
    g_object_unref(m);
    /* the app's Quit and About are the window's here: one window, one run */
    GMenuModel *fileMenu = g_menu_model_get_item_link(G_MENU_MODEL(bar), 0, G_MENU_LINK_SUBMENU);
    if(fileMenu) {
        int n = g_menu_model_get_n_items(fileMenu);
        g_menu_remove(G_MENU(fileMenu), n - 1);
        static const char *const quit[] = {"_Quit", "win.quit", NULL};
        GMenu *q = items(quit);
        g_menu_append_section(G_MENU(fileMenu), NULL, G_MENU_MODEL(q));
        g_object_unref(q);
        g_object_unref(fileMenu);
    }
    GMenuModel *help = g_menu_model_get_item_link(G_MENU_MODEL(bar),
                                                  g_menu_model_get_n_items(G_MENU_MODEL(bar)) - 1,
                                                  G_MENU_LINK_SUBMENU);
    if(help) {
        static const char *const about[] = {"_About the Auditor", "win.about", NULL};
        GMenu *h = items(about);
        g_menu_remove(G_MENU(help), 0);
        g_menu_append_section(G_MENU(help), NULL, G_MENU_MODEL(h));
        g_object_unref(h);
        g_object_unref(help);
    }
    static const char *const target[] = {"_Find endpoints", "win.find-endpoints",
                                         "_Save target…", "win.save-target", NULL};
    static const char *const test[] = {"_Start", "win.start", "_Pause or resume", "win.pause",
                                       "S_top and restore", "win.stop", NULL};
    static const char *const report[] = {"_Export report…", "win.export", "_Open HTML report",
                                         "win.open-report", "_Copy as bug report", "win.copy-bug",
                                         "Co_mpare runs", "win.compare", NULL};
    const struct {
        const char *label;
        const char *const *list;
    } menus[] = {{"_Target", target}, {"Te_st", test}, {"_Report", report}};
    for(size_t i = 0; i < G_N_ELEMENTS(menus); i++) {
        GMenu *x = items(menus[i].list);
        ogui_shell_insert_menu(a->shell, menus[i].label, G_MENU_MODEL(x));
        g_object_unref(x);
    }
}

static void build_tools(Aud *a) {
    OguiShell *s = a->shell;
    ogui_shell_clear_tools(s);
    ogui_shell_add_tool(s, "folder-open", "Open plan", "win.open-plan", "Open a test plan (TOML)");
    ogui_shell_add_tool(s, "save", "Save", "win.save-plan",
                        "Save the plan: gdsaudit run PLAN.toml runs it headless");
    ogui_shell_add_tool_separator(s);
    if(a->tab == AUD_TAB_TARGET) {
        ogui_shell_add_tool(s, "radar", "Find endpoints", "win.find-endpoints",
                            "Ask the address for its endpoints and certificate");
        ogui_shell_add_tool(s, "list-plus", "Save target", "win.save-target",
                            "Keep this target under a name");
        ogui_shell_add_tool_separator(s);
        ogui_shell_add_tool(s, "history", "History", "win.compare", "Past runs");
    } else if(a->tab == AUD_TAB_COMPARE) {
        ogui_shell_add_tool(s, "play", "Start", "win.start", "Run the plan");
        ogui_shell_add_tool_separator(s);
        ogui_shell_add_tool(s, "folder-open", "Open results", "win.open-results",
                            "Show a results folder, also of a headless run");
    } else {
        ogui_shell_add_tool(s, "play", "Start", "win.start", "Run the plan");
        ogui_shell_add_tool(s, "pause", a->paused ? "Resume" : "Pause", "win.pause",
                            "Wait before the next test; the test in progress finishes");
        ogui_shell_add_tool(s, "circle-stop", "Stop and restore", "win.stop",
                            "Stop after the test in progress and put the target back");
        ogui_shell_add_tool_separator(s);
        if(a->tab == AUD_TAB_RESULTS) {
            ogui_shell_add_tool(s, "file-output", "Export report", "win.export",
                                "HTML, JUnit, JSON and TAP");
            ogui_shell_add_tool(s, "copy", "Copy as bug report", "win.copy-bug",
                                "The selected test as text for the device's maker");
            ogui_shell_add_tool(s, "git-compare", "Compare", "win.compare",
                                "Compare with an earlier run");
        } else {
            ogui_shell_add_tool(s, "history", "History", "win.compare", "Past runs");
        }
    }
}

static GtkWidget *build_log(Aud *a) {
    static const ogui_column cols[] = {
        {"Time", 90, OGUI_COL_MONO, L_TIME},
        {"Test", 130, OGUI_COL_MONO, L_TEST},
        {"Event", 140, OGUI_COL_TEXT, L_WHAT},
        {"Detail", 0, OGUI_COL_TEXT, L_DETAIL},
    };
    a->log = ogui_table_new(cols, G_N_ELEMENTS(cols));
    return ogui_panel_new("Log", a->log);
}

static GtkWidget *panel_ref(GtkWidget *p) {
    return g_object_ref_sink(p);
}

static void aud_free(gpointer p) {
    Aud *a = p;
    if(a->tick)
        g_source_remove(a->tick);
    if(a->promptDlg) {
        g_object_remove_weak_pointer(G_OBJECT(a->promptDlg), (gpointer *)&a->promptDlg);
        gtk_window_destroy(a->promptDlg);
    }
    avm_run_free(a->run);
    page_target_free(a);
    page_tests_free(a);
    page_results_free(a);
    page_compare_free(a);
    g_clear_object(&a->navTargets);
    g_clear_object(&a->navPlan);
    g_clear_object(&a->navRuns);
    avm_plan_clear(&a->plan);
    g_clear_pointer(&a->tests, g_ptr_array_unref);
    g_free(a->testsError);
    g_free(a->planFile);
    g_free(a->targetName);
    g_free(a->engine);
    g_free(a);
}

static gboolean on_close(GtkWindow *win, gpointer data) {
    (void)win;
    Aud *a = data;
    if(!aud_running(a))
        return FALSE;
    /* never leave a target changed: stop, restore, then close */
    a->closeWhenDone = TRUE;
    a->aborting = TRUE;
    avm_run_abort(a->run);
    aud_status(a, "Closing after the target is restored");
    return TRUE;
}

static void status_bar(Aud *a) {
    OguiShell *s = a->shell;
    a->stEndpoint = ogui_shell_add_status(s, "plug-zap", FALSE);
    a->stState = ogui_shell_add_status(s, "info", FALSE);
    aud_status(a, NULL);
    a->stTests = ogui_shell_add_status(s, NULL, TRUE);
    a->stPass = ogui_shell_add_status(s, NULL, TRUE);
    a->stFail = ogui_shell_add_status(s, NULL, TRUE);
    a->stWarn = ogui_shell_add_status(s, NULL, TRUE);
    a->stOther = ogui_shell_add_status(s, NULL, TRUE);
    a->stElapsed = ogui_shell_add_status(s, NULL, TRUE);
    gtk_widget_add_css_class(GTK_WIDGET(a->stFail), "aud-fail");
    gtk_widget_add_css_class(GTK_WIDGET(a->stWarn), "aud-warn");
}

GtkWindow *win_main_new(GtkApplication *app) {
    load_css();
    Aud *a = g_new0(Aud, 1);
    a->app = app;
    a->engine = avm_engine_path();
    a->testsProfile = -1;
    avm_plan_init(&a->plan);
    char *saved = avm_plan_default_path();
    (void)avm_plan_load(&a->plan, saved, NULL); /* the plan as the user left it, if any */
    g_free(saved);
    a->shell = ogui_shell_new(app, "OpenGDS Auditor");
    a->win = ogui_shell_window(a->shell);
    gtk_window_set_default_size(a->win, 1440, 900);
    g_object_set_data_full(G_OBJECT(a->win), "gdsaudit-aud", a, aud_free);
    add_actions(a);
    add_shortcuts(a);
    build_menus(a);
    ogui_shell_search(a->shell, "Find test");

    a->props = NULL;
    a->propsBox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    a->propsPanel = ogui_panel_new("Properties", a->propsBox);
    ogui_shell_set_properties(a->shell, a->propsPanel);
    ogui_shell_set_bottom(a->shell, build_log(a));
    status_bar(a);

    a->page[AUD_TAB_TARGET] = page_target_new(a);
    a->page[AUD_TAB_TESTS] = page_tests_new(a);
    a->page[AUD_TAB_RUN] = page_run_new(a);
    a->page[AUD_TAB_RESULTS] = page_results_new(a);
    a->page[AUD_TAB_COMPARE] = page_compare_new(a);
    a->navTargets = panel_ref(a->navTargets);
    a->navPlan = panel_ref(a->navPlan);
    a->navRuns = panel_ref(a->navRuns);
    static const struct {
        const char *icon, *title;
    } tabs[AUD_TAB_COUNT] = {{"cpu", "Target"},
                             {"list-checks", "Tests"},
                             {"play", "Run"},
                             {"clipboard-list", "Results"},
                             {"git-compare", "Compare runs"}};
    for(int i = 0; i < AUD_TAB_COUNT; i++)
        ogui_shell_add_tab(a->shell, tabs[i].icon, tabs[i].title, a->page[i], FALSE);
    g_signal_connect(ogui_shell_tabs(a->shell), "switch-page", G_CALLBACK(on_tab), a);

    page_target_sync(a);
    aud_plan_changed(a);
    a->tab = AUD_TAB_COUNT; /* so the first switch runs */
    on_tab(ogui_shell_tabs(a->shell), NULL, AUD_TAB_TARGET, a);
    page_compare_reload(a);
    g_signal_connect(a->win, "close-request", G_CALLBACK(on_close), a);
    return a->win;
}

/* ---- the letters of Alt ---- */

/* The letter after "_" in each label of the menu bar, into set; FALSE when
 * two menus share one. */
static gboolean bar_letters(Aud *a, GHashTable *set) {
    GMenuModel *bar = G_MENU_MODEL(ogui_shell_menu(a->shell));
    gboolean ok = TRUE;
    for(int i = 0; i < g_menu_model_get_n_items(bar); i++) {
        char *label = NULL;
        if(!g_menu_model_get_item_attribute(bar, i, G_MENU_ATTRIBUTE_LABEL, "s", &label))
            continue;
        const char *u = strchr(label, '_');
        guint key = u ? gdk_keyval_to_lower(gdk_unicode_to_keyval(g_utf8_get_char(u + 1)))
                      : GDK_KEY_VoidSymbol;
        if(!u || !g_hash_table_add(set, GUINT_TO_POINTER(key))) {
            g_printerr("menu %s: no letter of its own\n", label);
            ok = FALSE;
        }
        g_free(label);
    }
    return ok;
}

/* Alt and a letter has to reach one thing: no label under root takes a
 * letter of the menu bar, nor one that another label there takes. */
gboolean win_main_check_letters(GtkWindow *win, GtkWidget *root) {
    Aud *a = aud_from_window(win);
    if(!a)
        return FALSE;
    GHashTable *taken = g_hash_table_new(NULL, NULL);
    gboolean ok = bar_letters(a, taken);
    GQueue todo = G_QUEUE_INIT;
    g_queue_push_tail(&todo, root);
    GtkWidget *w;
    while((w = g_queue_pop_head(&todo)) != NULL) {
        for(GtkWidget *c = gtk_widget_get_first_child(w); c; c = gtk_widget_get_next_sibling(c))
            g_queue_push_tail(&todo, c);
        if(!GTK_IS_LABEL(w))
            continue;
        guint key = gtk_label_get_mnemonic_keyval(GTK_LABEL(w));
        /* 0 or VoidSymbol: none; a capital is the same key */
        if(key && key != GDK_KEY_VoidSymbol &&
           !g_hash_table_add(taken, GUINT_TO_POINTER(gdk_keyval_to_lower(key)))) {
            g_printerr("label \"%s\": Alt+%s is taken\n", gtk_label_get_label(GTK_LABEL(w)),
                       gdk_keyval_name(gdk_keyval_to_lower(key)));
            ok = FALSE;
        }
    }
    g_hash_table_unref(taken);
    return ok;
}

gboolean win_main_check(GtkWindow *win) {
    Aud *a = aud_from_window(win);
    if(!a || !a->shell || !a->log || !a->navTargets || !a->navPlan || !a->navRuns)
        return FALSE;
    for(int i = 0; i < AUD_TAB_COUNT; i++)
        if(!a->page[i])
            return FALSE;
    GtkNotebook *nb = ogui_shell_tabs(a->shell);
    if(gtk_notebook_get_n_pages(nb) != AUD_TAB_COUNT)
        return FALSE;
    gboolean letters = TRUE;
    for(int i = 0; i < AUD_TAB_COUNT; i++) {
        gtk_notebook_set_current_page(nb, i); /* every tab once */
        letters = win_main_check_letters(win, a->page[i]) && letters;
    }
    gtk_notebook_set_current_page(nb, AUD_TAB_TARGET);
    gboolean keys = key_reaches(a, "<Control>o", "open-plan");
    keys = key_reaches(a, "<Control>s", "save-plan") && keys;
    keys = key_reaches(a, "<Control><Shift>s", "save-plan-as") && keys;
    keys = key_reaches(a, "<Control>q", "quit") && keys;
    keys = key_reaches(a, "<Control>f", "find") && keys;
    /* nothing is allowed to change a target until the person says so */
    return keys && letters && a->tests != NULL &&
           (a->plan.preset != AVM_PRESET_QUICK || !a->plan.allowChanges);
}

void win_main_show_tab(GtkWindow *win, int tab) {
    Aud *a = aud_from_window(win);
    if(a && tab >= 0 && tab < AUD_TAB_COUNT)
        aud_show_tab(a, (AudTab)tab);
}

gboolean win_main_compare(GtkWindow *win, const char *dirA, const char *dirB, GError **error) {
    Aud *a = aud_from_window(win);
    if(!a)
        return FALSE;
    aud_show_tab(a, AUD_TAB_COMPARE);
    return page_compare_open(a, dirA, dirB, error);
}

void win_main_select_test(GtkWindow *win, const char *id) {
    Aud *a = aud_from_window(win);
    if(a)
        page_results_select(a, id);
}
