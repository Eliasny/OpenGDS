/* OpenGDS Auditor desktop UI - the Run tab (drawing 5) and the Results
 * tab (drawing 6).
 *
 * Run: the banner when the run changes the device, the group in progress
 * with the run's progress, and every test of the plan with its verdict as
 * it arrives. Results: what the run found, a filter by verdict, and the
 * details of one test in the properties panel: the engine's evidence line,
 * its notes and the operator's answers, the clause and ConformanceUnit,
 * with Test again and Copy as bug report.
 *
 * Every value comes from the engine's event stream (avm_run_results);
 * nothing is filled in that the engine did not report.
 * SPDX-License-Identifier: MPL-2.0 */
#include <string.h>

#include "aud.h"
#include "cu.h"

#include "common/banned.h"

/* the title first: a group row shows text 0 (ogui_table.h) */
enum { R_TITLE = 0, R_VERDICT, R_CLAUSE, R_TIME, R_N };

struct AudResults {
    Aud *a;
    /* Run tab */
    GtkWidget *runPage, *banner, *runTable;
    GtkLabel *runGroup, *runCount;
    GtkProgressBar *progress;
    /* Results tab */
    GtkWidget *resPage, *resTable, *headIcon;
    GtkLabel *headTitle, *headLine;
    GtkCheckButton *show[GA_VERDICT_COUNT];
    char *selected; /* test id shown in the properties */
    gboolean filling;
};

static const ga_results *results(Aud *a) {
    return a->run ? avm_run_results(a->run) : NULL;
}

static const ga_result *find_result(Aud *a, const char *id) {
    const ga_results *r = results(a);
    for(size_t i = 0; r && id && i < r->n; i++)
        if(r->items[i].id && !strcmp(r->items[i].id, id))
            return &r->items[i];
    return NULL;
}

static void verdict_str(char *buf, size_t len, int v) {
    g_snprintf(buf, len, "%d", v);
}

static char *time_str(const ga_result *x) {
    if(!x || !x->done)
        return NULL;
    return g_strdup_printf("%.1f s", x->ms / 1000.0);
}

static OguiRow *group_row(const char *group) {
    const char *g[R_N] = {group, NULL, NULL, NULL};
    char *gid = g_strconcat("g:", group, NULL);
    OguiRow *r = ogui_row_new(gid, g, R_N);
    ogui_row_set_group(r, TRUE);
    g_free(gid);
    return r;
}

static void scroll_to(GtkWidget *table, const char *id) {
    guint pos = 0;
    if(!ogui_table_find(table, id, &pos))
        return;
    gtk_column_view_scroll_to(ogui_table_view(table), pos, NULL, GTK_LIST_SCROLL_NONE, NULL);
}

/* ---- Run tab ---- */

/* The plan's tests as rows that wait for their turn, in run order (the
 * engine runs its list in order and leaves out what --only does not
 * choose). A stored run shows only what it ran. */
static void prefill(Aud *a) {
    AudResults *s = a->results;
    GListStore *st = ogui_table_store(s->runTable);
    if(a->replaying || !a->tests)
        return;
    const char *last = NULL;
    char v[8];
    verdict_str(v, sizeof(v), -2);
    for(guint i = 0; i < a->tests->len; i++) {
        const AvmTest *x = g_ptr_array_index(a->tests, i);
        if(!avm_plan_chooses(&a->plan, x->id))
            continue;
        if(g_strcmp0(last, x->group) != 0) {
            OguiRow *g = group_row(x->group);
            g_list_store_append(st, g);
            g_object_unref(g);
            last = x->group;
        }
        const char *texts[R_N] = {x->title, v, x->clause, NULL};
        OguiRow *r = ogui_row_new(x->id, texts, R_N);
        g_list_store_append(st, r);
        g_object_unref(r);
    }
}

void page_results_clear(Aud *a) {
    AudResults *s = a->results;
    g_list_store_remove_all(ogui_table_store(s->runTable));
    g_list_store_remove_all(ogui_table_store(s->resTable));
    g_clear_pointer(&s->selected, g_free);
    gtk_progress_bar_set_fraction(s->progress, 0);
    gtk_label_set_text(s->runGroup, a->replaying ? "Stored run" : "Starting");
    gtk_label_set_text(s->runCount, "");
    gtk_widget_set_visible(s->banner, FALSE);
    prefill(a);
}

static void set_banner(Aud *a, gboolean changes) {
    AudResults *s = a->results;
    if(changes) {
        GtkWidget *l = gtk_widget_get_last_child(s->banner);
        char *who = g_markup_escape_text(aud_target_name(a), -1);
        char *m = g_strdup_printf("<b>This run changes %s.</b> Its certificate and trust list "
                                  "are saved first and put back at the end, also if you stop.",
                                  who);
        if(GTK_IS_LABEL(l))
            gtk_label_set_markup(GTK_LABEL(l), m);
        g_free(m);
        g_free(who);
    }
    gtk_widget_set_visible(s->banner, changes);
}

static void update_progress(Aud *a, const char *group) {
    AudResults *s = a->results;
    const ga_results *r = results(a);
    if(!r)
        return;
    size_t done = 0;
    for(size_t i = 0; i < GA_VERDICT_COUNT; i++)
        done += r->counts[i];
    size_t planned = r->planned ? r->planned : r->n;
    char *c = g_strdup_printf("%zu of %zu", done, planned);
    gtk_label_set_text(s->runCount, c);
    g_free(c);
    gtk_progress_bar_set_fraction(s->progress, planned ? (double)done / (double)planned : 0);
    if(group)
        gtk_label_set_text(s->runGroup, group);
}

static OguiRow *run_row(Aud *a, const char *id, const char *title, const char *clause) {
    AudResults *s = a->results;
    OguiRow *r = ogui_table_find(s->runTable, id, NULL);
    if(r)
        return r;
    /* not in the plan's list (a stored run, or a test the engine added) */
    GListStore *st = ogui_table_store(s->runTable);
    guint n = g_list_model_get_n_items(G_LIST_MODEL(st));
    const char *group = avm_test_group(id);
    const char *lastGroup = NULL;
    for(guint i = n; i > 0 && !lastGroup; i--) {
        OguiRow *x = g_list_model_get_item(G_LIST_MODEL(st), i - 1);
        if(ogui_row_get_group(x))
            lastGroup = ogui_row_get_text(x, R_TITLE);
        g_object_unref(x);
    }
    if(g_strcmp0(lastGroup, group) != 0) {
        OguiRow *g = group_row(group);
        g_list_store_append(st, g);
        g_object_unref(g);
    }
    const char *texts[R_N] = {title, "-2", clause, NULL};
    r = ogui_row_new(id, texts, R_N);
    g_list_store_append(st, r);
    g_object_unref(r);
    return r;
}

void page_results_event(Aud *a, const ga_event *ev) {
    AudResults *s = a->results;
    const ga_results *res = results(a);
    char v[8];
    OguiRow *r;
    switch(ev->kind) {
    case GA_EV_RUN_STARTED:
        set_banner(a, ev->allowChanges && g_strcmp0(ev->profile, "client") != 0);
        update_progress(a, NULL);
        break;
    case GA_EV_TEST_STARTED:
        r = run_row(a, ev->id, ev->title, ev->clause);
        verdict_str(v, sizeof(v), -1);
        ogui_row_set_text(r, R_VERDICT, v);
        ogui_row_set_text(r, R_TITLE, ev->title);
        ogui_row_set_text(r, R_CLAUSE, ev->clause);
        if(!a->replaying) {
            ogui_table_select(s->runTable, ev->id);
            scroll_to(s->runTable, ev->id);
        }
        update_progress(a, avm_test_group(ev->id));
        break;
    case GA_EV_VERDICT:
        r = run_row(a, ev->id, NULL, NULL);
        verdict_str(v, sizeof(v), (int)ev->verdict);
        ogui_row_set_text(r, R_VERDICT, v);
        if(res && ev->n >= 1 && ev->n <= res->n) {
            char *t = time_str(&res->items[ev->n - 1]);
            ogui_row_set_text(r, R_TIME, t);
            g_free(t);
        }
        update_progress(a, NULL);
        break;
    case GA_EV_RUN_FINISHED:
    case GA_EV_NOTE:
    case GA_EV_PAUSED:
    case GA_EV_RESUMED:
    case GA_EV_PROMPT:
    case GA_EV_PROMPT_ANSWERED:
    case GA_EV_CALL:
        break;
    }
}

/* Tests the run never reached (stopped, or the engine ended) stay
 * "Waiting" in the list: their rows say nothing the engine did not. */
static void fill_results(Aud *a);
static void show_headline(Aud *a);

void page_results_finished(Aud *a) {
    AudResults *s = a->results;
    gtk_label_set_text(s->runGroup, a->aborting ? "Stopped" : "Finished");
    update_progress(a, NULL);
    fill_results(a);
    show_headline(a);
}

int page_results_group_state(Aud *a, const char *group, guint *done, guint *total) {
    AudResults *s = a->results;
    GListModel *m = G_LIST_MODEL(ogui_table_store(s->runTable));
    gboolean in = FALSE, any[GA_VERDICT_COUNT] = {FALSE};
    gboolean running = FALSE, waiting = FALSE;
    *done = *total = 0;
    for(guint i = 0; i < g_list_model_get_n_items(m); i++) {
        OguiRow *r = g_list_model_get_item(m, i);
        if(ogui_row_get_group(r)) {
            in = !g_strcmp0(ogui_row_get_text(r, R_TITLE), group);
        } else if(in) {
            int v = (int)g_ascii_strtoll(ogui_row_get_text(r, R_VERDICT), NULL, 10);
            (*total)++;
            if(v >= 0 && v < GA_VERDICT_COUNT) {
                any[v] = TRUE;
                (*done)++;
            } else if(v == -1) {
                running = TRUE;
            } else {
                waiting = TRUE;
            }
        }
        g_object_unref(r);
    }
    if(*total == 0)
        return -3;
    if(any[GA_FAIL])
        return GA_FAIL;
    if(running)
        return -1;
    if(any[GA_WARN])
        return GA_WARN;
    if(waiting)
        return -2;
    if(any[GA_PASS])
        return GA_PASS;
    return any[GA_NOT_SUPPORTED] ? GA_NOT_SUPPORTED : GA_NOT_TESTED;
}

/* ---- Results tab ---- */

static void show_headline(Aud *a) {
    AudResults *s = a->results;
    const ga_results *r = results(a);
    if(!r || !r->profile) {
        gtk_label_set_text(s->headTitle, "No results yet");
        gtk_label_set_text(s->headLine, "Start a run, or open a results folder from the File menu.");
        gtk_image_set_from_icon_name(GTK_IMAGE(s->headIcon), "ogui-circle-dashed");
        return;
    }
    size_t done = 0;
    for(size_t i = 0; i < GA_VERDICT_COUNT; i++)
        done += r->counts[i];
    /* the plan's name for its own target, else the address the run used */
    const char *who = r->target && *r->target ? r->target : aud_target_name(a);
    if(a->plan.name && *a->plan.name && !g_strcmp0(r->target, a->plan.url))
        who = a->plan.name;
    char *title;
    const char *outcome = ga_results_outcome(r);
    if(r->counts[GA_FAIL])
        title = g_strdup_printf("%s failed %zu of %zu tests", who, r->counts[GA_FAIL], done);
    else if(avm_run_is_running(a->run))
        title = g_strdup_printf("%s: %zu of %zu tests so far", who, done, r->planned);
    else if(!strcmp(outcome, "Passed"))
        title = g_strdup_printf("%s passed all %zu tests", who, done);
    else
        title = g_strdup_printf("%s: %s, %zu tests", who, outcome, done);
    gtk_label_set_text(s->headTitle, title);
    g_free(title);
    int icon = r->counts[GA_FAIL] ? GA_FAIL : avm_run_is_running(a->run) ? -1
               : !strcmp(outcome, "Passed")                             ? GA_PASS
                                                                        : GA_NOT_TESTED;
    char *in = g_strdup_printf("ogui-%s", aud_verdict_icon(icon));
    gtk_image_set_from_icon_name(GTK_IMAGE(s->headIcon), in);
    g_free(in);
    GString *line = g_string_new(NULL);
    g_string_append_printf(line, "%s profile, %s", r->profile,
                           r->allowChanges ? "changes allowed" : "read only");
    if(r->started) {
        char *t = aud_local_time(r->started);
        g_string_append_printf(line, ", started %s", t);
        g_free(t);
    }
    g_string_append_printf(line, ". %s. Self-test, not OPC Foundation certification.", outcome);
    gtk_label_set_text(s->headLine, line->str);
    g_string_free(line, TRUE);
    for(int v = 0; v < GA_VERDICT_COUNT; v++) {
        char *l = g_strdup_printf("%s (%zu)", aud_verdict_text(v), r->counts[v]);
        gtk_check_button_set_label(s->show[v], l);
        g_free(l);
    }
}

static void fill_results(Aud *a) {
    AudResults *s = a->results;
    const ga_results *r = results(a);
    GListStore *st = ogui_table_store(s->resTable);
    s->filling = TRUE;
    g_list_store_remove_all(st);
    const char *find = gtk_editable_get_text(GTK_EDITABLE(ogui_shell_search(a->shell, NULL)));
    char *needle = find && *find ? g_utf8_casefold(find, -1) : NULL;
    const char *last = NULL;
    for(size_t i = 0; r && i < r->n; i++) {
        const ga_result *x = &r->items[i];
        int v = x->done ? (int)x->verdict : -1;
        if(v >= 0 && !gtk_check_button_get_active(s->show[v]))
            continue;
        if(needle) {
            char *hay = g_strdup_printf("%s %s %s", x->id ? x->id : "", x->title ? x->title : "",
                                        x->clause ? x->clause : "");
            char *h = g_utf8_casefold(hay, -1);
            gboolean hit = strstr(h, needle) != NULL;
            g_free(hay);
            g_free(h);
            if(!hit)
                continue;
        }
        const char *group = avm_test_group(x->id);
        if(g_strcmp0(last, group) != 0) {
            OguiRow *g = group_row(group);
            g_list_store_append(st, g);
            g_object_unref(g);
            last = group;
        }
        char vs[8];
        verdict_str(vs, sizeof(vs), v);
        char *t = time_str(x);
        const char *texts[R_N] = {x->title, vs, x->clause, t};
        OguiRow *row = ogui_row_new(x->id, texts, R_N);
        g_list_store_append(st, row);
        g_object_unref(row);
        g_free(t);
    }
    g_free(needle);
    s->filling = FALSE;
    if(s->selected && !ogui_table_select(s->resTable, s->selected))
        g_clear_pointer(&s->selected, g_free);
}

char *page_results_bug_report(Aud *a) {
    AudResults *s = a->results;
    const ga_results *r = results(a);
    const ga_result *x = find_result(a, s->selected);
    if(!r || !x)
        return NULL;
    GString *b = g_string_new(NULL);
    g_string_append_printf(b, "%s: %s (%s)\n",
                           x->done ? ga_verdict_label(x->verdict) : "No verdict",
                           x->title ? x->title : "", x->id);
    g_string_append_printf(b, "Target: %s (%s profile)\n", r->target ? r->target : "",
                           r->profile ? r->profile : "");
    g_string_append_printf(b, "Clause: OPC 10000-%s\n", x->clause ? x->clause : "");
    const char *cu = ga_conformance_unit(x->id);
    if(cu)
        g_string_append_printf(b, "ConformanceUnit: %s\n",
                               !strcmp(cu, GA_CU_TBD) ? "not named yet" : cu);
    if(r->started)
        g_string_append_printf(b, "Run started: %s (UTC)\n", r->started);
    g_string_append_printf(b, "Changes allowed: %s\n", r->allowChanges ? "yes" : "no");
    if(x->done)
        g_string_append_printf(b, "Time: %.0f ms\n", x->ms);
    g_string_append_printf(b, "\nWhat the Auditor found:\n%s\n", x->evidence ? x->evidence : "");
    if(x->notes && *x->notes)
        g_string_append_printf(b, "\nNotes:\n%s\n", x->notes);
    g_string_append_printf(b, "\nEvents of the whole run: %s/events.jsonl\n", avm_run_dir(a->run));
    g_string_append(b, "Self-test with the OpenGDS Auditor, not OPC Foundation certification.\n");
    return g_string_free(b, FALSE);
}

static void on_again(GtkButton *b, gpointer data) {
    (void)b;
    Aud *a = data;
    const char *id = a->results->selected;
    if(!id)
        return;
    char *only = g_strconcat("=", id, NULL);
    aud_start(a, only);
    g_free(only);
}

static void show_details(Aud *a, const ga_result *x) {
    const ga_results *r = results(a);
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    GtkWidget *props = ogui_props_new();
    int v = x->done ? (int)x->verdict : -1;
    ogui_props_group(props, aud_verdict_text(v));
    ogui_props_row(props, "Test", x->title, OGUI_PROP_WRAP);
    ogui_props_row(props, "Found", x->evidence && *x->evidence ? x->evidence : "No verdict yet",
                   (v == GA_FAIL ? OGUI_PROP_FAIL : OGUI_PROP_TEXT) | OGUI_PROP_WRAP);
    if(x->done) {
        char *t = g_strdup_printf("%.0f ms", x->ms);
        ogui_props_row(props, "Time", t, OGUI_PROP_DIM);
        g_free(t);
    }
    ogui_props_group(props, "Test");
    ogui_props_row(props, "Test id", x->id, OGUI_PROP_MONO);
    char *clause = g_strdup_printf("OPC 10000-%s", x->clause ? x->clause : "");
    ogui_props_row(props, "Clause", clause, OGUI_PROP_WRAP);
    g_free(clause);
    const char *cu = ga_conformance_unit(x->id);
    if(cu)
        ogui_props_row(props, "ConformanceUnit", !strcmp(cu, GA_CU_TBD) ? "Not named yet" : cu,
                       OGUI_PROP_WRAP);
    ogui_props_row(props, "Group", avm_test_group(x->id), OGUI_PROP_TEXT);
    ogui_props_row(props, "What it does",
                   x->needsWrite && x->needsOperator ? "Changes, operator"
                   : x->needsWrite                   ? "Changes"
                   : x->needsOperator                ? "Operator"
                                                     : "Reads",
                   OGUI_PROP_TEXT);
    if(x->notes && *x->notes) {
        ogui_props_group(props, "Notes");
        char **lines = g_strsplit(x->notes, "\n", -1);
        for(char **l = lines; *l; l++)
            if(**l)
                ogui_props_note(props, *l);
        g_strfreev(lines);
    }
    GtkWidget *sc = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(sc), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(sc), props);
    gtk_widget_set_vexpand(sc, TRUE);
    gtk_box_append(GTK_BOX(box), sc);
    GtkWidget *bar = ogui_button_bar_new();
    GtkWidget *sp = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_widget_set_hexpand(sp, TRUE);
    gtk_box_append(GTK_BOX(bar), sp);
    GtkWidget *again = ogui_button_new("rotate-cw", "Test again", FALSE);
    gtk_widget_set_tooltip_text(again, "Run this test alone, with the same plan");
    gtk_widget_set_sensitive(again, !aud_running(a) && r && r->profile &&
                                        !g_strcmp0(r->profile, avm_profile_name(a->plan.profile)));
    g_signal_connect(again, "clicked", G_CALLBACK(on_again), a);
    GtkWidget *copy = ogui_button_new("copy", "Copy as bug report", TRUE);
    gtk_actionable_set_action_name(GTK_ACTIONABLE(copy), "win.copy-bug");
    gtk_box_append(GTK_BOX(bar), again);
    gtk_box_append(GTK_BOX(bar), copy);
    gtk_box_append(GTK_BOX(box), bar);
    aud_props_show(a, x->title ? x->title : x->id, box);
}

static void on_result_row(GtkWidget *table, OguiRow *row, gpointer data) {
    (void)table;
    Aud *a = data;
    AudResults *s = a->results;
    if(s->filling || !row || ogui_row_get_group(row))
        return;
    const ga_result *x = find_result(a, ogui_row_get_id(row));
    if(!x)
        return;
    g_free(s->selected);
    s->selected = g_strdup(x->id);
    show_details(a, x);
}

void page_results_select(Aud *a, const char *id) {
    AudResults *s = a->results;
    aud_show_tab(a, AUD_TAB_RESULTS);
    if(ogui_table_select(s->resTable, id))
        scroll_to(s->resTable, id);
}

static void on_run_row(GtkWidget *table, OguiRow *row, gpointer data) {
    (void)table;
    Aud *a = data;
    if(!row || ogui_row_get_group(row) || a->tab != AUD_TAB_RUN)
        return;
    const ga_result *x = find_result(a, ogui_row_get_id(row));
    if(x)
        show_details(a, x);
}

static void on_filter(GtkCheckButton *b, gpointer data) {
    (void)b;
    fill_results(data);
}

static void on_find(GtkSearchEntry *e, gpointer data) {
    (void)e;
    Aud *a = data;
    if(a->tab == AUD_TAB_RESULTS)
        fill_results(a);
}

void page_results_show_group(Aud *a, const char *group) {
    AudResults *s = a->results;
    GtkWidget *table = a->tab == AUD_TAB_RUN ? s->runTable : s->resTable;
    char *id = group ? g_strconcat("g:", group, NULL) : NULL;
    if(id)
        scroll_to(table, id);
    else
        gtk_column_view_scroll_to(ogui_table_view(table), 0, NULL, GTK_LIST_SCROLL_NONE, NULL);
    g_free(id);
}

void page_results_selected(Aud *a) {
    AudResults *s = a->results;
    if(a->tab == AUD_TAB_RESULTS) {
        fill_results(a);
        show_headline(a);
        const ga_result *x = find_result(a, s->selected);
        if(x) {
            show_details(a, x);
            return;
        }
    }
    GtkWidget *props = ogui_props_new();
    const ga_results *r = results(a);
    ogui_props_group(props, "Run");
    if(r && r->profile) {
        ogui_props_row(props, "Target", r->target, OGUI_PROP_MONO | OGUI_PROP_WRAP);
        ogui_props_row(props, "Profile", r->profile, OGUI_PROP_TEXT);
        ogui_props_row(props, "Changes allowed", r->allowChanges ? "Yes" : "No", OGUI_PROP_TEXT);
        char *t = aud_local_time(r->started);
        ogui_props_row(props, "Started", t, OGUI_PROP_DIM);
        g_free(t);
        if(r->finished) {
            t = aud_local_time(r->finished);
            ogui_props_row(props, "Finished", t, OGUI_PROP_DIM);
            g_free(t);
        }
        ogui_props_row(props, "Outcome", ga_results_outcome(r), OGUI_PROP_TEXT);
        ogui_props_row(props, "Folder", avm_run_dir(a->run), OGUI_PROP_MONO | OGUI_PROP_WRAP);
    } else {
        ogui_props_note(props, "No run yet. Choose the tests, then Start.");
    }
    aud_props_show(a, a->tab == AUD_TAB_RUN ? "Run" : "Results", props);
    page_tests_update_tree(a);
}

static GtkWidget *results_table(Aud *a, OguiRowFunc on_select) {
    static const ogui_column cols[] = {
        {"Test", 0, OGUI_COL_TEXT, R_TITLE},
        {"Clause", 190, OGUI_COL_DIM, R_CLAUSE},
        {"Time", 90, OGUI_COL_TEXT, R_TIME},
    };
    GtkWidget *t = ogui_table_new(cols, G_N_ELEMENTS(cols));
    aud_table_add_verdict_column(t, "Result", R_VERDICT, 150, 0);
    ogui_table_on_select(t, on_select, a);
    gtk_widget_set_vexpand(t, TRUE);
    return t;
}

GtkWidget *page_run_new(Aud *a) {
    AudResults *s = g_new0(AudResults, 1);
    s->a = a;
    a->results = s;
    GtkWidget *page = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_widget_add_css_class(page, "aud-page");
    s->banner = ogui_banner_new(0, "");
    gtk_widget_set_visible(s->banner, FALSE);
    gtk_box_append(GTK_BOX(page), s->banner);
    GtkWidget *prog = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 14);
    gtk_widget_add_css_class(prog, "aud-progress-row");
    s->runGroup = GTK_LABEL(gtk_label_new("No run yet"));
    gtk_widget_add_css_class(GTK_WIDGET(s->runGroup), "aud-group");
    gtk_label_set_width_chars(s->runGroup, 22);
    gtk_label_set_xalign(s->runGroup, 0);
    gtk_label_set_ellipsize(s->runGroup, PANGO_ELLIPSIZE_END);
    s->progress = GTK_PROGRESS_BAR(gtk_progress_bar_new());
    gtk_widget_add_css_class(GTK_WIDGET(s->progress), "aud-progress");
    gtk_widget_set_hexpand(GTK_WIDGET(s->progress), TRUE);
    gtk_widget_set_valign(GTK_WIDGET(s->progress), GTK_ALIGN_CENTER);
    s->runCount = GTK_LABEL(gtk_label_new(NULL));
    gtk_box_append(GTK_BOX(prog), GTK_WIDGET(s->runGroup));
    gtk_box_append(GTK_BOX(prog), GTK_WIDGET(s->progress));
    gtk_box_append(GTK_BOX(prog), GTK_WIDGET(s->runCount));
    gtk_box_append(GTK_BOX(page), prog);
    s->runTable = results_table(a, on_run_row);
    gtk_box_append(GTK_BOX(page), s->runTable);
    s->runPage = page;
    return page;
}

GtkWidget *page_results_new(Aud *a) {
    AudResults *s = a->results;
    GtkWidget *page = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_widget_add_css_class(page, "aud-page");
    GtkWidget *head = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    gtk_widget_add_css_class(head, "aud-headline");
    s->headIcon = gtk_image_new();
    gtk_image_set_pixel_size(GTK_IMAGE(s->headIcon), 28);
    gtk_widget_set_valign(s->headIcon, GTK_ALIGN_CENTER);
    GtkWidget *texts = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
    s->headTitle = GTK_LABEL(gtk_label_new(NULL));
    gtk_widget_add_css_class(GTK_WIDGET(s->headTitle), "aud-headline-title");
    gtk_label_set_xalign(s->headTitle, 0);
    s->headLine = GTK_LABEL(gtk_label_new(NULL));
    gtk_widget_add_css_class(GTK_WIDGET(s->headLine), "aud-dim");
    gtk_label_set_xalign(s->headLine, 0);
    gtk_label_set_wrap(s->headLine, TRUE);
    gtk_box_append(GTK_BOX(texts), GTK_WIDGET(s->headTitle));
    gtk_box_append(GTK_BOX(texts), GTK_WIDGET(s->headLine));
    gtk_box_append(GTK_BOX(head), s->headIcon);
    gtk_box_append(GTK_BOX(head), texts);
    gtk_box_append(GTK_BOX(page), head);

    GtkWidget *filter = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 18);
    gtk_widget_add_css_class(filter, "aud-filter");
    GtkWidget *sl = gtk_label_new("Show");
    gtk_widget_add_css_class(sl, "ogui-strong");
    gtk_box_append(GTK_BOX(filter), sl);
    for(int v = 0; v < GA_VERDICT_COUNT; v++) {
        s->show[v] = GTK_CHECK_BUTTON(gtk_check_button_new_with_label(aud_verdict_text(v)));
        gtk_check_button_set_active(s->show[v], TRUE);
        g_signal_connect(s->show[v], "toggled", G_CALLBACK(on_filter), a);
        gtk_box_append(GTK_BOX(filter), GTK_WIDGET(s->show[v]));
    }
    gtk_box_append(GTK_BOX(page), filter);
    s->resTable = results_table(a, on_result_row);
    gtk_box_append(GTK_BOX(page), s->resTable);
    s->resPage = page;
    show_headline(a);
    g_signal_connect(ogui_shell_search(a->shell, NULL), "search-changed", G_CALLBACK(on_find), a);
    return page;
}

void page_results_free(Aud *a) {
    AudResults *s = a->results;
    if(!s)
        return;
    g_free(s->selected);
    g_free(s);
    a->results = NULL;
}
