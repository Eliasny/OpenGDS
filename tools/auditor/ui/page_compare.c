/* OpenGDS Auditor desktop UI - the Compare runs tab (drawing 18): two runs
 * of one target side by side, for example before and after a firmware
 * update. The tree lists the past runs (the run folders under the user
 * data folder, avm_history.c) by target; choosing a run compares it with
 * the run of the same target before it.
 *
 * The verdicts are those of the two events files; the Change column only
 * names how they differ.
 * SPDX-License-Identifier: MPL-2.0 */
#include <string.h>

#include "aud.h"
#include "avm_history.h"

#include "common/banned.h"

enum { C_TITLE = 0, C_CLAUSE, C_A, C_B, C_CHANGE, C_N };

struct AudCompare {
    Aud *a;
    GtkWidget *nav, *table;
    GtkColumnViewColumn *colA, *colB;
    GtkLabel *title, *line;
    GPtrArray *entries; /* AvmHistoryEntry* */
    ga_results ra, rb;
    char *labelA, *labelB;
    size_t fixed, still, added;
    gboolean loaded, syncing;
};

static char *when(const char *iso) {
    return aud_local_time(iso);
}

static void reset(AudCompare *c) {
    if(c->loaded) {
        ga_results_free(&c->ra);
        ga_results_free(&c->rb);
    }
    memset(&c->ra, 0, sizeof(c->ra));
    memset(&c->rb, 0, sizeof(c->rb));
    g_clear_pointer(&c->labelA, g_free);
    g_clear_pointer(&c->labelB, g_free);
    c->loaded = FALSE;
    c->fixed = c->still = c->added = 0;
}

static const ga_result *find(const ga_results *r, const char *id) {
    for(size_t i = 0; i < r->n; i++)
        if(r->items[i].id && !strcmp(r->items[i].id, id))
            return &r->items[i];
    return NULL;
}

static int verdict_of(const ga_result *x) {
    return !x ? -3 : x->done ? (int)x->verdict : -2;
}

static gboolean bad(int v) {
    return v == GA_FAIL || v == GA_WARN;
}

static const char *change_of(AudCompare *c, int va, int vb) {
    if(va == -3)
        return "Only in the newer run";
    if(vb == -3)
        return "Only in the older run";
    if(va == vb)
        return va == GA_FAIL ? (c->still++, "Still fails") : "Same";
    if(vb == GA_FAIL)
        return c->added++, "New failure";
    if(bad(va) && vb == GA_PASS)
        return c->fixed++, "Fixed";
    return "Changed";
}

static void add_row(AudCompare *c, GListStore *st, const ga_result *xa, const ga_result *xb) {
    const ga_result *x = xb ? xb : xa;
    int va = verdict_of(xa), vb = verdict_of(xb);
    char sa[8], sb[8];
    g_snprintf(sa, sizeof(sa), "%d", va);
    g_snprintf(sb, sizeof(sb), "%d", vb);
    const char *texts[C_N] = {x->title ? x->title : x->id, x->clause, va == -3 ? "" : sa,
                              vb == -3 ? "" : sb, change_of(c, va, vb)};
    OguiRow *r = ogui_row_new(x->id, texts, C_N);
    g_list_store_append(st, r);
    g_object_unref(r);
}

static void show(Aud *a) {
    AudCompare *c = a->compare;
    GListStore *st = ogui_table_store(c->table);
    g_list_store_remove_all(st);
    c->fixed = c->still = c->added = 0;
    if(!c->loaded) {
        gtk_label_set_text(c->title, "Choose a run on the left");
        gtk_label_set_text(c->line, "It is compared with the run of the same target before it.");
        aud_set_counts(a, NULL, NULL, NULL, NULL, NULL);
        return;
    }
    for(size_t i = 0; i < c->rb.n; i++)
        add_row(c, st, find(&c->ra, c->rb.items[i].id), &c->rb.items[i]);
    for(size_t i = 0; i < c->ra.n; i++)
        if(!find(&c->rb, c->ra.items[i].id))
            add_row(c, st, &c->ra.items[i], NULL);
    gtk_column_view_column_set_title(c->colA, c->labelA);
    gtk_column_view_column_set_title(c->colB, c->labelB);
    char *fx = c->fixed ? aud_count_text(c->fixed, "fault", "faults") : g_strdup("no faults");
    char *ad = c->added ? g_strdup_printf("adds %zu", c->added) : g_strdup("adds none");
    char *t = g_strdup_printf("The run of %s fixes %s and %s", c->labelB, fx, ad);
    gtk_label_set_text(c->title, t);
    g_free(t);
    g_free(fx);
    g_free(ad);
    GString *l = g_string_new(NULL);
    g_string_append_printf(l, "Compared with the run of %s on %s.", c->labelA,
                           c->rb.target ? c->rb.target : "the same target");
    if(c->still)
        g_string_append_printf(l, " %zu %s still %s.", c->still, c->still == 1 ? "test" : "tests",
                               c->still == 1 ? "fails" : "fail");
    if(c->ra.target && c->rb.target && strcmp(c->ra.target, c->rb.target) != 0)
        g_string_append_printf(l, " The older run was of %s.", c->ra.target);
    gtk_label_set_text(c->line, l->str);
    g_string_free(l, TRUE);
    aud_set_counts(a, g_strdup("2 runs"), g_strdup_printf("%zu fixed", c->fixed),
                   c->still ? g_strdup_printf("%zu still %s", c->still,
                                              c->still == 1 ? "fails" : "fail")
                            : NULL,
                   NULL, aud_count_text(c->added, "new failure", "new failures"));
}

static gboolean load(const char *dir, ga_results *r, GError **error) {
    char *path = g_build_filename(dir, "events.jsonl", NULL);
    char err[256] = "";
    gboolean ok = ga_results_load(path, r, err, sizeof(err));
    if(!ok)
        g_set_error(error, G_FILE_ERROR, G_FILE_ERROR_FAILED, "%s: %s", path, err);
    g_free(path);
    return ok;
}

gboolean page_compare_open(Aud *a, const char *dirA, const char *dirB, GError **error) {
    AudCompare *c = a->compare;
    reset(c);
    if(!load(dirA, &c->ra, error) || !load(dirB, &c->rb, error)) {
        ga_results_free(&c->ra);
        ga_results_free(&c->rb);
        memset(&c->ra, 0, sizeof(c->ra));
        memset(&c->rb, 0, sizeof(c->rb));
        show(a);
        return FALSE;
    }
    c->loaded = TRUE;
    c->labelA = when(c->ra.started);
    c->labelB = when(c->rb.started);
    show(a);
    return TRUE;
}

/* ---- the runs tree ---- */

static const char *entry_icon(const AvmHistoryEntry *e) {
    if(e->counts[GA_FAIL])
        return aud_verdict_icon(GA_FAIL);
    return !strcmp(e->outcome, "Passed") ? aud_verdict_icon(GA_PASS)
                                         : aud_verdict_icon(GA_NOT_TESTED);
}

void page_compare_reload(Aud *a) {
    AudCompare *c = a->compare;
    if(!c)
        return;
    if(c->entries)
        g_ptr_array_unref(c->entries);
    char *root = avm_history_dir();
    c->entries = avm_history_list(root);
    g_free(root);
    c->syncing = TRUE;
    ogui_nav_clear(c->nav);
    for(guint i = 0; i < c->entries->len; i++) {
        const AvmHistoryEntry *e = g_ptr_array_index(c->entries, i);
        char *tid = g_strconcat("t:", e->profile, " ", e->target, NULL);
        OguiNavItem *t = ogui_nav_find(c->nav, tid);
        if(!t) {
            t = ogui_nav_add(c->nav, NULL, tid,
                             !strcmp(e->profile, "gds") ? "server" : "cpu",
                             e->target && *e->target ? e->target : e->profile);
            ogui_nav_item_set_expanded(t, i == 0);
        }
        g_free(tid);
        char *rid = g_strdup_printf("r:%u", i);
        char *label = when(e->started);
        OguiNavItem *it = ogui_nav_add(c->nav, t, rid, entry_icon(e), label);
        char *count = e->counts[GA_FAIL] ? g_strdup_printf("%zu fail", e->counts[GA_FAIL])
                                         : g_strdup(e->outcome);
        ogui_nav_item_set_count(it, count);
        g_free(count);
        g_free(label);
        g_free(rid);
    }
    if(!c->entries->len)
        ogui_nav_add(c->nav, NULL, "none", "history", "No runs yet");
    c->syncing = FALSE;
}

static void on_nav(GtkWidget *nav, const char *id, gpointer data) {
    (void)nav;
    Aud *a = data;
    AudCompare *c = a->compare;
    if(c->syncing || !id || !g_str_has_prefix(id, "r:"))
        return;
    guint i = (guint)g_ascii_strtoull(id + 2, NULL, 10);
    if(i >= c->entries->len)
        return;
    const AvmHistoryEntry *b = g_ptr_array_index(c->entries, i);
    /* the run of the same target before it (the list is newest first) */
    const AvmHistoryEntry *prev = NULL;
    for(guint k = i + 1; k < c->entries->len && !prev; k++) {
        const AvmHistoryEntry *x = g_ptr_array_index(c->entries, k);
        if(!g_strcmp0(x->target, b->target) && !g_strcmp0(x->profile, b->profile))
            prev = x;
    }
    if(!prev) {
        reset(c);
        show(a);
        gtk_label_set_text(c->title, "No earlier run of this target");
        gtk_label_set_text(c->line, "Run the plan again, for example after a firmware update, "
                                    "and compare the two runs here.");
        return;
    }
    GError *e = NULL;
    if(!page_compare_open(a, prev->dir, b->dir, &e))
        ogui_show_message(a->win, "The runs were not compared", e ? e->message : "");
    g_clear_error(&e);
}

static void on_row(GtkWidget *table, OguiRow *row, gpointer data) {
    (void)table;
    Aud *a = data;
    AudCompare *c = a->compare;
    if(!row || !c->loaded)
        return;
    const char *id = ogui_row_get_id(row);
    GtkWidget *props = ogui_props_new();
    const struct {
        const ga_results *r;
        const char *label;
    } sides[] = {{&c->ra, c->labelA}, {&c->rb, c->labelB}};
    for(size_t s = 0; s < G_N_ELEMENTS(sides); s++) {
        const ga_result *x = find(sides[s].r, id);
        ogui_props_group(props, sides[s].label);
        if(!x) {
            ogui_props_note(props, "Not in this run.");
            continue;
        }
        int v = verdict_of(x);
        ogui_props_row(props, "Verdict", aud_verdict_text(v),
                       v == GA_FAIL ? OGUI_PROP_FAIL : OGUI_PROP_TEXT);
        ogui_props_row(props, "Found", x->evidence ? x->evidence : "", OGUI_PROP_WRAP);
        if(x->done) {
            char *t = g_strdup_printf("%.1f s", x->ms / 1000.0);
            ogui_props_row(props, "Time", t, OGUI_PROP_DIM);
            g_free(t);
        }
    }
    ogui_props_group(props, "Test");
    ogui_props_row(props, "Test id", id, OGUI_PROP_MONO);
    ogui_props_row(props, "Clause", ogui_row_get_text(row, C_CLAUSE), OGUI_PROP_WRAP);
    GtkWidget *sc = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(sc), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(sc), props);
    aud_props_show(a, ogui_row_get_text(row, C_TITLE), sc);
}

void page_compare_selected(Aud *a) {
    AudCompare *c = a->compare;
    page_compare_reload(a);
    show(a);
    GtkWidget *props = ogui_props_new();
    ogui_props_group(props, "Compare runs");
    ogui_props_note(props, "Choose a run in the tree: it is compared with the run of the same "
                           "target before it. Choose a test to see both verdicts.");
    if(c->loaded) {
        ogui_props_row(props, "Older run", c->labelA, OGUI_PROP_TEXT);
        ogui_props_row(props, "Newer run", c->labelB, OGUI_PROP_TEXT);
        ogui_props_row(props, "Outcome then", ga_results_outcome(&c->ra), OGUI_PROP_TEXT);
        ogui_props_row(props, "Outcome now", ga_results_outcome(&c->rb), OGUI_PROP_TEXT);
    }
    aud_props_show(a, "Compare runs", props);
}

GtkWidget *page_compare_new(Aud *a) {
    AudCompare *c = g_new0(AudCompare, 1);
    c->a = a;
    a->compare = c;
    GtkWidget *page = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_widget_add_css_class(page, "aud-page");
    GtkWidget *head = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
    gtk_widget_add_css_class(head, "aud-headline");
    c->title = GTK_LABEL(gtk_label_new(NULL));
    gtk_widget_add_css_class(GTK_WIDGET(c->title), "aud-headline-title");
    gtk_label_set_xalign(c->title, 0);
    c->line = GTK_LABEL(gtk_label_new(NULL));
    gtk_widget_add_css_class(GTK_WIDGET(c->line), "aud-dim");
    gtk_label_set_xalign(c->line, 0);
    gtk_label_set_wrap(c->line, TRUE);
    gtk_box_append(GTK_BOX(head), GTK_WIDGET(c->title));
    gtk_box_append(GTK_BOX(head), GTK_WIDGET(c->line));
    gtk_box_append(GTK_BOX(page), head);

    static const ogui_column cols[] = {
        {"Test", 0, OGUI_COL_TEXT, C_TITLE},
        {"Clause", 150, OGUI_COL_DIM, C_CLAUSE},
        {"Change", 150, OGUI_COL_TEXT, C_CHANGE},
    };
    c->table = ogui_table_new(cols, G_N_ELEMENTS(cols));
    aud_table_add_verdict_column(c->table, "Older run", C_A, 140, 2);
    aud_table_add_verdict_column(c->table, "Newer run", C_B, 140, 3);
    GListModel *colsModel = gtk_column_view_get_columns(ogui_table_view(c->table));
    c->colA = g_list_model_get_item(colsModel, 2);
    c->colB = g_list_model_get_item(colsModel, 3);
    g_object_unref(c->colA); /* the view keeps them */
    g_object_unref(c->colB);
    ogui_table_on_select(c->table, on_row, a);
    gtk_widget_set_vexpand(c->table, TRUE);
    gtk_box_append(GTK_BOX(page), c->table);

    c->nav = ogui_nav_new();
    ogui_nav_on_select(c->nav, on_nav, a);
    a->navRuns = ogui_panel_new("Runs", c->nav);
    show(a);
    return page;
}

void page_compare_free(Aud *a) {
    AudCompare *c = a->compare;
    if(!c)
        return;
    reset(c);
    if(c->entries)
        g_ptr_array_unref(c->entries);
    g_free(c);
    a->compare = NULL;
}
