/* OpenGDS Auditor desktop UI - the Tests tab (drawing 17): the preset and
 * the checklist of the tests the plan runs, filed by the catalogue's
 * groups; the tree on the left is the test plan, which during and after a
 * run shows each group's outcome.
 *
 * The checklist writes tests.only, the same key the headless tool takes
 * (--only), so a saved plan runs the same tests headless.
 * SPDX-License-Identifier: MPL-2.0 */
#include <string.h>

#include "aud.h"

#include "common/banned.h"

#define CERT_LINE "Every test, with all operator steps."

enum { T_TITLE = 0, T_CLAUSE, T_DOES, T_CHECK, T_N };

struct AudTests {
    Aud *a;
    GtkCheckButton *preset[AVM_PRESET_COUNT];
    GtkLabel *certLine; /* the certification card's line */
    GtkWidget *table, *nav;
    GtkLabel *note, *changesNote;
    GHashTable *chosen; /* test ids (borrowed from a->tests) */
    char *group;        /* the group shown, or NULL for all */
    char *find;         /* the search text, or NULL */
    gboolean planProps; /* the properties show the plan, not one test */
    gboolean syncing;
};

static gboolean matches_find(const AvmTest *t, const char *find) {
    if(!find || !*find)
        return TRUE;
    char *needle = g_utf8_casefold(find, -1);
    char *hay = g_strdup_printf("%s %s %s %s", t->id, t->title, t->clause, t->group);
    char *h = g_utf8_casefold(hay, -1);
    gboolean ok = strstr(h, needle) != NULL;
    g_free(needle);
    g_free(hay);
    g_free(h);
    return ok;
}

guint page_tests_chosen_count(Aud *a) {
    return a->testsPage && a->testsPage->chosen ? g_hash_table_size(a->testsPage->chosen) : 0;
}

static void fill_table(Aud *a) {
    AudTests *t = a->testsPage;
    GListStore *st = ogui_table_store(t->table);
    g_list_store_remove_all(st);
    if(!a->tests) {
        gtk_label_set_text(t->note, a->testsError ? a->testsError : "No tests.");
        return;
    }
    const char *last = NULL;
    guint shown = 0, changes = 0;
    for(guint i = 0; i < a->tests->len; i++) {
        const AvmTest *x = g_ptr_array_index(a->tests, i);
        if(x->changes && g_hash_table_contains(t->chosen, x->id))
            changes++;
        if((t->group && strcmp(t->group, x->group) != 0) || !matches_find(x, t->find))
            continue;
        if(!t->group && g_strcmp0(last, x->group) != 0) {
            const char *g[T_N] = {x->group, NULL, NULL, NULL};
            char *gid = g_strconcat("g:", x->group, NULL);
            OguiRow *gr = ogui_row_new(gid, g, T_N);
            ogui_row_set_group(gr, TRUE);
            g_list_store_append(st, gr);
            g_object_unref(gr);
            g_free(gid);
        }
        last = x->group;
        const char *texts[T_N] = {x->title, x->clause, avm_test_does(x),
                                  g_hash_table_contains(t->chosen, x->id) ? "1" : "0"};
        OguiRow *r = ogui_row_new(x->id, texts, T_N);
        g_list_store_append(st, r);
        g_object_unref(r);
        shown++;
    }
    char *s = t->group ? g_strdup_printf("Showing the %u tests of %s. Choose the plan on the left "
                                         "to see every group.",
                                         shown, t->group)
                       : g_strdup_printf("Showing %u of %u tests. %u chosen.", shown,
                                         a->tests->len, g_hash_table_size(t->chosen));
    gtk_label_set_text(t->note, s);
    g_free(s);
    gboolean quick = !a->plan.allowChanges && a->plan.profile != AVM_PROFILE_CLIENT;
    if(quick && changes) {
        char *c = g_strdup_printf("Changes are not allowed in this plan: the %u chosen tests that "
                                  "change the device give Not tested.",
                                  changes);
        gtk_label_set_text(t->changesNote, c);
        g_free(c);
    }
    gtk_widget_set_visible(GTK_WIDGET(t->changesNote), quick && changes);
}

/* ---- the test plan tree ---- */

static const char *group_icon(int state, guint chosen, guint total) {
    if(state == -3) /* not in a run: the choice */
        return chosen == 0 ? "square" : chosen == total ? "square-check-big" : "square-dashed";
    return aud_verdict_icon(state);
}

void page_tests_update_tree(Aud *a) {
    AudTests *t = a->testsPage;
    if(!t || !a->tests)
        return;
    gboolean showRun = a->run && (a->tab == AUD_TAB_RUN || a->tab == AUD_TAB_RESULTS);
    GPtrArray *groups = avm_tests_groups(a->tests);
    for(guint g = 0; g < groups->len; g++) {
        const char *name = g_ptr_array_index(groups, g);
        guint total = 0, chosen = 0;
        for(guint i = 0; i < a->tests->len; i++) {
            const AvmTest *x = g_ptr_array_index(a->tests, i);
            if(strcmp(x->group, name) != 0)
                continue;
            total++;
            chosen += g_hash_table_contains(t->chosen, x->id) ? 1 : 0;
        }
        char *id = g_strconcat("g:", name, NULL);
        OguiNavItem *it = ogui_nav_find(t->nav, id);
        g_free(id);
        if(!it)
            continue;
        int state = -3;
        guint done = 0, inRun = 0;
        if(showRun)
            state = page_results_group_state(a, name, &done, &inRun);
        char *count = state == -3 ? (chosen == total ? g_strdup_printf("%u", total)
                                                     : g_strdup_printf("%u of %u", chosen, total))
                                  : g_strdup_printf("%u", inRun);
        ogui_nav_item_set_icon(it, group_icon(state, chosen, total));
        ogui_nav_item_set_count(it, count);
        g_free(count);
    }
    g_ptr_array_unref(groups);
}

/* The tree's root names the plan's target; g_free it. */
static char *root_label(const Aud *a) {
    return g_strdup_printf("%s (%s profile)", aud_target_name(a),
                           avm_profile_name(a->plan.profile));
}

static void fill_tree(Aud *a) {
    AudTests *t = a->testsPage;
    t->syncing = TRUE;
    ogui_nav_clear(t->nav);
    char *label = root_label(a);
    OguiNavItem *root = ogui_nav_add(t->nav, NULL, "plan",
                                     a->plan.profile == AVM_PROFILE_GDS ? "server" : "cpu", label);
    g_free(label);
    if(a->tests) {
        GPtrArray *groups = avm_tests_groups(a->tests);
        for(guint g = 0; g < groups->len; g++) {
            const char *name = g_ptr_array_index(groups, g);
            char *id = g_strconcat("g:", name, NULL);
            ogui_nav_add(t->nav, root, id, "square", name);
            g_free(id);
        }
        g_ptr_array_unref(groups);
    }
    char *sel = t->group ? g_strconcat("g:", t->group, NULL) : g_strdup("plan");
    if(!ogui_nav_select(t->nav, sel)) {
        g_clear_pointer(&t->group, g_free);
        ogui_nav_select(t->nav, "plan");
    }
    g_free(sel);
    t->syncing = FALSE;
    page_tests_update_tree(a);
}

static void on_nav(GtkWidget *nav, const char *id, gpointer data) {
    (void)nav;
    Aud *a = data;
    AudTests *t = a->testsPage;
    if(t->syncing || !id)
        return;
    g_clear_pointer(&t->group, g_free);
    if(g_str_has_prefix(id, "g:"))
        t->group = g_strdup(id + 2);
    if(a->tab == AUD_TAB_RUN || a->tab == AUD_TAB_RESULTS)
        page_results_show_group(a, t->group);
    else
        fill_table(a);
}

static void show_plan_props(Aud *a) {
    AudTests *t = a->testsPage;
    GtkWidget *props = ogui_props_new();
    ogui_props_group(props, "Plan");
    ogui_props_row(props, "Preset", avm_preset_label(a->plan.preset), OGUI_PROP_TEXT);
    char *n = g_strdup_printf("%u of %u", g_hash_table_size(t->chosen),
                              a->tests ? a->tests->len : 0);
    ogui_props_row(props, "Tests chosen", n, OGUI_PROP_TEXT);
    g_free(n);
    ogui_props_row(props, "Changes allowed", a->plan.allowChanges ? "Yes" : "No", OGUI_PROP_TEXT);
    ogui_props_row(props, "Specification", "OPC 10000-12, v1.05.07", OGUI_PROP_DIM);
    ogui_props_note(props, avm_plan_description(&a->plan));
    char *const *crls = avm_plan_kept_crls(&a->plan);
    if(crls) {
        ogui_props_group(props, "CRLs from the plan");
        for(; *crls; crls++)
            ogui_props_row(props, "CRL", *crls,
                           OGUI_PROP_MONO | OGUI_PROP_WRAP); // NOLINT(clang-analyzer-optin.core.EnumCastOutOfRange)
    }
    if(a->planFile) {
        ogui_props_group(props, "Plan file");
        ogui_props_row(props, "File", a->planFile, OGUI_PROP_MONO | OGUI_PROP_WRAP);
        ogui_props_note(props, "The same run without the window: gdsaudit run PLAN.toml");
    }
    aud_props_show(a, "Test plan", props);
    t->planProps = TRUE;
}

/* The cards say what their preset runs; the plan's own one, what this plan
 * runs. */
static void describe_presets(Aud *a) {
    AudTests *t = a->testsPage;
    for(int i = 0; i < AVM_PRESET_COUNT; i++)
        gtk_widget_set_tooltip_text(GTK_WIDGET(t->preset[i]),
                                    i == (int)a->plan.preset
                                        ? avm_plan_description(&a->plan)
                                        : avm_preset_description((AvmPreset)i));
    const char *line = a->plan.preset == AVM_PRESET_CERT && avm_plan_slow_left_out(&a->plan)
                           ? "Slow tests off. All operator steps."
                           : CERT_LINE;
    gtk_label_set_text(t->certLine, line);
    gtk_widget_set_tooltip_text(GTK_WIDGET(t->certLine), line);
}

/* The plan's properties follow the plan and the choice; a test's stay. */
void page_tests_update_props(Aud *a) {
    if(a->testsPage->planProps && a->tab == AUD_TAB_TESTS)
        show_plan_props(a);
}

/* ---- choosing ---- */

static void write_only(Aud *a) {
    AudTests *t = a->testsPage;
    char *only = avm_tests_only(a->tests, t->chosen);
    avm_plan_set_only(&a->plan, only);
    g_free(only);
    page_tests_update_tree(a);
    aud_refresh(a);
    page_tests_update_props(a);
}

static void on_toggle(OguiRow *r, gboolean on, gpointer data) {
    Aud *a = data;
    AudTests *t = a->testsPage;
    const char *id = ogui_row_get_id(r);
    for(guint i = 0; a->tests && i < a->tests->len; i++) {
        AvmTest *x = g_ptr_array_index(a->tests, i);
        if(strcmp(x->id, id) != 0)
            continue;
        if(on)
            g_hash_table_add(t->chosen, x->id);
        else
            g_hash_table_remove(t->chosen, x->id);
    }
    ogui_row_set_text(r, T_CHECK, on ? "1" : "0");
    write_only(a);
    char *s = g_strdup_printf("%u of %u tests chosen.", g_hash_table_size(t->chosen),
                              a->tests ? a->tests->len : 0);
    gtk_label_set_text(t->note, s);
    g_free(s);
}

static void choose_shown(Aud *a, gboolean on) {
    AudTests *t = a->testsPage;
    for(guint i = 0; a->tests && i < a->tests->len; i++) {
        AvmTest *x = g_ptr_array_index(a->tests, i);
        if((t->group && strcmp(t->group, x->group) != 0) || !matches_find(x, t->find))
            continue;
        if(on)
            g_hash_table_add(t->chosen, x->id);
        else
            g_hash_table_remove(t->chosen, x->id);
    }
    write_only(a);
    fill_table(a);
}

static void on_all(GtkButton *b, gpointer data) {
    (void)b;
    choose_shown(data, TRUE);
}

static void on_none(GtkButton *b, gpointer data) {
    (void)b;
    choose_shown(data, FALSE);
}

static void on_preset(GtkCheckButton *b, gpointer data) {
    Aud *a = data;
    AudTests *t = a->testsPage;
    if(t->syncing || !gtk_check_button_get_active(b))
        return;
    for(int i = 0; i < AVM_PRESET_COUNT; i++)
        if(t->preset[i] == b)
            avm_plan_apply_preset(&a->plan, (AvmPreset)i);
    describe_presets(a);
    fill_table(a);
    aud_refresh(a);
    page_tests_update_props(a);
}

static void read_chosen(Aud *a) {
    AudTests *t = a->testsPage;
    g_hash_table_remove_all(t->chosen);
    for(guint i = 0; a->tests && i < a->tests->len; i++) {
        AvmTest *x = g_ptr_array_index(a->tests, i);
        if(avm_test_chosen(&a->plan, x))
            g_hash_table_add(t->chosen, x->id);
    }
}

void page_tests_sync(Aud *a) {
    AudTests *t = a->testsPage;
    t->syncing = TRUE;
    gtk_check_button_set_active(t->preset[a->plan.preset], TRUE);
    t->syncing = FALSE;
    describe_presets(a);
    read_chosen(a);
    fill_table(a);
    page_tests_update_tree(a);
    OguiNavItem *root = ogui_nav_find(t->nav, "plan");
    if(root) {
        char *label = root_label(a);
        ogui_nav_item_set_label(root, label);
        g_free(label);
    }
    page_tests_update_props(a);
}

void page_tests_reload(Aud *a) {
    AudTests *t = a->testsPage;
    if(!t)
        return;
    read_chosen(a);
    fill_tree(a);
    t->planProps = TRUE; /* a test shown is not one of the new list */
    page_tests_sync(a);
}

void page_tests_selected(Aud *a) {
    fill_tree(a);
    fill_table(a);
    show_plan_props(a);
}

static void on_row(GtkWidget *table, OguiRow *r, gpointer data) {
    (void)table;
    Aud *a = data;
    if(!r || ogui_row_get_group(r) || !a->tests)
        return;
    for(guint i = 0; i < a->tests->len; i++) {
        const AvmTest *x = g_ptr_array_index(a->tests, i);
        if(strcmp(x->id, ogui_row_get_id(r)) != 0)
            continue;
        GtkWidget *props = ogui_props_new();
        ogui_props_group(props, "Test");
        ogui_props_row(props, "Title", x->title, OGUI_PROP_WRAP);
        ogui_props_row(props, "Test id", x->id, OGUI_PROP_MONO);
        ogui_props_row(props, "Clause", x->clause, OGUI_PROP_WRAP);
        ogui_props_row(props, "Group", x->group, OGUI_PROP_TEXT);
        ogui_props_row(props, "What it does", avm_test_does(x), OGUI_PROP_TEXT);
        if(x->changes)
            ogui_props_note(props, "Changes the device. Its certificate and trust list are saved "
                                   "before the run and put back at the end.");
        if(x->operator)
            ogui_props_note(props, "Needs a person or a hook, for example to restart the device.");
        aud_props_show(a, "Test", props);
        a->testsPage->planProps = FALSE;
        return;
    }
}

static void on_find(GtkSearchEntry *e, gpointer data) {
    Aud *a = data;
    AudTests *t = a->testsPage;
    g_free(t->find);
    t->find = g_strdup(gtk_editable_get_text(GTK_EDITABLE(e)));
    if(a->tab == AUD_TAB_TESTS)
        fill_table(a);
}

GtkWidget *page_tests_new(Aud *a) {
    AudTests *t = g_new0(AudTests, 1);
    t->a = a;
    t->chosen = g_hash_table_new(g_str_hash, g_str_equal);
    a->testsPage = t;
    GtkWidget *page = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_widget_add_css_class(page, "aud-page");

    GtkWidget *cards = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    gtk_box_set_homogeneous(GTK_BOX(cards), TRUE);
    gtk_widget_add_css_class(cards, "aud-cards");
    gtk_widget_set_margin_top(cards, 12);
    static const char *const lines[AVM_PRESET_COUNT] = {
        "Only reads. Changes nothing.",
        "Changes certificates, then restores them.",
        CERT_LINE,
    };
    for(int i = 0; i < AVM_PRESET_COUNT; i++) {
        GtkCheckButton *rb = NULL;
        GtkWidget *card = aud_card_new(i ? t->preset[0] : NULL, avm_preset_label((AvmPreset)i),
                                       lines[i], &rb);
        gtk_box_append(GTK_BOX(cards), card);
        t->preset[i] = rb;
        if(i == AVM_PRESET_CERT) /* the card's text is its last child */
            t->certLine = GTK_LABEL(gtk_widget_get_last_child(gtk_widget_get_last_child(card)));
        g_signal_connect(rb, "toggled", G_CALLBACK(on_preset), a);
    }
    gtk_box_append(GTK_BOX(page), cards);

    static const ogui_column cols[] = {
        {"Test", 0, OGUI_COL_TEXT, T_TITLE},
        {"Clause", 190, OGUI_COL_DIM, T_CLAUSE},
        {"What it does", 170, OGUI_COL_TEXT, T_DOES},
    };
    t->table = ogui_table_new(cols, G_N_ELEMENTS(cols));
    aud_table_add_check_column(t->table, T_CHECK, on_toggle, a);
    ogui_table_on_select(t->table, on_row, a);
    gtk_widget_set_vexpand(t->table, TRUE);
    gtk_box_append(GTK_BOX(page), t->table);

    t->changesNote = GTK_LABEL(gtk_label_new(NULL));
    gtk_label_set_xalign(t->changesNote, 0);
    gtk_label_set_wrap(t->changesNote, TRUE);
    gtk_widget_add_css_class(GTK_WIDGET(t->changesNote), "aud-note");
    gtk_box_append(GTK_BOX(page), GTK_WIDGET(t->changesNote));

    GtkWidget *bar = ogui_button_bar_new();
    t->note = GTK_LABEL(gtk_label_new(NULL));
    gtk_label_set_xalign(t->note, 0);
    gtk_widget_set_hexpand(GTK_WIDGET(t->note), TRUE);
    gtk_widget_add_css_class(GTK_WIDGET(t->note), "aud-dim");
    gtk_box_append(GTK_BOX(bar), GTK_WIDGET(t->note));
    GtkWidget *all = ogui_button_new("square-check-big", "Choose all shown", FALSE);
    GtkWidget *none = ogui_button_new("square", "Choose none", FALSE);
    g_signal_connect(all, "clicked", G_CALLBACK(on_all), a);
    g_signal_connect(none, "clicked", G_CALLBACK(on_none), a);
    gtk_box_append(GTK_BOX(bar), all);
    gtk_box_append(GTK_BOX(bar), none);
    GtkWidget *start = ogui_button_new("play", "Start", TRUE);
    gtk_actionable_set_action_name(GTK_ACTIONABLE(start), "win.start");
    gtk_box_append(GTK_BOX(bar), start);
    gtk_box_append(GTK_BOX(page), bar);

    t->nav = ogui_nav_new();
    ogui_nav_on_select(t->nav, on_nav, a);
    a->navPlan = ogui_panel_new("Test plan", t->nav);
    g_signal_connect(ogui_shell_search(a->shell, NULL), "search-changed", G_CALLBACK(on_find), a);
    return page;
}

void page_tests_free(Aud *a) {
    AudTests *t = a->testsPage;
    if(!t)
        return;
    g_hash_table_unref(t->chosen);
    g_free(t->group);
    g_free(t->find);
    g_free(t);
    a->testsPage = NULL;
}
