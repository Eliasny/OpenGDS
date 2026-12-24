/* OpenGDS Auditor desktop UI - the parts of the main window and what they
 * share (Auditor plan ui/, drawings 5, 6, 16, 17 and 18 of December 2026).
 *
 * The window is the frontends' shell (src/ui, docs/ui-base.md): menus,
 * toolbar, a navigation tree, five tabs (Target, Tests, Run, Results,
 * Compare runs), a properties panel, the run log at the bottom and the
 * status bar. Each tab is one file:
 *
 *   page_target.c   what is tested: profile, connection, endpoints, saved
 *                   targets (tree), the device certificate (properties)
 *   page_tests.c    which tests: preset and the test checklist, filed by the
 *                   catalogue's groups (tree)
 *   page_results.c  the Run tab (live list and progress) and the Results
 *                   tab (filter, details of one test in the properties)
 *   page_compare.c  two runs side by side (tree of past runs)
 *
 * No file holds test logic: the run is the headless engine's (avm/avm_run.c)
 * and every verdict on screen comes from its event stream, so the window
 * shows exactly what `gdsaudit run PLAN.toml` gives.
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef GDSAUDIT_UI_AUD_H
#define GDSAUDIT_UI_AUD_H

#include <gtk/gtk.h>

#include "avm_plan.h"
#include "avm_run.h"
#include "avm_tests.h"
#include "ogui.h"
#include "results.h"

G_BEGIN_DECLS

typedef enum { AUD_TAB_TARGET = 0, AUD_TAB_TESTS, AUD_TAB_RUN, AUD_TAB_RESULTS, AUD_TAB_COMPARE,
               AUD_TAB_COUNT } AudTab;

typedef struct AudTarget AudTarget;
typedef struct AudTests AudTests;
typedef struct AudResults AudResults;
typedef struct AudCompare AudCompare;

typedef struct Aud {
    GtkApplication *app;
    OguiShell *shell;
    GtkWindow *win;
    char *engine;   /* the headless gdsaudit */
    AvmPlan plan;
    char *planFile; /* the plan file shown in the title, or NULL */
    char *targetName; /* the saved target the form is, or NULL; not kept between sessions */

    /* the tests of plan.profile, as the engine lists them */
    GPtrArray *tests; /* AvmTest*, or NULL with testsError */
    char *testsError;
    int testsProfile; /* the profile a->tests are of, -1 none */

    /* the run shown in Run and Results */
    AvmRun *run;
    gboolean replaying; /* a stored run read back */
    gboolean paused, closeWhenDone, aborting;
    gint64 runStarted;  /* monotonic µs, live runs */
    gint64 runElapsed;  /* µs at the end */
    guint tick;
    GtkWindow *promptDlg; /* the operator step on screen (weak), or NULL */
    size_t promptSeq;

    /* tabs */
    GtkWidget *page[AUD_TAB_COUNT];
    AudTab tab;
    AudTarget *target;
    AudTests *testsPage;
    AudResults *results;
    AudCompare *compare;

    /* panels; the navigation panel changes with the tab, so all are held */
    GtkWidget *navTargets, *navPlan, *navRuns;     /* ogui_panel */
    GtkWidget *props;                               /* ogui_props in the panel */
    GtkWidget *propsPanel, *propsBox;               /* panel, and its box */
    GtkWidget *log;                                 /* ogui_table of the log */

    /* status bar */
    GtkLabel *stEndpoint, *stState, *stTests, *stPass, *stFail, *stWarn, *stOther, *stElapsed;
} Aud;

/* ---- win_main.c ---- */
Aud *aud_from_window(GtkWindow *win);
void aud_status(Aud *a, const char *text);          /* the state segment */
/* The counts at the right of the status bar; takes the strings, NULL hides. */
void aud_set_counts(Aud *a, char *tests, char *pass, char *fail, char *warn, char *other);
void aud_show_tab(Aud *a, AudTab tab);
gboolean aud_running(const Aud *a);                  /* a live run is going */
void aud_plan_changed(Aud *a);                       /* profile/target/preset changed */
void aud_refresh(Aud *a);                            /* title, actions, status bar */
void aud_start(Aud *a, const char *only);            /* Start (only: one test again, or NULL) */
const char *aud_target_name(const Aud *a);           /* for headings: "PLC 7" or the URL */
/* TRUE when the plan has no test chosen, which no file can say: then a
 * message over parent says so. */
gboolean aud_refuse_no_tests(const Aud *a, GtkWindow *parent, const char *title);
/* The saved target the form is, else the plan file's name, else NULL. */
const char *aud_own_name(const Aud *a);
/* The file name Save plan as offers: "PLC 7.toml"; g_free it. */
char *aud_plan_file_name(const Aud *a);
/* The properties panel: title and the widget in it (NULL: empty). */
void aud_props_show(Aud *a, const char *title, GtkWidget *content);
/* "22.12.2026 10:39" in local time from an ISO 8601 UTC time; g_free it. */
char *aud_local_time(const char *iso);
/* Count text for the status bar etc.: "1 fail", "2 warnings" */
char *aud_count_text(size_t n, const char *one, const char *many);

/* Verdict look shared by Run, Results and Compare */
const char *aud_verdict_icon(int verdict);  /* -1 running, -2 waiting */
const char *aud_verdict_text(int verdict);
const char *aud_verdict_class(int verdict); /* CSS class or NULL */
/* A column showing a verdict (icon and word) read from row text `text`,
 * which holds the verdict number as text ("0".."4", "-1", "-2", ""). */
void aud_table_add_verdict_column(GtkWidget *table, const char *title, guint text, int width,
                                  guint position);
/* A check box column bound to row text `text` ("1" checked); toggles call
 * f with the row. */
typedef void (*AudToggleFunc)(OguiRow *row, gboolean active, gpointer data);
void aud_table_add_check_column(GtkWidget *table, guint text, AudToggleFunc f, gpointer data);
/* A selectable "card": radio button, bold title, a line under it. */
GtkWidget *aud_card_new(GtkCheckButton *group, const char *title, const char *line,
                        GtkCheckButton **radio);
/* The log at the bottom */
void aud_log(Aud *a, const char *test, const char *what, const char *detail);
void aud_log_clear(Aud *a);

/* ---- page_target.c ---- */
GtkWidget *page_target_new(Aud *a);
void page_target_sync(Aud *a);     /* plan -> form */
void page_target_read(Aud *a);     /* form -> plan */
void page_target_selected(Aud *a); /* the tab is shown */
void page_target_free(Aud *a);
void page_target_find(Aud *a);     /* Find endpoints */
void page_target_save(Aud *a);     /* Save target... */

/* ---- page_tests.c ---- */
GtkWidget *page_tests_new(Aud *a);
void page_tests_reload(Aud *a);    /* the profile's tests changed */
void page_tests_sync(Aud *a);      /* plan (preset, tests.only) -> view */
void page_tests_update_props(Aud *a); /* when the plan's are shown */
void page_tests_selected(Aud *a);
void page_tests_free(Aud *a);
/* The test plan tree: groups of the tests the plan chooses, with counts;
 * during and after a run each group shows its worst verdict. */
void page_tests_update_tree(Aud *a);
guint page_tests_chosen_count(Aud *a);

/* ---- page_results.c ---- */
GtkWidget *page_run_new(Aud *a);
GtkWidget *page_results_new(Aud *a);
void page_results_clear(Aud *a);
void page_results_event(Aud *a, const ga_event *ev);
void page_results_finished(Aud *a);
void page_results_selected(Aud *a);
void page_results_free(Aud *a);
/* The tree's group was chosen: scroll the lists to it. */
void page_results_show_group(Aud *a, const char *group);
/* The worst verdict of a group in the run shown (-1 running, -2 none yet,
 * -3 the group is not in the run). */
int page_results_group_state(Aud *a, const char *group, guint *done, guint *total);
char *page_results_bug_report(Aud *a); /* selected test, NULL if none */
void page_results_select(Aud *a, const char *id); /* in the Results tab */

/* ---- page_compare.c ---- */
GtkWidget *page_compare_new(Aud *a);
void page_compare_reload(Aud *a); /* the list of past runs */
void page_compare_selected(Aud *a);
void page_compare_free(Aud *a);
gboolean page_compare_open(Aud *a, const char *dirA, const char *dirB, GError **error);

/* ---- dialogs ---- */
typedef void (*dlg_allow_changes_done)(gboolean allowed, gpointer user);
void dlg_allow_changes_run(GtkWindow *parent, const char *target, const char *endpoint,
                           const char *thumbprint, gboolean tofu, dlg_allow_changes_done done,
                           gpointer user);
typedef void (*dlg_prompt_done)(ga_answer answer, const char *note, gpointer user);
GtkWindow *dlg_prompt_present(GtkWindow *parent, size_t seq, const char *testId,
                              const char *testTitle, const char *text, dlg_prompt_done done,
                              gpointer user);

G_END_DECLS

#endif
