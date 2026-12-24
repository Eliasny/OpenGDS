/* OpenGDS Auditor view-model - the tests of a profile (Auditor plan
 * avm/avm_tests.c): what the engine has ("gdsaudit PROFILE --list-tsv"),
 * filed under the catalogue's groups, and the choice of tests a plan runs
 * (tests.only). No GTK here, so it is tested without a display.
 *
 * Nothing here decides a verdict: the list only names the tests, and the
 * run is still the engine's, with the same --only the headless tool takes.
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef GDSAUDIT_AVM_TESTS_H
#define GDSAUDIT_AVM_TESTS_H

#include <glib.h>

#include "avm_plan.h"

typedef struct {
    char *id, *clause, *title;
    char *group;       /* "Certificate update"; never NULL */
    gboolean changes;  /* changes the target (needs changes allowed) */
    gboolean operator; /* needs a person or a hook */
} AvmTest;

/* Parse --list-tsv output: id TAB clause TAB title TAB 0|1 TAB 0|1. Lines
 * that are not records are skipped. Never NULL; g_ptr_array_unref frees. */
GPtrArray *avm_tests_parse(const char *tsv);

/* Run "ENGINE PROFILE --list-tsv" and parse it. NULL and *error if the
 * engine cannot be run or lists nothing. */
GPtrArray *avm_tests_list(const char *engine, AvmProfile profile, GError **error);

/* The group a test is filed under: the catalogue's group
 * (docs/auditor/catalogue.csv) for the server and client profiles, a name
 * for the GDS profile's id prefixes, else "Other". */
const char *avm_test_group(const char *id);

/* The groups of tests in order of first appearance (borrowed strings);
 * g_ptr_array_unref frees the array only. */
GPtrArray *avm_tests_groups(const GPtrArray *tests);

/* What the test does, for people: "Reads", "Changes", "Operator",
 * "Changes, operator". */
const char *avm_test_does(const AvmTest *t);

/* tests.only of the plan (NULL: every test) and setting it: NULL is every
 * test, "" is none (p->noTests). Both remove the key. */
const char *avm_plan_only(const AvmPlan *p);
void avm_plan_set_only(AvmPlan *p, const char *only);

/* TRUE if the plan chooses test t: FALSE when no test is chosen, else as
 * the engine decides it from tests.only (ga_plan_only_match). */
gboolean avm_test_chosen(const AvmPlan *p, const AvmTest *t);

/* The tests.only value that chooses exactly the ids in chosen out of
 * tests: NULL if all of them are chosen, "" if none is. An id is written
 * whole ("=ID") where it is the prefix of another test's id. g_free it. */
char *avm_tests_only(const GPtrArray *tests, GHashTable *chosen);

#endif
