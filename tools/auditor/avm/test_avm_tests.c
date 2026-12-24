/* OpenGDS Auditor view-model - tests of the test list and the choice of
 * tests (avm_tests.h), checked against the engine's own --only rule.
 * SPDX-License-Identifier: MPL-2.0 */
#include <string.h>

#include "avm_tests.h"
#include "gdsaudit/plan.h"

#include "common/banned.h"

static const char *const listing =
    "SRV-UPD-01\t12 §7.10.4\tAccepts a certificate from its CA\t1\t0\n"
    "SRV-TL-01\t12 §7.8.2.1\tReads the trust list\t0\t0\n"
    "SRV-PER-01\t12 §7.10.6\tApplied changes survive a restart\t1\t1\n"
    "not a record line\n"
    "gds.dir.unregister\t12 §6.5.8\tUnregister\t1\t0\n"
    "gds.dir.unregister_revokes\t12 §6.5.8\tUnregister revokes\t1\t0\n"
    "gds.zz.new\t12 §1\tSomething new\t0\t1\n";

static void test_parse(void) {
    GPtrArray *a = avm_tests_parse(listing);
    g_assert_cmpuint(a->len, ==, 6);
    const AvmTest *t = g_ptr_array_index(a, 0);
    g_assert_cmpstr(t->id, ==, "SRV-UPD-01");
    g_assert_cmpstr(t->clause, ==, "12 §7.10.4");
    g_assert_cmpstr(t->group, ==, "Certificate update"); /* from the catalogue */
    g_assert_true(t->changes);
    g_assert_cmpstr(avm_test_does(t), ==, "Changes");
    t = g_ptr_array_index(a, 2);
    g_assert_cmpstr(avm_test_does(t), ==, "Changes, operator");
    t = g_ptr_array_index(a, 3);
    g_assert_cmpstr(t->group, ==, "Directory"); /* GDS prefix */
    t = g_ptr_array_index(a, 5);
    g_assert_cmpstr(t->group, ==, "Other");
    g_assert_cmpstr(avm_test_does(t), ==, "Operator");
    GPtrArray *g = avm_tests_groups(a);
    g_assert_cmpuint(g->len, ==, 5);
    g_assert_cmpstr(g_ptr_array_index(g, 1), ==, "Trust list write");
    g_ptr_array_unref(g);
    g_ptr_array_unref(a);
    a = avm_tests_parse(NULL);
    g_assert_cmpuint(a->len, ==, 0);
    g_ptr_array_unref(a);
}

/* The value the UI writes chooses exactly the ticked tests, by the rule
 * the engine applies. */
static void test_only(void) {
    GPtrArray *a = avm_tests_parse(listing);
    GHashTable *chosen = g_hash_table_new(g_str_hash, g_str_equal);
    for(guint i = 0; i < a->len; i++)
        g_hash_table_add(chosen, ((AvmTest *)g_ptr_array_index(a, i))->id);
    char *only = avm_tests_only(a, chosen);
    g_assert_null(only); /* all: no tests.only */
    g_hash_table_remove(chosen, "gds.dir.unregister_revokes");
    g_hash_table_remove(chosen, "SRV-TL-01");
    only = avm_tests_only(a, chosen);
    g_assert_cmpstr(only, ==, "SRV-UPD-01,SRV-PER-01,=gds.dir.unregister,gds.zz.new");
    AvmPlan p;
    avm_plan_init(&p);
    avm_plan_set_only(&p, only);
    g_assert_cmpstr(avm_plan_only(&p), ==, only);
    for(guint i = 0; i < a->len; i++) {
        const AvmTest *t = g_ptr_array_index(a, i);
        gboolean want = g_hash_table_contains(chosen, t->id);
        g_assert_cmpint(avm_test_chosen(&p, t), ==, want);
        g_assert_cmpint(ga_plan_only_match(only, t->id), ==, want);
    }
    avm_plan_set_only(&p, NULL);
    g_assert_null(avm_plan_only(&p));
    g_assert_true(avm_test_chosen(&p, g_ptr_array_index(a, 0)));
    avm_plan_set_only(&p, ""); /* none: no key, and no test is chosen */
    g_assert_true(p.noTests);
    g_assert_null(avm_plan_only(&p));
    for(guint i = 0; i < a->len; i++)
        g_assert_false(avm_test_chosen(&p, g_ptr_array_index(a, i)));
    GKeyFile *k = g_key_file_new(); /* a loaded form says what it has */
    avm_plan_from_keyfile(&p, k, "plan");
    g_assert_false(p.noTests);
    g_key_file_unref(k);
    g_free(only);
    g_hash_table_remove_all(chosen);
    only = avm_tests_only(a, chosen);
    g_assert_cmpstr(only, ==, ""); /* none */
    g_free(only);
    /* the headless prefix form still works */
    g_assert_true(ga_plan_only_match("SRV-TL", "SRV-TL-07"));
    g_assert_false(ga_plan_only_match("SRV-TL", "SRV-TXN-01"));
    g_assert_true(ga_plan_only_match("SRV-X,SRV-TL", "SRV-TL-07"));
    g_assert_false(ga_plan_only_match("=SRV-TL", "SRV-TL-07"));
    g_assert_false(ga_plan_only_match(",,", "SRV-TL-07"));
    g_assert_false(ga_plan_only_match("=", "SRV-TL-07"));
    avm_plan_clear(&p);
    g_hash_table_unref(chosen);
    g_ptr_array_unref(a);
}

int main(int argc, char **argv) {
    g_test_init(&argc, &argv, NULL);
    g_test_add_func("/avm/tests/parse", test_parse);
    g_test_add_func("/avm/tests/only", test_only);
    return g_test_run();
}
