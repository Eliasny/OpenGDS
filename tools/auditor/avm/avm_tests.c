/* OpenGDS Auditor view-model - the tests of a profile (avm_tests.h).
 * SPDX-License-Identifier: MPL-2.0 */
#include "avm_tests.h"

#include <gio/gio.h>
#include <string.h>

#include "cu.h"
#include "gdsaudit/plan.h"

#include "common/banned.h"

static void test_free(gpointer p) {
    AvmTest *t = p;
    g_free(t->id);
    g_free(t->clause);
    g_free(t->title);
    g_free(t->group);
    g_free(t);
}

/* The GDS profile's tests are not in the server/client catalogue: their id
 * prefix names the part of OPC 10000-12 they test (profile_gds/test_spec_*.c). */
static const struct {
    const char *prefix, *group;
} gdsGroups[] = {
    {"gds.model.", "Address space"},
    {"gds.sec.", "Security"},
    {"gds.acc.", "Access rights"},
    {"gds.dir.", "Directory"},
    {"gds.qry.", "Queries"},
    {"gds.cm.", "Certificate management"},
    {"gds.tl.", "Trust lists"},
    {"gds.ev.", "Events"},
    {"gds.kc.", "Key credentials"},
    {"gds.az.", "Authorization service"},
    {"gds.p18.", "Users and roles"},
    /* the server profile's last step, not a catalogue test */
    {"SRV-RESTORE", "Restore"},
};

const char *avm_test_group(const char *id) {
    if(!id)
        return "Other";
    const char *g = ga_test_group(id);
    if(g && *g)
        return g;
    for(size_t i = 0; i < G_N_ELEMENTS(gdsGroups); i++)
        if(g_str_has_prefix(id, gdsGroups[i].prefix))
            return gdsGroups[i].group;
    return "Other";
}

GPtrArray *avm_tests_parse(const char *tsv) {
    GPtrArray *a = g_ptr_array_new_with_free_func(test_free);
    if(!tsv)
        return a;
    char **lines = g_strsplit(tsv, "\n", -1);
    for(char **l = lines; *l; l++) {
        g_strchomp(*l);
        char **f = g_strsplit(*l, "\t", 6);
        if(g_strv_length(f) == 5 && *f[0] && g_utf8_validate(*l, -1, NULL)) {
            AvmTest *t = g_new0(AvmTest, 1);
            t->id = g_strdup(f[0]);
            t->clause = g_strdup(f[1]);
            t->title = g_strdup(f[2]);
            t->changes = !strcmp(f[3], "1");
            t->operator = !strcmp(f[4], "1");
            t->group = g_strdup(avm_test_group(t->id));
            g_ptr_array_add(a, t);
        }
        g_strfreev(f);
    }
    g_strfreev(lines);
    return a;
}

GPtrArray *avm_tests_list(const char *engine, AvmProfile profile, GError **error) {
    char *argv[] = {g_strdup(engine), g_strdup(avm_profile_name(profile)),
                    g_strdup("--list-tsv"), NULL};
    char *out = NULL;
    int status = 0;
    gboolean spawned = g_spawn_sync(NULL, argv, NULL, G_SPAWN_STDERR_TO_DEV_NULL, NULL, NULL,
                                    &out, NULL, &status, error);
    for(size_t i = 0; i < 3; i++)
        g_free(argv[i]);
    if(!spawned)
        return NULL;
    GPtrArray *a = NULL;
    if(g_spawn_check_wait_status(status, error)) {
        a = avm_tests_parse(out);
        if(a->len == 0) {
            g_ptr_array_unref(a);
            a = NULL;
            g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                        "%s lists no tests for the %s profile", engine,
                        avm_profile_name(profile));
        }
    }
    g_free(out);
    return a;
}

GPtrArray *avm_tests_groups(const GPtrArray *tests) {
    GPtrArray *g = g_ptr_array_new();
    for(guint i = 0; i < tests->len; i++) {
        const AvmTest *t = g_ptr_array_index(tests, i);
        gboolean seen = FALSE;
        for(guint k = 0; k < g->len && !seen; k++)
            seen = !strcmp(g_ptr_array_index(g, k), t->group);
        if(!seen)
            g_ptr_array_add(g, t->group);
    }
    return g;
}

const char *avm_test_does(const AvmTest *t) {
    if(t->changes && t->operator)
        return "Changes, operator";
    if(t->changes)
        return "Changes";
    return t->operator ? "Operator" : "Reads";
}

#define ONLY_KEY "tests.only"

const char *avm_plan_only(const AvmPlan *p) {
    for(guint i = 0; p->extra && i < p->extra->len; i++) {
        const AvmPlanExtra *x = g_ptr_array_index(p->extra, i);
        if(!strcmp(x->key, ONLY_KEY))
            return x->values && x->values[0] && *x->values[0] ? x->values[0] : NULL;
    }
    return NULL;
}

void avm_plan_set_only(AvmPlan *p, const char *only) {
    p->noTests = only && !*only;
    if(!only || !*only) {
        for(guint i = 0; p->extra && i < p->extra->len; i++) {
            const AvmPlanExtra *x = g_ptr_array_index(p->extra, i);
            if(!strcmp(x->key, ONLY_KEY)) {
                g_ptr_array_remove_index(p->extra, i);
                return;
            }
        }
        return;
    }
    char **v = g_new0(char *, 2);
    v[0] = g_strdup(only);
    avm_plan_extra_set(p, ONLY_KEY, v);
}

gboolean avm_test_chosen(const AvmPlan *p, const AvmTest *t) {
    return !p->noTests && ga_plan_only_match(avm_plan_only(p), t->id);
}

/* TRUE if id is the prefix of another test's id, so "--only id" would
 * choose that one too. */
static gboolean prefix_of_other(const GPtrArray *tests, const char *id) {
    for(guint i = 0; i < tests->len; i++) {
        const AvmTest *t = g_ptr_array_index(tests, i);
        if(strcmp(t->id, id) != 0 && g_str_has_prefix(t->id, id))
            return TRUE;
    }
    return FALSE;
}

char *avm_tests_only(const GPtrArray *tests, GHashTable *chosen) {
    GString *s = g_string_new(NULL);
    guint n = 0;
    for(guint i = 0; i < tests->len; i++) {
        const AvmTest *t = g_ptr_array_index(tests, i);
        if(!g_hash_table_contains(chosen, t->id))
            continue;
        n++;
        g_string_append_printf(s, "%s%s%s", s->len ? "," : "",
                               prefix_of_other(tests, t->id) ? "=" : "", t->id);
    }
    if(n == tests->len) {
        g_string_free(s, TRUE);
        return NULL;
    }
    return g_string_free(s, FALSE);
}
