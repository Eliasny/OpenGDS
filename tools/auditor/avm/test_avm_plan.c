/* OpenGDS Auditor view-model - tests of the plan: presets, checks and the
 * headless command line. No display needed.
 * SPDX-License-Identifier: MPL-2.0 */
#include <glib/gstdio.h>
#include <string.h>
#include <unistd.h>

#include <stdlib.h>

#include "avm_plan.h"
#include "avm_target.h"

#include "common/banned.h"

/* Comparisons as functions: keeps comparison operators out of macro
 * arguments, which cppcheck cannot parse without the GLib headers. */
static void eq_str(const char *got, const char *want) {
#ifdef G_OS_WIN32
    /* paths come back in Windows form (\\w for /w): compare with / */
    char *g = got ? g_strdelimit(g_strdup(got), "\\", '/') : NULL;
    char *w = want ? g_strdelimit(g_strdup(want), "\\", '/') : NULL;
    gboolean same = g_strcmp0(g, w) == 0;
    g_free(g);
    g_free(w);
    if(!same) {
#else
    if(g_strcmp0(got, want) != 0) {
#endif
        g_printerr("expected \"%s\"\n     got \"%s\"\n", want ? want : "(null)",
                   got ? got : "(null)");
        g_test_fail();
    }
}

static char *joined(const AvmPlan *p) {
    GError *e = NULL;
    char **argv = avm_plan_argv(p, "/bin/gdsaudit", "/dev/fd/3", "/r/report", &e);
    g_assert_no_error(e);
    char *s = g_strjoinv(" ", argv);
    g_strfreev(argv);
    return s;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity): flat checks
static void test_presets(void) {
    AvmPlan p;
    avm_plan_init(&p);
    g_assert_true(p.preset == AVM_PRESET_QUICK);
    g_assert_false(p.allowChanges); /* read-only is the default */
    g_assert_false(p.slow);
    avm_plan_apply_preset(&p, AVM_PRESET_FULL);
    g_assert_true(p.allowChanges);
    g_assert_true(p.slow); /* a full run is every test */
    avm_plan_apply_preset(&p, AVM_PRESET_CERT);
    g_assert_true(p.allowChanges);
    eq_str(avm_preset_label(AVM_PRESET_CERT), "Preparation for certification");
    avm_plan_apply_preset(&p, AVM_PRESET_QUICK);
    g_assert_false(p.allowChanges);
    avm_plan_clear(&p);
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity): flat checks
static void test_server(void) {
    AvmPlan p;
    avm_plan_init(&p);
    avm_plan_set(&p.workDir, "/w");
    avm_plan_set(&p.url, "opc.tcp://plc:4840");
    char *m = avm_plan_check(&p);
    g_assert_nonnull(m); /* neither pinned certificate nor trust on first use */
    g_free(m);
    p.tofu = TRUE;
    g_assert_null(avm_plan_check(&p));
    char *s = joined(&p);
    eq_str(s, "/bin/gdsaudit server --events /dev/fd/3 --report /r/report "
                           "--url opc.tcp://plc:4840 --tofu --work /w");
    g_free(s);
    p.tofu = FALSE;
    avm_plan_set(&p.serverCert, "/c/srv.der");
    avm_plan_set(&p.user, "admin");
    m = avm_plan_check(&p);
    g_assert_nonnull(m); /* user without password file */
    g_free(m);
    avm_plan_set(&p.passwordFile, "/c/pw");
    avm_plan_apply_preset(&p, AVM_PRESET_FULL);
    g_assert_null(avm_plan_check(&p));
    s = joined(&p);
    eq_str(s, "/bin/gdsaudit server --events /dev/fd/3 --report /r/report "
                           "--url opc.tcp://plc:4840 --server-cert /c/srv.der --work /w "
                           "--user admin --user-password-file /c/pw --allow-changes --slow");
    g_free(s);
    avm_plan_set(&p.adminCert, "/c/a.der");
    m = avm_plan_check(&p);
    g_assert_nonnull(m); /* certificate without key */
    g_free(m);
    avm_plan_set(&p.adminKey, "/c/a.key");
    g_assert_null(avm_plan_check(&p));
    s = joined(&p);
    eq_str(s, "/bin/gdsaudit server --events /dev/fd/3 --report /r/report "
              "--url opc.tcp://plc:4840 --server-cert /c/srv.der --work /w --admin-cert /c/a.der "
              "--admin-key /c/a.key --user admin --user-password-file /c/pw --allow-changes --slow");
    g_free(s);
    avm_plan_set(&p.url, "http://plc");
    m = avm_plan_check(&p);
    g_assert_nonnull(m);
    g_free(m);
    avm_plan_clear(&p);
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity): flat checks
static void test_gds(void) {
    AvmPlan p;
    avm_plan_init(&p);
    p.profile = AVM_PROFILE_GDS;
    avm_plan_set(&p.workDir, "/w");
    avm_plan_set(&p.url, "opc.tcp://gds:58810");
    char *m = avm_plan_check(&p);
    g_assert_nonnull(m); /* the GDS is trusted explicitly */
    g_free(m);
    avm_plan_set(&p.trustFiles, "/a/ca1.der; /a/ca2.der");
    avm_plan_set(&p.crlFile, "/a/ca.crl");
    g_assert_null(avm_plan_check(&p));
    char *s = joined(&p);
    eq_str(s, "/bin/gdsaudit gds --events /dev/fd/3 --report /r/report "
                           "--url opc.tcp://gds:58810 --trust /a/ca1.der --trust /a/ca2.der "
                           "--crl /a/ca.crl --work /w");
    g_free(s);
    avm_plan_clear(&p);
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity): flat checks
static void test_client(void) {
    AvmPlan p;
    avm_plan_init(&p);
    p.profile = AVM_PROFILE_CLIENT;
    avm_plan_set(&p.workDir, "/w");
    g_assert_null(avm_plan_check(&p)); /* no trigger: every test Not tested, allowed */
    avm_plan_apply_preset(&p, AVM_PRESET_CERT);
    char *m = avm_plan_check(&p);
    g_assert_nonnull(m); /* certification preparation needs the hook */
    g_free(m);
    avm_plan_set(&p.triggerCmd, "./start-client.sh 'two words' --x");
    g_assert_null(avm_plan_check(&p));
    char *s = joined(&p);
    /* no --allow-changes: the client profile has no target to change; the
     * trigger's program is a path, made absolute as in a plan file */
    char *cwd = g_get_current_dir();
    char *want = g_strdup_printf("/bin/gdsaudit client --events /dev/fd/3 --report /r/report "
                                 "--listen 4850 --work /w --user registrar -- %s%sstart-client.sh "
                                 "two words --x",
                                 cwd, g_str_has_suffix(cwd, "/") ? "" : "/");
    eq_str(s, want);
    g_free(want);
    g_free(cwd);
    g_free(s);
    GError *e = NULL;
    char **argv = avm_plan_argv(&p, "/bin/gdsaudit", "/dev/fd/3", "/r", &e);
    eq_str(argv[14], "two words");
    g_strfreev(argv);
    avm_plan_set(&p.triggerCmd, "unbalanced 'quote");
    m = avm_plan_check(&p);
    g_assert_nonnull(m);
    g_free(m);
    argv = avm_plan_argv(&p, "/bin/gdsaudit", "/dev/fd/3", "/r", &e);
    g_assert_null(argv);
    g_assert_nonnull(e);
    g_error_free(e);
    avm_plan_clear(&p);
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity): flat checks
static void test_thumbprint(void) {
    AvmPlan p;
    avm_plan_init(&p);
    char *path = NULL;
    int fd = g_file_open_tmp("avm-cert-XXXXXX", &path, NULL);
    g_assert_true(fd >= 0);
    close(fd);
    g_assert_true(g_file_set_contents(path, "abc", 3, NULL));
    avm_plan_set(&p.serverCert, path);
    char *t = avm_plan_thumbprint(&p);
    eq_str(t, "A9993E364706816ABA3E25717850C26C9CD0D89D"); /* SHA-1("abc") */
    g_free(t);
    p.tofu = TRUE;
    g_assert_null(avm_plan_thumbprint(&p));
    g_unlink(path);
    g_free(path);
    avm_plan_clear(&p);
}

/* The run's command line without the program, --events and --report:
 * what the plan file stands for. */
static char *plan_part(const AvmPlan *p) {
    GError *e = NULL;
    char **argv = avm_plan_argv(p, "/bin/gdsaudit", "", "", &e);
    g_assert_no_error(e);
    char *s = g_strjoinv(" ", argv + 1);
    g_strfreev(argv);
    return s;
}

/* The AT5 gate: a plan saved from the form runs headless with exactly the
 * command line the UI runs (gdsaudit run executes ga_plan_argv). */
static void same_run(const AvmPlan *p, const char *path) {
    GError *e = NULL;
    g_assert_true(avm_plan_save_file(p, path, &e));
    g_assert_no_error(e);
    char err[256];
    ga_plan *g = ga_plan_load(path, err, sizeof(err));
    g_assert_nonnull(g);
    char *dir = g_path_get_dirname(path);
    char **headless = ga_plan_argv(g, dir, NULL);
    char *h = g_strjoinv(" ", headless);
    char *ui = plan_part(p);
    eq_str(h, ui);
    g_free(ui);
    g_free(h);
    free((void *)headless);
    g_free(dir);
    ga_plan_free(g);
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity): flat checks
static void test_plan_files(void) {
    char *dir = g_dir_make_tmp("avm-plan-XXXXXX", NULL);
    char *path = g_build_filename(dir, "sub", "plan.toml", NULL);
    GError *e = NULL;

    /* gds: preset, trust list */
    AvmPlan p, q;
    avm_plan_init(&p);
    p.profile = AVM_PROFILE_GDS;
    avm_plan_apply_preset(&p, AVM_PRESET_CERT);
    avm_plan_set(&p.workDir, "/w");
    avm_plan_set(&p.url, "opc.tcp://gds:58810");
    avm_plan_set(&p.trustFiles, "/a/ca1.der;/a/ca2.der");
    avm_plan_set(&p.name, "Line 3 GDS");
    same_run(&p, path);
    avm_plan_init(&q);
    g_assert_true(avm_plan_load_file(&q, path, &e));
    g_assert_no_error(e);
    g_assert_true(q.profile == AVM_PROFILE_GDS && q.preset == AVM_PRESET_CERT && q.allowChanges);
    eq_str(q.url, "opc.tcp://gds:58810");
    eq_str(q.trustFiles, "/a/ca1.der;/a/ca2.der");
    eq_str(q.name, "Line 3 GDS");
    avm_plan_clear(&q);
    avm_plan_clear(&p);

    /* client: the trigger keeps its words */
    avm_plan_init(&p);
    p.profile = AVM_PROFILE_CLIENT;
    p.listenPort = 4999;
    avm_plan_set(&p.workDir, "/w");
    avm_plan_set(&p.triggerCmd, "/opt/start 'two words'");
    same_run(&p, path);
    avm_plan_init(&q);
    g_assert_true(avm_plan_load_file(&q, path, &e));
    g_assert_true(q.profile == AVM_PROFILE_CLIENT && q.listenPort == 4999);
    /* the same words (on Windows the path comes back as '\\opt\\start',
     * quoted because of its backslashes) */
    char **tw = NULL;
    g_assert_true(g_shell_parse_argv(q.triggerCmd, NULL, &tw, NULL));
    g_assert_true(g_strv_length(tw) == 2);
    eq_str(tw[0], "/opt/start");
    eq_str(tw[1], "two words");
    g_strfreev(tw);
    eq_str(q.clientUser, "registrar");
    avm_plan_clear(&q);
    avm_plan_clear(&p);

    /* server, written by hand: relative paths are the plan's folder's;
     * keys the form has no field for are kept and run; the UI's own
     * per-run keys are not taken */
    const char *text = "schema = \"gdsaudit-plan\"\nversion = 1\nprofile = \"server\"\n"
                       "preset = \"full\"\n[target]\nurl = \"opc.tcp://plc:4840\"\n"
                       "server_cert = \"certs/plc.der\"\ntrust = [\"certs/ca.der\"]\n"
                       "[identity]\nwork = \"work\"\n[tests]\nallow_changes = true\nslow = true\n"
                       "only = \"SRV-TL\"\nsettle_timeout = 30\nrequest_timeout = 45\n"
                       "[hooks]\nrestart_cmd = \"sh restart.sh\"\nprompts = \"answers.txt\"\n"
                       "[report]\ndir = \"out\"\n";
    g_assert_true(g_file_set_contents(path, text, -1, NULL));
    avm_plan_init(&q);
    g_assert_true(avm_plan_load_file(&q, path, &e));
    char *sub = g_path_get_dirname(path);
    char *cert = g_build_filename(sub, "certs", "plc.der", NULL);
    eq_str(q.serverCert, cert);
    eq_str(q.restartCmd, "sh restart.sh");
    g_assert_true(q.preset == AVM_PRESET_FULL && q.allowChanges && q.slow && !q.tofu);
    char *s = plan_part(&q);
    char *ca = g_build_filename(sub, "certs", "ca.der", NULL);
    char *work = g_build_filename(sub, "work", NULL);
    char *want = g_strdup_printf("server --url opc.tcp://plc:4840 --server-cert %s "
                                 "--target-trust %s --work %s --allow-changes --only SRV-TL "
                                 "--slow --settle-timeout 30 --request-timeout 45 "
                                 "--restart-cmd sh restart.sh",
                                 cert, ca, work);
    eq_str(s, want);
    g_assert_null(strstr(s, "--prompts"));
    g_assert_null(strstr(s, "--report"));
    g_free(want);
    g_free(s);
    /* saved again (to another folder) it still runs the same */
    char *other = g_build_filename(dir, "elsewhere.toml", NULL);
    same_run(&q, other);
    g_unlink(other);
    g_free(other);
    /* and a saved target keeps the extra keys */
    char *ini = g_build_filename(dir, "targets.ini", NULL);
    g_assert_true(avm_target_save(ini, "PLC", &q, &e));
    avm_plan_init(&p);
    g_assert_true(avm_target_load(ini, "PLC", &p, &e));
    g_assert_no_error(e);
    char *s2 = plan_part(&p);
    s = plan_part(&q);
    eq_str(s2, s);
    g_free(s);
    g_free(s2);
    g_unlink(ini);
    g_free(ini);
    avm_plan_clear(&p);
    g_free(ca);
    g_free(work);
    g_free(cert);
    avm_plan_clear(&q);

    /* errors name the line; the form is kept */
    g_assert_true(g_file_set_contents(path, "profile = \"server\"\n[target]\npasword = 1\n", -1,
                                      NULL));
    avm_plan_init(&q);
    g_assert_false(avm_plan_load_file(&q, path, &e));
    g_assert_nonnull(e);
    g_assert_nonnull(strstr(e->message, ":3"));
    g_clear_error(&e);
    eq_str(q.url, "opc.tcp://localhost:4840");
    avm_plan_clear(&q);
    g_unlink(path);
    g_rmdir(sub);
    g_free(sub);

    /* the form kept before plan files: last-plan.ini is read once */
    char *last = g_build_filename(dir, "last-plan.toml", NULL);
    char *old = g_build_filename(dir, "last-plan.ini", NULL);
    g_assert_true(g_file_set_contents(old, "[plan]\nprofile=gds\nurl=opc.tcp://old:1\n", -1,
                                      NULL));
    avm_plan_init(&q);
    g_assert_true(avm_plan_load(&q, last, &e));
    g_assert_true(q.profile == AVM_PROFILE_GDS);
    eq_str(q.url, "opc.tcp://old:1");
    g_assert_true(avm_plan_save(&q, last, &e));
    avm_plan_clear(&q);
    g_assert_true(g_file_test(last, G_FILE_TEST_EXISTS));
    g_unlink(last);
    g_unlink(old);
    g_free(last);
    g_free(old);
    g_rmdir(dir);
    g_free(path);
    g_free(dir);
}

/* A file cannot say "no test": without tests.only every test runs. */
// NOLINTNEXTLINE(readability-function-cognitive-complexity): flat checks
static void test_no_tests(void) {
    char *dir = g_dir_make_tmp("avm-none-XXXXXX", NULL);
    char *path = g_build_filename(dir, "plan.toml", NULL);
    char *ini = g_build_filename(dir, "targets.ini", NULL);
    AvmPlan p;
    avm_plan_init(&p);
    avm_plan_set(&p.workDir, "/w");
    p.tofu = TRUE;
    p.noTests = TRUE;
    GError *e = NULL;
    g_assert_false(avm_plan_save_file(&p, path, &e));
    g_assert_error(e, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT);
    g_clear_error(&e);
    g_assert_false(avm_target_save(ini, "PLC", &p, &e));
    g_assert_error(e, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT);
    g_clear_error(&e);
    g_assert_null(avm_plan_argv(&p, "/bin/gdsaudit", "", "", &e));
    g_assert_error(e, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT);
    g_clear_error(&e);
    g_assert_false(g_file_test(path, G_FILE_TEST_EXISTS));
    g_assert_false(g_file_test(ini, G_FILE_TEST_EXISTS));
    avm_plan_clear(&p);
    g_rmdir(dir);
    g_free(ini);
    g_free(path);
    g_free(dir);
}

/* Another kind of target: a new plan. */
// NOLINTNEXTLINE(readability-function-cognitive-complexity): flat checks
static void test_profile(void) {
    AvmPlan p;
    avm_plan_init(&p);
    avm_plan_set(&p.workDir, "/w");
    avm_plan_set(&p.url, "opc.tcp://plc:4840");
    avm_plan_set(&p.name, "PLC 7");
    avm_plan_apply_preset(&p, AVM_PRESET_FULL);
    static const char *const kept[][2] = {{"tests.only", "SRV-TL"},
                                          {"tests.expect", "/w/expect.csv"},
                                          {"tests.stop_after", "SRV-TL-02"},
                                          {"tests.cycle_period", "60"},
                                          {"target.listen_any", "true"},
                                          {"tests.request_timeout", "45"}};
    for(size_t i = 0; i < G_N_ELEMENTS(kept); i++) {
        char **v = g_new0(char *, 2);
        v[0] = g_strdup(kept[i][1]);
        avm_plan_extra_set(&p, kept[i][0], v);
    }
    avm_plan_set_profile(&p, AVM_PROFILE_SERVER); /* the same: nothing changes */
    g_assert_true(p.preset == AVM_PRESET_FULL && p.allowChanges);
    g_assert_true(p.extra->len == G_N_ELEMENTS(kept));
    eq_str(p.name, "PLC 7");

    avm_plan_set_profile(&p, AVM_PROFILE_GDS);
    g_assert_true(p.profile == AVM_PROFILE_GDS && p.preset == AVM_PRESET_QUICK);
    g_assert_false(p.allowChanges);
    g_assert_false(p.slow);
    eq_str(p.name, "");
    eq_str(p.url, "opc.tcp://plc:4840");
    avm_plan_set(&p.trustFiles, "/a/ca.der");
    char *s = plan_part(&p);
    eq_str(s, "gds --url opc.tcp://plc:4840 --trust /a/ca.der --work /w");
    g_free(s);
    g_assert_true(p.extra->len == 0); /* nothing of the old plan comes back */
    p.noTests = TRUE;
    avm_plan_set_profile(&p, AVM_PROFILE_CLIENT);
    g_assert_false(p.noTests);
    avm_plan_clear(&p);
}

/* The version before wrote a saved target's name as the plan's too. */
// NOLINTNEXTLINE(readability-function-cognitive-complexity): flat checks
static void test_target_name(void) {
    char *dir = g_dir_make_tmp("avm-name-XXXXXX", NULL);
    char *ini = g_build_filename(dir, "targets.ini", NULL);
    GError *e = NULL;
    g_assert_true(g_file_set_contents(ini, "[PLC 7]\nprofile=server\nname=PLC 7\n\n"
                                           "[PLC 8]\nprofile=server\nname=Line 3\n", -1, NULL));
    AvmPlan p;
    avm_plan_init(&p);
    g_assert_true(avm_target_load(ini, "PLC 7", &p, &e));
    g_assert_no_error(e);
    eq_str(p.name, ""); /* the window holds the target's name itself */
    g_assert_true(avm_target_load(ini, "PLC 8", &p, &e));
    eq_str(p.name, "Line 3"); /* a plan file's name */
    avm_plan_clear(&p);
    g_unlink(ini);
    g_rmdir(dir);
    g_free(ini);
    g_free(dir);
}

static void load_text(AvmPlan *p, const char *path, const char *text) {
    GError *e = NULL;
    g_assert_true(g_file_set_contents(path, text, -1, NULL));
    g_assert_true(avm_plan_load_file(p, path, &e));
    g_assert_no_error(e);
}

/* The preset and the permission to change the target never disagree. */
// NOLINTNEXTLINE(readability-function-cognitive-complexity): flat checks
static void test_preset_of_file(void) {
    char *dir = g_dir_make_tmp("avm-preset-XXXXXX", NULL);
    char *path = g_build_filename(dir, "plan.toml", NULL);
    AvmPlan p;
    avm_plan_init(&p);
    /* a client's plan has no tests.allow_changes: the preset says it */
    load_text(&p, path, "profile = \"client\"\npreset = \"full\"\n");
    g_assert_true(p.preset == AVM_PRESET_FULL && p.allowChanges);
    avm_plan_set_profile(&p, AVM_PROFILE_GDS);
    g_assert_true(p.preset == AVM_PRESET_QUICK && !p.allowChanges);
    /* server and gds: without the key nothing is changed, so the preset is Quick */
    load_text(&p, path, "profile = \"server\"\npreset = \"full\"\n[tests]\nslow = true\n");
    g_assert_true(p.preset == AVM_PRESET_QUICK && !p.allowChanges && p.slow);
    load_text(&p, path, "profile = \"gds\"\npreset = \"certification\"\n");
    g_assert_true(p.preset == AVM_PRESET_QUICK && !p.allowChanges);
    load_text(&p, path,
              "profile = \"gds\"\npreset = \"certification\"\n[tests]\nallow_changes = true\n");
    g_assert_true(p.preset == AVM_PRESET_CERT && p.allowChanges);
    /* and with the permission the preset is never Quick, which says read-only */
    static const char *const profiles[] = {"server", "gds"};
    for(size_t i = 0; i < G_N_ELEMENTS(profiles); i++) {
        char *text = g_strdup_printf("profile = \"%s\"\npreset = \"quick\"\n[tests]\n"
                                     "allow_changes = true\n", profiles[i]);
        load_text(&p, path, text);
        g_free(text);
        g_assert_true(p.preset == AVM_PRESET_FULL && p.allowChanges && !p.slow);
        /* saved as shown */
        GError *save = NULL;
        g_assert_true(avm_plan_save_file(&p, path, &save));
        char *saved = NULL;
        g_assert_true(g_file_get_contents(path, &saved, NULL, NULL));
        g_assert_nonnull(strstr(saved, "preset = \"full\""));
        g_free(saved);
    }
    avm_plan_clear(&p);
    /* and a saved target: the version before could keep such a pair */
    char *ini = g_build_filename(dir, "targets.ini", NULL);
    GError *e = NULL;
    g_assert_true(g_file_set_contents(ini, "[A]\nprofile=gds\npreset=1\nallow_changes=false\n\n"
                                           "[B]\nprofile=server\npreset=2\nallow_changes=false\n\n"
                                           "[C]\nprofile=client\npreset=1\n\n"
                                           "[D]\nprofile=server\npreset=0\nallow_changes=true\n",
                                  -1, NULL));
    static const char *const names[] = {"A", "B"};
    for(size_t i = 0; i < G_N_ELEMENTS(names); i++) {
        avm_plan_init(&p);
        g_assert_true(avm_target_load(ini, names[i], &p, &e));
        g_assert_no_error(e);
        g_assert_true(p.preset == AVM_PRESET_QUICK && !p.allowChanges);
        avm_plan_clear(&p);
    }
    avm_plan_init(&p);
    g_assert_true(avm_target_load(ini, "C", &p, &e));
    g_assert_true(p.preset == AVM_PRESET_FULL); /* a client's: as the preset says */
    avm_plan_clear(&p);
    avm_plan_init(&p);
    g_assert_true(avm_target_load(ini, "D", &p, &e));
    g_assert_true(p.preset == AVM_PRESET_FULL && p.allowChanges);
    avm_plan_clear(&p);
    g_unlink(ini);
    g_free(ini);
    g_unlink(path);
    g_rmdir(dir);
    g_free(path);
    g_free(dir);
}

/* The form takes one CRL; a plan with more keeps them all. */
// NOLINTNEXTLINE(readability-function-cognitive-complexity): flat checks
static void test_two_crls(void) {
    char *dir = g_dir_make_tmp("avm-crl-XXXXXX", NULL);
    char *path = g_build_filename(dir, "plan.toml", NULL);
    char *ini = g_build_filename(dir, "targets.ini", NULL);
    char *a = g_build_filename(dir, "a.crl", NULL);
    char *b = g_build_filename(dir, "b.crl", NULL);
    char *want = g_strdup_printf("--crl %s --crl %s", a, b);
    GError *e = NULL;
    AvmPlan p, q;
    avm_plan_init(&p);
    load_text(&p, path, "profile = \"gds\"\n[target]\nurl = \"opc.tcp://gds:58810\"\n"
                        "trust = [\"ca.der\"]\ncrl = [\"a.crl\", \"b.crl\"]\n");
    char *text = avm_plan_crls_text(&p);
    eq_str(text, "2 CRLs from the plan: a.crl, b.crl");
    g_free(text);
    char *s = plan_part(&p);
    g_assert_nonnull(strstr(s, want)); /* the window's run */
    g_free(s);
    same_run(&p, path); /* saved, and opened again */
    avm_plan_init(&q);
    g_assert_true(avm_plan_load_file(&q, path, &e));
    s = plan_part(&q);
    g_assert_nonnull(strstr(s, want));
    g_free(s);
    avm_plan_clear(&q);
    g_assert_true(avm_target_save(ini, "GDS", &p, &e));
    avm_plan_init(&q);
    g_assert_true(avm_target_load(ini, "GDS", &q, &e));
    g_assert_no_error(e);
    s = plan_part(&q);
    g_assert_nonnull(strstr(s, want));
    g_free(s);
    avm_plan_clear(&q);
    avm_plan_set(&p.crlFile, "/c/typed.crl"); /* the form's field replaces them */
    s = plan_part(&p);
    g_assert_nonnull(strstr(s, "--crl /c/typed.crl"));
    g_assert_null(strstr(s, "a.crl"));
    g_free(s);
    g_assert_null(avm_plan_crls_text(&p));
    /* a long list is cut */
    avm_plan_set(&p.crlFile, "");
    char **many = g_new0(char *, 21);
    for(int i = 0; i < 20; i++)
        many[i] = g_strdup_printf("/c/authority-%02d.crl", i);
    avm_plan_extra_set(&p, "target.crl", many);
    text = avm_plan_crls_text(&p);
    g_assert_true(g_str_has_prefix(text, "20 CRLs from the plan: authority-00.crl, "));
    g_assert_true(g_utf8_strlen(text, -1) == 80 && g_str_has_suffix(text, "\u2026"));
    g_free(text);
    avm_plan_clear(&p);
    g_unlink(ini);
    g_unlink(path);
    g_rmdir(dir);
    g_free(want);
    g_free(b);
    g_free(a);
    g_free(ini);
    g_free(path);
    g_free(dir);
}

/* What p runs stays as it is through a saved target. */
static void same_target_run(const AvmPlan *p, const char *ini) {
    GError *e = NULL;
    g_assert_true(avm_target_save(ini, "again", p, &e));
    AvmPlan q;
    avm_plan_init(&q);
    g_assert_true(avm_target_load(ini, "again", &q, &e));
    g_assert_no_error(e);
    char *was = plan_part(p);
    char *now = plan_part(&q);
    eq_str(now, was);
    g_free(was);
    g_free(now);
    avm_plan_clear(&q);
}

/* The slow tests run only where the plan says so, also after a save. */
// NOLINTNEXTLINE(readability-function-cognitive-complexity): flat checks
static void test_slow(void) {
    char *dir = g_dir_make_tmp("avm-slow-XXXXXX", NULL);
    char *path = g_build_filename(dir, "plan.toml", NULL);
    char *ini = g_build_filename(dir, "targets.ini", NULL);
    /* targets of the version before, which kept no slow setting */
    g_assert_true(g_file_set_contents(ini, "[A]\nprofile=server\npreset=0\nallow_changes=true\n\n"
                                           "[B]\nprofile=server\npreset=1\nallow_changes=false\n",
                                      -1, NULL));
    GError *e = NULL;
    AvmPlan p;
    avm_plan_init(&p);
    g_assert_true(avm_target_load(ini, "A", &p, &e));
    g_assert_true(p.preset == AVM_PRESET_FULL && p.allowChanges && !p.slow);
    same_target_run(&p, ini);
    avm_plan_clear(&p);
    /* preset 1 means slow; without the permission it is the quick check,
     * and what it runs keeps --slow: both slow tests need changes */
    avm_plan_init(&p);
    g_assert_true(avm_target_load(ini, "B", &p, &e));
    g_assert_true(p.preset == AVM_PRESET_QUICK && !p.allowChanges && p.slow);
    same_target_run(&p, ini);
    avm_plan_clear(&p);
    avm_plan_init(&p);
    load_text(&p, path, "profile = \"server\"\npreset = \"quick\"\n[tests]\nallow_changes = true\n");
    char *was = plan_part(&p);
    g_assert_null(strstr(was, "--slow"));
    same_run(&p, path);
    g_assert_true(avm_plan_load_file(&p, path, &e));
    char *now = plan_part(&p);
    eq_str(now, was);
    g_free(was);
    g_free(now);
    same_target_run(&p, ini);
    avm_plan_clear(&p);
    g_unlink(ini);
    g_unlink(path);
    g_rmdir(dir);
    g_free(ini);
    g_free(path);
    g_free(dir);
}

/* The window keeps its plan's own name between sessions, and not the name
 * the version before wrote there from a saved target. */
// NOLINTNEXTLINE(readability-function-cognitive-complexity): flat checks
static void test_last_name(void) {
    char *dir = g_dir_make_tmp("avm-last-XXXXXX", NULL);
    char *last = g_build_filename(dir, "last-plan.toml", NULL);
    g_assert_true(g_file_set_contents(last, "profile = \"server\"\nname = \"Old box\"\n", -1,
                                      NULL));
    GError *e = NULL;
    AvmPlan p;
    avm_plan_init(&p);
    g_assert_true(avm_plan_load(&p, last, &e));
    eq_str(p.name, "");
    avm_plan_set(&p.name, "Line 3");
    g_assert_true(avm_plan_save(&p, last, &e));
    g_assert_no_error(e);
    avm_plan_clear(&p);
    avm_plan_init(&p);
    g_assert_true(avm_plan_load(&p, last, &e));
    eq_str(p.name, "Line 3");
    avm_plan_clear(&p);
    g_unlink(last);
    g_rmdir(dir);
    g_free(last);
    g_free(dir);
}

int main(int argc, char **argv) {
    g_test_init(&argc, &argv, NULL);
    g_test_add_func("/avm/plan/presets", test_presets);
    g_test_add_func("/avm/plan/server", test_server);
    g_test_add_func("/avm/plan/gds", test_gds);
    g_test_add_func("/avm/plan/client", test_client);
    g_test_add_func("/avm/plan/thumbprint", test_thumbprint);
    g_test_add_func("/avm/plan/files", test_plan_files);
    g_test_add_func("/avm/plan/no-tests", test_no_tests);
    g_test_add_func("/avm/plan/profile", test_profile);
    g_test_add_func("/avm/plan/target-name", test_target_name);
    g_test_add_func("/avm/plan/two-crls", test_two_crls);
    g_test_add_func("/avm/plan/preset-of-file", test_preset_of_file);
    g_test_add_func("/avm/plan/slow", test_slow);
    g_test_add_func("/avm/plan/last-name", test_last_name);
    return g_test_run();
}
