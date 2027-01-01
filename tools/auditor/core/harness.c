/* OpenGDS Auditor - test registry, runner and verdicts.
 * SPDX-License-Identifier: MPL-2.0 */
#define _POSIX_C_SOURCE 200809L
#include "harness.h"

#include "gdsaudit/plan.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <time.h>

#include "common/buf.h"
#include "common/banned.h"

#define GA_EVIDENCE 512
#define GA_MAX_EXPECT 512

struct ga_ctx {
    size_t n; /* test number in this run, for note events */
    bool decided;
    ga_verdict verdict;
    char evidence[GA_EVIDENCE];
};

/* Event sinks (include/gdsaudit/engine.h) */
static struct {
    ga_event_fn fn;
    void *user;
} sinks[GA_MAX_SINKS];
static size_t nSinks;
static const char *runProfile = "", *runTarget = "";
static volatile sig_atomic_t abortRequested, pauseRequested;

bool ga_add_event_sink(ga_event_fn fn, void *user) {
    if(!fn || nSinks >= GA_MAX_SINKS)
        return false;
    sinks[nSinks].fn = fn;
    sinks[nSinks].user = user;
    nSinks++;
    return true;
}

void ga_clear_event_sinks(void) {
    nSinks = 0;
}

void ga_set_run_info(const char *profile, const char *target) {
    runProfile = profile ? profile : "";
    runTarget = target ? target : "";
}

void ga_request_abort(void) {
    abortRequested = 1;
}

bool ga_abort_requested(void) {
    return abortRequested != 0;
}

void ga_request_pause(bool paused) {
    pauseRequested = paused ? 1 : 0;
}

bool ga_pause_requested(void) {
    return pauseRequested != 0;
}

static void emit(const ga_event *ev) {
    for(size_t i = 0; i < nSinks; i++)
        sinks[i].fn(ev, sinks[i].user);
}

/* The test in progress (1-based), 0 between tests */
static size_t currentTest;

void ga_call_event(const char *service, const char *node, size_t ops, const char *status,
                   const char *result, double ms) {
    ga_event ev = {.kind = GA_EV_CALL, .n = currentTest, .service = service, .node = node,
                   .ops = ops, .status = status, .result = result, .ms = ms};
    emit(&ev);
}

static ga_prompt_fn promptFn;
static void *promptUser;
static size_t promptSeq;

void ga_set_prompt_handler(ga_prompt_fn fn, void *user) {
    promptFn = fn;
    promptUser = user;
}

bool ga_prompt_available(void) {
    return promptFn != NULL;
}

/* Between two tests: wait while a pause is asked for. */
static void wait_if_paused(void) {
    if(!ga_pause_requested() || ga_abort_requested())
        return;
    printf("# paused\n");
    fflush(stdout);
    ga_event paused = {.kind = GA_EV_PAUSED};
    emit(&paused);
    struct timespec tick = {0, 100L * 1000 * 1000};
    while(ga_pause_requested() && !ga_abort_requested())
        nanosleep(&tick, NULL);
    printf("# resumed\n");
    ga_event resumed = {.kind = GA_EV_RESUMED};
    emit(&resumed);
}

static void utc_now(char *out, size_t len) {
    time_t t = time(NULL);
    struct tm tm;
    if(!gmtime_r(&t, &tm) || strftime(out, len, "%Y-%m-%dT%H:%M:%SZ", &tm) == 0)
        out[0] = '\0';
}

/* Evidence must stay on one TAP line: replace control characters. */
static void sanitize(char *s) {
    for(; *s; s++)
        if((unsigned char)*s < 0x20 || *s == 0x7f)
            *s = ' ';
}

GDS_FORMAT(3, 0)
static void decide(ga_ctx *ctx, ga_verdict v, const char *fmt, va_list ap) {
    if(ctx->decided)
        return;
    ctx->decided = true;
    ctx->verdict = v;
    /* truncation ok: display. NOLINTNEXTLINE(clang-analyzer-valist.Uninitialized): caller ran va_start */
    vsnprintf(ctx->evidence, sizeof(ctx->evidence), fmt, ap);
    sanitize(ctx->evidence);
}

#define DECIDER(name, v)                                                       \
    void name(ga_ctx *ctx, const char *fmt, ...) {                             \
        va_list ap;                                                            \
        va_start(ap, fmt);                                                     \
        decide(ctx, v, fmt, ap);                                               \
        va_end(ap);                                                            \
    }
DECIDER(ga_pass, GA_PASS)
DECIDER(ga_fail, GA_FAIL)
DECIDER(ga_warn, GA_WARN)
DECIDER(ga_not_supported, GA_NOT_SUPPORTED)
DECIDER(ga_not_tested, GA_NOT_TESTED)

void ga_note(ga_ctx *ctx, const char *fmt, ...) {
    char line[GA_EVIDENCE];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(line, sizeof(line), fmt, ap); /* NOLINT(clang-analyzer-valist.Uninitialized): va_start above */
    va_end(ap);
    sanitize(line);
    printf("#   %s\n", line);
    if(ctx) { /* NULL outside a test, e.g. the final restore: TAP only */
        ga_event ev = {.kind = GA_EV_NOTE, .n = ctx->n, .text = line};
        emit(&ev);
    }
}

ga_answer ga_prompt(ga_ctx *ctx, char *note, size_t noteLen, const char *fmt, ...) {
    char text[GA_EVIDENCE];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(text, sizeof(text), fmt, ap); /* NOLINT(clang-analyzer-valist.Uninitialized): va_start above */
    va_end(ap);
    sanitize(text);
    char answerNote[GA_EVIDENCE] = "";
    ga_answer a = GA_ANSWER_SKIP;
    size_t seq = ++promptSeq;
    ga_note(ctx, "operator prompt %zu: %s", seq, text);
    ga_event ev = {.kind = GA_EV_PROMPT, .n = ctx ? ctx->n : 0, .seq = seq, .text = text};
    emit(&ev);
    fflush(stdout);
    if(!promptFn) {
        snprintf(answerNote, sizeof(answerNote), "no operator to ask");
    } else if(ga_abort_requested() ||
              !promptFn(seq, text, &a, answerNote, sizeof(answerNote), promptUser)) {
        a = GA_ANSWER_SKIP;
        snprintf(answerNote, sizeof(answerNote), "no answer from the operator");
    }
    if((size_t)a >= GA_ANSWER_COUNT)
        a = GA_ANSWER_SKIP;
    sanitize(answerNote);
    ga_event done = {.kind = GA_EV_PROMPT_ANSWERED, .n = ev.n, .seq = seq, .answer = a,
                     .text = answerNote};
    emit(&done);
    ga_note(ctx, "operator: %s%s%s", ga_answer_name(a), answerNote[0] ? ": " : "", answerNote);
    if(ctx && a == GA_ANSWER_SKIP)
        ga_not_tested(ctx, "operator step skipped: %s", text);
    else if(ctx && a == GA_ANSWER_FAIL)
        ga_fail(ctx, "operator reports failure: %s", answerNote[0] ? answerNote : text);
    if(note && noteLen)
        snprintf(note, noteLen, "%s", answerNote);
    return a;
}

bool ga_decided(const ga_ctx *ctx) {
    return ctx->decided;
}

typedef struct {
    char id[128];
    ga_verdict v;
    bool seen;
} expect_line;

/* Load "id,verdict" lines; '#' starts a comment. Returns count or -1. */
static long load_expect(const char *path, expect_line *lines, size_t max) {
    gds_buf b = {0};
    if(gds_file_read(path, (size_t)256 * 1024, &b) != GDS_OK)
        return -1;
    long n = 0;
    size_t pos = 0;
    while(pos < b.len) {
        size_t end = pos;
        while(end < b.len && b.data[end] != '\n')
            end++;
        char line[256];
        size_t len = end - pos;
        if(len >= sizeof(line)) {
            n = -1;
            break;
        }
        memcpy(line, b.data + pos, len);
        line[len] = '\0';
        pos = end + 1;
        char *hash = strchr(line, '#');
        if(hash)
            *hash = '\0';
        char *comma = strchr(line, ',');
        if(!comma)
            continue; /* blank or comment line */
        *comma = '\0';
        char *vs = comma + 1;
        char *e = vs + strlen(vs);
        while(e > vs && (e[-1] == ' ' || e[-1] == '\r' || e[-1] == '\t'))
            *--e = '\0';
        while(*vs == ' ')
            vs++;
        if((size_t)n >= max || gds_path(lines[n].id, sizeof(lines[n].id), "%s", line) != GDS_OK ||
           !ga_verdict_parse(vs, &lines[n].v)) {
            fprintf(stderr, "expect file %s: bad line for '%s'\n", path, line);
            n = -1;
            break;
        }
        lines[n].seen = false;
        n++;
    }
    gds_buf_free(&b);
    return n;
}

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

void ga_list_tsv(FILE *f, const ga_test *tests, size_t n) {
    for(size_t k = 0; k < n; k++)
        fprintf(f, "%s\t%s\t%s\t%d\t%d\n", tests[k].id, tests[k].clause, tests[k].title,
                tests[k].needsWrite ? 1 : 0, tests[k].needsOperator ? 1 : 0);
}

static bool selected(const ga_test *t, const ga_run_options *opt) {
    return ga_plan_only_match(opt->only, t->id);
}

/* Run one test and print its TAP lines; returns its verdict. */
static ga_verdict run_one(const ga_test *t, size_t k, void *profile, const ga_run_options *opt) {
    ga_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.n = k;
    ga_event start = {.kind = GA_EV_TEST_STARTED, .n = k, .id = t->id, .clause = t->clause,
                      .title = t->title, .needsWrite = t->needsWrite,
                      .needsOperator = t->needsOperator};
    emit(&start);
    currentTest = k;
    double t0 = now_ms();
    bool ran = false;
    if(ga_abort_requested())
        ga_not_tested(&ctx, "run aborted");
    else if(t->needsWrite && !opt->allowChanges)
        ga_not_tested(&ctx, "changes the target; run with --allow-changes");
    else if(t->needsOperator && !opt->operatorAvailable)
        ga_not_tested(&ctx, "needs an operator or hook (not available in this run)");
    else if(!opt->ready || opt->ready(&ctx, t, profile)) {
        ran = true;
        t->fn(&ctx, profile);
    }
    if(!ctx.decided)
        ga_fail(&ctx, "test ended without a verdict (harness bug)");
    const char *why = opt->unanswered ? opt->unanswered(profile, ran && t->needsWrite) : NULL;
    if(why && ctx.verdict != GA_NOT_TESTED) {
        ga_note(&ctx, "without the loss: %s, %s", ga_verdict_name(ctx.verdict), ctx.evidence);
        ctx.decided = false;
        ga_not_tested(&ctx, "%s", why);
    }
    double ms = now_ms() - t0;
    currentTest = 0;
    const char *directive = "";
    if(ctx.verdict == GA_NOT_SUPPORTED || ctx.verdict == GA_NOT_TESTED)
        directive = " # SKIP";
    printf("%s %zu - %s [%s] %s%s\n", ctx.verdict == GA_FAIL ? "not ok" : "ok", k, t->id,
           t->clause, t->title, directive);
    printf("#   verdict: %s (%.0f ms) %s\n", ga_verdict_name(ctx.verdict), ms, ctx.evidence);
    ga_event done = {.kind = GA_EV_VERDICT, .n = k, .id = t->id, .text = ctx.evidence,
                     .verdict = ctx.verdict, .ms = ms};
    emit(&done);
    return ctx.verdict;
}

/* Compare with the expected line; returns true on a mismatch. */
static bool check_expect(const ga_test *t, ga_verdict v, expect_line *expect, long nExpect,
                         const char *file) {
    for(long j = 0; j < nExpect; j++) {
        if(strcmp(expect[j].id, t->id) != 0)
            continue;
        expect[j].seen = true;
        if(expect[j].v == v)
            return false;
        printf("#   EXPECT MISMATCH: %s expected %s, got %s\n", t->id,
               ga_verdict_name(expect[j].v), ga_verdict_name(v));
        return true;
    }
    printf("#   EXPECT: %s has no line in %s\n", t->id, file);
    return true;
}

static int run_tests(const ga_test *tests, size_t n, void *profile, const ga_run_options *opt,
                     size_t counts[GA_VERDICT_COUNT]);

int ga_run(const ga_test *tests, size_t n, void *profile, const ga_run_options *opt) {
    size_t counts[GA_VERDICT_COUNT] = {0};
    promptSeq = 0; /* prompt numbers count from 1 in each run */
    int rc = run_tests(tests, n, profile, opt, counts);
    char when[32];
    utc_now(when, sizeof(when));
    ga_event finished = {.kind = GA_EV_RUN_FINISHED, .exitCode = rc,
                         .aborted = ga_abort_requested(), .time = when};
    memcpy(finished.counts, counts, sizeof(finished.counts));
    emit(&finished);
    return rc;
}

static int run_tests(const ga_test *tests, size_t n, void *profile, const ga_run_options *opt,
                     size_t counts[GA_VERDICT_COUNT]) {
    static expect_line expect[GA_MAX_EXPECT];
    long nExpect = 0;
    if(opt->expectCsv) {
        nExpect = load_expect(opt->expectCsv, expect, GA_MAX_EXPECT);
        if(nExpect < 0) {
            fprintf(stderr, "cannot load %s\n", opt->expectCsv);
            return 2;
        }
    }
    size_t mismatches = 0, planned = 0, k = 0;
    for(size_t i = 0; i < n; i++)
        planned += selected(&tests[i], opt);
    printf("TAP version 13\n1..%zu\n", planned);
    printf("# OpenGDS Auditor: self-test, not OPC Foundation certification\n");
    char when[32];
    utc_now(when, sizeof(when));
    ga_event started = {.kind = GA_EV_RUN_STARTED, .profile = runProfile, .target = runTarget,
                        .allowChanges = opt->allowChanges, .planned = planned, .time = when};
    emit(&started);
    for(size_t i = 0; i < n; i++) {
        if(!selected(&tests[i], opt))
            continue;
        wait_if_paused();
        ga_verdict v = run_one(&tests[i], ++k, profile, opt);
        counts[v]++;
        if(opt->expectCsv && check_expect(&tests[i], v, expect, nExpect, opt->expectCsv))
            mismatches++;
        fflush(stdout);
    }
    printf("# pass %zu, fail %zu, warn %zu, not supported %zu, not tested %zu\n",
           counts[GA_PASS], counts[GA_FAIL], counts[GA_WARN], counts[GA_NOT_SUPPORTED],
           counts[GA_NOT_TESTED]);
    if(opt->expectCsv) {
        for(long j = 0; j < nExpect && !opt->only; j++) {
            if(!expect[j].seen) {
                printf("# EXPECT: %s names an unknown test %s\n", opt->expectCsv, expect[j].id);
                return 2;
            }
        }
        printf("# expectations: %zu mismatch(es) against %s\n", mismatches, opt->expectCsv);
        return mismatches ? 1 : 0;
    }
    if(counts[GA_FAIL])
        return 1;
    if(counts[GA_NOT_TESTED])
        return 3;
    return 0;
}
