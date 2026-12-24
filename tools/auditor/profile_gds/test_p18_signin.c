/* OpenGDS Auditor GDS profile - the verdict on a sign-in of the gds.p18.*
 * tests, judged by the control sign-ins around it (test_spec_part18.c). No
 * GDS.
 * SPDX-License-Identifier: MPL-2.0 */
#include <stdio.h>
#include <string.h>

#include "common/limits.h"
#include "spec_tests.h"
#include "common/banned.h"

#define OK     UA_STATUSCODE_GOOD
#define DENIED UA_STATUSCODE_BADUSERACCESSDENIED
#define WRONG  UA_STATUSCODE_BADIDENTITYTOKENINVALID

#define WORKED  {true, OK}
#define REFUSED {true, DENIED}
#define NONE    {false, OK}

#define LIMIT "may be limiting sign-ins"

int main(void) {
    static const struct {
        const char *what;
        spec_control before;
        UA_StatusCode step;
        spec_control after, next;
        double seconds;
        bool expectRefused;
        ga_verdict want;
        const char *why[2]; /* parts of the reason */
    } c[] = {
        /* a step that is expected to work: working is enough */
        {"works", WORKED, OK, NONE, NONE, 1, false, GA_PASS, {"", ""}},
        {"works, control before", REFUSED, OK, NONE, NONE, 1, false, GA_PASS, {"", ""}},
        {"works, control after", WORKED, OK, REFUSED, NONE, 1, false, GA_PASS, {"", ""}},
        {"works, second after", WORKED, OK, WORKED, REFUSED, 1, false, GA_PASS, {"", ""}},
        {"works, no --user", NONE, OK, NONE, NONE, 1, false, GA_PASS, {"", ""}},
        {"works, 100 s", WORKED, OK, NONE, NONE, 100, false, GA_PASS, {"", ""}},
        {"is refused", WORKED, DENIED, WORKED, WORKED, 1, false, GA_FAIL,
         {"BadUserAccessDenied", "just before it and twice just after"}},
        {"is refused otherwise", WORKED, WRONG, WORKED, WORKED, 1, false, GA_FAIL,
         {"BadIdentityTokenInvalid", "just before it and twice just after"}},
        {"is refused, 20 s", WORKED, DENIED, WORKED, WORKED, 20, false, GA_FAIL,
         {"BadUserAccessDenied", "just before"}},
        {"control before", REFUSED, DENIED, WORKED, WORKED, 1, false, GA_NOT_TESTED,
         {") before it was refused (BadUserAccessDenied)", LIMIT}},
        {"control after", WORKED, DENIED, REFUSED, NONE, 1, false, GA_NOT_TESTED,
         {") after it was refused (BadUserAccessDenied)", LIMIT}},
        {"second after", WORKED, DENIED, WORKED, REFUSED, 1, false, GA_NOT_TESTED,
         {") second after it was refused (BadUserAccessDenied)", LIMIT}},
        {"before and after", REFUSED, DENIED, REFUSED, NONE, 1, false, GA_NOT_TESTED,
         {"before and after it was refused", LIMIT}},
        {"before and second after", REFUSED, DENIED, WORKED, REFUSED, 1, false, GA_NOT_TESTED,
         {"before it and the second one after it was refused", LIMIT}},
        {"no --user", NONE, DENIED, NONE, NONE, 1, false, GA_NOT_TESTED,
         {"BadUserAccessDenied", "without --user"}},
        {"30 s", WORKED, DENIED, WORKED, WORKED, 30, false, GA_FAIL,
         {"BadUserAccessDenied", "just before"}},
        {"slow", WORKED, DENIED, WORKED, WORKED, 31, false, GA_NOT_TESTED,
         {"took 31.0 s", "too long"}},
        /* a step that is expected to be refused */
        {"refused", WORKED, DENIED, WORKED, WORKED, 1, true, GA_PASS, {"", ""}},
        {"refused, 20 s", WORKED, DENIED, WORKED, WORKED, 20, true, GA_PASS, {"", ""}},
        {"refused, control before", REFUSED, DENIED, WORKED, WORKED, 1, true, GA_NOT_TESTED,
         {") before it", LIMIT}},
        {"refused, control after", WORKED, DENIED, REFUSED, NONE, 1, true, GA_NOT_TESTED,
         {") after it", LIMIT}},
        {"refused, second after", WORKED, DENIED, WORKED, REFUSED, 1, true, GA_NOT_TESTED,
         {") second after it", LIMIT}},
        {"refused, before and after", REFUSED, DENIED, REFUSED, NONE, 1, true, GA_NOT_TESTED,
         {"before and after it was refused", LIMIT}},
        {"refused, no --user", NONE, DENIED, NONE, NONE, 1, true, GA_NOT_TESTED,
         {"BadUserAccessDenied", "without --user"}},
        {"refused, slow", WORKED, DENIED, WORKED, WORKED, 31, true, GA_NOT_TESTED,
         {"took 31.0 s", "too long"}},
        /* a limit never lets a sign-in through */
        {"accepted", WORKED, OK, NONE, NONE, 1, true, GA_FAIL, {"succeeded", "had to be refused"}},
        {"accepted, control before", REFUSED, OK, NONE, NONE, 1, true, GA_FAIL,
         {"succeeded", ""}},
        {"accepted, no --user", NONE, OK, NONE, NONE, 1, true, GA_FAIL, {"succeeded", ""}},
        {"accepted, 100 s", WORKED, OK, NONE, NONE, 100, true, GA_FAIL, {"succeeded", ""}}};
    int failures = 0;
    for(size_t i = 0; i < GDS_ARRAY_SIZE(c); i++) {
        char why[400];
        ga_verdict v = spec_p18_signin(c[i].before, c[i].step, c[i].after, c[i].next,
                                       c[i].seconds, c[i].expectRefused, why, sizeof(why));
        bool said = c[i].want == GA_PASS
                        ? why[0] == '\0'
                        : strstr(why, c[i].why[0]) && strstr(why, c[i].why[1]);
        if(v != c[i].want || !said) {
            fprintf(stderr, "FAILED: %s: verdict %d, want %d: %s\n", c[i].what, (int)v,
                    (int)c[i].want, why);
            failures++;
        }
    }
    return failures ? 1 : 0;
}
