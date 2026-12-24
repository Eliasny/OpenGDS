/* OpenGDS Auditor GDS profile - the verdict on a sign-in of the gds.p18.*
 * tests, judged between two control sign-ins (test_spec_part18.c). No GDS.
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
        spec_control after;
        double seconds;
        bool expectRefused;
        ga_verdict want;
        const char *why[2]; /* parts of the reason */
    } c[] = {
        /* a step that is expected to work */
        {"works", WORKED, OK, WORKED, 1, false, GA_PASS, {"", ""}},
        {"works, 5 s", WORKED, OK, WORKED, 5, false, GA_PASS, {"", ""}},
        {"is refused", WORKED, DENIED, WORKED, 1, false, GA_FAIL,
         {"BadUserAccessDenied", "just before and just after"}},
        {"is refused otherwise", WORKED, WRONG, WORKED, 1, false, GA_FAIL,
         {"BadIdentityTokenInvalid", "just before and just after"}},
        {"control before", REFUSED, DENIED, WORKED, 1, false, GA_NOT_TESTED,
         {") before it was refused (BadUserAccessDenied)", LIMIT}},
        {"control after", WORKED, DENIED, REFUSED, 1, false, GA_NOT_TESTED,
         {") after it was refused (BadUserAccessDenied)", LIMIT}},
        {"both controls", REFUSED, DENIED, REFUSED, 1, false, GA_NOT_TESTED,
         {"before and after it was refused", LIMIT}},
        {"works, control before", REFUSED, OK, WORKED, 1, false, GA_NOT_TESTED,
         {") before it", LIMIT}},
        {"works, control after", WORKED, OK, REFUSED, 1, false, GA_NOT_TESTED,
         {") after it", LIMIT}},
        {"no --user", NONE, DENIED, NONE, 1, false, GA_NOT_TESTED,
         {"BadUserAccessDenied", "without --user"}},
        {"works, no --user", NONE, OK, NONE, 1, false, GA_NOT_TESTED,
         {"Good", "without --user"}},
        {"slow", WORKED, DENIED, WORKED, 5.1, false, GA_NOT_TESTED,
         {"took 5.1 s", "too long"}},
        {"works, slow", WORKED, OK, WORKED, 6, false, GA_NOT_TESTED, {"took 6.0 s", "too long"}},
        /* a step that is expected to be refused */
        {"refused", WORKED, DENIED, WORKED, 1, true, GA_PASS, {"", ""}},
        {"accepted", WORKED, OK, WORKED, 1, true, GA_FAIL, {"succeeded", "had to be refused"}},
        {"refused, control before", REFUSED, DENIED, WORKED, 1, true, GA_NOT_TESTED,
         {") before it", LIMIT}},
        {"refused, control after", WORKED, DENIED, REFUSED, 1, true, GA_NOT_TESTED,
         {") after it", LIMIT}},
        {"refused, both controls", REFUSED, DENIED, REFUSED, 1, true, GA_NOT_TESTED,
         {"before and after it was refused", LIMIT}},
        {"refused, no --user", NONE, DENIED, NONE, 1, true, GA_NOT_TESTED,
         {"BadUserAccessDenied", "without --user"}},
        {"refused, slow", WORKED, DENIED, WORKED, 5.1, true, GA_NOT_TESTED,
         {"took 5.1 s", "too long"}},
        /* a limit never lets a sign-in through */
        {"accepted, control before", REFUSED, OK, WORKED, 1, true, GA_FAIL, {"succeeded", ""}},
        {"accepted, control after", WORKED, OK, REFUSED, 1, true, GA_FAIL, {"succeeded", ""}},
        {"accepted, no --user", NONE, OK, NONE, 1, true, GA_FAIL, {"succeeded", ""}},
        {"accepted, slow", WORKED, OK, WORKED, 6, true, GA_FAIL, {"succeeded", ""}}};
    int failures = 0;
    for(size_t i = 0; i < GDS_ARRAY_SIZE(c); i++) {
        char why[400];
        ga_verdict v = spec_p18_signin(c[i].before, c[i].step, c[i].after, c[i].seconds,
                                       c[i].expectRefused, why, sizeof(why));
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
