/* OpenGDS libgdsclient - the logger of its OPC UA clients (gdsc_log.h).
 * The lines look like open62541's own, without the colours.
 * SPDX-License-Identifier: MPL-2.0 */
#include "gdsc_log.h"

#include <open62541/types.h>

#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "common/banned.h"

#define MAX_TEXT 512 /* a longer text is cut */

static void log_line(void *context, UA_LogLevel level, UA_LogCategory category, const char *msg,
                     va_list args) {
    static const char *const categories[] = {"network",     "channel",  "session",   "server",
                                             "client",      "application", "security",
                                             "eventloop",   "pubsub",   "discovery"};
    (void)context;
    if(level < UA_LOGLEVEL_ERROR)
        return;
    /* msg takes open62541's own format specifiers */
    char text[MAX_TEXT] = "";
    UA_String s = {sizeof(text), (UA_Byte *)text};
    UA_StatusCode r = UA_String_vformat(&s, msg, args);
    if(r != UA_STATUSCODE_GOOD && r != UA_STATUSCODE_BADENCODINGLIMITSEXCEEDED)
        (void)snprintf(text, sizeof(text), "%s", msg);
    text[sizeof(text) - 1] = '\0';
    /* a peer's text must not start a line of its own */
    for(size_t i = 0; text[i]; i++)
        if((unsigned char)text[i] < 0x20 || text[i] == 0x7f)
            text[i] = ' ';

    UA_Int64 offset = UA_DateTime_localTimeUtcOffset();
    UA_DateTimeStruct t = UA_DateTime_toStruct(UA_DateTime_now() + offset);
    char line[MAX_TEXT + 128];
    int n = snprintf(line, sizeof(line),
                     "[%04u-%02u-%02u %02u:%02u:%02u.%03u (UTC%+05d)] %s/%s\t%s\n", t.year,
                     t.month, t.day, t.hour, t.min, t.sec, t.milliSec,
                     (int)(offset / UA_DATETIME_SEC / 36),
                     level >= UA_LOGLEVEL_FATAL ? "fatal" : "error",
                     (size_t)category < sizeof(categories) / sizeof(categories[0])
                         ? categories[category]
                         : "unknown",
                     text);
    if(n <= 0 || (size_t)n >= sizeof(line))
        return;
    /* one write per line: threads that log at once do not mix their lines */
    if(write(STDERR_FILENO, line, (unsigned)n) != n)
        return; /* nowhere left to report it */
}

UA_Logger *gdsc_log_stderr(void) {
    static UA_Logger logger = {log_line, NULL, NULL};
    return &logger;
}
