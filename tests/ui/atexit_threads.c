/* For run_ogui_quit.sh, loaded with LD_PRELOAD: an exit handler that is
 * registered before main, so before OpenSSL registers its own, and runs
 * after it. It says how many session threads (ogui_session.c) still run at
 * that point, when the state they work with is gone.
 * SPDX-License-Identifier: MPL-2.0 */
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "common/banned.h"

#define TASKS_MAX 10000u
#define TRIES 50 /* a joined thread may be listed for a moment yet */

static unsigned session_threads(void) {
    unsigned n = 0;
    DIR *d = opendir("/proc/self/task");
    if(!d)
        return 1; /* cannot tell: the test must not pass */
    for(unsigned i = 0; i < TASKS_MAX; i++) {
        const struct dirent *e = readdir(d);
        if(!e)
            break;
        char path[300], name[32] = "";
        (void)snprintf(path, sizeof(path), "/proc/self/task/%s/comm", e->d_name);
        FILE *f = fopen(path, "r");
        if(!f)
            continue;
        if(fgets(name, sizeof(name), f) && strncmp(name, "ogui-session", 12) == 0)
            n++;
        (void)fclose(f);
    }
    (void)closedir(d);
    return n;
}

static void at_the_end(void) {
    unsigned n = session_threads();
    for(int i = 0; n && i < TRIES; i++) {
        const struct timespec pause = {0, 10000000};
        (void)nanosleep(&pause, NULL);
        n = session_threads();
    }
    (void)fprintf(stderr, "atexit: %u session thread(s) still running\n", n);
}

__attribute__((constructor)) static void set_up(void) {
    /* not for the processes this one starts, such as ASan's symbolizer */
    (void)unsetenv("LD_PRELOAD");
    if(atexit(at_the_end) != 0)
        (void)fputs("atexit: no handler\n", stderr);
}
