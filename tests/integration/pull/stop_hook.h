/* OpenGDS test: pull_agent_stop is examples/pull_agent.c with its calls that
 * change DIR counted as steps from 1. The environment picks one of them:
 *   PULL_AGENT_STOP_AT=N   the program ends there (exit 9), as when it is
 *                          killed; a write leaves half of its data in
 *                          <path>.tmp
 *   PULL_AGENT_FAIL_AT=N   that step fails with an i/o error
 *   PULL_AGENT_PAUSE_AT=N  "paused" on stderr, 5 s of sleep, then on
 * Included by pull_agent.c itself, after its own includes.
 * SPDX-License-Identifier: MPL-2.0 */
static long stop_steps;

static bool stop_here(const char *var) {
    const char *v = getenv(var);
    return v && strtol(v, NULL, 10) == stop_steps;
}

static void stop_half(const char *path, const void *data, size_t len) {
    char tmp[GDS_MAX_PATH];
    if(gds_path(tmp, sizeof(tmp), "%s.tmp", path) != GDS_OK)
        _exit(8);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if(fd < 0 || (len / 2 > 0 && write(fd, data, len / 2) != (ssize_t)(len / 2)) || close(fd) != 0)
        _exit(8);
}

/* Counts a step; false: it is to fail. path: the file a write is for. */
static bool stop_step(const char *path, const void *data, size_t len) {
    stop_steps++;
    if(stop_here("PULL_AGENT_STOP_AT")) {
        if(path)
            stop_half(path, data, len);
        _exit(9);
    }
    if(stop_here("PULL_AGENT_PAUSE_AT")) {
        fprintf(stderr, "paused\n");
        sleep(5);
    }
    if(stop_here("PULL_AGENT_FAIL_AT")) {
        errno = EIO;
        return false;
    }
    return true;
}

static gds_status stop_write(const char *path, const void *data, size_t len, mode_t mode) {
    return stop_step(path, data, len) ? gds_file_write_atomic(path, data, len, mode) : GDS_EIO;
}

static int stop_rename(const char *from, const char *to) {
    return stop_step(NULL, NULL, 0) ? rename(from, to) : -1;
}

static int stop_fsync(int fd) {
    return stop_step(NULL, NULL, 0) ? fsync(fd) : -1;
}

/* a step only when there is something to remove */
static int stop_unlink(const char *path) {
    struct stat sb;
    return lstat(path, &sb) != 0 || stop_step(NULL, NULL, 0) ? unlink(path) : -1;
}

#define gds_file_write_atomic(path, data, len, mode) stop_write(path, data, len, mode)
#define rename(from, to) stop_rename(from, to)
#define fsync(fd) stop_fsync(fd)
#define unlink(path) stop_unlink(path)
