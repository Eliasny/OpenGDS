/* OpenGDS unit test: gds_no_prompt() (src/common/no_prompt.h). OpenSSL's PEM
 * reader, given an encrypted key and no callback, waits for a pass phrase on
 * standard input; after gds_no_prompt() it fails at once. A UI method that the
 * program has set is left alone, and a reader with a callback reads the key.
 *
 * Each case is a child process of its own, without a terminal, with a pipe as
 * standard input that stays open. The parent never calls gds_no_prompt().
 * SPDX-License-Identifier: MPL-2.0 */
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ui.h>

#include <signal.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "check.h"
#include "common/no_prompt.h"
#include "common/banned.h"

#define PASS "test-pass-phrase"
#define STILL_RUNNING (-1)

static BIO *pem; /* the encrypted key */

static bool make_key(void) {
    EVP_PKEY *k = EVP_EC_gen("P-256");
    static const char pass[] = PASS;
    pem = BIO_new(BIO_s_mem());
    bool ok = k && pem &&
              PEM_write_bio_PKCS8PrivateKey(pem, k, EVP_aes_256_cbc(), pass,
                                            (int)(sizeof(pass) - 1), NULL, NULL) == 1;
    EVP_PKEY_free(k);
    return ok;
}

static bool reads_key(pem_password_cb *cb) {
    EVP_PKEY *k = PEM_read_bio_PrivateKey(pem, NULL, cb, NULL);
    EVP_PKEY_free(k);
    return k != NULL;
}

static int give_pass(char *buf, int size, int rwflag, void *u) {
    (void)rwflag;
    (void)u;
    const int n = (int)(sizeof(PASS) - 1);
    if(size < n)
        return -1;
    memcpy(buf, PASS, (size_t)n);
    return n;
}

/* The cases: 0 is success */
static int read_plain(void) {
    return reads_key(NULL) ? 1 : 0;
}

static int read_no_prompt(void) {
    gds_no_prompt();
    gds_no_prompt();
    return reads_key(NULL) ? 1 : 0;
}

static int read_with_callback(void) {
    gds_no_prompt();
    return reads_key(give_pass) ? 0 : 1;
}

static int own_method(void) {
    UI_METHOD *m = UI_create_method("the program's own");
    if(!m)
        return 2;
    UI_set_default_method(m);
    gds_no_prompt();
    return UI_get_default_method() == m ? 0 : 1;
}

/* The case's result, or STILL_RUNNING after `ms`: the child is then killed */
static int in_child(int (*run)(void), int ms) {
    int fd[2];
    if(!CHECK(pipe(fd) == 0))
        return 2;
    const pid_t pid = fork();
    if(pid == 0) {
        /* no terminal: OpenSSL then reads standard input */
        if(setsid() < 0 || dup2(fd[0], STDIN_FILENO) < 0 || close(fd[1]) != 0)
            _exit(2);
        _exit(run());
    }
    int result = STILL_RUNNING, status = 0;
    const struct timespec tick = {0, 10000000L}; /* 10 ms */
    for(int i = 0; CHECK(pid > 0) && i < ms / 10; i++) {
        if(waitpid(pid, &status, WNOHANG) == pid) {
            result = WIFEXITED(status) ? WEXITSTATUS(status) : 2;
            break;
        }
        (void)nanosleep(&tick, NULL);
    }
    if(result == STILL_RUNNING && pid > 0)
        CHECK(kill(pid, SIGKILL) == 0 && waitpid(pid, &status, 0) == pid);
    (void)close(fd[0]);
    (void)close(fd[1]);
    return result;
}

int main(void) {
    if(!CHECK(make_key()))
        return CHECK_DONE();
    /* what OpenSSL does by itself: it waits */
    CHECK_EQ_INT(in_child(read_plain, 1000), STILL_RUNNING);
    CHECK_EQ_INT(in_child(read_no_prompt, 5000), 0);
    CHECK_EQ_INT(in_child(read_with_callback, 5000), 0);
    CHECK_EQ_INT(in_child(own_method, 5000), 0);
    BIO_free(pem);
    return CHECK_DONE();
}
