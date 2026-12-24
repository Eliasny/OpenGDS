/* OpenGDS - OpenSSL never asks at the terminal (no_prompt.h)
 * SPDX-License-Identifier: MPL-2.0 */
#include <openssl/crypto.h>
#include <openssl/ui.h>

#include "no_prompt.h"
#include "common/banned.h"

/* a prompt that cannot be opened fails */
static int refuse(UI *ui) {
    (void)ui;
    return 0;
}

static void set_method(void) {
    if(UI_get_default_method() != UI_OpenSSL())
        return;
    UI_METHOD *m = UI_create_method("OpenGDS: no prompt");
    if(!m)
        return;
    if(UI_method_set_opener(m, refuse) != 0) {
        UI_destroy_method(m);
        return;
    }
    UI_set_default_method(m); /* for as long as the process lives */
}

void gds_no_prompt(void) {
    static CRYPTO_ONCE once = CRYPTO_ONCE_STATIC_INIT;
    (void)CRYPTO_THREAD_run_once(&once, set_method);
}
