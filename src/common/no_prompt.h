/* OpenGDS - OpenSSL never asks at the terminal
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_COMMON_NO_PROMPT_H
#define OPENGDS_COMMON_NO_PROMPT_H

/* OpenSSL asks for a pass phrase at the terminal when a PEM block is encrypted
 * and its reader got no callback. After this call it never asks in this
 * process: such a block is an error, as it is without a terminal. A program
 * that has set a UI method of its own (UI_set_default_method) keeps it. Any
 * thread, any number of times. */
void gds_no_prompt(void);

#endif
