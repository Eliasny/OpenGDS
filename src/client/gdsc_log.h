/* OpenGDS libgdsclient - the logger of its OPC UA clients. open62541's own
 * writes to standard output, where a program prints its results (gdsadm
 * --json). For the clients of OpenGDS itself, the frontends' too.
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_CLIENT_GDSC_LOG_H
#define OPENGDS_CLIENT_GDSC_LOG_H

#include <open62541/plugin/log.h>

/* Errors and worse, one line each on standard error. The logger is static and
 * its clear is NULL: a configuration only borrows it. */
UA_Logger *gdsc_log_stderr(void);

#endif
