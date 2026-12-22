/* OpenGDS frontends, shared base - texts a person reads (docs/ui-base.md,
 * "Error texts" and "Alarm priorities"). No GTK and no open62541, so the
 * Auditor's GUI-only build (no engine) can use it too.
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_UI_OGUI_TEXT_H
#define OPENGDS_UI_OGUI_TEXT_H

#include <stddef.h>
#include <stdint.h>

/* An OPC UA StatusCode as two plain sentences: what happened, and what the
 * person can do about it. `what` and `todo` are static strings; `todo` may
 * be "" when there is nothing to do. The symbolic name (e.g.
 * "BadUserAccessDenied") is static too, NULL for a code this table does
 * not know: show "0x80..." then. Only the top 16 bits (the code without
 * its info bits) are looked at. */
typedef struct {
    const char *name;
    const char *what;
    const char *todo;
} ogui_status_text;

ogui_status_text ogui_status_describe(uint32_t status);

/* "Your user may not do this. Ask a SecurityAdmin for the role. (BadUserAccessDenied)"
 * in one line, for an error bar or a log. With `action` ("Approve the
 * request") it starts "Approve the request failed: ". */
void ogui_status_line(uint32_t status, const char *action, char *out, size_t outLen);

/* Alarm priorities (ISA-18.2 practice: few, ranked, each with a shape and a
 * number so colour is never the only cue; ISA-101: strong colour only for
 * abnormal). OPC 10000-9 gives a Severity of 1..1000 and leaves priorities
 * to the client; the bands here are the frontends' one mapping:
 *   1  801..1000  red square       act now
 *   2  601..800   yellow triangle  act soon
 *   3  401..600   orange circle    act when convenient
 *   0  1..400     no marker        information
 * OpenGDS approval dialogs (500) are priority 3. */
int ogui_priority_from_severity(uint16_t severity);
const char *ogui_priority_name(int priority); /* "Priority 1 alarm", ... */

#endif
