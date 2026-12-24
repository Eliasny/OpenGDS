/* OpenGDS fuzz target: the LIKE matcher of QueryApplications and
 * QueryServers (src/server/gds_like.c). The input is a pattern and, after its
 * first zero byte, a text.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/types.h>

#include <string.h>

#include "common/limits.h"
#include "fuzz.h"
#include "gds_internal.h"
#include "common/banned.h"

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc, (void)argv;
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size > 2 * GDS_MAX_STRING)
        return 0;
    const uint8_t *zero = size ? memchr(data, 0, size) : NULL;
    size_t pn = zero ? (size_t)(zero - data) : size;
    UA_String pattern = {pn, (UA_Byte *)(uintptr_t)data};
    UA_String text = {zero ? size - pn - 1 : 0, (UA_Byte *)(uintptr_t)(zero ? zero + 1 : data)};
    UA_String any = UA_STRING_STATIC("%");
    GDS_ASSERT(gds_like(&any, &text));
    (void)gds_like(&pattern, &text);
    return 0;
}
