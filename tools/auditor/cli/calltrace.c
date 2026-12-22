/* OpenGDS Auditor - one "call" event per OPC UA service call the engine
 * makes, for the desktop UI's Log panel.
 *
 * The engine's tests call open62541's client services directly and through
 * the high-level helpers (UA_Client_call, UA_Client_readValueAttribute, the
 * gds_client library). Every one of them ends in a UA_Client_Service_*
 * function, so the gdsaudit link wraps those (ld --wrap, see
 * profile_gds/CMakeLists.txt) and each wrapper reports what the engine
 * already knows: the service, the first node, the number of operations, the
 * service result, the first operation result that is not Good and the time
 * taken. Nothing is decoded or guessed beyond that.
 *
 * Built only where the linker has --wrap; elsewhere there are no call
 * events (readers ignore what is absent).
 * SPDX-License-Identifier: MPL-2.0 */
#include <stdio.h>
#include <time.h>

#include <open62541/client.h>

#include "harness.h"
#include "common/banned.h"

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

static void report(const char *service, const UA_NodeId *node, size_t ops, UA_StatusCode status,
                   UA_StatusCode result, double t0) {
    double ms = now_ms() - t0;
    char nodeText[160] = "";
    if(node) {
        UA_String s = UA_STRING_NULL;
        if(UA_NodeId_print(node, &s) == UA_STATUSCODE_GOOD)
            snprintf(nodeText, sizeof(nodeText), "%.*s", (int)s.length, (const char *)s.data);
        UA_String_clear(&s);
    }
    ga_call_event(service, nodeText[0] ? nodeText : NULL, ops, UA_StatusCode_name(status),
                  result != UA_STATUSCODE_GOOD ? UA_StatusCode_name(result) : NULL, ms);
}

/* The first operation result that is not Good, or Good */
#define FIRST_BAD(resp, field, expr)                                                               \
    do {                                                                                           \
        for(size_t i_ = 0; i_ < (resp).field##Size; i_++) {                                        \
            UA_StatusCode s_ = (expr);                                                             \
            if(s_ != UA_STATUSCODE_GOOD) {                                                         \
                bad = s_;                                                                          \
                break;                                                                             \
            }                                                                                      \
        }                                                                                          \
    } while(0)

UA_ReadResponse __real_UA_Client_Service_read(UA_Client *client, const UA_ReadRequest req);
UA_ReadResponse __wrap_UA_Client_Service_read(UA_Client *client, const UA_ReadRequest req);
UA_ReadResponse __wrap_UA_Client_Service_read(UA_Client *client, const UA_ReadRequest req) {
    double t0 = now_ms();
    UA_ReadResponse r = __real_UA_Client_Service_read(client, req);
    UA_StatusCode bad = UA_STATUSCODE_GOOD;
    FIRST_BAD(r, results, r.results[i_].hasStatus ? r.results[i_].status : UA_STATUSCODE_GOOD);
    report("Read", req.nodesToReadSize ? &req.nodesToRead[0].nodeId : NULL, req.nodesToReadSize,
           r.responseHeader.serviceResult, bad, t0);
    return r;
}

UA_WriteResponse __real_UA_Client_Service_write(UA_Client *client, const UA_WriteRequest req);
UA_WriteResponse __wrap_UA_Client_Service_write(UA_Client *client, const UA_WriteRequest req);
UA_WriteResponse __wrap_UA_Client_Service_write(UA_Client *client, const UA_WriteRequest req) {
    double t0 = now_ms();
    UA_WriteResponse r = __real_UA_Client_Service_write(client, req);
    UA_StatusCode bad = UA_STATUSCODE_GOOD;
    FIRST_BAD(r, results, r.results[i_]);
    report("Write", req.nodesToWriteSize ? &req.nodesToWrite[0].nodeId : NULL,
           req.nodesToWriteSize, r.responseHeader.serviceResult, bad, t0);
    return r;
}

UA_CallResponse __real_UA_Client_Service_call(UA_Client *client, const UA_CallRequest req);
UA_CallResponse __wrap_UA_Client_Service_call(UA_Client *client, const UA_CallRequest req);
UA_CallResponse __wrap_UA_Client_Service_call(UA_Client *client, const UA_CallRequest req) {
    double t0 = now_ms();
    UA_CallResponse r = __real_UA_Client_Service_call(client, req);
    UA_StatusCode bad = UA_STATUSCODE_GOOD;
    FIRST_BAD(r, results, r.results[i_].statusCode);
    report("Call", req.methodsToCallSize ? &req.methodsToCall[0].methodId : NULL,
           req.methodsToCallSize, r.responseHeader.serviceResult, bad, t0);
    return r;
}

UA_BrowseResponse __real_UA_Client_Service_browse(UA_Client *client, const UA_BrowseRequest req);
UA_BrowseResponse __wrap_UA_Client_Service_browse(UA_Client *client, const UA_BrowseRequest req);
UA_BrowseResponse __wrap_UA_Client_Service_browse(UA_Client *client, const UA_BrowseRequest req) {
    double t0 = now_ms();
    UA_BrowseResponse r = __real_UA_Client_Service_browse(client, req);
    UA_StatusCode bad = UA_STATUSCODE_GOOD;
    FIRST_BAD(r, results, r.results[i_].statusCode);
    report("Browse", req.nodesToBrowseSize ? &req.nodesToBrowse[0].nodeId : NULL,
           req.nodesToBrowseSize, r.responseHeader.serviceResult, bad, t0);
    return r;
}

UA_BrowseNextResponse __real_UA_Client_Service_browseNext(UA_Client *client,
                                                          const UA_BrowseNextRequest req);
UA_BrowseNextResponse __wrap_UA_Client_Service_browseNext(UA_Client *client,
                                                          const UA_BrowseNextRequest req);
UA_BrowseNextResponse __wrap_UA_Client_Service_browseNext(UA_Client *client,
                                                          const UA_BrowseNextRequest req) {
    double t0 = now_ms();
    UA_BrowseNextResponse r = __real_UA_Client_Service_browseNext(client, req);
    UA_StatusCode bad = UA_STATUSCODE_GOOD;
    FIRST_BAD(r, results, r.results[i_].statusCode);
    report("BrowseNext", NULL, req.continuationPointsSize, r.responseHeader.serviceResult, bad,
           t0);
    return r;
}

UA_TranslateBrowsePathsToNodeIdsResponse
__real_UA_Client_Service_translateBrowsePathsToNodeIds(
    UA_Client *client, const UA_TranslateBrowsePathsToNodeIdsRequest req);
UA_TranslateBrowsePathsToNodeIdsResponse
__wrap_UA_Client_Service_translateBrowsePathsToNodeIds(
    UA_Client *client, const UA_TranslateBrowsePathsToNodeIdsRequest req);
UA_TranslateBrowsePathsToNodeIdsResponse
__wrap_UA_Client_Service_translateBrowsePathsToNodeIds(
    UA_Client *client, const UA_TranslateBrowsePathsToNodeIdsRequest req) {
    double t0 = now_ms();
    UA_TranslateBrowsePathsToNodeIdsResponse r =
        __real_UA_Client_Service_translateBrowsePathsToNodeIds(client, req);
    UA_StatusCode bad = UA_STATUSCODE_GOOD;
    FIRST_BAD(r, results, r.results[i_].statusCode);
    report("TranslateBrowsePathsToNodeIds",
           req.browsePathsSize ? &req.browsePaths[0].startingNode : NULL, req.browsePathsSize,
           r.responseHeader.serviceResult, bad, t0);
    return r;
}

UA_HistoryReadResponse __real_UA_Client_Service_historyRead(UA_Client *client,
                                                            const UA_HistoryReadRequest req);
UA_HistoryReadResponse __wrap_UA_Client_Service_historyRead(UA_Client *client,
                                                            const UA_HistoryReadRequest req);
UA_HistoryReadResponse __wrap_UA_Client_Service_historyRead(UA_Client *client,
                                                            const UA_HistoryReadRequest req) {
    double t0 = now_ms();
    UA_HistoryReadResponse r = __real_UA_Client_Service_historyRead(client, req);
    UA_StatusCode bad = UA_STATUSCODE_GOOD;
    FIRST_BAD(r, results, r.results[i_].statusCode);
    report("HistoryRead", req.nodesToReadSize ? &req.nodesToRead[0].nodeId : NULL,
           req.nodesToReadSize, r.responseHeader.serviceResult, bad, t0);
    return r;
}
