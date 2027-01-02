/* OpenGDS - embedder address space and plugin methods (UASM ask A5,
 * issue #16).
 *
 * Threads (docs/spikes/02-async-methods-worker-pool.md, the handoff
 * pattern):
 *   1. Server thread, method callback: refuse a standby write, a full
 *      queue, a missing session; deep-copy the inputs into a job, note the
 *      job's output pointer in the in-flight table, queue it, and return
 *      Good_CompletesAsynchronously.
 *   2. Worker: build the caller view (gds_caller.c), check the method's
 *      Roles, Privileges and security mode, run the callback (or, for a
 *      rights or registration job, the embedder's hook) on job-owned
 *      memory, push the job onto the done list and wake the server thread
 *      with a timed callback. No lock of ours is held across a call into
 *      open62541.
 *   3. Server thread, drain: for each done job whose output pointer is
 *      still set, move the outputs and call
 *      UA_Server_setAsyncCallMethodResult; free the job.
 *      A registration that the embedder's hook was asked about is a job
 *      of this pool too: when it allowed, the Method runs again here, but
 *      not for a Session that was closed meanwhile.
 *   4. Cancel callback (timeout, Cancel service, UA_Server_delete; under
 *      the server lock): clear the job's output pointer. No lock taken.
 * The in-flight table and output pointers are touched only on the server
 * thread (or by gds_server_delete after the loop stopped).
 *
 * Runtime changes (UASM ask A9, issue #49): bindings can be added and
 * removed while the server runs, also from a plugin worker. bindLock
 * guards the bindings table; it is a leaf lock, taken by the access checks
 * under open62541's server lock and never held across a call into
 * open62541. A binding is reference counted: the table holds one
 * reference and every job one more, so a removed method's running calls
 * finish on memory that stays valid.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/nodeids.h>

#include <stdlib.h>
#include <string.h>

#include "gds_internal.h"
#include "common/banned.h"

struct gds_binding {
    gds_server *s;
    UA_NodeId methodId;
    gds_method_fn fn;
    void *ctx;
    unsigned roleBits; /* gds_role bits */
    bool anonymous, authenticated;
    char *privileges[GDS_MAX_PRIVILEGES];
    size_t nPrivileges;
    gds_security_mode minMode;
    uint32_t flags;
    int refs; /* atomic */
};

struct gds_job {
    struct gds_job *next;
    const gds_binding *b; /* NULL for a rights check (A14) */
    gds_server *s;
    /* A rights check (gds_embed_defer_rights): the GDS method to run on
     * the server thread once may_manage allowed app */
    UA_MethodCallback gdsMethod;
    UA_NodeId methodId;
    UA_Guid app;
    bool approval; /* A22: the approval hook, not may_manage */
    bool allowed;
    bool registration, regHasStored; /* the registration hook, not may_manage */
    uint32_t regAction;
    size_t outSize; /* a rights check writes open62541's outputs itself */
    UA_NodeId sessionId;
    gds_session snap; /* the session as it was at the call; job-owned */
    UA_NodeId objectId;
    UA_ApplicationRecordDataType regStored;
    UA_Variant *in;
    size_t nIn;
    UA_Variant *out; /* job-owned outputs */
    size_t nOut;
    UA_Variant *output; /* open62541's; server thread only, NULL once cancelled */
    UA_StatusCode status;
    /* A deferred core call (gds_embed_defer): run on a worker, done on the
     * server thread, ctx theirs until done or ctxFree */
    gds_defer_run_fn run;
    gds_defer_done_fn done;
    gds_defer_free_fn ctxFree;
    void *ctx;
};

/* ---- the worker pool ---- */

static void binding_free(gds_binding *b) {
    UA_NodeId_clear(&b->methodId);
    for(size_t k = 0; k < b->nPrivileges; k++)
        free(b->privileges[k]);
    free(b);
}

static void binding_release(const gds_binding *cb) {
    gds_binding *b = (gds_binding *)(uintptr_t)cb;
    if(b && __atomic_sub_fetch(&b->refs, 1, __ATOMIC_ACQ_REL) == 0)
        binding_free(b);
}

static void job_free(gds_job *j) {
    if(!j)
        return;
    binding_release(j->b);
    UA_NodeId_clear(&j->sessionId);
    UA_NodeId_clear(&j->objectId);
    UA_Array_delete(j->in, j->nIn, &UA_TYPES[UA_TYPES_VARIANT]);
    UA_Array_delete(j->out, j->nOut, &UA_TYPES[UA_TYPES_VARIANT]);
    UA_String_clear(&j->snap.clientAppUri);
    UA_String_clear(&j->snap.securityPolicyUri);
    UA_ByteString_clear(&j->snap.clientCert);
    UA_NodeId_clear(&j->methodId);
    UA_ApplicationRecordDataType_clear(&j->regStored);
    if(j->ctx && j->ctxFree)
        j->ctxFree(j->ctx);
    free(j);
}

static bool caller_allowed(const gds_binding *b, const gds_caller *c) {
    if(c->securityMode < b->minMode)
        return false;
    if(b->anonymous)
        return true;
    if(b->authenticated && c->userName)
        return true;
    for(size_t i = 0; i < gds_role_count(); i++) {
        UA_NodeId r;
        unsigned bit = 0;
        const char *name = NULL;
        gds_role_at(i, b->s->ns, &r, &bit, &name);
        if((b->roleBits & bit) && gds_caller_has_role(c, &r))
            return true;
    }
    for(size_t i = 0; i < b->nPrivileges; i++)
        if(gds_caller_has_privilege(c, b->privileges[i]))
            return true;
    return false;
}

/* A14: the embedder's may_manage hook, on a worker. */
static void run_rights(gds_job *j) {
    gds_caller_buf cb;
    gds_status st = gds_caller_build(j->s, &j->sessionId, &j->snap, &cb);
    UA_NodeId app = UA_NODEID_GUID(j->s->ns, j->app);
    if(j->approval)
        j->allowed = st == GDS_OK && j->s->approve(j->s->approveCtx, &cb.view, &app);
    else
        j->allowed = st == GDS_OK && j->s->mayManage(j->s->mayManageCtx, &cb.view, &app);
    j->status = j->allowed || j->approval ? UA_STATUSCODE_GOOD : UA_STATUSCODE_BADUSERACCESSDENIED;
    if(st == GDS_OK)
        gds_caller_buf_clear(&cb);
}

/* The embedder's registration hook, on a worker. */
static void run_registration(gds_job *j) {
    gds_caller_buf cb;
    gds_status st = gds_caller_build(j->s, &j->sessionId, &j->snap, &cb);
    gds_registration_change c = {GDS_PLUGIN_ABI_MAJOR, GDS_PLUGIN_ABI_MINOR, sizeof(c),
                                 j->regAction,         NULL,                 NULL};
    if(j->regHasStored)
        c.stored = &j->regStored;
    UA_StatusCode r = UA_STATUSCODE_GOOD;
    if(j->regAction != GDS_REGISTRATION_UNREGISTER)
        r = gds_in_record(j->nIn, j->in, 0, &c.proposed);
    j->allowed = st == GDS_OK && r == UA_STATUSCODE_GOOD &&
                 j->s->mayRegister(j->s->mayRegisterCtx, &cb.view, &c);
    j->status = j->allowed ? UA_STATUSCODE_GOOD : UA_STATUSCODE_BADUSERACCESSDENIED;
    if(st == GDS_OK)
        gds_caller_buf_clear(&cb);
}

static void run_deferred(gds_job *j) {
    gds_caller_buf cb;
    gds_status st = gds_caller_build(j->s, &j->sessionId, &j->snap, &cb);
    if(st != GDS_OK) {
        j->status = st == GDS_EDENIED ? UA_STATUSCODE_BADUSERACCESSDENIED : gds_status_to_ua(st);
        return;
    }
    j->status = j->run(j->ctx, &cb.view, j->nIn, j->in);
    if(j->status == UA_STATUSCODE_GOODCOMPLETESASYNCHRONOUSLY)
        j->status = UA_STATUSCODE_BADINTERNALERROR;
    gds_caller_buf_clear(&cb);
}

static void run_job(gds_job *j) {
    if(j->run) {
        run_deferred(j);
        return;
    }
    if(j->gdsMethod) {
        if(j->registration)
            run_registration(j);
        else
            run_rights(j);
        return;
    }
    gds_caller_buf cb;
    gds_status st = gds_caller_build(j->b->s, &j->sessionId, &j->snap, &cb);
    if(st != GDS_OK) {
        j->status = st == GDS_EDENIED ? UA_STATUSCODE_BADUSERACCESSDENIED : gds_status_to_ua(st);
        return;
    }
    /* RolePermissions again here: open62541 skips the object check for
     * its local admin session, and they may have changed since the call */
    gds_server *s = j->b->s;
    if(!gds_node_call_allowed(s, &j->snap, &j->objectId) ||
       !gds_node_call_allowed(s, &j->snap, &j->b->methodId) || !caller_allowed(j->b, &cb.view)) {
        j->status = UA_STATUSCODE_BADUSERACCESSDENIED;
    } else {
        j->status = j->b->fn(j->b->ctx, &cb.view, &j->objectId, j->nIn, j->in, j->nOut, j->out);
        if(j->status == UA_STATUSCODE_GOODCOMPLETESASYNCHRONOUSLY)
            j->status = UA_STATUSCODE_BADINTERNALERROR; /* not for plugins */
    }
    gds_caller_buf_clear(&cb);
}

static void drain(UA_Server *server, void *data);

static void *worker_main(void *arg) {
    gds_server *s = arg;
    for(;;) {
        pthread_mutex_lock(&s->plugLock);
        while(!s->plugQueue && !s->plugStop)
            pthread_cond_wait(&s->plugCond, &s->plugLock);
        gds_job *j = s->plugQueue;
        if(!j) {
            pthread_mutex_unlock(&s->plugLock);
            return NULL;
        }
        s->plugQueue = j->next;
        if(!s->plugQueue)
            s->plugQueueTail = NULL;
        s->plugQueued--;
        pthread_mutex_unlock(&s->plugLock);

        j->next = NULL;
        run_job(j);

        pthread_mutex_lock(&s->plugLock);
        j->next = s->plugDone;
        s->plugDone = j;
        bool stopping = s->plugStop;
        pthread_mutex_unlock(&s->plugLock);
        if(!stopping)
            (void)UA_Server_addTimedCallback(s->ua, drain, s, UA_DateTime_nowMonotonic(), NULL);
    }
}

/* Makes the threads that are missing: a start that failed half way is
 * completed by the next call. */
static gds_status pool_start(gds_server *s) {
    for(size_t i = s->plugWorkers; i < GDS_PLUGIN_WORKERS; i++) {
        if(pthread_create(&s->plugThreads[i], NULL, worker_main, s) != 0)
            return GDS_ENOMEM;
        s->plugWorkers++;
    }
    return GDS_OK;
}

/* The may_manage or registration hook refused and the method does not run: its audit event,
 * if it has one. Uses the job's copies only. */
static void audit_hook_refused(gds_server *s, gds_job *j) {
    gds_certmgr_hook_refused(s, j->gdsMethod, &j->sessionId, &j->snap, j->nIn, j->in);
    gds_keycred_hook_refused(s, j->gdsMethod, &j->sessionId, &j->snap, &j->objectId, j->nIn,
                             j->in);
    gds_directory_hook_refused(s, j->gdsMethod, &j->sessionId, &j->snap, j->nIn, j->in);
}

/* A14/A22: the GDS method itself, on the server thread, with the hook's
 * answer on the job's copy of the session. */
static void rerun_gds_method(UA_Server *server, gds_server *s, gds_job *j) {
    UA_StatusCode r = j->status;
    bool run = j->allowed || j->approval;
    if(j->approval) { /* A22: run again either way, with the answer */
        j->snap.approvalAsked = true;
        j->snap.approvalGranted = j->allowed;
        j->snap.approvalApp = j->app;
    } else if(j->allowed && j->registration) {
        /* CloseSession answers the calls that still wait with
         * Bad_SessionClosed (OPC 10000-4 §5.7.4.1): this one must not happen
         * after that. The Session cannot close between this test and the
         * write, both on the server thread. */
        if(gds_access_session_live(&j->sessionId)) {
            j->snap.regGranted = true;
            j->snap.regAction = j->regAction;
            j->snap.regStored = j->regHasStored ? &j->regStored : NULL;
        } else { /* not run, nothing recorded; the library drops the answer */
            run = false;
            r = UA_STATUSCODE_BADSESSIONCLOSED;
        }
    } else if(j->allowed) {
        j->snap.managedGranted = true;
        j->snap.managedApp = j->app;
    }
    if(run) {
        r = j->gdsMethod(server, &j->sessionId, &j->snap, &j->methodId, s, &j->objectId, NULL,
                         j->nIn, j->in, j->outSize, j->output);
    } else if(!j->allowed) {
        audit_hook_refused(s, j);
    }
    /* deferred again (rights, then approval): the new job answers; the
     * session copy's flags keep it from asking twice */
    if(r != UA_STATUSCODE_GOODCOMPLETESASYNCHRONOUSLY)
        (void)UA_Server_setAsyncCallMethodResult(server, j->output, r);
}

/* Server thread (or the deleting thread once the loop stopped). */
static void drain(UA_Server *server, void *data) {
    gds_server *s = data;
    pthread_mutex_lock(&s->plugLock);
    gds_job *list = s->plugDone;
    s->plugDone = NULL;
    pthread_mutex_unlock(&s->plugLock);
    while(list) {
        gds_job *j = list;
        list = j->next;
        if(j->run) {
            /* done always runs, also when the call was cancelled */
            UA_StatusCode r = j->done(s, j->ctx, j->status, j->output);
            j->ctx = NULL;
            if(j->output)
                (void)UA_Server_setAsyncCallMethodResult(server, j->output, r);
        } else if(j->output && j->gdsMethod) {
            rerun_gds_method(server, s, j);
        } else if(j->gdsMethod && !j->approval && !j->allowed) {
            audit_hook_refused(s, j); /* cancelled or timed out, and refused */
        } else if(j->output) {
            for(size_t i = 0; i < j->nOut; i++) {
                j->output[i] = j->out[i]; /* moved */
                UA_Variant_init(&j->out[i]);
            }
            (void)UA_Server_setAsyncCallMethodResult(server, j->output, j->status);
        }
        for(size_t i = 0; i < GDS_PLUGIN_QUEUE; i++)
            if(s->plugInflight[i] == j)
                s->plugInflight[i] = NULL;
        job_free(j);
    }
}

static void cancel_cb(UA_Server *server, const void *out) {
    gds_server *s = UA_Server_getConfig(server)->context;
    if(!s)
        return;
    for(size_t i = 0; i < GDS_PLUGIN_QUEUE; i++)
        if(s->plugInflight[i] && (const void *)s->plugInflight[i]->output == out)
            s->plugInflight[i]->output = NULL;
}

void gds_embed_configure(UA_ServerConfig *c, gds_server *s) {
    c->context = s;
    c->asyncOperationCancelCallback = cancel_cb;
    c->asyncOperationTimeout = GDS_PLUGIN_CALL_TIMEOUT_MS;
    /* a backstop above our own queue, which answers Bad_ServerTooBusy */
    c->maxAsyncOperationQueueSize = (size_t)2 * GDS_PLUGIN_QUEUE;
}

void gds_embed_stop(gds_server *s) {
    pthread_mutex_lock(&s->plugLock);
    s->plugStop = true;
    pthread_cond_broadcast(&s->plugCond);
    pthread_mutex_unlock(&s->plugLock);
    for(size_t i = 0; i < s->plugWorkers; i++)
        pthread_join(s->plugThreads[i], NULL);
    s->plugWorkers = 0;
    if(s->ua)
        drain(s->ua, s); /* complete what finished */
}

void gds_embed_free(gds_server *s) {
    /* after UA_Server_delete: every remaining job was cancelled */
    for(size_t i = 0; i < GDS_PLUGIN_QUEUE; i++) {
        s->plugInflight[i] = NULL;
    }
    gds_job *j = s->plugQueue;
    while(j) {
        gds_job *n = j->next;
        job_free(j);
        j = n;
    }
    s->plugQueue = s->plugQueueTail = NULL;
    for(size_t i = 0; i < s->nBindings; i++)
        binding_release(s->bindings[i]);
    s->nBindings = 0;
    gds_nodes_free(s);
}

/* The job for one call: copies of everything it needs. The session can
 * change or close while the job waits, so the worker reads a copy, never
 * the open62541 session context. */
static UA_StatusCode job_new(const gds_binding *b, const gds_session *ss,
                             const UA_NodeId *sessionId, const UA_NodeId *objectId,
                             size_t inputSize, const UA_Variant *input, size_t outputSize,
                             gds_job **out) {
    if(!ss)
        return UA_STATUSCODE_BADSESSIONIDINVALID;
    gds_job *j = calloc(1, sizeof(*j));
    if(!j)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    if(b) {
        __atomic_add_fetch(&((gds_binding *)(uintptr_t)b)->refs, 1, __ATOMIC_ACQ_REL);
        j->b = b;
        j->s = b->s;
    }
    j->snap.anonymous = gds_session_anonymous(ss); /* an expired X.509 user too */
    memcpy(j->snap.user, ss->user, sizeof(j->snap.user));
    j->snap.roles = gds_session_roles(ss);
    /* a check on the copy looks the application's certificate up again */
    j->snap.appRoles = j->snap.roles & ss->appRoles;
    j->snap.appCert = ss->appCert;
    j->snap.securityMode = ss->securityMode;
    /* a job's copy re-deferred (A14 then A22) keeps the answers so far */
    j->snap.managedGranted = ss->managedGranted;
    j->snap.managedApp = ss->managedApp;
    j->snap.approvalAsked = ss->approvalAsked;
    j->snap.approvalGranted = ss->approvalGranted;
    j->snap.approvalApp = ss->approvalApp;
    UA_StatusCode r = UA_String_copy(&ss->clientAppUri, &j->snap.clientAppUri);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_String_copy(&ss->securityPolicyUri, &j->snap.securityPolicyUri);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_ByteString_copy(&ss->clientCert, &j->snap.clientCert);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_NodeId_copy(sessionId, &j->sessionId);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_NodeId_copy(objectId, &j->objectId);
    if(r == UA_STATUSCODE_GOOD && inputSize > 0) {
        r = UA_Array_copy(input, inputSize, (void **)&j->in, &UA_TYPES[UA_TYPES_VARIANT]);
        if(r == UA_STATUSCODE_GOOD)
            j->nIn = inputSize;
    }
    j->outSize = outputSize;
    if(r == UA_STATUSCODE_GOOD && b && outputSize > 0) {
        j->out = UA_Array_new(outputSize, &UA_TYPES[UA_TYPES_VARIANT]);
        if(j->out)
            j->nOut = outputSize;
        else
            r = UA_STATUSCODE_BADOUTOFMEMORY;
    }
    if(r != UA_STATUSCODE_GOOD) {
        job_free(j);
        return r;
    }
    *out = j;
    return UA_STATUSCODE_GOOD;
}

/* ---- the method trampoline (server thread) ---- */

static UA_StatusCode enqueue(gds_server *s, size_t slot, gds_job *j, UA_Variant *output);

static size_t free_slot(const gds_server *s) {
    for(size_t i = 0; i < GDS_PLUGIN_QUEUE; i++)
        if(!s->plugInflight[i])
            return i;
    return GDS_PLUGIN_QUEUE;
}

static UA_StatusCode call_cb(UA_Server *server, const UA_NodeId *sessionId, void *sessionContext,
                             const UA_NodeId *methodId, void *methodContext,
                             const UA_NodeId *objectId, void *objectContext, size_t inputSize,
                             const UA_Variant *input, size_t outputSize, UA_Variant *output) {
    (void)server, (void)methodId, (void)objectContext;
    const gds_binding *b = methodContext;
    gds_server *s = b ? b->s : NULL;
    if(!s || !sessionContext)
        return UA_STATUSCODE_BADUSERACCESSDENIED;
    if(!(b->flags & GDS_METHOD_READ_ONLY) && gds_server_role(s) == GDS_NODE_STANDBY)
        return UA_STATUSCODE_BADINVALIDSTATE;
    size_t slot = free_slot(s);
    if(slot == GDS_PLUGIN_QUEUE)
        return UA_STATUSCODE_BADSERVERTOOBUSY;

    gds_job *j = NULL;
    UA_StatusCode r = job_new(b, sessionContext, sessionId, objectId, inputSize, input,
                              outputSize, &j);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    return enqueue(s, slot, j, output);
}

/* Server thread: hand j to the workers; the call completes later. */
static UA_StatusCode enqueue(gds_server *s, size_t slot, gds_job *j, UA_Variant *output) {
    j->output = output;
    s->plugInflight[slot] = j;
    pthread_mutex_lock(&s->plugLock);
    if(s->plugQueueTail)
        s->plugQueueTail->next = j;
    else
        s->plugQueue = j;
    s->plugQueueTail = j;
    s->plugQueued++;
    pthread_cond_signal(&s->plugCond);
    pthread_mutex_unlock(&s->plugLock);
    return UA_STATUSCODE_GOODCOMPLETESASYNCHRONOUSLY;
}

/* ---- getUserExecutable for embedder methods (gds_access.c) ---- */

/* bindLock held */
static size_t find_locked(const gds_server *s, const UA_NodeId *methodId) {
    for(size_t i = 0; i < s->nBindings; i++)
        if(UA_NodeId_equal(&s->bindings[i]->methodId, methodId))
            return i;
    return s->nBindings;
}

bool gds_embed_bound(gds_server *s, const UA_NodeId *methodId) {
    if(!s)
        return false;
    pthread_mutex_lock(&s->bindLock);
    bool found = find_locked(s, methodId) < s->nBindings;
    pthread_mutex_unlock(&s->bindLock);
    return found;
}

/* The table takes b's first reference. */
static gds_status bind_insert(gds_server *s, gds_binding *b) {
    gds_status st = GDS_OK;
    pthread_mutex_lock(&s->bindLock);
    if(find_locked(s, &b->methodId) < s->nBindings)
        st = GDS_EEXISTS;
    else if(s->nBindings == GDS_MAX_PLUGIN_METHODS)
        st = GDS_ETOOBIG;
    else
        s->bindings[s->nBindings++] = b;
    pthread_mutex_unlock(&s->bindLock);
    if(st == GDS_OK)
        __atomic_store_n(&b->refs, 1, __ATOMIC_RELEASE);
    return st;
}

static void bind_remove(gds_server *s, const UA_NodeId *methodId) {
    gds_binding *b = NULL;
    pthread_mutex_lock(&s->bindLock);
    size_t i = find_locked(s, methodId);
    if(i < s->nBindings) {
        b = s->bindings[i];
        s->bindings[i] = s->bindings[--s->nBindings];
        s->bindings[s->nBindings] = NULL;
    }
    pthread_mutex_unlock(&s->bindLock);
    binding_release(b);
}

/* Drops the bindings whose method node is gone (removed with its parent). */
void gds_embed_prune(gds_server *s) {
    UA_NodeId *ids = calloc(GDS_MAX_PLUGIN_METHODS, sizeof(*ids));
    size_t n = 0;
    if(!ids)
        return; /* the stale bindings stay until the next prune; harmless */
    pthread_mutex_lock(&s->bindLock);
    for(size_t i = 0; i < s->nBindings; i++)
        if(UA_NodeId_copy(&s->bindings[i]->methodId, &ids[n]) == UA_STATUSCODE_GOOD)
            n++;
    pthread_mutex_unlock(&s->bindLock);
    for(size_t i = 0; i < n; i++) {
        UA_NodeClass nc = UA_NODECLASS_UNSPECIFIED;
        if(UA_Server_readNodeClass(s->ua, ids[i], &nc) == UA_STATUSCODE_BADNODEIDUNKNOWN)
            bind_remove(s, &ids[i]);
        UA_NodeId_clear(&ids[i]);
    }
    free(ids);
}

/* What the session alone can tell, on the server thread: the Roles and
 * the security mode. Privileges are known only on the worker, so a method
 * with Privileges stays executable here and is checked there. bindLock
 * held; roles were looked up before. */
static bool may_execute(const gds_binding *b, const gds_session *ss, unsigned roles) {
    if(!ss || (gds_security_mode)ss->securityMode < b->minMode)
        return false;
    if(b->anonymous || b->nPrivileges > 0 || (b->authenticated && !gds_session_anonymous(ss)))
        return true;
    return (roles & b->roleBits) != 0;
}

int gds_embed_decide(const gds_server *s, const void *sessionContext, const UA_NodeId *methodId) {
    if(!s)
        return -1;
    const gds_session *ss = gds_session_get(sessionContext);
    unsigned roles = gds_session_roles(ss); /* before bindLock */
    gds_server *ms = (gds_server *)(uintptr_t)s; /* the lock only */
    pthread_mutex_lock(&ms->bindLock);
    size_t i = find_locked(s, methodId);
    int d = i < s->nBindings ? (may_execute(s->bindings[i], ss, roles) ? 1 : 0) : -2;
    pthread_mutex_unlock(&ms->bindLock);
    if(d != -2)
        return d;
    if(methodId->namespaceIndex == 0)
        return -1;
    /* the GDS methods check rights themselves; nothing else is offered */
    return s && methodId->namespaceIndex == s->ns ? 1 : 0;
}

/* ---- registration (before or while the server runs) ---- */

gds_status gds_role_bits(const gds_server *s, const UA_NodeId *roles, size_t n, unsigned *bits,
                         bool *anonymous, bool *authenticated) {
    if(n > GDS_MAX_METHOD_ROLES || (n && !roles))
        return GDS_EINVAL;
    const UA_NodeId anon = UA_NODEID_NUMERIC(0, UA_NS0ID_WELLKNOWNROLE_ANONYMOUS);
    const UA_NodeId auth = UA_NODEID_NUMERIC(0, UA_NS0ID_WELLKNOWNROLE_AUTHENTICATEDUSER);
    for(size_t i = 0; i < n; i++) {
        const UA_NodeId *r = &roles[i];
        if(UA_NodeId_equal(r, &anon)) {
            *anonymous = true;
            continue;
        }
        if(UA_NodeId_equal(r, &auth)) {
            *authenticated = true;
            continue;
        }
        unsigned bit = gds_role_bit(s->ns, r);
        if(!bit)
            return GDS_EINVAL; /* no session can hold it */
        *bits |= bit;
    }
    return GDS_OK;
}

/* GDS_METHOD_BROWSENAME_NS sets a bit and the index above it. */
#define NAME_NS_SET GDS_METHOD_BROWSENAME_NS(0)
#define NAME_NS_SHIFT 16

static bool flags_ok(uint32_t f) {
    bool nameNs = (f & NAME_NS_SET) != 0;
    uint32_t known = GDS_METHOD_READ_ONLY | NAME_NS_SET;
    return (f & UINT16_MAX & ~known) == 0 && (nameNs || (f >> NAME_NS_SHIFT) == 0);
}

static gds_status new_binding(gds_server *s, const gds_method_def *d, gds_binding **out) {
    *out = NULL;
    if(!s || !d || d->abi_major != GDS_PLUGIN_ABI_MAJOR ||
       d->struct_size < offsetof(gds_method_def, ctx) + sizeof(d->ctx) || !d->fn ||
       d->privilegesSize > GDS_MAX_PRIVILEGES || (d->privilegesSize && !d->privileges) ||
       d->minSecurityMode > GDS_SECURITY_MODE_SIGN_AND_ENCRYPT ||
       !flags_ok(d->flags) || UA_NodeId_isNull(&d->methodId))
        return GDS_EINVAL;
    if(gds_node_owned(s, &d->methodId))
        return GDS_EDENIED; /* OpenGDS's own methods */
    gds_binding *b = calloc(1, sizeof(*b));
    if(!b)
        return GDS_ENOMEM;
    b->s = s;
    b->fn = d->fn;
    b->ctx = d->ctx;
    b->flags = d->flags;
    b->minMode = d->minSecurityMode == GDS_SECURITY_MODE_INVALID
                     ? GDS_SECURITY_MODE_SIGN_AND_ENCRYPT
                     : d->minSecurityMode;
    gds_status st = gds_role_bits(s, d->roles, d->rolesSize, &b->roleBits, &b->anonymous,
                                  &b->authenticated);
    if(st == GDS_OK && UA_NodeId_copy(&d->methodId, &b->methodId) != UA_STATUSCODE_GOOD)
        st = GDS_ENOMEM;
    gds_privilege_set ps = {{0}, 0};
    for(size_t i = 0; i < d->privilegesSize && st == GDS_OK; i++)
        st = gds_privilege_set_add(&ps, d->privileges[i]);
    for(size_t i = 0; i < ps.n; i++)
        b->privileges[i] = ps.names[i];
    b->nPrivileges = ps.n;
    if(st == GDS_OK && !b->anonymous && !b->authenticated && !b->roleBits && !b->nPrivileges)
        st = GDS_EINVAL; /* nobody could call it */
    if(st == GDS_OK)
        st = gds_embed_pool_start(s);
    if(st == GDS_OK)
        st = bind_insert(s, b);
    if(st != GDS_OK) {
        binding_free(b);
        return st;
    }
    *out = b;
    return GDS_OK;
}

gds_status gds_ua_status(UA_StatusCode r) {
    if(r == UA_STATUSCODE_GOOD)
        return GDS_OK;
    if(r == UA_STATUSCODE_BADNODEIDEXISTS || r == UA_STATUSCODE_BADBROWSENAMEDUPLICATED)
        return GDS_EEXISTS;
    if(r == UA_STATUSCODE_BADNODEIDUNKNOWN || r == UA_STATUSCODE_BADPARENTNODEIDINVALID ||
       r == UA_STATUSCODE_BADTYPEDEFINITIONINVALID)
        return GDS_ENOTFOUND;
    if(r == UA_STATUSCODE_BADOUTOFMEMORY)
        return GDS_ENOMEM;
    return GDS_EINVAL;
}

static bool name_ok(const char *n) {
    size_t len = n ? strnlen(n, GDS_MAX_STRING + 1) : 0;
    return len > 0 && len <= GDS_MAX_STRING;
}

static bool args_ok(const UA_Argument *a, size_t n) {
    return n <= GDS_MAX_METHOD_ARGS && (n == 0 || a);
}

/* Is this a method of a type: does an ObjectType have it, directly or in an
 * object the type is made of? open62541 references the Mandatory ones from
 * every new instance. */
static UA_StatusCode is_type_method(UA_Server *ua, const UA_NodeId *object,
                                    const UA_NodeId *method, bool *yes) {
    *yes = false;
    UA_BrowseDescription bd;
    UA_BrowseDescription_init(&bd);
    bd.nodeId = *method;
    bd.browseDirection = UA_BROWSEDIRECTION_INVERSE;
    bd.referenceTypeId = UA_NS0ID(HASCOMPONENT);
    bd.includeSubtypes = true;
    /* one that only this object has is the object's own */
    UA_BrowseResult br = UA_Server_browse(ua, 0, &bd);
    bool shared = false;
    for(size_t i = 0; i < br.referencesSize; i++)
        if(!UA_NodeId_equal(&br.references[i].nodeId.nodeId, object))
            shared = true;
    UA_StatusCode r = br.statusCode;
    UA_BrowseResult_clear(&br);
    if(r != UA_STATUSCODE_GOOD || !shared)
        return r;
    size_t n = 0;
    UA_ExpandedNodeId *types = NULL;
    bd.referenceTypeId = UA_NS0ID(AGGREGATES);
    bd.nodeClassMask = UA_NODECLASS_OBJECTTYPE;
    r = UA_Server_browseRecursive(ua, &bd, &n, &types);
    *yes = r == UA_STATUSCODE_GOOD && n > 0;
    UA_Array_delete(types, n, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);
    return r;
}

/* An object of its own: no type, and no part of a type's declaration. */
static UA_StatusCode is_instance(UA_Server *ua, const UA_NodeId *id, bool *yes) {
    *yes = false;
    UA_NodeClass nc = UA_NODECLASS_UNSPECIFIED;
    UA_StatusCode r = UA_Server_readNodeClass(ua, *id, &nc);
    if(r != UA_STATUSCODE_GOOD || nc != UA_NODECLASS_OBJECT)
        return r;
    UA_BrowseDescription bd;
    UA_BrowseDescription_init(&bd);
    bd.nodeId = *id;
    bd.browseDirection = UA_BROWSEDIRECTION_INVERSE;
    bd.referenceTypeId = UA_NS0ID(AGGREGATES);
    bd.includeSubtypes = true;
    bd.nodeClassMask = UA_NODECLASS_OBJECTTYPE | UA_NODECLASS_VARIABLETYPE;
    size_t n = 0;
    UA_ExpandedNodeId *types = NULL;
    r = UA_Server_browseRecursive(ua, &bd, &n, &types);
    *yes = r == UA_STATUSCODE_GOOD && n == 0;
    UA_Array_delete(types, n, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);
    return r;
}

/* The embedder's method takes the place of the type's one with the same
 * BrowseName. open62541 runs the first method of that BrowseName that the
 * object references, also when the client names the type's method, as it
 * may (OPC 10000-4 §5.12.2): so only one of them may be there. */
static UA_StatusCode replace_type_method(UA_Server *ua, const UA_NodeId *object,
                                         const UA_NodeId *own, const UA_QualifiedName *name) {
    UA_BrowseDescription bd;
    UA_BrowseDescription_init(&bd);
    bd.nodeId = *object;
    bd.browseDirection = UA_BROWSEDIRECTION_FORWARD;
    bd.referenceTypeId = UA_NS0ID(HASCOMPONENT);
    bd.includeSubtypes = true;
    bd.nodeClassMask = UA_NODECLASS_METHOD;
    bd.resultMask = UA_BROWSERESULTMASK_BROWSENAME | UA_BROWSERESULTMASK_REFERENCETYPEID;
    UA_BrowseResult br = UA_Server_browse(ua, 0, &bd);
    UA_StatusCode r = br.statusCode;
    for(size_t i = 0; i < br.referencesSize && r == UA_STATUSCODE_GOOD; i++) {
        const UA_ReferenceDescription *rd = &br.references[i];
        if(!UA_QualifiedName_equal(&rd->browseName, name) ||
           UA_NodeId_equal(&rd->nodeId.nodeId, own))
            continue;
        bool ofType = false;
        r = is_type_method(ua, object, &rd->nodeId.nodeId, &ofType);
        if(r == UA_STATUSCODE_GOOD && ofType)
            r = UA_Server_deleteReference(ua, *object, rd->referenceTypeId, true, rd->nodeId, true);
    }
    UA_BrowseResult_clear(&br);
    return r;
}

gds_status gds_server_add_method(gds_server *s, const gds_method_def *d) {
    if(!s || !d || !name_ok(d->browseName) || (d->displayName && !name_ok(d->displayName)) ||
       !args_ok(d->inputArguments, d->inputArgumentsSize) ||
       !args_ok(d->outputArguments, d->outputArgumentsSize))
        return GDS_EINVAL;
    UA_UInt16 nameNs = d->flags & NAME_NS_SET ? (UA_UInt16)(d->flags >> NAME_NS_SHIFT)
                                              : d->methodId.namespaceIndex;
    if((d->flags & NAME_NS_SET) && !gds_namespace_exists(s, nameNs))
        return GDS_EINVAL;
    UA_QualifiedName bn = UA_QUALIFIEDNAME(nameNs, (char *)(uintptr_t)d->browseName);
    /* in its place nothing could be called: a plugin trust list takes only
     * its own methods (gds_access.c) */
    if(gds_node_owned(s, &d->parentId) || gds_ptl_list_method(s, &d->parentId, &bn))
        return GDS_EDENIED;
    gds_binding *b = NULL;
    gds_status st = new_binding(s, d, &b);
    if(st != GDS_OK)
        return st;
    UA_MethodAttributes ma = UA_MethodAttributes_default;
    ma.displayName = UA_LOCALIZEDTEXT("", (char *)(uintptr_t)(d->displayName ? d->displayName
                                                                             : d->browseName));
    ma.executable = true;
    ma.userExecutable = true;
    UA_StatusCode r = UA_Server_addMethodNode(
        s->ua, d->methodId, d->parentId, UA_NODEID_NUMERIC(0, UA_NS0ID_HASCOMPONENT), bn, ma,
        call_cb, d->inputArgumentsSize, d->inputArguments, d->outputArgumentsSize,
        d->outputArguments, b, NULL);
    if(r == UA_STATUSCODE_GOOD) {
        /* a type keeps its methods: every later instance gets them */
        bool instance = false;
        r = is_instance(s->ua, &d->parentId, &instance);
        if(r == UA_STATUSCODE_GOOD && instance)
            r = replace_type_method(s->ua, &d->parentId, &d->methodId, &bn);
        if(r != UA_STATUSCODE_GOOD)
            (void)UA_Server_deleteNode(s->ua, d->methodId, true);
    }
    if(r != UA_STATUSCODE_GOOD) {
        bind_remove(s, &d->methodId);
        return gds_ua_status(r);
    }
    return GDS_OK;
}

gds_status gds_server_bind_method(gds_server *s, const gds_method_def *d) {
    UA_NodeClass nc = UA_NODECLASS_UNSPECIFIED;
    if(!s || !d)
        return GDS_EINVAL;
    UA_StatusCode r = UA_Server_readNodeClass(s->ua, d->methodId, &nc);
    if(r != UA_STATUSCODE_GOOD)
        return GDS_ENOTFOUND;
    if(nc != UA_NODECLASS_METHOD)
        return GDS_EINVAL;
    gds_binding *b = NULL;
    gds_status st = new_binding(s, d, &b);
    if(st != GDS_OK)
        return st;
    r = UA_Server_setNodeContext(s->ua, d->methodId, b);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Server_setMethodNodeCallback(s->ua, d->methodId, call_cb);
    if(r != UA_STATUSCODE_GOOD) {
        (void)UA_Server_setNodeContext(s->ua, d->methodId, NULL);
        bind_remove(s, &d->methodId);
        return gds_ua_status(r);
    }
    return GDS_OK;
}

gds_status gds_server_add_namespace(gds_server *s, const char *uri, UA_UInt16 *nsIndex) {
    if(!s || !nsIndex || !name_ok(uri))
        return GDS_EINVAL;
    if(strcmp(uri, GDS_NS_URI) == 0)
        return GDS_EDENIED;
    UA_UInt16 ns = UA_Server_addNamespace(s->ua, uri);
    if(ns == 0)
        return GDS_ENOMEM;
    *nsIndex = ns;
    return GDS_OK;
}

gds_status gds_server_load_nodeset(gds_server *s, gds_nodeset_fn fn) {
    if(!s || !fn)
        return GDS_EINVAL;
    return gds_ua_status(fn(s->ua));
}

gds_status gds_server_add_object(gds_server *s, const UA_NodeId *nodeId, const UA_NodeId *parentId,
                                 const char *browseName, const UA_NodeId *typeDefinition) {
    if(!s || !nodeId || !parentId || !name_ok(browseName) || nodeId->namespaceIndex == s->ns)
        return GDS_EINVAL;
    if(gds_node_owned(s, nodeId) || gds_node_owned(s, parentId))
        return GDS_EDENIED;
    UA_ObjectAttributes oa = UA_ObjectAttributes_default;
    oa.displayName = UA_LOCALIZEDTEXT("", (char *)(uintptr_t)browseName);
    UA_NodeId objects = UA_NODEID_NUMERIC(0, UA_NS0ID_OBJECTSFOLDER);
    UA_NodeId ref = UA_NODEID_NUMERIC(
        0, UA_NodeId_equal(parentId, &objects) ? UA_NS0ID_ORGANIZES : UA_NS0ID_HASCOMPONENT);
    UA_NodeId type = typeDefinition && !UA_NodeId_isNull(typeDefinition)
                         ? *typeDefinition
                         : UA_NODEID_NUMERIC(0, UA_NS0ID_BASEOBJECTTYPE);
    UA_QualifiedName bn = UA_QUALIFIEDNAME(nodeId->namespaceIndex, (char *)(uintptr_t)browseName);
    gds_status st = gds_ua_status(
        UA_Server_addObjectNode(s->ua, *nodeId, *parentId, ref, bn, type, oa, NULL, NULL));
    if(st != GDS_OK || nodeId->namespaceIndex != 0)
        return st;
    st = gds_ns0_object_add(s, nodeId); /* it may get Properties */
    if(st != GDS_OK)
        (void)UA_Server_deleteNode(s->ua, *nodeId, true);
    return st;
}

/* ---- CertificateManager rights (UASM ask A14, issue #87) ---- */

UA_StatusCode gds_embed_defer_rights(gds_server *s, UA_MethodCallback fn, const UA_NodeId *sessionId,
                                     void *sessionContext, const UA_NodeId *methodId,
                                     const UA_NodeId *objectId, const UA_Guid *app,
                                     size_t inputSize, const UA_Variant *input, size_t outputSize,
                                     UA_Variant *output) {
    const gds_session *ss = sessionContext;
    if(!s->mayManage || !ss || ss->managedGranted)
        return UA_STATUSCODE_BADUSERACCESSDENIED; /* no hook, or it was asked already */
    if(s->plugWorkers == 0)
        return UA_STATUSCODE_BADUSERACCESSDENIED;
    size_t slot = free_slot(s);
    if(slot == GDS_PLUGIN_QUEUE)
        return UA_STATUSCODE_BADSERVERTOOBUSY;
    gds_job *j = NULL;
    UA_StatusCode r =
        job_new(NULL, ss, sessionId, objectId, inputSize, input, outputSize, &j);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    j->s = s;
    j->gdsMethod = fn;
    j->app = *app;
    r = UA_NodeId_copy(methodId, &j->methodId);
    if(r != UA_STATUSCODE_GOOD) {
        job_free(j);
        return r;
    }
    return enqueue(s, slot, j, output);
}

UA_StatusCode gds_embed_defer_registration(
    gds_server *s, UA_MethodCallback fn, const UA_NodeId *sessionId, void *sessionContext,
    const UA_NodeId *methodId, const UA_NodeId *objectId, uint32_t action,
    UA_ApplicationRecordDataType *stored, size_t inputSize, const UA_Variant *input,
    size_t outputSize, UA_Variant *output) {
    const gds_session *ss = sessionContext;
    if(!s->mayRegister || !ss || ss->regGranted || s->plugWorkers == 0)
        return UA_STATUSCODE_BADUSERACCESSDENIED;
    size_t slot = free_slot(s);
    if(slot == GDS_PLUGIN_QUEUE)
        return UA_STATUSCODE_BADSERVERTOOBUSY;
    gds_job *j = NULL;
    UA_StatusCode r =
        job_new(NULL, ss, sessionId, objectId, inputSize, input, outputSize, &j);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    j->s = s;
    j->gdsMethod = fn;
    j->registration = true;
    j->regAction = action;
    if(stored) {
        j->regStored = *stored;
        UA_ApplicationRecordDataType_init(stored);
        j->regHasStored = true;
    }
    r = UA_NodeId_copy(methodId, &j->methodId);
    if(r != UA_STATUSCODE_GOOD) {
        job_free(j);
        return r;
    }
    return enqueue(s, slot, j, output);
}

UA_StatusCode gds_embed_defer_approval(gds_server *s, UA_MethodCallback fn,
                                       const UA_NodeId *sessionId, void *sessionContext,
                                       const UA_NodeId *methodId, const UA_NodeId *objectId,
                                       const UA_Guid *app, size_t inputSize,
                                       const UA_Variant *input, size_t outputSize,
                                       UA_Variant *output) {
    const gds_session *ss = sessionContext;
    if(!s->approve || !ss || ss->approvalAsked || s->plugWorkers == 0)
        return UA_STATUSCODE_BADINTERNALERROR;
    size_t slot = free_slot(s);
    if(slot == GDS_PLUGIN_QUEUE)
        return UA_STATUSCODE_BADSERVERTOOBUSY;
    gds_job *j = NULL;
    UA_StatusCode r =
        job_new(NULL, ss, sessionId, objectId, inputSize, input, outputSize, &j);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    j->s = s;
    j->gdsMethod = fn;
    j->approval = true;
    j->app = *app;
    r = UA_NodeId_copy(methodId, &j->methodId);
    if(r != UA_STATUSCODE_GOOD) {
        job_free(j);
        return r;
    }
    return enqueue(s, slot, j, output);
}

gds_status gds_embed_pool_start(gds_server *s) {
    pthread_mutex_lock(&s->plugLock);
    bool up = s->threadsUp;
    if(!up)
        s->plugWanted = true; /* gds_threads_start starts them */
    pthread_mutex_unlock(&s->plugLock);
    if(!up)
        return GDS_OK;
    pthread_mutex_lock(&s->bindLock); /* one starter at a time */
    gds_status st = pool_start(s);
    pthread_mutex_unlock(&s->bindLock);
    return st;
}

UA_StatusCode gds_embed_defer(gds_server *s, const UA_NodeId *sessionId, void *sessionContext,
                              const UA_NodeId *objectId, size_t inputSize,
                              const UA_Variant *input, UA_Variant *output, gds_defer_run_fn run,
                              gds_defer_done_fn done, gds_defer_free_fn ctxFree, void *ctx) {
    if(!s || !run || !done || s->plugWorkers == 0)
        return UA_STATUSCODE_BADINTERNALERROR;
    size_t slot = free_slot(s);
    if(slot == GDS_PLUGIN_QUEUE)
        return UA_STATUSCODE_BADSERVERTOOBUSY;
    gds_job *j = NULL;
    UA_StatusCode r =
        job_new(NULL, sessionContext, sessionId, objectId, inputSize, input, 0, &j);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    j->s = s;
    j->run = run;
    j->done = done;
    j->ctxFree = ctxFree;
    j->ctx = ctx;
    return enqueue(s, slot, j, output);
}

gds_status gds_server_set_application_rights_hook(gds_server *s, gds_may_manage_fn fn,
                                                  void *ctx) {
    if(!s)
        return GDS_EINVAL;
    if(__atomic_load_n(&s->started, __ATOMIC_ACQUIRE))
        return GDS_ESTATE;
    gds_status st = fn ? gds_embed_pool_start(s) : GDS_OK;
    if(st != GDS_OK)
        return st;
    s->mayManage = fn;
    s->mayManageCtx = ctx;
    return GDS_OK;
}

/* Has the loop turned, or gds_server_run started them? */
static bool threads_up(gds_server *s) {
    pthread_mutex_lock(&s->plugLock);
    bool up = s->threadsUp;
    pthread_mutex_unlock(&s->plugLock);
    return up;
}

gds_status gds_server_set_registration_rights_hook(gds_server *s, gds_may_register_fn fn,
                                                   void *ctx) {
    if(!s)
        return GDS_EINVAL;
    if(__atomic_load_n(&s->started, __ATOMIC_ACQUIRE) || threads_up(s))
        return GDS_ESTATE;
    gds_status st = fn ? gds_embed_pool_start(s) : GDS_OK;
    if(st == GDS_OK)
        st = gds_ua_status(gds_directory_hook_changed(s, fn != NULL));
    if(st != GDS_OK)
        return st;
    s->mayRegister = fn;
    s->mayRegisterCtx = ctx;
    return GDS_OK;
}

gds_status gds_server_set_approval_hook(gds_server *s, gds_approve_fn fn, void *ctx) {
    if(!s)
        return GDS_EINVAL;
    if(__atomic_load_n(&s->started, __ATOMIC_ACQUIRE))
        return GDS_ESTATE;
    gds_status st = fn ? gds_embed_pool_start(s) : GDS_OK;
    if(st != GDS_OK)
        return st;
    s->approve = fn;
    s->approveCtx = ctx;
    return GDS_OK;
}
