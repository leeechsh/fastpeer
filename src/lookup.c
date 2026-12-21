#include "lookup.h"
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <process.h>
#else
#include <pthread.h>
#endif

struct fp_lookup {
    atomic_int refs;
    atomic_int done;
    int ok;
    fp_lookup_fn resolve;
    char host[256];
    uint16_t port;
    op_addr address;
};

void fp_lookup_release(fp_lookup *lookup) {
    if (lookup && atomic_fetch_sub(&lookup->refs, 1) == 1)
        free(lookup);
}

#ifdef _WIN32
static unsigned __stdcall worker(void *arg) {
#else
static void *worker(void *arg) {
#endif
    fp_lookup *lookup = arg;
    lookup->ok = !lookup->resolve(lookup->host, lookup->port, &lookup->address);
    atomic_store_explicit(&lookup->done, 1, memory_order_release);
    fp_lookup_release(lookup);
#ifdef _WIN32
    return 0;
#else
    return NULL;
#endif
}

fp_lookup *fp_lookup_start(const char *host, uint16_t port, fp_lookup_fn resolve) {
    if (!host || !resolve || strlen(host) >= sizeof(((fp_lookup *)0)->host))
        return NULL;
    fp_lookup *lookup = calloc(1, sizeof(*lookup));
    if (!lookup)
        return NULL;
    atomic_init(&lookup->refs, 2);
    atomic_init(&lookup->done, 0);
    lookup->resolve = resolve;
    snprintf(lookup->host, sizeof(lookup->host), "%s", host);
    lookup->port = port;
#ifdef _WIN32
    HANDLE thread = (HANDLE)_beginthreadex(NULL, 0, worker, lookup, 0, NULL);
    if (thread) {
        CloseHandle(thread);
        return lookup;
    }
#else
    pthread_attr_t attr;
    if (!pthread_attr_init(&attr)) {
        pthread_t thread;
        int started = !pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED) &&
                      !pthread_create(&thread, &attr, worker, lookup);
        pthread_attr_destroy(&attr);
        if (started)
            return lookup;
    }
#endif
    free(lookup);
    return NULL;
}

int fp_lookup_poll(const fp_lookup *lookup, op_addr *out) {
    if (!lookup)
        return -1;
    if (!atomic_load_explicit(&((fp_lookup *)lookup)->done, memory_order_acquire))
        return 0;
    if (!lookup->ok)
        return -1;
    if (out)
        *out = lookup->address;
    return 1;
}
