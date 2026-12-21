#ifndef FASTP2P_LOOKUP_H
#define FASTP2P_LOOKUP_H
#include "platform.h"
#include <stdint.h>

/* One name lookup on its own detached thread, so the event loop never waits
 * on DNS. The caller polls it and releases it, answered or not; a lookup
 * released early is freed when its thread returns. */
typedef int (*fp_lookup_fn)(const char *host, uint16_t port, op_addr *out);
typedef struct fp_lookup fp_lookup;

/* NULL if the thread cannot be started; resolve inline then. */
fp_lookup *fp_lookup_start(const char *host, uint16_t port, fp_lookup_fn resolve);
/* 0 while pending, 1 with *out set, -1 when the name did not resolve. */
int fp_lookup_poll(const fp_lookup *lookup, op_addr *out);
void fp_lookup_release(fp_lookup *lookup);
#endif
