#include "fp_route_stats.h"
#include <stdio.h>
#include <string.h>

#define REQUIRE(x) do { if (!(x)) { fprintf(stderr, "line %d: %s\n", __LINE__, #x); return 1; } } while (0)
#define MS UINT64_C(1000000)

int main(void) {
    fp_route_stats s = {0};
    fp_route_received(&s, FP_ROUTE_DIRECT, 21);
    fp_route_sent(&s, FP_ROUTE_NONE, 18, 0, 0, 0);
    fp_route_sent(&s, FP_ROUTE_SITE, 0, 0, 0, 0);
    REQUIRE(!s.last && !s.switches && s.bytes[FP_ROUTE_DIRECT].rx == 21);
    fp_route_sent(&s, FP_ROUTE_SITE, 10, MS, 0, 0);
    REQUIRE(s.last == FP_ROUTE_SITE && !s.previous && !s.switches);
    fp_route_sent(&s, FP_ROUTE_NODE, 15, 2*MS, 0, 0);
    REQUIRE(!strcmp(s.reason, "node_verified"));
    fp_route_sent(&s, FP_ROUTE_DIRECT, 35, 4*MS, 1, 0);
    REQUIRE(!s.returned && !strcmp(s.reason, "direct_verified"));
    fp_route_sent(&s, FP_ROUTE_NODE, 25, 854*MS, 0, 1);
    REQUIRE(s.measuring && !strcmp(s.reason, "direct_expired") && s.switches == 3);
    fp_route_received(&s, FP_ROUTE_DIRECT, 27);
    fp_route_sent(&s, FP_ROUTE_SITE, 12, 1000*MS, 0, 0);
    fp_route_sent(&s, FP_ROUTE_SITE, 14, 1030*MS, 0, 0);
    REQUIRE(s.fallback_at == 854*MS && s.changed_at == 1000*MS && s.last_tx == 1030*MS);
    fp_route_sent(&s, FP_ROUTE_DIRECT, 32, 1300*MS, 1, 0);
    REQUIRE(s.returned && !s.measuring && s.return_ns == 446*MS && s.switches == 5);
    REQUIRE(s.previous == FP_ROUTE_SITE && s.bytes[FP_ROUTE_SITE].tx == 36);
    REQUIRE(s.bytes[FP_ROUTE_DIRECT].rx == 48 && s.bytes[FP_ROUTE_NODE].tx == 40);
    fp_route_sent(&s, FP_ROUTE_RELAY, 80, 1400*MS, 0, 0);
    REQUIRE(!s.returned && s.measuring && !strcmp(s.reason, "direct_not_selected"));
    fp_route_sent(&s, FP_ROUTE_DIRECT, UINT64_C(4294967296), 1400*MS, 0, 0);
    REQUIRE(s.returned && s.return_ns == 0 && s.bytes[FP_ROUTE_DIRECT].tx == UINT64_C(4294967363));
    REQUIRE(!strcmp(s.reason, "native_ready"));
    for (unsigned i = 0; i < 23; ++i) {
        fp_route_kind next = i % 2 ? FP_ROUTE_DIRECT : FP_ROUTE_SITE;
        uint64_t time = (1500 + i) * MS;
        fp_route_sent(&s, next, 1, time, 1, 1);
        fp_route_sent(&s, next, 1, time + 1, 1, 1);
        fp_route_received(&s, FP_ROUTE_NODE, 12);
        REQUIRE(s.switches == i + 8);
    }
    for (unsigned i = 0; i < FP_ROUTE_HISTORY; ++i) {
        fp_route_event *e = &s.history[(s.switches - 1 - i) % FP_ROUTE_HISTORY];
        REQUIRE(e->at == (1522-i)*MS && e->to != e->from);
        REQUIRE(!strcmp(e->reason, i % 2 ? "direct_verified" : "direct_expired"));
    }
    return 0;
}
