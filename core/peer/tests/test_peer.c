#include "fp_peer.h"
#include <stdio.h>
#include <stdlib.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #expr); \
    exit(EXIT_FAILURE); \
} } while (0)

static const fp_peer_link s = {{7, 1, FP_PATH_SITE}, 11};
static const fp_peer_link r = {{7, 1, FP_PATH_PEER_RELAY}, 12};
static const fp_peer_link d = {{7, 1, FP_PATH_DIRECT}, 13};

static void verify(fp_peer *p, fp_peer_link link, uint64_t now) {
    CHECK(fp_peer_begin(p, link, now, now + 5));
    CHECK(fp_peer_holds(p, link, now));
    CHECK(!fp_peer_accepts(p, link, now));
    CHECK(fp_peer_confirm(p, link, link, now, now + 100));
    CHECK(fp_peer_accepts(p, link, now));
}

static void lifecycle(void) {
    fp_peer p;
    fp_peer_init(&p, 7, 200);
    verify(&p, s, 1);
    CHECK(fp_peer_begin(&p, d, 2, 10));
    CHECK(!fp_peer_confirm(&p, d, s, 3, 50));
    CHECK(fp_peer_select(&p, 3).binding == s.binding);
    verify(&p, r, 4);
    CHECK(fp_peer_select(&p, 4).binding == r.binding);
    fp_peer_link wrong = d;
    wrong.binding++;
    CHECK(!fp_peer_confirm(&p, d, wrong, 5, 50));
    CHECK(!fp_peer_confirm(&p, wrong, wrong, 5, 50));
    CHECK(fp_peer_confirm(&p, d, d, 6, 50));
    fp_peer_drop(&p, wrong);
    CHECK(fp_peer_accepts(&p, s, 7));
    CHECK(fp_peer_select(&p, 7).binding == d.binding);
    CHECK(fp_peer_select(&p, 50).binding == r.binding);
    CHECK(!fp_peer_holds(&p, d, 50));
    fp_peer_drop(&p, r);
    CHECK(!fp_peer_accepts(&p, r, 51));
    CHECK(fp_peer_select(&p, 51).binding == s.binding);
    CHECK(!fp_peer_select(&p, 101).binding);
}

static void replacements(void) {
    fp_peer p;
    fp_peer_init(&p, 7, 100);
    verify(&p, s, 1);
    verify(&p, d, 2);
    fp_peer_link next = {{7, 2, FP_PATH_DIRECT}, 21};
    CHECK(fp_peer_begin(&p, next, 3, 5));
    CHECK(!fp_peer_confirm(&p, next, next, 5, 90));
    CHECK(!fp_peer_holds(&p, next, 5));
    CHECK(fp_peer_select(&p, 5).binding == d.binding);
    ++next.ref.generation;
    CHECK(fp_peer_begin(&p, next, 6, 12));
    fp_peer_link latest = {{7, 4, FP_PATH_DIRECT}, 22};
    CHECK(fp_peer_begin(&p, latest, 7, 12));
    CHECK(!fp_peer_confirm(&p, next, next, 8, 90));
    fp_peer_drop(&p, next);
    CHECK(fp_peer_confirm(&p, latest, latest, 8, 90));
    fp_peer_drop(&p, d);
    CHECK(!fp_peer_accepts(&p, d, 9));
    CHECK(fp_peer_select(&p, 9).binding == latest.binding);
    fp_peer_drop(&p, latest);
    CHECK(!fp_peer_begin(&p, latest, 10, 20));
    CHECK(fp_peer_select(&p, 10).binding == s.binding);
}

static void isolation(void) {
    fp_peer p, q;
    fp_peer_init(&p, 7, 40);
    fp_peer_init(&q, 8, 40);
    fp_peer_link other = {{8, 1, FP_PATH_SITE}, 11};
    verify(&p, s, 1);
    verify(&q, other, 1);
    CHECK(!fp_peer_accepts(&q, s, 2));
    CHECK(!fp_peer_begin(&q, r, 2, 5));
    CHECK(!fp_peer_begin(&p, (fp_peer_link){{7, 1, FP_PATH_COUNT}, 1}, 2, 5));
    CHECK(!fp_peer_begin(&p, (fp_peer_link){{7, 1, FP_PATH_DIRECT}, 0}, 2, 5));
    CHECK(fp_peer_begin(&p, d, 2, 5));
    fp_peer_revoke(&p);
    CHECK(!fp_peer_select(&p, 3).binding);
    CHECK(!fp_peer_holds(&p, d, 3));
    CHECK(!fp_peer_confirm(&p, d, d, 3, 20));
    CHECK(fp_peer_select(&q, 3).binding == other.binding);
    CHECK(!fp_peer_select(&q, 40).binding);
    CHECK(!fp_peer_accepts(&q, other, 40));
    fp_peer_init(&p, 9, 50);
    CHECK(!fp_peer_begin(&p, d, 4, 20));
}
int main(void) {
    fp_peer_grant grant = {1, 2, 3, 4, 5};
    CHECK(fp_peer_matches(&grant, 1, 2, 4, 5));
    CHECK(!fp_peer_matches(&grant, 1, 2, 5, 4));
    CHECK(!fp_peer_matches(&grant, 2, 1, 4, 5));
    grant.session = 0;
    CHECK(!fp_peer_matches(&grant, 1, 2, 4, 5));
    for (unsigned i = 0; i < 8; ++i)
        CHECK(fp_path_prefer(i & 4, i & 2, i & 1) ==
              ((i & 4) ? FP_PATH_DIRECT : (i & 2) ? FP_PATH_PEER_RELAY :
               (i & 1) ? FP_PATH_SITE : FP_PATH_NONE));
    lifecycle();
    replacements();
    isolation();
    return 0;
}
